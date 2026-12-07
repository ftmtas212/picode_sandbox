/**
 * pi-win-sandbox - Standalone Windows Native Sandbox Extension for Pi CLI
 *
 * Isolates Pi on corporate Windows machines WITHOUT WSL2, Docker, MXC, Codex, or Admin:
 *  - File tools (read/write/edit/grep/find/ls): strict canonical/symlink workspace guard + sensitive file protection
 *  - Shell tools (bash/powershell/! user_bash): native Win32 Restricted Token (WRITE_RESTRICTED + NTFS ACL + Job Object)
 *    OR AppContainer (0 network capabilities => kernel-level offline + strict read/write isolation)
 *  - Network: offline by default, plus optional localhost HTTP/HTTPS CONNECT domain-allowlist proxy in restricted mode
 *  - Interactive control via `/sandbox` slash command
 */

import path from "node:path";
import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";
import {
	createBashTool,
	createPowerShellTool,
	getPowerShellConfig,
	getShellConfig,
} from "@earendil-works/pi-coding-agent";
import {
	getGlobalConfigPath,
	loadPolicy,
	saveWorkspacePolicy,
	type NetworkMode,
	type SandboxMode,
	type SandboxPolicy,
} from "./config.ts";
import { checkPathAccess, matchesDenyPatterns } from "./path-guard.ts";
import { AllowlistProxyServer } from "./proxy.ts";
import {
	checkSandboxHelper,
	createSandboxedShellOperations,
	getOrCreateCapabilitySid,
} from "./runner.ts";

function formatStatusBadge(policy: SandboxPolicy): string {
	if (policy.mode === "off") return "sandbox: OFF";
	if (policy.mode === "appcontainer") return "sandbox: appcontainer | kernel-offline";
	const net =
		policy.networkMode === "allowlist"
			? `allowlist(${policy.allowedDomains.length})`
			: "net: off";
	return `sandbox: restricted | ${net}`;
}

function updateStatusBar(ctx: ExtensionContext, policy: SandboxPolicy): void {
	if (!ctx.hasUI) return;
	const text = formatStatusBadge(policy);
	const color = policy.mode === "off" ? "warning" : policy.mode === "appcontainer" ? "success" : "accent";
	ctx.ui.setStatus("pi-win-sandbox", ctx.ui.theme.fg(color, text));
}

function formatPolicySummary(cwd: string, policy: SandboxPolicy, proxyUrl: string | null): string {
	const lines = [
		`Mode:          ${policy.mode}`,
		`Workspace:     ${cwd}`,
		`Network:       ${policy.mode === "appcontainer" ? "kernel-offline (AppContainer 0 capabilities)" : policy.networkMode}`,
		`Allowlist:     ${policy.allowedDomains.length > 0 ? policy.allowedDomains.join(", ") : "(none)"}`,
		`Proxy URL:     ${proxyUrl || "(not running)"}`,
		`Read outside:  ${policy.allowReadOutsideWorkspace ? "allowed" : "blocked (workspace only)"}`,
		`Extra read:    ${policy.extraReadPaths.length > 0 ? policy.extraReadPaths.join("; ") : "(none)"}`,
		`Extra write:   ${policy.extraWritePaths.length > 0 ? policy.extraWritePaths.join("; ") : "(none)"}`,
		`User ! bash:   ${policy.sandboxUserBash ? "sandboxed" : "unsandboxed"}`,
		`Config file:   ${getGlobalConfigPath()}`,
	];
	if (policy.mode === "restricted") {
		lines.push(`Sandbox SID:   ${getOrCreateCapabilitySid()}`);
	}
	return lines.join("\n");
}

function redactSensitiveLines(text: string, policy: SandboxPolicy): string {
	const lines = text.split(/\r?\n/);
	let redactedCount = 0;
	const filtered = lines.filter((line) => {
		// Match leading path in grep/find/ls output (e.g. ".env:12:..." or "config/.env.local")
		const match = line.match(/^([^:\r\n]+)(?::\d+:|$)/);
		if (!match) return true;
		const candidate = match[1].trim();
		if (!candidate) return true;
		const matched = matchesDenyPatterns(policy.denyReadPatterns, candidate, path.basename(candidate));
		if (matched) {
			redactedCount++;
			return false;
		}
		return true;
	});
	if (redactedCount > 0) {
		filtered.push(`[pi-win-sandbox] redacted ${redactedCount} line(s) matching protected secret patterns`);
	}
	return filtered.join("\n");
}

export default function piWinSandboxExtension(pi: ExtensionAPI) {
	const workspaceCwd = process.cwd();
	let policy: SandboxPolicy = loadPolicy(workspaceCwd);
	const proxy = new AllowlistProxyServer(() => policy);
	let proxyUrl: string | null = null;

	// CLI flags for one-off overrides
	pi.registerFlag("sandbox-mode", {
		description: "Windows sandbox mode: restricted | appcontainer | off",
		type: "string",
	});
	pi.registerFlag("sandbox-net", {
		description: "Network mode in restricted sandbox: off | allowlist",
		type: "string",
	});
	pi.registerFlag("sandbox-allow", {
		description: "Comma-separated allowed domains (e.g. registry.npmjs.org,*.corp.internal)",
		type: "string",
	});

	// Build sandboxed shell operations
	const sandboxedBashOps = createSandboxedShellOperations({
		workspaceCwd,
		getPolicy: () => policy,
		getProxyUrl: () => proxyUrl,
		resolveShellConfig: () => {
			const settings = (() => {
				try {
					return pi.getSettings();
				} catch {
					return undefined;
				}
			})();
			return getShellConfig(settings?.shellPath);
		},
	});

	const sandboxedPowerShellOps = createSandboxedShellOperations({
		workspaceCwd,
		getPolicy: () => policy,
		getProxyUrl: () => proxyUrl,
		resolveShellConfig: () => getPowerShellConfig(),
	});

	// Override built-in bash tool while keeping Pi's schema & TUI renderer
	const baseBash = createBashTool(workspaceCwd, { operations: sandboxedBashOps });
	pi.registerTool({
		...baseBash,
		async execute(id, params, signal, onUpdate, _ctx) {
			return baseBash.execute(id, params, signal, onUpdate);
		},
	});

	// Track whether powershell tool override has been registered (only if active)
	let powerShellOverridden = false;
	const registerSandboxedPowerShell = () => {
		if (powerShellOverridden || process.platform !== "win32") return;
		powerShellOverridden = true;
		const basePs = createPowerShellTool(workspaceCwd, { operations: sandboxedPowerShellOps });
		pi.registerTool({
			...basePs,
			async execute(id, params, signal, onUpdate, _ctx) {
				return basePs.execute(id, params, signal, onUpdate);
			},
		});
	};

	// Intercept all built-in file tools BEFORE they touch the filesystem
	pi.on("tool_call", async (event, ctx) => {
		if (policy.mode === "off") return undefined;

		const cwd = ctx.cwd || workspaceCwd;
		const input = event.input as Record<string, unknown>;

		if (event.toolName === "read") {
			const target = typeof input.path === "string" ? input.path : "";
			const check = checkPathAccess(target, cwd, "read", policy);
			if (!check.allowed) {
				if (ctx.hasUI) ctx.ui.notify(check.reason || "Blocked read", "warning");
				return { block: true, reason: check.reason };
			}
		} else if (event.toolName === "write" || event.toolName === "edit") {
			const target = typeof input.path === "string" ? input.path : "";
			const check = checkPathAccess(target, cwd, "write", policy);
			if (!check.allowed) {
				if (ctx.hasUI) ctx.ui.notify(check.reason || "Blocked write", "warning");
				return { block: true, reason: check.reason };
			}
		} else if (event.toolName === "ls" || event.toolName === "grep" || event.toolName === "find") {
			const target = typeof input.path === "string" && input.path.trim() ? input.path : ".";
			const check = checkPathAccess(target, cwd, "read", policy);
			if (!check.allowed) {
				if (ctx.hasUI) ctx.ui.notify(check.reason || `Blocked ${event.toolName}`, "warning");
				return { block: true, reason: check.reason };
			}
		} else if (event.toolName === "powershell" && !powerShellOverridden) {
			// Safety net in case powershell tool is invoked before override registration
			registerSandboxedPowerShell();
			return {
				block: true,
				reason: "PowerShell sandbox hook was just initialized; please retry the command.",
			};
		}

		return undefined;
	});

	// Defense-in-depth: redact any protected secret filenames leaked in grep/find/ls output
	pi.on("tool_result", async (event) => {
		if (policy.mode === "off") return undefined;
		if (event.toolName !== "grep" && event.toolName !== "find" && event.toolName !== "ls") {
			return undefined;
		}
		if (!Array.isArray(event.content) || event.content.length === 0) return undefined;

		let changed = false;
		const nextContent = event.content.map((item) => {
			if (item.type === "text" && typeof item.text === "string") {
				const redacted = redactSensitiveLines(item.text, policy);
				if (redacted !== item.text) {
					changed = true;
					return { ...item, text: redacted };
				}
			}
			return item;
		});

		if (changed) {
			return { content: nextContent };
		}
		return undefined;
	});

	// Sandbox user `!` / `!!` shell commands as well
	pi.on("user_bash", () => {
		if (policy.mode === "off" || !policy.sandboxUserBash) return undefined;
		return { operations: sandboxedBashOps };
	});

	// Inform the model about active sandbox boundaries so it works cooperatively
	pi.on("before_agent_start", async (event) => {
		if (policy.mode === "off") return undefined;
		const netDesc =
			policy.mode === "appcontainer"
				? "disabled at OS kernel level (AppContainer)"
				: policy.networkMode === "allowlist"
					? `restricted via proxy allowlist (${policy.allowedDomains.join(", ") || "empty"})`
					: "disabled (offline mode)";

		const shellHint =
			policy.mode === "appcontainer"
				? "- Shell runtime: commands execute via Windows cmd.exe inside AppContainer (use Windows cmd syntax)."
				: "- Shell runtime: commands execute via Windows PowerShell inside the Restricted Token sandbox (use PowerShell syntax, not bash-only syntax like `&&` or `export`).";

		const note = [
			"\n\n[Windows Native Sandbox Active]",
			`- Mode: ${policy.mode} (no WSL2/Docker/Admin)`,
			`- File tools: ${policy.allowReadOutsideWorkspace ? "reads allowed broadly, writes restricted to workspace" : "reads and writes restricted to workspace"}; protected secret files (.env, keys, .git writes) are blocked.`,
			`- Shell commands: OS-enforced write boundary on workspace; network access is ${netDesc}.`,
			shellHint,
			"- Do not attempt to bypass sandbox boundaries; ask the user to adjust `/sandbox` if legitimate access is needed.",
		].join("\n");

		return { systemPrompt: event.systemPrompt + note };
	});

	// Startup: load policy, apply CLI flags, start local allowlist proxy, probe helper
	pi.on("session_start", async (_event, ctx) => {
		policy = loadPolicy(ctx.cwd || workspaceCwd);

		const flagMode = pi.getFlag("sandbox-mode") as string | undefined;
		if (flagMode === "restricted" || flagMode === "appcontainer" || flagMode === "off") {
			policy.mode = flagMode;
		}
		const flagNet = pi.getFlag("sandbox-net") as string | undefined;
		if (flagNet === "off" || flagNet === "allowlist") {
			policy.networkMode = flagNet;
		}
		const flagAllow = pi.getFlag("sandbox-allow") as string | undefined;
		if (flagAllow && flagAllow.trim()) {
			const domains = flagAllow
				.split(",")
				.map((s) => s.trim())
				.filter(Boolean);
			for (const d of domains) {
				if (!policy.allowedDomains.includes(d)) {
					policy.allowedDomains.push(d);
				}
			}
			if (domains.length > 0 && !flagNet) {
				policy.networkMode = "allowlist";
			}
		}

		// If the user enabled the optional PowerShell tool, sandbox it too
		try {
			if (pi.getActiveTools().includes("powershell")) {
				registerSandboxedPowerShell();
			}
		} catch {
			// ignore
		}

		// Always start localhost allowlist proxy so live `/sandbox allow` works without restart
		try {
			proxyUrl = await proxy.start();
		} catch (err) {
			if (ctx.hasUI) {
				ctx.ui.notify(
					`[pi-win-sandbox] Failed to start local allowlist proxy: ${err instanceof Error ? err.message : String(err)}`,
					"warning",
				);
			}
		}

		// Quick health probe on Windows
		if (process.platform === "win32" && policy.mode !== "off") {
			const probe = checkSandboxHelper(policy.mode);
			if (!probe.ok && ctx.hasUI) {
				ctx.ui.notify(`[pi-win-sandbox] Helper check failed (${policy.mode}): ${probe.error}`, "error");
			} else if (probe.nestedAppContainer && policy.mode === "appcontainer" && ctx.hasUI) {
				ctx.ui.notify(
					"[pi-win-sandbox] Nested AppContainer detected; switching to restricted mode.",
					"warning",
				);
				policy.mode = "restricted";
			}
		}

		updateStatusBar(ctx, policy);
	});

	pi.on("session_shutdown", async () => {
		await proxy.stop();
		proxyUrl = null;
	});

	// Interactive `/sandbox` command
	pi.registerCommand("sandbox", {
		description: "Manage Windows native sandbox (mode, network allowlist, paths, audit log)",
		handler: async (args, ctx) => {
			const tokens = (args || "").trim().split(/\s+/).filter(Boolean);
			const sub = (tokens[0] || "").toLowerCase();

			const reply = (msg: string, level: "info" | "warning" | "error" = "info") => {
				if (ctx.hasUI) {
					ctx.ui.notify(msg, level);
				} else {
					console.log(msg);
				}
			};

			// Interactive menu when invoked with no arguments
			if (!sub && ctx.hasUI) {
				const choice = await ctx.ui.select(
					`Windows Sandbox (${formatStatusBadge(policy)})`,
					[
						"Show status & policy",
						"Switch mode -> restricted (OS write-lock + allowlist proxy)",
						"Switch mode -> appcontainer (OS read/write-lock + kernel offline)",
						"Switch mode -> off (UNSANDBOXED)",
						"Network -> off (block all)",
						"Network -> allowlist",
						"Add allowed domain...",
						"Remove allowed domain...",
						"Add extra read directory...",
						"View proxy audit log",
						"Run native helper self-check",
						"Save policy for this workspace",
						"Save policy globally",
					],
				);
				if (!choice) return;
				if (choice.startsWith("Show status")) {
					reply(formatPolicySummary(ctx.cwd || workspaceCwd, policy, proxyUrl));
				} else if (choice.includes("-> restricted")) {
					policy.mode = "restricted";
					updateStatusBar(ctx, policy);
					reply("Switched sandbox mode to: restricted");
				} else if (choice.includes("-> appcontainer")) {
					policy.mode = "appcontainer";
					updateStatusBar(ctx, policy);
					reply("Switched sandbox mode to: appcontainer (kernel-level offline + strict read/write)");
				} else if (choice.includes("-> off")) {
					const ok = await ctx.ui.confirm(
						"Disable Sandbox?",
						"This disables OS and path isolation for this session. Continue?",
					);
					if (ok) {
						policy.mode = "off";
						updateStatusBar(ctx, policy);
						reply("Sandbox disabled for this session.", "warning");
					}
				} else if (choice.startsWith("Network -> off")) {
					policy.networkMode = "off";
					updateStatusBar(ctx, policy);
					reply("Network mode set to: off");
				} else if (choice.startsWith("Network -> allowlist")) {
					policy.networkMode = "allowlist";
					updateStatusBar(ctx, policy);
					reply(`Network mode set to: allowlist (${policy.allowedDomains.join(", ") || "empty"})`);
				} else if (choice.startsWith("Add allowed domain")) {
					const domain = await ctx.ui.input(
						"Add Allowed Domain",
						"e.g. registry.npmjs.org or *.corp.internal or git.corp:8443",
					);
					if (domain && domain.trim()) {
						const clean = domain.trim().toLowerCase();
						if (!policy.allowedDomains.includes(clean)) policy.allowedDomains.push(clean);
						policy.networkMode = "allowlist";
						updateStatusBar(ctx, policy);
						reply(`Added domain "${clean}" and enabled allowlist mode.`);
					}
				} else if (choice.startsWith("Remove allowed domain")) {
					if (policy.allowedDomains.length === 0) {
						reply("Allowlist is already empty.");
					} else {
						const target = await ctx.ui.select("Remove Domain", policy.allowedDomains);
						if (target) {
							policy.allowedDomains = policy.allowedDomains.filter((d) => d !== target);
							updateStatusBar(ctx, policy);
							reply(`Removed domain "${target}".`);
						}
					}
				} else if (choice.startsWith("Add extra read")) {
					const dir = await ctx.ui.input("Add Extra Read Directory", "e.g. C:\\shared-libs");
					if (dir && dir.trim()) {
						const abs = path.resolve(ctx.cwd || workspaceCwd, dir.trim());
						if (!policy.extraReadPaths.includes(abs)) policy.extraReadPaths.push(abs);
						reply(`Added read directory: ${abs}`);
					}
				} else if (choice.startsWith("View proxy audit")) {
					const entries = proxy.getAuditLog().slice(-20);
					if (entries.length === 0) {
						reply("Proxy audit log is empty.");
					} else {
						reply(
							entries
								.map(
									(e) =>
										`${e.timestamp.slice(11, 19)} [${e.allowed ? "ALLOW" : "BLOCK"}] ${e.method} ${e.host}:${e.port} (${e.reason})`,
								)
								.join("\n"),
						);
					}
				} else if (choice.startsWith("Run native helper")) {
					const r = checkSandboxHelper("restricted");
					const a = checkSandboxHelper("appcontainer");
					reply(
						`restricted:   ${r.ok ? `OK (SID=${r.sid})` : `FAIL (${r.error})`}\n` +
							`appcontainer: ${a.ok ? `OK (SID=${a.sid})` : `FAIL (${a.error})`}`,
					);
				} else if (choice.includes("this workspace")) {
					saveWorkspacePolicy(ctx.cwd || workspaceCwd, policy, "workspace");
					reply(`Saved workspace sandbox policy to ${getGlobalConfigPath()}`);
				} else if (choice.includes("globally")) {
					saveWorkspacePolicy(ctx.cwd || workspaceCwd, policy, "global");
					reply(`Saved global sandbox policy to ${getGlobalConfigPath()}`);
				}
				return;
			}

			// Direct subcommands: /sandbox status | mode | net | allow | unallow | add-read | add-write | log | check | save
			switch (sub) {
				case "":
				case "status":
					reply(formatPolicySummary(ctx.cwd || workspaceCwd, policy, proxyUrl));
					return;

				case "mode": {
					const next = (tokens[1] || "").toLowerCase() as SandboxMode;
					if (next !== "restricted" && next !== "appcontainer" && next !== "off") {
						reply("Usage: /sandbox mode <restricted|appcontainer|off>", "warning");
						return;
					}
					policy.mode = next;
					updateStatusBar(ctx, policy);
					reply(`Sandbox mode -> ${next}`);
					return;
				}

				case "net": {
					const next = (tokens[1] || "").toLowerCase() as NetworkMode;
					if (next !== "off" && next !== "allowlist") {
						reply("Usage: /sandbox net <off|allowlist>", "warning");
						return;
					}
					policy.networkMode = next;
					updateStatusBar(ctx, policy);
					reply(`Network mode -> ${next}`);
					return;
				}

				case "allow": {
					const domain = (tokens[1] || "").trim().toLowerCase();
					if (!domain) {
						reply("Usage: /sandbox allow <domain> (e.g. registry.npmjs.org or *.corp.internal)", "warning");
						return;
					}
					if (!policy.allowedDomains.includes(domain)) policy.allowedDomains.push(domain);
					policy.networkMode = "allowlist";
					updateStatusBar(ctx, policy);
					reply(`Allowed "${domain}" (network mode: allowlist)`);
					return;
				}

				case "unallow": {
					const domain = (tokens[1] || "").trim().toLowerCase();
					if (!domain) {
						reply("Usage: /sandbox unallow <domain>", "warning");
						return;
					}
					policy.allowedDomains = policy.allowedDomains.filter((d) => d !== domain);
					updateStatusBar(ctx, policy);
					reply(`Removed "${domain}" from allowlist`);
					return;
				}

				case "add-read": {
					const dir = tokens.slice(1).join(" ").trim();
					if (!dir) {
						reply("Usage: /sandbox add-read <directory>", "warning");
						return;
					}
					const abs = path.resolve(ctx.cwd || workspaceCwd, dir);
					if (!policy.extraReadPaths.includes(abs)) policy.extraReadPaths.push(abs);
					reply(`Added extra read path: ${abs}`);
					return;
				}

				case "add-write": {
					const dir = tokens.slice(1).join(" ").trim();
					if (!dir) {
						reply("Usage: /sandbox add-write <directory>", "warning");
						return;
					}
					const abs = path.resolve(ctx.cwd || workspaceCwd, dir);
					if (!policy.extraWritePaths.includes(abs)) policy.extraWritePaths.push(abs);
					reply(`Added extra write path: ${abs}`);
					return;
				}

				case "log": {
					const entries = proxy.getAuditLog().slice(-25);
					if (entries.length === 0) {
						reply("Proxy audit log is empty.");
					} else {
						reply(
							entries
								.map(
									(e) =>
										`${e.timestamp.slice(11, 19)} [${e.allowed ? "ALLOW" : "BLOCK"}] ${e.method} ${e.host}:${e.port} (${e.reason})`,
								)
								.join("\n"),
						);
					}
					return;
				}

				case "check": {
					const r = checkSandboxHelper("restricted");
					const a = checkSandboxHelper("appcontainer");
					reply(
						`restricted:   ${r.ok ? `OK (SID=${r.sid}, nestedAC=${r.nestedAppContainer})` : `FAIL (${r.error})`}\n` +
							`appcontainer: ${a.ok ? `OK (SID=${a.sid}, nestedAC=${a.nestedAppContainer})` : `FAIL (${a.error})`}`,
					);
					return;
				}

				case "save": {
					const scope = tokens[1] === "global" ? "global" : "workspace";
					saveWorkspacePolicy(ctx.cwd || workspaceCwd, policy, scope);
					reply(`Saved ${scope} policy to ${getGlobalConfigPath()}`);
					return;
				}

				default:
					reply(
						"Usage: /sandbox [status | mode <restricted|appcontainer|off> | net <off|allowlist> | allow <domain> | unallow <domain> | add-read <dir> | add-write <dir> | log | check | save [global|workspace]]",
						"warning",
					);
			}
		},
	});
}
