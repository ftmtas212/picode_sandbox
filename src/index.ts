/**
 * pi-win-sandbox - Standalone Windows Native Sandbox Extension for Pi CLI
 *
 * Isolates Pi on corporate Windows machines WITHOUT WSL2, Docker, MXC, Codex, or Admin:
 *  - File tools (read/write/edit/grep/find/ls): strict canonical/symlink workspace guard + sensitive file protection
 *  - Shell tools (bash/powershell/! user_bash): per-workspace isolated Win32 Restricted Token OR AppContainer (fail-closed)
 *  - Network: proxy offline/domain-allowlist in restricted mode, kernel-level zero-network in AppContainer mode
 *  - Locked policy mode (`locked: true` or `PI_WIN_SANDBOX_LOCKED_POLICY`) prevents runtime policy loosening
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
import { getMenuLabelsForPolicy, isMutatingSubcommand, resolveSandboxMenuAction } from "./menu.ts";
import { checkPathAccess, matchesDenyPatterns } from "./path-guard.ts";
import { AllowlistProxyServer } from "./proxy.ts";
import {
	checkSandboxHelper,
	createSandboxedShellOperations,
	getWorkspaceAppContainerProfile,
	getWorkspaceCapabilitySid,
} from "./runner.ts";

function formatStatusBadge(policy: SandboxPolicy, failureReason: string | null): string {
	const lockSuffix = policy.locked ? " [LOCKED]" : "";
	if (failureReason && policy.mode !== "off") {
		return `sandbox: BLOCKED (${policy.mode})${lockSuffix}`;
	}
	if (policy.mode === "off") return "sandbox: OFF";
	if (policy.mode === "appcontainer") return `sandbox: appcontainer | kernel-offline${lockSuffix}`;
	const net =
		policy.networkMode === "allowlist"
			? `proxy-allowlist(${policy.allowedDomains.length})`
			: "proxy-off";
	return `sandbox: restricted | ${net}${lockSuffix}`;
}

function updateStatusBar(ctx: ExtensionContext, policy: SandboxPolicy, failureReason: string | null): void {
	if (!ctx.hasUI) return;
	const text = formatStatusBadge(policy, failureReason);
	const color =
		failureReason && policy.mode !== "off"
			? "error"
			: policy.mode === "off"
				? "warning"
				: policy.mode === "appcontainer"
					? "success"
					: "accent";
	ctx.ui.setStatus("pi-win-sandbox", ctx.ui.theme.fg(color, text));
}

function formatPolicySummary(
	cwd: string,
	policy: SandboxPolicy,
	proxyUrl: string | null,
	failureReason: string | null,
): string {
	const lines = [
		`Mode:          ${policy.mode}${policy.locked ? " (LOCKED)" : ""}`,
		`Health:        ${failureReason ? `FAIL-CLOSED (${failureReason})` : "OK"}`,
		`Workspace:     ${cwd}`,
		`Network:       ${policy.mode === "appcontainer" ? "kernel-offline (AppContainer 0 capabilities)" : `proxy-${policy.networkMode} (env/proxy layer)`}`,
		`Allowlist:     ${policy.allowedDomains.length > 0 ? policy.allowedDomains.join(", ") : "(none)"}`,
		`Proxy URL:     ${proxyUrl || "(not running)"}`,
		`Read outside:  ${policy.allowReadOutsideWorkspace ? "allowed" : "blocked (workspace only)"}`,
		`Extra read:    ${policy.extraReadPaths.length > 0 ? policy.extraReadPaths.join("; ") : "(none)"}`,
		`Extra write:   ${policy.extraWritePaths.length > 0 ? policy.extraWritePaths.join("; ") : "(none)"}`,
		`User ! bash:   ${policy.sandboxUserBash ? "sandboxed" : "unsandboxed"}`,
		`Config file:   ${process.env.PI_WIN_SANDBOX_LOCKED_POLICY || getGlobalConfigPath()}`,
	];
	if (policy.mode === "restricted") {
		lines.push(`Workspace SID: ${getWorkspaceCapabilitySid(cwd, policy)}`);
	} else if (policy.mode === "appcontainer") {
		lines.push(`AC Profile:    ${getWorkspaceAppContainerProfile(cwd, policy)}`);
	}
	return lines.join("\n");
}

function redactSensitiveLines(text: string, policy: SandboxPolicy): string {
	const lines = text.split(/\r?\n/);
	let redactedCount = 0;
	const filtered = lines.filter((line) => {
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
	let sandboxFailureReason: string | null = null;

	const validateActiveMode = (cwd: string): string | null => {
		if (process.platform !== "win32" || policy.mode === "off") {
			sandboxFailureReason = null;
			return null;
		}
		const probe = checkSandboxHelper(policy.mode, cwd, policy);
		if (!probe.ok) {
			sandboxFailureReason = `Helper self-check failed for ${policy.mode}: ${probe.error || "unknown error"}`;
			return sandboxFailureReason;
		}
		if (policy.mode === "appcontainer" && probe.nestedAppContainer) {
			// Fail-closed: NEVER silently downgrade appcontainer -> restricted!
			sandboxFailureReason =
				"AppContainer mode requested inside an existing AppContainer. Refusing to downgrade (fail-closed). Run Pi from a standard Windows terminal.";
			return sandboxFailureReason;
		}
		sandboxFailureReason = null;
		return null;
	};

	pi.registerFlag("sandbox-mode", {
		description: "Windows sandbox mode: restricted | appcontainer | off (ignored when policy is locked)",
		type: "string",
	});
	pi.registerFlag("sandbox-net", {
		description: "Network mode in restricted sandbox: off | allowlist (ignored when policy is locked)",
		type: "string",
	});
	pi.registerFlag("sandbox-allow", {
		description: "Comma-separated allowed domains (ignored when policy is locked)",
		type: "string",
	});

	const sandboxedBashOps = createSandboxedShellOperations({
		workspaceCwd,
		getPolicy: () => policy,
		getProxyUrl: () => proxyUrl,
		getFailureReason: () => sandboxFailureReason,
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
		getFailureReason: () => sandboxFailureReason,
		resolveShellConfig: () => getPowerShellConfig(),
	});

	const baseBash = createBashTool(workspaceCwd, { operations: sandboxedBashOps });
	pi.registerTool({
		...baseBash,
		async execute(id, params, signal, onUpdate, _ctx) {
			return baseBash.execute(id, params, signal, onUpdate);
		},
	});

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

	pi.on("tool_call", async (event, ctx) => {
		if (policy.mode === "off") return undefined;

		const cwd = ctx.cwd || workspaceCwd;
		const input = event.input as Record<string, unknown>;

		// Fail-closed: block shell calls immediately if sandbox initialization failed
		if ((event.toolName === "bash" || event.toolName === "powershell") && sandboxFailureReason) {
			if (ctx.hasUI) ctx.ui.notify(sandboxFailureReason, "error");
			return { block: true, reason: `[pi-win-sandbox] ${sandboxFailureReason}` };
		}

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
			registerSandboxedPowerShell();
			return {
				block: true,
				reason: "PowerShell sandbox hook was just initialized; please retry the command.",
			};
		}

		return undefined;
	});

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

	pi.on("user_bash", () => {
		if (policy.mode === "off" || !policy.sandboxUserBash) return undefined;
		return { operations: sandboxedBashOps };
	});

	pi.on("before_agent_start", async (event) => {
		if (policy.mode === "off") return undefined;
		const netDesc =
			policy.mode === "appcontainer"
				? "disabled at OS kernel level (AppContainer 0 capabilities)"
				: policy.networkMode === "allowlist"
					? `restricted via localhost proxy allowlist (${policy.allowedDomains.join(", ") || "empty"})`
					: "disabled via proxy/offline env (restricted mode)";

		const shellHint =
			policy.mode === "appcontainer"
				? "- Shell runtime: commands execute via Windows cmd.exe inside per-workspace AppContainer (use Windows cmd syntax)."
				: "- Shell runtime: commands execute via Windows PowerShell inside per-workspace Restricted Token sandbox (use PowerShell syntax, not bash-only syntax like `&&` or `export`).";

		const note = [
			"\n\n[Windows Native Sandbox Active]",
			`- Mode: ${policy.mode}${policy.locked ? " (LOCKED)" : ""} (no WSL2/Docker/Admin)`,
			`- File tools: ${policy.allowReadOutsideWorkspace ? "reads allowed broadly, writes restricted to workspace" : "reads and writes restricted to workspace"}; protected secret files (.env, keys, .git writes) are blocked.`,
			`- Shell commands: OS-enforced write boundary on workspace (isolated per workspace); network access is ${netDesc}.`,
			shellHint,
			"- Do not attempt to bypass sandbox boundaries; ask the user to adjust `/sandbox` if legitimate access is needed.",
		].join("\n");

		return { systemPrompt: event.systemPrompt + note };
	});

	pi.on("session_start", async (_event, ctx) => {
		const cwd = ctx.cwd || workspaceCwd;
		policy = loadPolicy(cwd);

		const flagMode = pi.getFlag("sandbox-mode") as string | undefined;
		const flagNet = pi.getFlag("sandbox-net") as string | undefined;
		const flagAllow = pi.getFlag("sandbox-allow") as string | undefined;

		if (policy.locked) {
			if ((flagMode || flagNet || flagAllow) && ctx.hasUI) {
				ctx.ui.notify(
					"[pi-win-sandbox] Policy is LOCKED: ignoring CLI --sandbox-* override flags.",
					"warning",
				);
			}
		} else {
			if (flagMode === "restricted" || flagMode === "appcontainer" || flagMode === "off") {
				policy.mode = flagMode;
			}
			if (flagNet === "off" || flagNet === "allowlist") {
				policy.networkMode = flagNet;
			}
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
		}

		try {
			if (pi.getActiveTools().includes("powershell")) {
				registerSandboxedPowerShell();
			}
		} catch {
			// ignore
		}

		// Only start localhost allowlist proxy when restricted mode can use it
		if (policy.mode === "restricted" || !policy.locked) {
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
		}

		const failure = validateActiveMode(cwd);
		if (failure && ctx.hasUI) {
			ctx.ui.notify(`[pi-win-sandbox] ${failure}`, "error");
		}

		updateStatusBar(ctx, policy, sandboxFailureReason);
	});

	pi.on("session_shutdown", async () => {
		await proxy.stop();
		proxyUrl = null;
	});

	pi.registerCommand("sandbox", {
		description: "Manage Windows native sandbox (mode, network allowlist, paths, audit log)",
		handler: async (args, ctx) => {
			const cwd = ctx.cwd || workspaceCwd;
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
				const labels = getMenuLabelsForPolicy(policy);
				const choice = await ctx.ui.select(
					`Windows Sandbox (${formatStatusBadge(policy, sandboxFailureReason)})`,
					labels,
				);
				const action = resolveSandboxMenuAction(choice);
				if (!action) return;

				switch (action) {
					case "status":
						reply(formatPolicySummary(cwd, policy, proxyUrl, sandboxFailureReason));
						return;

					case "mode_restricted": {
						if (policy.locked) {
							reply("Policy is LOCKED; mode cannot be changed.", "warning");
							return;
						}
						policy.mode = "restricted";
						const err = validateActiveMode(cwd);
						updateStatusBar(ctx, policy, sandboxFailureReason);
						reply(err ? `Switched to restricted (BLOCKED: ${err})` : "Switched sandbox mode to: restricted", err ? "error" : "info");
						return;
					}

					case "mode_appcontainer": {
						if (policy.locked) {
							reply("Policy is LOCKED; mode cannot be changed.", "warning");
							return;
						}
						policy.mode = "appcontainer";
						const err = validateActiveMode(cwd);
						updateStatusBar(ctx, policy, sandboxFailureReason);
						reply(
							err
								? `Switched to appcontainer (BLOCKED fail-closed: ${err})`
								: "Switched sandbox mode to: appcontainer (kernel-level offline + per-workspace read/write)",
							err ? "error" : "info",
						);
						return;
					}

					case "mode_off": {
						if (policy.locked) {
							reply("Policy is LOCKED; sandbox cannot be disabled.", "warning");
							return;
						}
						const ok = await ctx.ui.confirm(
							"Disable Sandbox?",
							"This disables OS and path isolation for this session. Continue?",
						);
						if (ok) {
							policy.mode = "off";
							sandboxFailureReason = null;
							updateStatusBar(ctx, policy, sandboxFailureReason);
							reply("Sandbox disabled for this session.", "warning");
						}
						return;
					}

					case "net_off": {
						if (policy.locked) {
							reply("Policy is LOCKED; network mode cannot be changed.", "warning");
							return;
						}
						policy.networkMode = "off";
						updateStatusBar(ctx, policy, sandboxFailureReason);
						reply("Network mode set to: off (file sandbox remains active)");
						return;
					}

					case "net_allowlist": {
						if (policy.locked) {
							reply("Policy is LOCKED; network mode cannot be changed.", "warning");
							return;
						}
						policy.networkMode = "allowlist";
						updateStatusBar(ctx, policy, sandboxFailureReason);
						reply(`Network mode set to: allowlist (${policy.allowedDomains.join(", ") || "empty"})`);
						return;
					}

					case "domain_add": {
						if (policy.locked) {
							reply("Policy is LOCKED; cannot add allowed domains.", "warning");
							return;
						}
						const domain = await ctx.ui.input(
							"Add Allowed Domain",
							"e.g. registry.npmjs.org or *.corp.internal or git.corp:8443",
						);
						if (domain && domain.trim()) {
							const clean = domain.trim().toLowerCase();
							if (!policy.allowedDomains.includes(clean)) policy.allowedDomains.push(clean);
							policy.networkMode = "allowlist";
							updateStatusBar(ctx, policy, sandboxFailureReason);
							reply(`Added domain "${clean}" and enabled allowlist mode.`);
						}
						return;
					}

					case "domain_remove": {
						if (policy.locked) {
							reply("Policy is LOCKED; cannot modify allowed domains.", "warning");
							return;
						}
						if (policy.allowedDomains.length === 0) {
							reply("Allowlist is already empty.");
						} else {
							const target = await ctx.ui.select("Remove Domain", policy.allowedDomains);
							if (target) {
								policy.allowedDomains = policy.allowedDomains.filter((d) => d !== target);
								updateStatusBar(ctx, policy, sandboxFailureReason);
								reply(`Removed domain "${target}".`);
							}
						}
						return;
					}

					case "read_add": {
						if (policy.locked) {
							reply("Policy is LOCKED; cannot add read directories.", "warning");
							return;
						}
						const dir = await ctx.ui.input("Add Extra Read Directory", "e.g. C:\\shared-libs");
						if (dir && dir.trim()) {
							const abs = path.resolve(cwd, dir.trim());
							if (!policy.extraReadPaths.includes(abs)) policy.extraReadPaths.push(abs);
							reply(`Added read directory: ${abs}`);
						}
						return;
					}

					case "audit_log": {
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
						return;
					}

					case "self_check": {
						const r = checkSandboxHelper("restricted", cwd, policy);
						const a = checkSandboxHelper("appcontainer", cwd, policy);
						reply(
							`restricted:   ${r.ok ? `OK (SID=${r.sid})` : `FAIL (${r.error})`}\n` +
								`appcontainer: ${a.ok ? `OK (profile=${a.profile}, SID=${a.sid})` : `FAIL (${a.error})`}`,
						);
						return;
					}

					case "save_workspace":
						if (policy.locked) {
							reply("Policy is LOCKED; cannot save changes.", "warning");
							return;
						}
						saveWorkspacePolicy(cwd, policy, "workspace");
						reply(`Saved workspace sandbox policy to ${getGlobalConfigPath()}`);
						return;

					case "save_global":
						if (policy.locked) {
							reply("Policy is LOCKED; cannot save changes.", "warning");
							return;
						}
						saveWorkspacePolicy(cwd, policy, "global");
						reply(`Saved global sandbox policy to ${getGlobalConfigPath()}`);
						return;
				}
			}

			// Enforce locked policy on mutating subcommands
			if (policy.locked && isMutatingSubcommand(sub)) {
				reply(`[pi-win-sandbox] Policy is LOCKED: "/sandbox ${sub}" is not permitted.`, "warning");
				return;
			}

			switch (sub) {
				case "":
				case "status":
					reply(formatPolicySummary(cwd, policy, proxyUrl, sandboxFailureReason));
					return;

				case "mode": {
					const next = (tokens[1] || "").toLowerCase() as SandboxMode;
					if (next !== "restricted" && next !== "appcontainer" && next !== "off") {
						reply("Usage: /sandbox mode <restricted|appcontainer|off>", "warning");
						return;
					}
					policy.mode = next;
					const err = validateActiveMode(cwd);
					updateStatusBar(ctx, policy, sandboxFailureReason);
					reply(err ? `Sandbox mode -> ${next} (BLOCKED fail-closed: ${err})` : `Sandbox mode -> ${next}`, err ? "error" : "info");
					return;
				}

				case "net": {
					const next = (tokens[1] || "").toLowerCase() as NetworkMode;
					if (next !== "off" && next !== "allowlist") {
						reply("Usage: /sandbox net <off|allowlist>", "warning");
						return;
					}
					policy.networkMode = next;
					updateStatusBar(ctx, policy, sandboxFailureReason);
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
					updateStatusBar(ctx, policy, sandboxFailureReason);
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
					updateStatusBar(ctx, policy, sandboxFailureReason);
					reply(`Removed "${domain}" from allowlist`);
					return;
				}

				case "add-read": {
					const dir = tokens.slice(1).join(" ").trim();
					if (!dir) {
						reply("Usage: /sandbox add-read <directory>", "warning");
						return;
					}
					const abs = path.resolve(cwd, dir);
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
					const abs = path.resolve(cwd, dir);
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
					const r = checkSandboxHelper("restricted", cwd, policy);
					const a = checkSandboxHelper("appcontainer", cwd, policy);
					reply(
						`restricted:   ${r.ok ? `OK (SID=${r.sid}, nestedAC=${r.nestedAppContainer})` : `FAIL (${r.error})`}\n` +
							`appcontainer: ${a.ok ? `OK (profile=${a.profile}, SID=${a.sid}, nestedAC=${a.nestedAppContainer})` : `FAIL (${a.error})`}`,
					);
					return;
				}

				case "save": {
					const scope = tokens[1] === "global" ? "global" : "workspace";
					saveWorkspacePolicy(cwd, policy, scope);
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
