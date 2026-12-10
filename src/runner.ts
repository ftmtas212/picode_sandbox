import { spawn, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { SandboxMode, SandboxPolicy } from "./config.ts";
import { resolveCanonicalPath, resolveOsDenyWritePaths } from "./path-guard.ts";

export interface ShellConfigLike {
	shell: string;
	args: string[];
	commandTransport?: "argv" | "stdin";
}

export interface SandboxExecOptions {
	onData: (data: Buffer) => void;
	signal?: AbortSignal;
	timeout?: number;
	env?: NodeJS.ProcessEnv;
}

export interface HelperCheckResult {
	ok: boolean;
	mode: SandboxMode;
	sid?: string;
	profile?: string;
	nestedAppContainer?: boolean;
	nestedRestrictedSids?: number;
	error?: string;
}

const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
export const PACKAGE_ROOT = path.resolve(THIS_DIR, "..");
export const HELPER_EXE_PATH = path.join(PACKAGE_ROOT, "bin", "pi-win-sandbox.exe");
export const BUILD_SCRIPT_PATH = path.join(PACKAGE_ROOT, "native", "build.ps1");

export function ensureHelperBinary(): string {
	if (fs.existsSync(HELPER_EXE_PATH)) {
		return HELPER_EXE_PATH;
	}
	if (process.platform !== "win32") {
		throw new Error("pi-win-sandbox native helper is only supported on Windows.");
	}
	if (fs.existsSync(BUILD_SCRIPT_PATH)) {
		const res = spawnSync(
			"powershell.exe",
			["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", BUILD_SCRIPT_PATH],
			{ encoding: "utf8" },
		);
		if (res.status === 0 && fs.existsSync(HELPER_EXE_PATH)) {
			return HELPER_EXE_PATH;
		}
		throw new Error(
			`Failed to build pi-win-sandbox.exe: ${(res.stderr || res.stdout || "").trim() || `exit=${res.status}`}`,
		);
	}
	throw new Error(`Missing sandbox helper binary at ${HELPER_EXE_PATH}`);
}

function normalizeScopeList(paths: string[] | undefined, workspaceCwd: string): string {
	if (!paths || paths.length === 0) return "";
	return paths
		.map((p) => resolveCanonicalPath(p, workspaceCwd).replace(/[\\/]+$/, "").toLowerCase())
		.sort()
		.join("|");
}

/**
 * Derives a deterministic per-workspace + write-policy synthetic SID (S-1-5-21-...).
 * Distinct workspaces NEVER share a restricted SID, preventing cross-workspace ACL accumulation.
 */
export function getWorkspaceCapabilitySid(workspaceCwd: string, policy?: Pick<SandboxPolicy, "extraWritePaths">): string {
	const canonicalWorkspace = resolveCanonicalPath(".", workspaceCwd).replace(/[\\/]+$/, "").toLowerCase();
	const extraWrites = normalizeScopeList(policy?.extraWritePaths, canonicalWorkspace);
	const key = `pi-win-sandbox:restricted:${canonicalWorkspace}\n${extraWrites}`;
	const digest = crypto.createHash("sha256").update(key).digest();
	const r1 = digest.readUInt32LE(0);
	const r2 = digest.readUInt32LE(4);
	const r3 = digest.readUInt32LE(8);
	const r4 = digest.readUInt32LE(12);
	return `S-1-5-21-${r1}-${r2}-${r3}-${r4}`;
}

/**
 * Derives a deterministic per-workspace + read/write-policy AppContainer profile name.
 * Distinct workspaces NEVER share an AppContainer SID, preventing cross-workspace ACL leakage.
 */
export function getWorkspaceAppContainerProfile(
	workspaceCwd: string,
	policy?: Pick<SandboxPolicy, "extraReadPaths" | "extraWritePaths">,
): string {
	const canonicalWorkspace = resolveCanonicalPath(".", workspaceCwd).replace(/[\\/]+$/, "").toLowerCase();
	const extraReads = normalizeScopeList(policy?.extraReadPaths, canonicalWorkspace);
	const extraWrites = normalizeScopeList(policy?.extraWritePaths, canonicalWorkspace);
	const key = `pi-win-sandbox:appcontainer:${canonicalWorkspace}\n${extraReads}\n${extraWrites}`;
	const hash = crypto.createHash("sha256").update(key).digest("hex").slice(0, 24);
	return `PiWinSandbox.${hash}`;
}

export function getSandboxTempDir(cwd: string, mode: SandboxMode): string {
	const hash = crypto
		.createHash("sha256")
		.update(resolveCanonicalPath(".", cwd).replace(/[\\/]+$/, "").toLowerCase())
		.digest("hex")
		.slice(0, 16);
	const localAppData = process.env.LOCALAPPDATA || os.tmpdir();
	const primary = path.join(localAppData, "pi-win-sandbox", `tmp-${mode}-${hash}`);
	try {
		fs.mkdirSync(primary, { recursive: true });
		return primary;
	} catch {
		const fallback = path.join(os.tmpdir(), "pi-win-sandbox", `tmp-${mode}-${hash}`);
		fs.mkdirSync(fallback, { recursive: true });
		return fallback;
	}
}

function wildcardToRegex(pattern: string): RegExp {
	const escaped = pattern.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*");
	return new RegExp(`^${escaped}$`, "i");
}

/**
 * Strips sensitive host credentials/API keys and injects network/offline controls.
 */
export function buildSandboxEnv(
	baseEnv: NodeJS.ProcessEnv,
	policy: SandboxPolicy,
	proxyUrl: string | null,
	tempDir: string,
): NodeJS.ProcessEnv {
	const stripMatchers = policy.stripEnvPatterns.map(wildcardToRegex);
	const env: NodeJS.ProcessEnv = {};

	for (const [key, val] of Object.entries(baseEnv)) {
		if (val === undefined) continue;
		if (stripMatchers.some((re) => re.test(key))) {
			continue;
		}
		env[key] = val;
	}

	env.TEMP = tempDir;
	env.TMP = tempDir;
	env.TMPDIR = tempDir;
	env.PI_WIN_SANDBOX_MODE = policy.mode;
	env.PI_WIN_SANDBOX_NETWORK = policy.mode === "appcontainer" ? "kernel-offline" : `proxy-${policy.networkMode}`;

	for (const k of [
		"HTTP_PROXY",
		"HTTPS_PROXY",
		"ALL_PROXY",
		"NO_PROXY",
		"http_proxy",
		"https_proxy",
		"all_proxy",
		"no_proxy",
		"GIT_HTTP_PROXY",
		"npm_config_proxy",
		"npm_config_https_proxy",
	]) {
		delete env[k];
	}

	const isOffline = policy.mode === "appcontainer" || policy.networkMode === "off" || !proxyUrl;

	if (isOffline) {
		const deadProxy = "http://127.0.0.1:9";
		env.HTTP_PROXY = deadProxy;
		env.HTTPS_PROXY = deadProxy;
		env.ALL_PROXY = deadProxy;
		env.http_proxy = deadProxy;
		env.https_proxy = deadProxy;
		env.all_proxy = deadProxy;
		env.GIT_HTTP_PROXY = deadProxy;
		env.npm_config_proxy = deadProxy;
		env.npm_config_https_proxy = deadProxy;
		env.npm_config_offline = "true";
		env.PIP_NO_INDEX = "1";
		env.CARGO_NET_OFFLINE = "true";
		env.YARN_ENABLE_NETWORK = "false";
		env.GOPROXY = "off";
		env.DOTNET_CLI_TELEMETRY_OPTOUT = "1";
	} else {
		env.HTTP_PROXY = proxyUrl;
		env.HTTPS_PROXY = proxyUrl;
		env.ALL_PROXY = proxyUrl;
		env.http_proxy = proxyUrl;
		env.https_proxy = proxyUrl;
		env.all_proxy = proxyUrl;
		env.GIT_HTTP_PROXY = proxyUrl;
		env.npm_config_proxy = proxyUrl;
		env.npm_config_https_proxy = proxyUrl;
		env.NO_PROXY = "";
		env.no_proxy = "";
	}

	return env;
}

function discoverExtraReadableToolchainDirs(shellExe: string): string[] {
	const dirs = new Set<string>();
	const candidates = [path.dirname(shellExe), path.dirname(process.execPath)];

	for (const d of candidates) {
		if (!d) continue;
		const norm = path.resolve(d);
		const lower = norm.toLowerCase();
		if (
			lower.startsWith("c:\\windows\\") ||
			lower === "c:\\windows" ||
			lower.startsWith("c:\\program files\\") ||
			lower.startsWith("c:\\program files (x86)\\")
		) {
			continue;
		}
		if (fs.existsSync(norm)) {
			dirs.add(norm);
		}
	}

	return Array.from(dirs);
}

export function checkSandboxHelper(
	mode: "restricted" | "appcontainer",
	workspaceCwd = process.cwd(),
	policy?: Pick<SandboxPolicy, "extraReadPaths" | "extraWritePaths">,
): HelperCheckResult {
	try {
		const exe = ensureHelperBinary();
		const canonicalWorkspace = resolveCanonicalPath(".", workspaceCwd);
		const args = ["--mode", mode, "--cwd", canonicalWorkspace, "--check"];
		if (mode === "restricted") {
			args.push("--cap-sid", getWorkspaceCapabilitySid(canonicalWorkspace, policy));
		} else {
			args.push("--profile", getWorkspaceAppContainerProfile(canonicalWorkspace, policy));
		}
		const res = spawnSync(exe, args, { encoding: "utf8", windowsHide: true });
		if (res.status !== 0) {
			return {
				ok: false,
				mode,
				error: (res.stderr || res.stdout || `Helper exited with code ${res.status}`).trim(),
			};
		}
		return JSON.parse(res.stdout.trim()) as HelperCheckResult;
	} catch (err) {
		return {
			ok: false,
			mode,
			error: err instanceof Error ? err.message : String(err),
		};
	}
}

export function buildHelperArgs(
	workspaceCwd: string,
	execCwd: string,
	policy: SandboxPolicy,
	shellConfig: ShellConfigLike,
	command: string,
	tempDir: string,
): { helperExe: string; helperArgs: string[]; stdinPayload?: string } {
	const helperExe = ensureHelperBinary();
	const mode = policy.mode === "appcontainer" ? "appcontainer" : "restricted";
	const canonicalWorkspace = resolveCanonicalPath(".", workspaceCwd);
	const canonicalExecCwd = resolveCanonicalPath(".", execCwd);

	const args: string[] = ["--mode", mode, "--cwd", canonicalExecCwd, "--temp-dir", tempDir];

	if (mode === "restricted") {
		args.push("--cap-sid", getWorkspaceCapabilitySid(canonicalWorkspace, policy));
	} else {
		args.push("--profile", getWorkspaceAppContainerProfile(canonicalWorkspace, policy));
	}

	const writableSet = new Set<string>([canonicalWorkspace]);
	for (const extra of policy.extraWritePaths) {
		const resolved = resolveCanonicalPath(extra, canonicalWorkspace);
		if (fs.existsSync(resolved)) writableSet.add(resolved);
	}
	for (const w of writableSet) {
		args.push("--writable", w);
	}

	// Shell runtime compatibility bridge:
	// - In `restricted` mode: MSYS2/Cygwin bash.exe fails signal-pipe DACL under WRITE_RESTRICTED; bridge to PowerShell.
	// - In `appcontainer` mode: MSYS2 bash.exe & .NET Framework PowerShell 5.1 fail DLL init (0xC0000142); bridge to cmd.exe.
	let effectiveShell = shellConfig;
	const lowerShell = shellConfig.shell.toLowerCase();
	const isMsysBash = lowerShell.endsWith("\\bash.exe") || lowerShell === "bash.exe";
	const isWinPs51 =
		lowerShell.includes("\\windowspowershell\\v1.0\\powershell.exe") || lowerShell === "powershell.exe";

	if (mode === "restricted" && isMsysBash) {
		effectiveShell = {
			shell: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
			args: ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command"],
			commandTransport: "argv",
		};
	} else if (mode === "appcontainer" && (isMsysBash || isWinPs51)) {
		effectiveShell = {
			shell: process.env.ComSpec || "C:\\Windows\\System32\\cmd.exe",
			args: ["/d", "/s", "/c"],
			commandTransport: "argv",
		};
	}

	if (mode === "appcontainer") {
		const readableSet = new Set<string>(discoverExtraReadableToolchainDirs(effectiveShell.shell));
		for (const extra of policy.extraReadPaths) {
			const resolved = resolveCanonicalPath(extra, canonicalWorkspace);
			if (fs.existsSync(resolved)) readableSet.add(resolved);
		}
		for (const r of readableSet) {
			args.push("--readable", r);
		}
	}

	for (const denyPath of resolveOsDenyWritePaths(canonicalWorkspace, policy)) {
		args.push("--deny-write", denyPath);
	}

	args.push("--", effectiveShell.shell, ...effectiveShell.args);
	if (effectiveShell.commandTransport === "stdin") {
		return { helperExe, helperArgs: args, stdinPayload: command + "\n" };
	}
	args.push(command);
	return { helperExe, helperArgs: args };
}

/**
 * Creates a Pi-compatible BashOperations / PowerShellOperations backend
 * executing commands inside our native Windows sandbox helper (fail-closed).
 */
export function createSandboxedShellOperations(params: {
	workspaceCwd: string;
	getPolicy: () => SandboxPolicy;
	getProxyUrl: () => string | null;
	getFailureReason: () => string | null;
	resolveShellConfig: () => ShellConfigLike;
}): {
	exec: (command: string, cwd: string, options: SandboxExecOptions) => Promise<{ exitCode: number | null }>;
} {
	return {
		exec: (command, cwd, options) => {
			const policy = params.getPolicy();
			const shellConfig = params.resolveShellConfig();

			if (policy.mode === "off" || process.platform !== "win32") {
				return runDirectShell(shellConfig, command, cwd, options);
			}

			// Fail-closed: if startup sandbox verification failed, refuse to run shell commands
			const failureReason = params.getFailureReason();
			if (failureReason) {
				options.onData(Buffer.from(`[pi-win-sandbox] BLOCKED (fail-closed): ${failureReason}\n`));
				return Promise.resolve({ exitCode: 125 });
			}

			const tempDir = getSandboxTempDir(params.workspaceCwd, policy.mode);
			const env = buildSandboxEnv(options.env || process.env, policy, params.getProxyUrl(), tempDir);
			const { helperExe, helperArgs, stdinPayload } = buildHelperArgs(
				params.workspaceCwd,
				cwd,
				policy,
				shellConfig,
				command,
				tempDir,
			);

			return new Promise((resolve, reject) => {
				const child = spawn(helperExe, helperArgs, {
					cwd,
					env,
					stdio: [stdinPayload !== undefined ? "pipe" : "ignore", "pipe", "pipe"],
					windowsHide: true,
				});

				if (stdinPayload !== undefined && child.stdin) {
					child.stdin.write(stdinPayload);
					child.stdin.end();
				}

				let timedOut = false;
				const timer =
					options.timeout && options.timeout > 0
						? setTimeout(() => {
								timedOut = true;
								child.kill();
							}, options.timeout * 1000)
						: undefined;

				child.stdout.on("data", options.onData);
				child.stderr.on("data", options.onData);

				const onAbort = () => {
					child.kill();
				};
				options.signal?.addEventListener("abort", onAbort, { once: true });

				child.on("error", (err) => {
					if (timer) clearTimeout(timer);
					options.signal?.removeEventListener("abort", onAbort);
					reject(err);
				});

				child.on("close", (code) => {
					if (timer) clearTimeout(timer);
					options.signal?.removeEventListener("abort", onAbort);
					if (options.signal?.aborted) {
						reject(new Error("aborted"));
					} else if (timedOut) {
						reject(new Error(`timeout:${options.timeout}`));
					} else {
						resolve({ exitCode: code });
					}
				});
			});
		},
	};
}

function runDirectShell(
	shellConfig: ShellConfigLike,
	command: string,
	cwd: string,
	options: SandboxExecOptions,
): Promise<{ exitCode: number | null }> {
	return new Promise((resolve, reject) => {
		const args = shellConfig.commandTransport === "stdin" ? [...shellConfig.args] : [...shellConfig.args, command];
		const child = spawn(shellConfig.shell, args, {
			cwd,
			env: options.env || process.env,
			stdio: [shellConfig.commandTransport === "stdin" ? "pipe" : "ignore", "pipe", "pipe"],
			windowsHide: true,
		});
		if (shellConfig.commandTransport === "stdin" && child.stdin) {
			child.stdin.write(command + "\n");
			child.stdin.end();
		}
		let timedOut = false;
		const timer =
			options.timeout && options.timeout > 0
				? setTimeout(() => {
						timedOut = true;
						child.kill();
					}, options.timeout * 1000)
				: undefined;
		child.stdout.on("data", options.onData);
		child.stderr.on("data", options.onData);
		const onAbort = () => child.kill();
		options.signal?.addEventListener("abort", onAbort, { once: true });
		child.on("error", (err) => {
			if (timer) clearTimeout(timer);
			options.signal?.removeEventListener("abort", onAbort);
			reject(err);
		});
		child.on("close", (code) => {
			if (timer) clearTimeout(timer);
			options.signal?.removeEventListener("abort", onAbort);
			if (options.signal?.aborted) reject(new Error("aborted"));
			else if (timedOut) reject(new Error(`timeout:${options.timeout}`));
			else resolve({ exitCode: code });
		});
	});
}
