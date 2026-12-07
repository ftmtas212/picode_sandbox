import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export type SandboxMode = "restricted" | "appcontainer" | "off";
export type NetworkMode = "off" | "allowlist";

export interface SandboxPolicy {
	/** Active OS sandbox backend for shell commands. */
	mode: SandboxMode;
	/** Network mode when running in restricted mode ("off" or "allowlist"). AppContainer is always kernel-offline. */
	networkMode: NetworkMode;
	/** Allowed domains (e.g., "registry.npmjs.org", "*.corp.internal", "gitlab.corp.internal:8443"). */
	allowedDomains: string[];
	/** Whether Pi file tools can read outside workspace (default: false -> workspace-only). */
	allowReadOutsideWorkspace: boolean;
	/** Additional directories allowed for read access (also granted Read&Execute in AppContainer). */
	extraReadPaths: string[];
	/** Additional directories allowed for write access. */
	extraWritePaths: string[];
	/** Glob/basename patterns blocked from BOTH reading and writing (secrets). */
	denyReadPatterns: string[];
	/** Glob/basename/relative patterns blocked from writing/editing (includes .git by default). */
	denyWritePatterns: string[];
	/** Environment variable name prefixes/exact names stripped from sandboxed shell processes. */
	stripEnvPatterns: string[];
	/** Whether user `!` / `!!` shell commands also run inside the sandbox. */
	sandboxUserBash: boolean;
	/** Block direct access to cloud metadata / loopback IPs via the allowlist proxy unless explicitly allowlisted. */
	blockPrivateIpProxy: boolean;
	/**
	 * When true, CLI flags and interactive `/sandbox` commands CANNOT disable the sandbox,
	 * switch modes, add allowed domains, or expand read/write paths.
	 */
	locked: boolean;
}

export const DEFAULT_POLICY: SandboxPolicy = {
	mode: "restricted",
	networkMode: "off",
	allowedDomains: [],
	allowReadOutsideWorkspace: false,
	extraReadPaths: [],
	extraWritePaths: [],
	denyReadPatterns: [
		".env",
		".env.*",
		"!.env.example",
		"!.env.sample",
		"!.env.template",
		"*.pem",
		"*.key",
		"*.p12",
		"*.pfx",
		"id_rsa",
		"id_ed25519",
		"id_ecdsa",
		".npmrc",
		".pypirc",
		".netrc",
		"credentials.json",
		"service-account*.json",
	],
	denyWritePatterns: [
		".git",
		".git/**",
		".pi",
		".pi/**",
		".env",
		".env.*",
		"!.env.example",
		"!.env.sample",
		"!.env.template",
		"*.pem",
		"*.key",
	],
	stripEnvPatterns: [
		"ANTHROPIC_*",
		"OPENAI_*",
		"GEMINI_*",
		"GOOGLE_API_KEY",
		"AZURE_OPENAI_*",
		"OPENROUTER_*",
		"AWS_ACCESS_KEY_ID",
		"AWS_SECRET_ACCESS_KEY",
		"AWS_SESSION_TOKEN",
		"GITHUB_TOKEN",
		"GH_TOKEN",
		"GITLAB_TOKEN",
		"NPM_TOKEN",
		"NUGET_API_KEY",
		"PYPI_TOKEN",
		"PI_API_KEY",
		"*_SECRET*",
		"*_TOKEN",
		"*_API_KEY",
		"*_PASSWORD",
	],
	sandboxUserBash: true,
	blockPrivateIpProxy: true,
	locked: false,
};

interface StoredConfigFile {
	locked?: boolean;
	global?: Partial<SandboxPolicy>;
	workspaces?: Record<string, Partial<SandboxPolicy>>;
}

export function getGlobalConfigPath(): string {
	const piAgentDir = process.env.PI_CODING_AGENT_DIR || path.join(os.homedir(), ".pi", "agent");
	return path.join(piAgentDir, "win-sandbox.json");
}

function normalizeWorkspaceKey(cwd: string): string {
	return path.resolve(cwd).replace(/[\\/]+$/, "").toLowerCase();
}

function mergePolicy(base: SandboxPolicy, patch?: Partial<SandboxPolicy>): SandboxPolicy {
	if (!patch) return { ...base };
	return {
		mode: patch.mode === "restricted" || patch.mode === "appcontainer" || patch.mode === "off" ? patch.mode : base.mode,
		networkMode: patch.networkMode === "off" || patch.networkMode === "allowlist" ? patch.networkMode : base.networkMode,
		allowedDomains: Array.isArray(patch.allowedDomains) ? [...patch.allowedDomains] : [...base.allowedDomains],
		allowReadOutsideWorkspace:
			typeof patch.allowReadOutsideWorkspace === "boolean"
				? patch.allowReadOutsideWorkspace
				: base.allowReadOutsideWorkspace,
		extraReadPaths: Array.isArray(patch.extraReadPaths) ? [...patch.extraReadPaths] : [...base.extraReadPaths],
		extraWritePaths: Array.isArray(patch.extraWritePaths) ? [...patch.extraWritePaths] : [...base.extraWritePaths],
		denyReadPatterns: Array.isArray(patch.denyReadPatterns) ? [...patch.denyReadPatterns] : [...base.denyReadPatterns],
		denyWritePatterns: Array.isArray(patch.denyWritePatterns) ? [...patch.denyWritePatterns] : [...base.denyWritePatterns],
		stripEnvPatterns: Array.isArray(patch.stripEnvPatterns) ? [...patch.stripEnvPatterns] : [...base.stripEnvPatterns],
		sandboxUserBash: typeof patch.sandboxUserBash === "boolean" ? patch.sandboxUserBash : base.sandboxUserBash,
		blockPrivateIpProxy:
			typeof patch.blockPrivateIpProxy === "boolean" ? patch.blockPrivateIpProxy : base.blockPrivateIpProxy,
		locked: typeof patch.locked === "boolean" ? patch.locked : base.locked,
	};
}

function readConfigFile(configPath: string): StoredConfigFile {
	try {
		if (!fs.existsSync(configPath)) return {};
		const raw = fs.readFileSync(configPath, "utf8");
		const parsed = JSON.parse(raw) as StoredConfigFile | Partial<SandboxPolicy>;
		if (parsed && ("global" in parsed || "workspaces" in parsed)) {
			return parsed as StoredConfigFile;
		}
		return { global: parsed as Partial<SandboxPolicy> };
	} catch {
		return {};
	}
}

/**
 * Loads policy strictly from user-owned ~/.pi/agent/win-sandbox.json (or PI_WIN_SANDBOX_LOCKED_POLICY).
 * Never loads security-weakening policy from the untrusted project workspace.
 */
export function loadPolicy(cwd: string, configPath = getGlobalConfigPath()): SandboxPolicy {
	const lockedPolicyEnv = process.env.PI_WIN_SANDBOX_LOCKED_POLICY;
	if (lockedPolicyEnv && fs.existsSync(lockedPolicyEnv)) {
		const lockedFile = readConfigFile(lockedPolicyEnv);
		let lockedPolicy = mergePolicy(DEFAULT_POLICY, lockedFile.global);
		const wsKey = normalizeWorkspaceKey(cwd);
		if (lockedFile.workspaces && lockedFile.workspaces[wsKey]) {
			lockedPolicy = mergePolicy(lockedPolicy, lockedFile.workspaces[wsKey]);
		}
		lockedPolicy.locked = true;
		return lockedPolicy;
	}

	const file = readConfigFile(configPath);
	let policy = mergePolicy(DEFAULT_POLICY, file.global);
	if (file.locked === true) {
		policy.locked = true;
	}
	const wsKey = normalizeWorkspaceKey(cwd);
	if (file.workspaces && file.workspaces[wsKey]) {
		const wsPatch = file.workspaces[wsKey];
		// If global policy is locked, do not allow per-workspace overrides to unlock it
		const wasLocked = policy.locked;
		policy = mergePolicy(policy, wsPatch);
		if (wasLocked) policy.locked = true;
	}
	return policy;
}

export function saveWorkspacePolicy(
	cwd: string,
	policy: SandboxPolicy,
	scope: "workspace" | "global" = "workspace",
	configPath = getGlobalConfigPath(),
): void {
	const dir = path.dirname(configPath);
	fs.mkdirSync(dir, { recursive: true });
	const file = readConfigFile(configPath);
	if (scope === "global") {
		file.global = policy;
		if (policy.locked) file.locked = true;
	} else {
		file.workspaces = file.workspaces || {};
		file.workspaces[normalizeWorkspaceKey(cwd)] = policy;
	}
	fs.writeFileSync(configPath, JSON.stringify(file, null, 2) + "\n", "utf8");
}
