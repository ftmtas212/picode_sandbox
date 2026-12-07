import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { SandboxPolicy } from "./config.ts";

export interface PathCheckResult {
	allowed: boolean;
	resolvedPath: string;
	reason?: string;
}

function stripAtPrefix(input: string): string {
	return input.startsWith("@") ? input.slice(1) : input;
}

function expandHome(input: string): string {
	if (input === "~") return os.homedir();
	if (input.startsWith("~/") || input.startsWith("~\\")) {
		return path.join(os.homedir(), input.slice(2));
	}
	return input;
}

/**
 * Resolves a path canonically (following symlinks / NTFS junctions on the nearest
 * existing ancestor so newly created files cannot escape via symlinked parent dirs).
 */
export function resolveCanonicalPath(rawInput: string, cwd: string): string {
	const cleaned = expandHome(stripAtPrefix(rawInput.trim()));
	const candidate = cleaned ? path.resolve(cwd, cleaned) : path.resolve(cwd);

	// Walk upward until we find an existing path to resolve via realpathSync
	const tailSegments: string[] = [];
	let current = candidate;
	while (true) {
		try {
			const real = fs.realpathSync.native(current);
			return tailSegments.length > 0 ? path.join(real, ...tailSegments.reverse()) : real;
		} catch {
			const parent = path.dirname(current);
			if (parent === current) {
				// Drive/root doesn't exist or inaccessible; return normalized candidate
				return candidate;
			}
			tailSegments.push(path.basename(current));
			current = parent;
		}
	}
}

function normalizeForCompare(p: string): string {
	let normalized = path.resolve(p);
	// Strip Win32 extended-length prefix \\?\ if returned by realpathSync.native
	if (normalized.startsWith("\\\\?\\UNC\\")) {
		normalized = "\\\\" + normalized.slice(8);
	} else if (normalized.startsWith("\\\\?\\")) {
		normalized = normalized.slice(4);
	}
	normalized = normalized.replace(/[\\/]+$/, "");
	return process.platform === "win32" ? normalized.toLowerCase() : normalized;
}

export function isPathInside(root: string, target: string): boolean {
	const normRoot = normalizeForCompare(root);
	const normTarget = normalizeForCompare(target);
	if (normRoot === normTarget) return true;
	const sep = path.sep;
	const prefix = normRoot.endsWith(sep) ? normRoot : normRoot + sep;
	return normTarget.startsWith(prefix);
}

function globToRegex(pattern: string): RegExp {
	let regex = "^";
	let i = 0;
	while (i < pattern.length) {
		const c = pattern[i];
		if (c === "*") {
			if (pattern[i + 1] === "*") {
				if (pattern[i + 2] === "/") {
					regex += "(?:.*/)?";
					i += 3;
				} else {
					regex += ".*";
					i += 2;
				}
			} else {
				regex += "[^/]*";
				i += 1;
			}
		} else if (c === "?") {
			regex += "[^/]";
			i += 1;
		} else if ("\\^$.|+()[]{}".includes(c)) {
			regex += "\\" + c;
			i += 1;
		} else {
			regex += c;
			i += 1;
		}
	}
	regex += "$";
	return new RegExp(regex, "i");
}

function matchesSinglePattern(pattern: string, relPosix: string, baseName: string): boolean {
	const normPattern = pattern.replace(/\\/g, "/").replace(/^\.\//, "");
	const re = globToRegex(normPattern);
	if (normPattern.includes("/")) {
		return re.test(relPosix);
	}
	// Pattern without '/' matches basename OR any path segment (e.g. ".git" matches ".git/config")
	if (re.test(baseName)) return true;
	const segments = relPosix.split("/");
	return segments.some((seg) => re.test(seg));
}

/**
 * Evaluates a deny-pattern list supporting `!` negation exceptions (e.g. "!.env.example").
 */
export function matchesDenyPatterns(patterns: string[], relPath: string, fullPath: string): string | null {
	const relPosix = relPath.replace(/\\/g, "/").replace(/^\.\//, "");
	const baseName = path.basename(fullPath);

	let matchedRule: string | null = null;
	for (const raw of patterns) {
		const trimmed = raw.trim();
		if (!trimmed) continue;
		if (trimmed.startsWith("!")) {
			const neg = trimmed.slice(1);
			if (matchedRule && matchesSinglePattern(neg, relPosix, baseName)) {
				matchedRule = null;
			}
		} else if (matchesSinglePattern(trimmed, relPosix, baseName)) {
			matchedRule = trimmed;
		}
	}
	return matchedRule;
}

export function checkPathAccess(
	rawPath: string,
	cwd: string,
	mode: "read" | "write",
	policy: SandboxPolicy,
): PathCheckResult {
	const canonicalWorkspace = resolveCanonicalPath(".", cwd);
	const resolvedPath = resolveCanonicalPath(rawPath, canonicalWorkspace);

	// 1. Reject Windows device/UNC paths unless explicitly allowlisted
	const normTarget = normalizeForCompare(resolvedPath);
	if (normTarget.startsWith("\\\\.\\") || normTarget.startsWith("\\\\?\\")) {
		return {
			allowed: false,
			resolvedPath,
			reason: `Blocked access to Windows device path: ${resolvedPath}`,
		};
	}

	// 2. Check allowed roots
	const allowedRoots =
		mode === "write"
			? [canonicalWorkspace, ...policy.extraWritePaths.map((p) => resolveCanonicalPath(p, canonicalWorkspace))]
			: [
					canonicalWorkspace,
					...policy.extraReadPaths.map((p) => resolveCanonicalPath(p, canonicalWorkspace)),
					...policy.extraWritePaths.map((p) => resolveCanonicalPath(p, canonicalWorkspace)),
				];

	const insideAllowedRoot = allowedRoots.some((root) => isPathInside(root, resolvedPath));

	if (mode === "write" && !insideAllowedRoot) {
		return {
			allowed: false,
			resolvedPath,
			reason: `Sandbox blocked WRITE outside workspace: ${resolvedPath} (workspace: ${canonicalWorkspace})`,
		};
	}

	if (mode === "read" && !policy.allowReadOutsideWorkspace && !insideAllowedRoot) {
		return {
			allowed: false,
			resolvedPath,
			reason: `Sandbox blocked READ outside workspace: ${resolvedPath} (workspace: ${canonicalWorkspace})`,
		};
	}

	// 3. Check sensitive file deny patterns
	const relPath = isPathInside(canonicalWorkspace, resolvedPath)
		? path.relative(canonicalWorkspace, resolvedPath)
		: path.basename(resolvedPath);

	const patterns = mode === "write" ? policy.denyWritePatterns : policy.denyReadPatterns;
	const matched = matchesDenyPatterns(patterns, relPath, resolvedPath);
	if (matched) {
		return {
			allowed: false,
			resolvedPath,
			reason: `Sandbox blocked ${mode.toUpperCase()} on protected path "${relPath || resolvedPath}" (matched rule: ${matched})`,
		};
	}

	return { allowed: true, resolvedPath };
}

/**
 * Lists existing paths inside the workspace that should also get OS-level DENY-write ACEs
 * for the sandbox SID (e.g., .git, .pi, .env).
 */
export function resolveOsDenyWritePaths(cwd: string, policy: SandboxPolicy): string[] {
	const workspace = resolveCanonicalPath(".", cwd);
	const targets: string[] = [];
	const candidates = [".git", ".pi", ".env"];

	// Also inspect top-level entries matching denyWritePatterns (e.g. .env.local, *.pem)
	try {
		for (const entry of fs.readdirSync(workspace)) {
			if (!candidates.includes(entry)) {
				const full = path.join(workspace, entry);
				if (matchesDenyPatterns(policy.denyWritePatterns, entry, full)) {
					candidates.push(entry);
				}
			}
		}
	} catch {
		// ignore
	}

	for (const name of candidates) {
		const full = path.join(workspace, name);
		if (fs.existsSync(full) && matchesDenyPatterns(policy.denyWritePatterns, name, full)) {
			targets.push(full);
		}
	}

	return targets;
}
