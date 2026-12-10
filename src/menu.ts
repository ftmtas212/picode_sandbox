import type { SandboxPolicy } from "./config.ts";

export type SandboxMenuActionId =
	| "status"
	| "mode_restricted"
	| "mode_appcontainer"
	| "mode_off"
	| "net_off"
	| "net_allowlist"
	| "domain_add"
	| "domain_remove"
	| "read_add"
	| "audit_log"
	| "self_check"
	| "save_workspace"
	| "save_global";

export interface SandboxMenuItem {
	id: SandboxMenuActionId;
	label: string;
	mutatesPolicy: boolean;
}

export const SANDBOX_MENU_ITEMS: readonly SandboxMenuItem[] = [
	{ id: "status", label: "Show status & policy", mutatesPolicy: false },
	{
		id: "mode_restricted",
		label: "Switch mode -> restricted (OS write-lock + proxy network)",
		mutatesPolicy: true,
	},
	{
		id: "mode_appcontainer",
		label: "Switch mode -> appcontainer (OS read/write-lock + kernel offline)",
		mutatesPolicy: true,
	},
	{ id: "mode_off", label: "Switch mode -> off (UNSANDBOXED)", mutatesPolicy: true },
	{ id: "net_off", label: "Network -> off (proxy offline)", mutatesPolicy: true },
	{ id: "net_allowlist", label: "Network -> allowlist (proxy allowlist)", mutatesPolicy: true },
	{ id: "domain_add", label: "Add allowed domain...", mutatesPolicy: true },
	{ id: "domain_remove", label: "Remove allowed domain...", mutatesPolicy: true },
	{ id: "read_add", label: "Add extra read directory...", mutatesPolicy: true },
	{ id: "audit_log", label: "View proxy audit log", mutatesPolicy: false },
	{ id: "self_check", label: "Run native helper self-check", mutatesPolicy: false },
	{ id: "save_workspace", label: "Save policy for this workspace", mutatesPolicy: true },
	{ id: "save_global", label: "Save policy globally", mutatesPolicy: true },
];

export function getMenuLabelsForPolicy(policy: Pick<SandboxPolicy, "locked">): string[] {
	return SANDBOX_MENU_ITEMS.filter((item) => !policy.locked || !item.mutatesPolicy).map((item) => item.label);
}

/**
 * Resolves a selected menu label to its exact action ID.
 * Uses exact equality against SANDBOX_MENU_ITEMS (never ambiguous substring matching).
 */
export function resolveSandboxMenuAction(selectedLabel: string | undefined): SandboxMenuActionId | null {
	if (!selectedLabel) return null;
	const found = SANDBOX_MENU_ITEMS.find((item) => item.label === selectedLabel);
	return found ? found.id : null;
}

const MUTATING_SUBCOMMANDS = new Set(["mode", "net", "allow", "unallow", "add-read", "add-write", "save"]);

export function isMutatingSubcommand(subcommand: string): boolean {
	return MUTATING_SUBCOMMANDS.has(subcommand.toLowerCase());
}
