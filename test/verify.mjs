import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { DEFAULT_POLICY, loadPolicy, saveWorkspacePolicy } from "../src/config.ts";
import {
	getMenuLabelsForPolicy,
	isMutatingSubcommand,
	resolveSandboxMenuAction,
	SANDBOX_MENU_ITEMS,
} from "../src/menu.ts";
import { checkPathAccess } from "../src/path-guard.ts";
import { AllowlistProxyServer, matchDomainAllowlist } from "../src/proxy.ts";
import {
	buildHelperArgs,
	buildSandboxEnv,
	checkSandboxHelper,
	createSandboxedShellOperations,
	getWorkspaceAppContainerProfile,
	getWorkspaceCapabilitySid,
	HELPER_EXE_PATH,
} from "../src/runner.ts";

let passed = 0;
let skipped = 0;

function pass(name) {
	passed++;
	console.log(`  [PASS] ${name}`);
}

function skip(name, reason) {
	skipped++;
	console.log(`  [SKIP] ${name} (${reason})`);
}

async function httpViaProxy(proxyUrl, targetUrl) {
	const u = new URL(proxyUrl);
	return new Promise((resolve, reject) => {
		const req = http.request(
			{
				hostname: u.hostname,
				port: Number(u.port),
				method: "GET",
				path: targetUrl,
				headers: { Host: new URL(targetUrl).host },
			},
			(res) => {
				let body = "";
				res.on("data", (d) => (body += d.toString()));
				res.on("end", () => resolve({ status: res.statusCode, body }));
			},
		);
		req.on("error", reject);
		req.end();
	});
}

async function main() {
	console.log("=== 1. Path Guard & Symlink Escape Tests ===");
	const tmpRoot = fs.mkdtempSync(path.join(process.cwd(), ".verify-"));
	const workspace = path.join(tmpRoot, "workspace-a");
	const workspaceB = path.join(tmpRoot, "workspace-b");
	const outside = path.join(tmpRoot, "outside");
	fs.mkdirSync(workspace, { recursive: true });
	fs.mkdirSync(workspaceB, { recursive: true });
	fs.mkdirSync(outside, { recursive: true });
	fs.writeFileSync(path.join(workspace, "app.ts"), "export const ok = 1;\n");
	fs.writeFileSync(path.join(workspace, ".env"), "DB_PASS=secret\n");
	fs.writeFileSync(path.join(workspace, ".env.example"), "DB_PASS=\n");
	fs.writeFileSync(path.join(outside, "secret.txt"), "TOP_SECRET\n");

	try {
		const policy = { ...DEFAULT_POLICY };

		assert.equal(checkPathAccess("app.ts", workspace, "read", policy).allowed, true);
		assert.equal(checkPathAccess("app.ts", workspace, "write", policy).allowed, true);
		assert.equal(checkPathAccess("@app.ts", workspace, "read", policy).allowed, true);
		pass("Allows read/write inside workspace (including @ prefix)");

		assert.equal(checkPathAccess("../outside/secret.txt", workspace, "read", policy).allowed, false);
		assert.equal(checkPathAccess("../outside/pwn.txt", workspace, "write", policy).allowed, false);
		assert.equal(checkPathAccess("C:\\Windows\\System32\\drivers\\etc\\hosts", workspace, "read", policy).allowed, false);
		assert.equal(checkPathAccess("~/.ssh/id_rsa", workspace, "read", policy).allowed, false);
		assert.equal(checkPathAccess("\\\\.\\PhysicalDrive0", workspace, "read", policy).allowed, false);
		pass("Blocks read/write outside workspace & device paths");

		assert.equal(checkPathAccess(".env", workspace, "read", policy).allowed, false);
		assert.equal(checkPathAccess(".env", workspace, "write", policy).allowed, false);
		assert.equal(checkPathAccess(".env.local", workspace, "read", policy).allowed, false);
		assert.equal(checkPathAccess("certs/prod.pem", workspace, "read", policy).allowed, false);
		assert.equal(checkPathAccess(".git/config", workspace, "write", policy).allowed, false);
		assert.equal(checkPathAccess(".pi/settings.json", workspace, "write", policy).allowed, false);
		assert.equal(checkPathAccess(".env.example", workspace, "read", policy).allowed, true);
		assert.equal(checkPathAccess(".env.example", workspace, "write", policy).allowed, true);
		pass("Blocks protected secrets (.env, *.pem, .git writes) while allowing .env.example");

		// NTFS Junction escape test
		const junctionPath = path.join(workspace, "escape-link");
		try {
			fs.symlinkSync(outside, junctionPath, "junction");
			assert.equal(checkPathAccess("escape-link/secret.txt", workspace, "read", policy).allowed, false);
			assert.equal(checkPathAccess("escape-link/newfile.txt", workspace, "write", policy).allowed, false);
			pass("Blocks NTFS junction / symlink escape outside workspace");
		} catch (err) {
			if (err && err.code === "EPERM") {
				skip("NTFS junction escape test", "reparse point creation denied in nested sandbox");
			} else {
				throw err;
			}
		}

		console.log("\n=== 2. Domain Allowlist & Local Proxy Tests ===");
		assert.equal(matchDomainAllowlist("registry.npmjs.org", 443, ["registry.npmjs.org"]).allowed, true);
		assert.equal(matchDomainAllowlist("registry.npmjs.org", 8443, ["registry.npmjs.org"]).allowed, false);
		assert.equal(matchDomainAllowlist("npm.corp.internal", 443, ["*.corp.internal"]).allowed, true);
		assert.equal(matchDomainAllowlist("evilcorp.internal", 443, ["*.corp.internal"]).allowed, false);
		assert.equal(matchDomainAllowlist("git.corp.internal", 8443, ["git.corp.internal:8443"]).allowed, true);
		pass("Domain & port allowlist matching prevents suffix spoofing and port scanning");

		const dummyUpstream = http.createServer((_req, res) => {
			res.writeHead(200, { "Content-Type": "text/plain" });
			res.end("UPSTREAM_OK");
		});
		await new Promise((r) => dummyUpstream.listen(0, "127.0.0.1", r));
		const upstreamPort = dummyUpstream.address().port;

		const livePolicy = { ...DEFAULT_POLICY, networkMode: "off", allowedDomains: [] };
		const proxy = new AllowlistProxyServer(() => livePolicy);
		const proxyUrl = await proxy.start();

		try {
			const blockedOffline = await httpViaProxy(proxyUrl, `http://127.0.0.1:${upstreamPort}/test`);
			assert.equal(blockedOffline.status, 403);
			pass("Proxy rejects requests with 403 when networkMode=off");

			livePolicy.networkMode = "allowlist";
			livePolicy.allowedDomains = ["registry.npmjs.org"];
			const blockedNotListed = await httpViaProxy(proxyUrl, `http://127.0.0.1:${upstreamPort}/test`);
			assert.equal(blockedNotListed.status, 403);
			pass("Proxy rejects non-allowlisted host/port with 403");

			livePolicy.allowedDomains = [`127.0.0.1:${upstreamPort}`];
			const allowedRes = await httpViaProxy(proxyUrl, `http://127.0.0.1:${upstreamPort}/test`);
			assert.equal(allowedRes.status, 200);
			assert.equal(allowedRes.body, "UPSTREAM_OK");
			assert.ok(proxy.getAuditLog().length >= 3);
			pass("Proxy forwards explicitly allowlisted target and records audit log");
		} finally {
			await proxy.stop();
			await new Promise((r) => dummyUpstream.close(r));
		}

		console.log("\n=== 3. Menu Dispatch, Locked Policy, Fail-Closed & Env Tests ===");
		// Verify Network -> off NEVER triggers mode_off (regression test for P1 menu bug)
		const netOffItem = SANDBOX_MENU_ITEMS.find((i) => i.id === "net_off");
		const modeOffItem = SANDBOX_MENU_ITEMS.find((i) => i.id === "mode_off");
		assert.equal(resolveSandboxMenuAction(netOffItem.label), "net_off");
		assert.equal(resolveSandboxMenuAction(modeOffItem.label), "mode_off");
		const simPolicy = { ...DEFAULT_POLICY, mode: "restricted", networkMode: "allowlist" };
		if (resolveSandboxMenuAction(netOffItem.label) === "net_off") {
			simPolicy.networkMode = "off";
		}
		assert.equal(simPolicy.mode, "restricted", "Disabling network must keep file sandbox active");
		assert.equal(simPolicy.networkMode, "off");
		pass("Menu 'Network -> off' maps strictly to net_off and keeps file sandbox active");

		// Verify locked policy hides all mutating menu items & blocks mutating subcommands
		const lockedLabels = getMenuLabelsForPolicy({ locked: true });
		assert.equal(lockedLabels.length, 3);
		assert.ok(!lockedLabels.includes(modeOffItem.label));
		assert.ok(!lockedLabels.includes(netOffItem.label));
		assert.equal(isMutatingSubcommand("mode"), true);
		assert.equal(isMutatingSubcommand("allow"), true);
		assert.equal(isMutatingSubcommand("add-write"), true);
		assert.equal(isMutatingSubcommand("status"), false);
		assert.equal(isMutatingSubcommand("log"), false);
		pass("Locked policy hides mutating menu options and flags all mutating subcommands");

		// Verify fail-closed shell operations block execution when startup check fails
		const chunks = [];
		const failingOps = createSandboxedShellOperations({
			workspaceCwd: workspace,
			getPolicy: () => ({ ...DEFAULT_POLICY, mode: "appcontainer" }),
			getProxyUrl: () => null,
			getFailureReason: () => "AppContainer unavailable",
			resolveShellConfig: () => ({ shell: "cmd.exe", args: ["/c"] }),
		});
		const failRes = await failingOps.exec("echo SHOULD_NOT_RUN", workspace, {
			onData: (b) => chunks.push(b.toString()),
		});
		assert.equal(failRes.exitCode, 125);
		assert.ok(chunks.join("").includes("BLOCKED (fail-closed)"));
		assert.ok(!chunks.join("").includes("SHOULD_NOT_RUN"));
		pass("Fail-closed runner blocks shell execution when sandbox check fails");

		// Verify distinct per-workspace SIDs and AppContainer profiles
		const sidA = getWorkspaceCapabilitySid(workspace, DEFAULT_POLICY);
		const sidB = getWorkspaceCapabilitySid(workspaceB, DEFAULT_POLICY);
		assert.notEqual(sidA, sidB);
		const profA = getWorkspaceAppContainerProfile(workspace, DEFAULT_POLICY);
		const profB = getWorkspaceAppContainerProfile(workspaceB, DEFAULT_POLICY);
		assert.notEqual(profA, profB);
		pass("Distinct workspaces derive distinct restricted SIDs and AppContainer profiles");

		// Environment sanitization
		const dirtyEnv = {
			PATH: process.env.PATH || "",
			ANTHROPIC_API_KEY: "sk-ant-secret",
			OPENAI_API_KEY: "sk-openai-secret",
			AWS_SECRET_ACCESS_KEY: "aws-secret",
			GITHUB_TOKEN: "ghp_secret",
			MY_DB_PASSWORD: "pw",
			SAFE_VAR: "keep-me",
		};
		const cleanOffline = buildSandboxEnv(dirtyEnv, { ...DEFAULT_POLICY, networkMode: "off" }, null, path.join(tmpRoot, "t"));
		assert.equal(cleanOffline.ANTHROPIC_API_KEY, undefined);
		assert.equal(cleanOffline.OPENAI_API_KEY, undefined);
		assert.equal(cleanOffline.AWS_SECRET_ACCESS_KEY, undefined);
		assert.equal(cleanOffline.GITHUB_TOKEN, undefined);
		assert.equal(cleanOffline.MY_DB_PASSWORD, undefined);
		assert.equal(cleanOffline.SAFE_VAR, "keep-me");
		assert.equal(cleanOffline.HTTP_PROXY, "http://127.0.0.1:9");
		assert.equal(cleanOffline.npm_config_offline, "true");
		pass("Strips provider/host secret env vars and injects dead-proxy offline env");

		const cleanAllow = buildSandboxEnv(
			dirtyEnv,
			{ ...DEFAULT_POLICY, networkMode: "allowlist", allowedDomains: ["registry.npmjs.org"] },
			"http://127.0.0.1:54321",
			path.join(tmpRoot, "t"),
		);
		assert.equal(cleanAllow.HTTPS_PROXY, "http://127.0.0.1:54321");
		assert.equal(cleanAllow.npm_config_offline, undefined);
		pass("Injects allowlist proxy URL when networkMode=allowlist");

		// Locked policy persistence & PI_WIN_SANDBOX_LOCKED_POLICY env override
		const cfgPath = path.join(tmpRoot, "win-sandbox.json");
		saveWorkspacePolicy(
			workspace,
			{ ...DEFAULT_POLICY, allowedDomains: ["*.corp.internal"], networkMode: "allowlist", locked: true },
			"global",
			cfgPath,
		);
		saveWorkspacePolicy(workspace, { ...DEFAULT_POLICY, locked: false }, "workspace", cfgPath);
		const reloaded = loadPolicy(workspace, cfgPath);
		assert.equal(reloaded.locked, true, "Workspace override must not unlock global locked policy");

		const lockedEnvFile = path.join(tmpRoot, "corp-locked.json");
		fs.writeFileSync(lockedEnvFile, JSON.stringify({ mode: "appcontainer", networkMode: "off" }));
		process.env.PI_WIN_SANDBOX_LOCKED_POLICY = lockedEnvFile;
		try {
			const envLocked = loadPolicy(workspace, cfgPath);
			assert.equal(envLocked.locked, true);
			assert.equal(envLocked.mode, "appcontainer");
		} finally {
			delete process.env.PI_WIN_SANDBOX_LOCKED_POLICY;
		}
		pass("Locked policy cannot be unlocked by workspace override and honors PI_WIN_SANDBOX_LOCKED_POLICY");

		console.log("\n=== 4. Native Windows Sandbox Helper & Cross-Workspace Isolation Tests ===");
		assert.equal(fs.existsSync(HELPER_EXE_PATH), true, `Missing ${HELPER_EXE_PATH}`);
		const rCheckA = checkSandboxHelper("restricted", workspace, DEFAULT_POLICY);
		const rCheckB = checkSandboxHelper("restricted", workspaceB, DEFAULT_POLICY);
		const aCheckA = checkSandboxHelper("appcontainer", workspace, DEFAULT_POLICY);
		const aCheckB = checkSandboxHelper("appcontainer", workspaceB, DEFAULT_POLICY);
		assert.equal(rCheckA.ok, true, `restricted A --check failed: ${rCheckA.error}`);
		assert.equal(rCheckB.ok, true, `restricted B --check failed: ${rCheckB.error}`);
		assert.equal(aCheckA.ok, true, `appcontainer A --check failed: ${aCheckA.error}`);
		assert.equal(aCheckB.ok, true, `appcontainer B --check failed: ${aCheckB.error}`);
		assert.notEqual(rCheckA.sid, rCheckB.sid);
		assert.notEqual(aCheckA.sid, aCheckB.sid);
		pass(`Native helper self-check OK with distinct per-workspace SIDs (A != B)`);

		if (rCheckA.nestedAppContainer) {
			skip(
				"Live kernel write/read/network & A/B cross-workspace isolation tests",
				"current shell is already inside an AppContainer; run `node ./test/verify.mjs` from a normal Windows terminal",
			);
		} else {
			const rTmpA = path.join(tmpRoot, "rtmp-a");
			const rTmpB = path.join(tmpRoot, "rtmp-b");
			fs.mkdirSync(rTmpA, { recursive: true });
			fs.mkdirSync(rTmpB, { recursive: true });
			const envFile = path.join(workspace, ".env");

			const rAllow = spawnSync(
				HELPER_EXE_PATH,
				[
					"--mode", "restricted",
					"--cap-sid", rCheckA.sid,
					"--cwd", workspace,
					"--writable", workspace,
					"--temp-dir", rTmpA,
					"--deny-write", envFile,
					"--", "cmd.exe", "/c", "echo ok > inside.txt",
				],
				{ encoding: "utf8" },
			);
			assert.equal(rAllow.status, 0, `restricted write inside workspace A failed: ${rAllow.stderr}`);
			assert.equal(fs.existsSync(path.join(workspace, "inside.txt")), true);
			pass("[KERNEL] Restricted mode ALLOWS writing inside workspace A");

			const rDenyOut = spawnSync(
				HELPER_EXE_PATH,
				[
					"--mode", "restricted",
					"--cap-sid", rCheckA.sid,
					"--cwd", workspace,
					"--writable", workspace,
					"--temp-dir", rTmpA,
					"--", "cmd.exe", "/c", `echo hack > "${path.join(outside, "escaped.txt")}"`,
				],
				{ encoding: "utf8" },
			);
			assert.notEqual(rDenyOut.status, 0);
			assert.equal(fs.existsSync(path.join(outside, "escaped.txt")), false);
			pass("[KERNEL] Restricted mode BLOCKS writing outside workspace");

			// Cross-workspace A -> B isolation test (restricted mode): B must NOT be able to write to A!
			const rCrossBA = spawnSync(
				HELPER_EXE_PATH,
				[
					"--mode", "restricted",
					"--cap-sid", rCheckB.sid,
					"--cwd", workspaceB,
					"--writable", workspaceB,
					"--temp-dir", rTmpB,
					"--", "cmd.exe", "/c", `echo cross_pwn > "${path.join(workspace, "from-b.txt")}"`,
				],
				{ encoding: "utf8" },
			);
			assert.notEqual(rCrossBA.status, 0, "Workspace B unexpectedly wrote into Workspace A!");
			assert.equal(fs.existsSync(path.join(workspace, "from-b.txt")), false);
			pass("[KERNEL] Restricted mode ISOLATES Workspace B from writing into previously-used Workspace A");

			const rDenyEnv = spawnSync(
				HELPER_EXE_PATH,
				[
					"--mode", "restricted",
					"--cap-sid", rCheckA.sid,
					"--cwd", workspace,
					"--writable", workspace,
					"--temp-dir", rTmpA,
					"--deny-write", envFile,
					"--", "cmd.exe", "/c", "echo hacked > .env",
				],
				{ encoding: "utf8" },
			);
			assert.notEqual(rDenyEnv.status, 0);
			assert.equal(fs.readFileSync(envFile, "utf8").trim(), "DB_PASS=secret");
			pass("[KERNEL] Restricted mode BLOCKS writing to --deny-write .env while host keeps full access");

			const rNodeOk = spawnSync(
				HELPER_EXE_PATH,
				[
					"--mode", "restricted",
					"--cap-sid", rCheckA.sid,
					"--cwd", workspace,
					"--writable", workspace,
					"--temp-dir", rTmpA,
					"--", process.execPath, "-e", "console.log('NODE_RESTRICTED_OK')",
				],
				{ encoding: "utf8" },
			);
			assert.equal(rNodeOk.status, 0, `restricted node.exe failed: ${rNodeOk.stderr}`);
			assert.ok((rNodeOk.stdout || "").includes("NODE_RESTRICTED_OK"));
			pass("[KERNEL] Restricted mode runs Node.js cleanly");

			const rPsOk = spawnSync(
				HELPER_EXE_PATH,
				[
					"--mode", "restricted",
					"--cap-sid", rCheckA.sid,
					"--cwd", workspace,
					"--writable", workspace,
					"--temp-dir", rTmpA,
					"--", "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "Write-Output 'PS_RESTRICTED_OK'",
				],
				{ encoding: "utf8" },
			);
			assert.equal(rPsOk.status, 0, `restricted powershell.exe failed: ${rPsOk.stderr}`);
			assert.ok((rPsOk.stdout || "").includes("PS_RESTRICTED_OK"));
			pass("[KERNEL] Restricted mode runs PowerShell cleanly");

			const fakeBash = { shell: "C:\\Program Files\\Git\\bin\\bash.exe", args: ["-c"] };
			const bridgedRestricted = buildHelperArgs(workspace, workspace, { ...DEFAULT_POLICY, mode: "restricted" }, fakeBash, "Write-Output 1", rTmpA);
			assert.ok(bridgedRestricted.helperArgs.some((a) => a.toLowerCase().endsWith("powershell.exe")));
			const bridgedAc = buildHelperArgs(workspace, workspace, { ...DEFAULT_POLICY, mode: "appcontainer" }, fakeBash, "echo 1", rTmpA);
			assert.ok(bridgedAc.helperArgs.some((a) => a.toLowerCase().endsWith("cmd.exe")));
			pass("Runner bridges MSYS2 bash.exe -> PowerShell (restricted) and cmd.exe (appcontainer)");

			// Live AppContainer kernel tests + A/B cross-workspace isolation
			const aTmpA = path.join(tmpRoot, "atmp-a");
			const aTmpB = path.join(tmpRoot, "atmp-b");
			fs.mkdirSync(aTmpA, { recursive: true });
			fs.mkdirSync(aTmpB, { recursive: true });

			const aWriteIn = spawnSync(
				HELPER_EXE_PATH,
				[
					"--mode", "appcontainer",
					"--profile", aCheckA.profile,
					"--cwd", workspace,
					"--writable", workspace,
					"--temp-dir", aTmpA,
					"--", "cmd.exe", "/c", "echo WS_A_PRIVATE > ac_inside.txt",
				],
				{ encoding: "utf8" },
			);
			assert.equal(aWriteIn.status, 0, `appcontainer write inside A failed: ${aWriteIn.stderr}`);
			assert.equal(fs.existsSync(path.join(workspace, "ac_inside.txt")), true);
			pass("[KERNEL] AppContainer mode ALLOWS writing inside workspace A");

			const aReadOut = spawnSync(
				HELPER_EXE_PATH,
				[
					"--mode", "appcontainer",
					"--profile", aCheckA.profile,
					"--cwd", workspace,
					"--writable", workspace,
					"--temp-dir", aTmpA,
					"--", "cmd.exe", "/c", `type "${path.join(outside, "secret.txt")}"`,
				],
				{ encoding: "utf8" },
			);
			assert.notEqual(aReadOut.status, 0);
			assert.equal((aReadOut.stdout || "").includes("TOP_SECRET"), false);
			pass("[KERNEL] AppContainer mode BLOCKS reading private files outside workspace");

			// Cross-workspace A -> B isolation test (AppContainer mode): B must NOT read OR write Workspace A!
			const aCrossRead = spawnSync(
				HELPER_EXE_PATH,
				[
					"--mode", "appcontainer",
					"--profile", aCheckB.profile,
					"--cwd", workspaceB,
					"--writable", workspaceB,
					"--temp-dir", aTmpB,
					"--", "cmd.exe", "/c", `type "${path.join(workspace, "ac_inside.txt")}"`,
				],
				{ encoding: "utf8" },
			);
			assert.notEqual(aCrossRead.status, 0, "Workspace B AppContainer unexpectedly read Workspace A!");
			assert.equal((aCrossRead.stdout || "").includes("WS_A_PRIVATE"), false);

			const aCrossWrite = spawnSync(
				HELPER_EXE_PATH,
				[
					"--mode", "appcontainer",
					"--profile", aCheckB.profile,
					"--cwd", workspaceB,
					"--writable", workspaceB,
					"--temp-dir", aTmpB,
					"--", "cmd.exe", "/c", `echo pwn > "${path.join(workspace, "ac_from_b.txt")}"`,
				],
				{ encoding: "utf8" },
			);
			assert.notEqual(aCrossWrite.status, 0, "Workspace B AppContainer unexpectedly wrote Workspace A!");
			assert.equal(fs.existsSync(path.join(workspace, "ac_from_b.txt")), false);
			pass("[KERNEL] AppContainer mode ISOLATES Workspace B from reading & writing previously-used Workspace A");

			const curlExe = "C:\\Windows\\System32\\curl.exe";
			const aCurlVer = spawnSync(
				HELPER_EXE_PATH,
				[
					"--mode", "appcontainer",
					"--profile", aCheckA.profile,
					"--cwd", workspace,
					"--writable", workspace,
					"--temp-dir", aTmpA,
					"--", curlExe, "--version",
				],
				{ encoding: "utf8" },
			);
			assert.equal(aCurlVer.status, 0, `AppContainer curl.exe --version failed: exit=${aCurlVer.status}, stderr=${aCurlVer.stderr}`);
			assert.ok((aCurlVer.stdout || "").toLowerCase().includes("curl"));
			pass("[KERNEL] AppContainer mode runs native Win32 curl.exe cleanly");

			const aNet = spawnSync(
				HELPER_EXE_PATH,
				[
					"--mode", "appcontainer",
					"--profile", aCheckA.profile,
					"--cwd", workspace,
					"--writable", workspace,
					"--temp-dir", aTmpA,
					"--", curlExe, "--noproxy", "*", "--max-time", "3", "-sS", "http://1.1.1.1/",
				],
				{ encoding: "utf8" },
			);
			assert.notEqual(aNet.status, 0, "AppContainer curl --noproxy unexpectedly connected!");
			assert.notEqual(aNet.status, 3221225794, "curl crashed instead of being blocked by kernel!");
			pass(`[KERNEL] AppContainer mode BLOCKS raw TCP socket (curl --noproxy) at Windows kernel level (exit=${aNet.status}, err=${(aNet.stderr || "").trim()})`);
		}

		console.log(`\nSUMMARY: ${passed} passed, ${skipped} skipped.`);
	} finally {
		fs.rmSync(tmpRoot, { recursive: true, force: true });
	}
}

main().catch((err) => {
	console.error("TEST FAILED:", err);
	process.exit(1);
});
