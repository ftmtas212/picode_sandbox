import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { DEFAULT_POLICY, loadPolicy, saveWorkspacePolicy } from "../src/config.ts";
import { checkPathAccess } from "../src/path-guard.ts";
import { AllowlistProxyServer, matchDomainAllowlist } from "../src/proxy.ts";
import {
	buildHelperArgs,
	buildSandboxEnv,
	checkSandboxHelper,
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
	const workspace = path.join(tmpRoot, "workspace");
	const outside = path.join(tmpRoot, "outside");
	fs.mkdirSync(workspace, { recursive: true });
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

		// Spin up dummy upstream server on localhost to test live proxy allow/block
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

		console.log("\n=== 3. Environment Sanitization & Config Persistence Tests ===");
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

		const cfgPath = path.join(tmpRoot, "win-sandbox.json");
		saveWorkspacePolicy(workspace, { ...DEFAULT_POLICY, allowedDomains: ["*.corp.internal"], networkMode: "allowlist" }, "workspace", cfgPath);
		const reloaded = loadPolicy(workspace, cfgPath);
		assert.deepEqual(reloaded.allowedDomains, ["*.corp.internal"]);
		assert.equal(reloaded.networkMode, "allowlist");
		pass("Persists and reloads per-workspace sandbox policy outside workspace");

		console.log("\n=== 4. Native Windows Sandbox Helper Tests ===");
		assert.equal(fs.existsSync(HELPER_EXE_PATH), true, `Missing ${HELPER_EXE_PATH}`);
		const rCheck = checkSandboxHelper("restricted");
		const aCheck = checkSandboxHelper("appcontainer");
		assert.equal(rCheck.ok, true, `restricted --check failed: ${rCheck.error}`);
		assert.equal(aCheck.ok, true, `appcontainer --check failed: ${aCheck.error}`);
		pass(`Native helper self-check OK (restricted SID=${rCheck.sid}, appcontainer SID=${aCheck.sid})`);

		if (rCheck.nestedAppContainer) {
			skip(
				"Live kernel write/read/network isolation tests",
				"current test shell is already inside an AppContainer; run `node ./test/verify.mjs` from a normal Windows terminal to verify live kernel ACL/AppContainer enforcement",
			);
		} else {
			// Live Restricted Token kernel tests
			const rTmp = path.join(tmpRoot, "rtmp");
			fs.mkdirSync(rTmp, { recursive: true });
			const envFile = path.join(workspace, ".env");

			const rAllow = spawnSync(
				HELPER_EXE_PATH,
				[
					"--mode", "restricted",
					"--cap-sid", rCheck.sid,
					"--cwd", workspace,
					"--writable", workspace,
					"--temp-dir", rTmp,
					"--deny-write", envFile,
					"--", "cmd.exe", "/c", "echo ok > inside.txt",
				],
				{ encoding: "utf8" },
			);
			assert.equal(rAllow.status, 0, `restricted write inside workspace failed: ${rAllow.stderr}`);
			assert.equal(fs.existsSync(path.join(workspace, "inside.txt")), true);
			pass("[KERNEL] Restricted mode ALLOWS writing inside workspace");

			const rDenyOut = spawnSync(
				HELPER_EXE_PATH,
				[
					"--mode", "restricted",
					"--cap-sid", rCheck.sid,
					"--cwd", workspace,
					"--writable", workspace,
					"--temp-dir", rTmp,
					"--", "cmd.exe", "/c", `echo hack > "${path.join(outside, "escaped.txt")}"`,
				],
				{ encoding: "utf8" },
			);
			assert.notEqual(rDenyOut.status, 0);
			assert.equal(fs.existsSync(path.join(outside, "escaped.txt")), false);
			pass("[KERNEL] Restricted mode BLOCKS writing outside workspace");

			const rDenyEnv = spawnSync(
				HELPER_EXE_PATH,
				[
					"--mode", "restricted",
					"--cap-sid", rCheck.sid,
					"--cwd", workspace,
					"--writable", workspace,
					"--temp-dir", rTmp,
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
					"--cap-sid", rCheck.sid,
					"--cwd", workspace,
					"--writable", workspace,
					"--temp-dir", rTmp,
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
					"--cap-sid", rCheck.sid,
					"--cwd", workspace,
					"--writable", workspace,
					"--temp-dir", rTmp,
					"--", "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "Write-Output 'PS_RESTRICTED_OK'",
				],
				{ encoding: "utf8" },
			);
			assert.equal(rPsOk.status, 0, `restricted powershell.exe failed: ${rPsOk.stderr}`);
			assert.ok((rPsOk.stdout || "").includes("PS_RESTRICTED_OK"));
			pass("[KERNEL] Restricted mode runs PowerShell cleanly");

			// Verify automatic shell bridging in runner.ts (MSYS2 bash -> PowerShell in restricted, cmd.exe in appcontainer)
			const fakeBash = { shell: "C:\\Program Files\\Git\\bin\\bash.exe", args: ["-c"] };
			const bridgedRestricted = buildHelperArgs(workspace, workspace, { ...DEFAULT_POLICY, mode: "restricted" }, fakeBash, "Write-Output 1", rTmp);
			assert.ok(bridgedRestricted.helperArgs.some((a) => a.toLowerCase().endsWith("powershell.exe")));
			const bridgedAc = buildHelperArgs(workspace, workspace, { ...DEFAULT_POLICY, mode: "appcontainer" }, fakeBash, "echo 1", rTmp);
			assert.ok(bridgedAc.helperArgs.some((a) => a.toLowerCase().endsWith("cmd.exe")));
			pass("Runner bridges MSYS2 bash.exe -> PowerShell (restricted) and cmd.exe (appcontainer)");

			// Live AppContainer kernel tests (write + read + raw TCP socket network block via built-in curl.exe!)
			const aTmp = path.join(tmpRoot, "atmp");
			fs.mkdirSync(aTmp, { recursive: true });

			const aWriteIn = spawnSync(
				HELPER_EXE_PATH,
				[
					"--mode", "appcontainer",
					"--cwd", workspace,
					"--writable", workspace,
					"--temp-dir", aTmp,
					"--", "cmd.exe", "/c", "echo ac_ok > ac_inside.txt",
				],
				{ encoding: "utf8" },
			);
			assert.equal(aWriteIn.status, 0, `appcontainer write inside failed: ${aWriteIn.stderr}`);
			assert.equal(fs.existsSync(path.join(workspace, "ac_inside.txt")), true);
			pass("[KERNEL] AppContainer mode ALLOWS writing inside workspace");

			const aReadOut = spawnSync(
				HELPER_EXE_PATH,
				[
					"--mode", "appcontainer",
					"--cwd", workspace,
					"--writable", workspace,
					"--temp-dir", aTmp,
					"--", "cmd.exe", "/c", `type "${path.join(outside, "secret.txt")}"`,
				],
				{ encoding: "utf8" },
			);
			assert.notEqual(aReadOut.status, 0);
			assert.equal((aReadOut.stdout || "").includes("TOP_SECRET"), false);
			pass("[KERNEL] AppContainer mode BLOCKS reading private files outside workspace");

			// Test kernel-level raw network blocking inside AppContainer using Windows built-in curl.exe (ignoring proxy env!)
			const curlExe = "C:\\Windows\\System32\\curl.exe";
			const aCurlVer = spawnSync(
				HELPER_EXE_PATH,
				[
					"--mode", "appcontainer",
					"--cwd", workspace,
					"--writable", workspace,
					"--temp-dir", aTmp,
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
					"--cwd", workspace,
					"--writable", workspace,
					"--temp-dir", aTmp,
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
