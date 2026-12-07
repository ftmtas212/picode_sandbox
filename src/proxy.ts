import dns from "node:dns/promises";
import http from "node:http";
import net from "node:net";
import type { SandboxPolicy } from "./config.ts";

export interface ProxyAuditEntry {
	timestamp: string;
	method: string;
	host: string;
	port: number;
	allowed: boolean;
	reason: string;
}

function isPrivateOrReservedIp(ip: string): boolean {
	if (net.isIPv4(ip)) {
		const parts = ip.split(".").map(Number);
		const [a, b] = parts;
		if (a === 127) return true; // loopback
		if (a === 10) return true; // RFC1918
		if (a === 172 && b >= 16 && b <= 31) return true; // RFC1918
		if (a === 192 && b === 168) return true; // RFC1918
		if (a === 169 && b === 254) return true; // link-local / cloud metadata
		if (a === 0) return true;
		if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
		return false;
	}
	if (net.isIPv6(ip)) {
		const lower = ip.toLowerCase();
		if (lower === "::1" || lower === "::") return true;
		if (lower.startsWith("fe80:") || lower.startsWith("fc") || lower.startsWith("fd")) return true;
		if (lower.startsWith("::ffff:")) {
			return isPrivateOrReservedIp(lower.slice(7));
		}
	}
	return false;
}

export function matchDomainAllowlist(
	host: string,
	port: number,
	allowedDomains: string[],
): { allowed: boolean; matchedRule?: string; isExplicitIp?: boolean } {
	const normHost = host.toLowerCase().replace(/\.$/, "");
	if (!normHost || allowedDomains.length === 0) {
		return { allowed: false };
	}

	for (const rawRule of allowedDomains) {
		const rule = rawRule.trim().toLowerCase();
		if (!rule) continue;

		// Parse optional :port suffix (handling IPv6 [::1]:8080 or host:port)
		let ruleHost = rule;
		let rulePort: number | null = null;
		const colonIdx = rule.lastIndexOf(":");
		if (colonIdx > 0 && !rule.includes("]")) {
			const maybePort = Number(rule.slice(colonIdx + 1));
			if (Number.isInteger(maybePort) && maybePort > 0 && maybePort <= 65535) {
				ruleHost = rule.slice(0, colonIdx);
				rulePort = maybePort;
			}
		}

		// Default allowed ports are 80 and 443 unless rule explicitly specifies a port
		if (rulePort !== null) {
			if (port !== rulePort) continue;
		} else if (port !== 80 && port !== 443) {
			continue;
		}

		if (ruleHost.startsWith("*.")) {
			const suffix = ruleHost.slice(1); // ".corp.internal"
			if (normHost.endsWith(suffix) && normHost.length > suffix.length) {
				return { allowed: true, matchedRule: rawRule, isExplicitIp: false };
			}
		} else if (normHost === ruleHost) {
			return { allowed: true, matchedRule: rawRule, isExplicitIp: net.isIP(normHost) !== 0 };
		}
	}

	return { allowed: false };
}

/**
 * Localhost HTTP + HTTPS CONNECT domain-allowlist proxy.
 * Runs inside the host Pi process on 127.0.0.1:<ephemeral-port>.
 */
export class AllowlistProxyServer {
	private server: http.Server | null = null;
	private port = 0;
	private getPolicy: () => SandboxPolicy;
	private auditLog: ProxyAuditEntry[] = [];
	private readonly maxLogEntries = 200;

	constructor(getPolicy: () => SandboxPolicy) {
		this.getPolicy = getPolicy;
	}

	private record(entry: ProxyAuditEntry): void {
		this.auditLog.push(entry);
		if (this.auditLog.length > this.maxLogEntries) {
			this.auditLog.shift();
		}
	}

	public getAuditLog(): ProxyAuditEntry[] {
		return [...this.auditLog];
	}

	public clearAuditLog(): void {
		this.auditLog = [];
	}

	public getUrl(): string | null {
		return this.port > 0 ? `http://127.0.0.1:${this.port}` : null;
	}

	public async start(): Promise<string> {
		if (this.server && this.port > 0) {
			return `http://127.0.0.1:${this.port}`;
		}

		this.server = http.createServer(async (req, res) => {
			await this.handleHttpRequest(req, res);
		});

		this.server.on("connect", async (req, clientSocket, head) => {
			await this.handleConnect(req, clientSocket, head);
		});

		await new Promise<void>((resolve, reject) => {
			this.server!.once("error", reject);
			this.server!.listen(0, "127.0.0.1", () => {
				const addr = this.server!.address();
				if (addr && typeof addr === "object") {
					this.port = addr.port;
					resolve();
				} else {
					reject(new Error("Failed to bind allowlist proxy port"));
				}
			});
		});

		return `http://127.0.0.1:${this.port}`;
	}

	public async stop(): Promise<void> {
		if (!this.server) return;
		const srv = this.server;
		this.server = null;
		this.port = 0;
		await new Promise<void>((resolve) => srv.close(() => resolve()));
	}

	private async authorizeTarget(
		method: string,
		host: string,
		port: number,
	): Promise<{ allowed: boolean; reason: string }> {
		const policy = this.getPolicy();

		if (policy.networkMode !== "allowlist") {
			const reason = "Network mode is OFF";
			this.record({ timestamp: new Date().toISOString(), method, host, port, allowed: false, reason });
			return { allowed: false, reason };
		}

		const match = matchDomainAllowlist(host, port, policy.allowedDomains);
		if (!match.allowed) {
			const reason = `Domain/port not in allowlist: ${host}:${port}`;
			this.record({ timestamp: new Date().toISOString(), method, host, port, allowed: false, reason });
			return { allowed: false, reason };
		}

		// Protect against DNS rebinding to loopback / link-local / cloud metadata IPs
		if (policy.blockPrivateIpProxy && !match.isExplicitIp) {
			if (net.isIP(host) !== 0 && isPrivateOrReservedIp(host)) {
				const reason = `Blocked private/reserved IP: ${host}`;
				this.record({ timestamp: new Date().toISOString(), method, host, port, allowed: false, reason });
				return { allowed: false, reason };
			}
			// Only block metadata/loopback via DNS check if the rule wasn't an internal suffix
			try {
				const resolved = await dns.lookup(host, { all: true });
				for (const addr of resolved) {
					if (addr.address === "169.254.169.254" || addr.address === "127.0.0.1" || addr.address === "::1") {
						const reason = `Blocked DNS resolution to loopback/metadata IP (${addr.address}) for ${host}`;
						this.record({ timestamp: new Date().toISOString(), method, host, port, allowed: false, reason });
						return { allowed: false, reason };
					}
				}
			} catch {
				// Let upstream connection surface normal DNS error
			}
		}

		const reason = `Allowed by rule: ${match.matchedRule}`;
		this.record({ timestamp: new Date().toISOString(), method, host, port, allowed: true, reason });
		return { allowed: true, reason };
	}

	private async handleConnect(req: http.IncomingMessage, clientSocket: net.Socket, head: Buffer): Promise<void> {
		const target = req.url || "";
		const lastColon = target.lastIndexOf(":");
		const host = lastColon > 0 ? target.slice(0, lastColon).replace(/^\[|\]$/g, "") : target;
		const port = lastColon > 0 ? Number(target.slice(lastColon + 1)) : 443;

		const auth = await this.authorizeTarget("CONNECT", host, port);
		if (!auth.allowed) {
			clientSocket.write(
				`HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n[pi-win-sandbox] ${auth.reason}\r\n`,
			);
			clientSocket.destroy();
			return;
		}

		const upstream = net.connect(port, host, () => {
			clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
			if (head && head.length > 0) upstream.write(head);
			upstream.pipe(clientSocket);
			clientSocket.pipe(upstream);
		});

		upstream.on("error", (err) => {
			try {
				clientSocket.write(
					`HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n[pi-win-sandbox] Upstream error: ${err.message}\r\n`,
				);
			} catch {
				// ignore
			}
			clientSocket.destroy();
		});

		clientSocket.on("error", () => upstream.destroy());
		clientSocket.on("close", () => upstream.destroy());
		upstream.on("close", () => clientSocket.destroy());
	}

	private async handleHttpRequest(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
		let parsed: URL;
		try {
			parsed = new URL(req.url || "");
		} catch {
			res.writeHead(400, { "Content-Type": "text/plain" });
			res.end("[pi-win-sandbox] Invalid proxy URL\n");
			return;
		}

		const host = parsed.hostname;
		const port = parsed.port ? Number(parsed.port) : parsed.protocol === "https:" ? 443 : 80;
		const auth = await this.authorizeTarget(req.method || "GET", host, port);
		if (!auth.allowed) {
			res.writeHead(403, { "Content-Type": "text/plain" });
			res.end(`[pi-win-sandbox] ${auth.reason}\n`);
			return;
		}

		const headers = { ...req.headers };
		delete headers["proxy-connection"];
		delete headers["proxy-authorization"];

		const upstreamReq = http.request(
			{
				hostname: host,
				port,
				path: parsed.pathname + parsed.search,
				method: req.method,
				headers,
			},
			(upstreamRes) => {
				res.writeHead(upstreamRes.statusCode || 502, upstreamRes.headers);
				upstreamRes.pipe(res);
			},
		);

		upstreamReq.on("error", (err) => {
			if (!res.headersSent) {
				res.writeHead(502, { "Content-Type": "text/plain" });
			}
			res.end(`[pi-win-sandbox] Upstream error: ${err.message}\n`);
		});

		req.pipe(upstreamReq);
	}
}
