/**
 * Fly.io Sprites 2 Connector Client + Audit Ledger
 *
 * Auto-discovers connectors from http://sprite.internal/v1/gateway/list
 * when running inside a real Fly.io Sprite (Sprites 2), or uses a local
 * loopback Sprites Gateway Simulator during local preview/testing.
 *
 * Hard invariant: NEVER attaches an Authorization header to gateway calls.
 * Credentials remain strictly off-Sprite inside the Fly.io organization proxy.
 */

import { evaluateBoxPolicy, evaluateGithubPolicy } from "./policy.mjs";

const DEFAULT_SPRITE_GATEWAY = "http://sprite.internal";

export class SpritesGatewayClient {
  constructor({ policy, gatewayOrigin = null, mode = "live-sprite" }) {
    this.policy = policy;
    this.gatewayOrigin = (gatewayOrigin || process.env.SPRITES_GATEWAY_URL || DEFAULT_SPRITE_GATEWAY).replace(/\/$/, "");
    this.mode = mode;
    this.auditLog = [];
    this.connectors = { connections: [], restricted: [] };
  }

  recordAudit(entry) {
    const item = {
      id: `evt_${this.auditLog.length + 1}`,
      timestamp: new Date().toISOString(),
      authHeaderSent: "NONE (off-sprite proxy)",
      ...entry
    };
    this.auditLog.unshift(item);
    if (this.auditLog.length > 80) {
      this.auditLog.length = 80;
    }
    return item;
  }

  async discoverConnectors() {
    const started = Date.now();
    const url = `${this.gatewayOrigin}/v1/gateway/list`;
    const res = await fetch(url, {
      method: "GET",
      headers: { Accept: "application/json" }
    });
    if (!res.ok) {
      throw new Error(`Sprites gateway discovery failed: HTTP ${res.status}`);
    }
    const data = await res.json();
    this.connectors = {
      connections: Array.isArray(data.connections) ? data.connections : [],
      restricted: Array.isArray(data.restricted) ? data.restricted : []
    };
    this.recordAudit({
      connector: "GATEWAY",
      method: "GET",
      path: "/v1/gateway/list",
      decision: "ALLOW",
      status: res.status,
      latencyMs: Date.now() - started,
      reason: `Discovered ${this.connectors.connections.length} connected, ${this.connectors.restricted.length} restricted`
    });
    return this.connectors;
  }

  findConnector(provider) {
    const target = String(provider || "").toLowerCase();
    return this.connectors.connections.find(
      (c) => String(c.provider || "").toLowerCase() === target
    ) || null;
  }

  async callBox({ method = "GET", path, folderId = null, body = null, multipartFile = null, expectedBytes = 0 }) {
    const started = Date.now();
    let fetchBody = null;
    let bodyBytes = 0;
    const headers = { Accept: "application/json, text/plain" };

    if (multipartFile) {
      const attrs = JSON.stringify({
        name: String(multipartFile.name || "vaultsprite-digest.md"),
        parent: { id: String(folderId || "") }
      });
      const contentStr = String(multipartFile.content || "");
      const form = new FormData();
      form.append("attributes", attrs);
      form.append("file", new Blob([contentStr], { type: "text/markdown" }), String(multipartFile.name || "digest.md"));
      fetchBody = form;
      bodyBytes = Buffer.byteLength(attrs, "utf8") + Buffer.byteLength(contentStr, "utf8") + 512;
    } else if (body) {
      fetchBody = JSON.stringify(body);
      bodyBytes = Buffer.byteLength(fetchBody, "utf8");
      headers["Content-Type"] = "application/json";
    }

    const decision = evaluateBoxPolicy(this.policy, {
      method,
      path,
      folderId,
      bodyBytes,
      expectedBytes
    });

    if (!decision.allowed) {
      const audit = this.recordAudit({
        connector: "BOX",
        method: method.toUpperCase(),
        path,
        decision: "DENY",
        status: 403,
        latencyMs: Date.now() - started,
        reason: decision.reason
      });
      return { ok: false, status: 403, blocked: true, code: decision.code, reason: decision.reason, audit };
    }

    const boxConn = this.findConnector("box");
    if (!boxConn || !boxConn.gateway_base_url) {
      const audit = this.recordAudit({
        connector: "BOX",
        method: method.toUpperCase(),
        path,
        decision: "DENY",
        status: 503,
        latencyMs: Date.now() - started,
        reason: "Box Sprites connector not connected to this Sprite"
      });
      return { ok: false, status: 503, blocked: true, code: "CONNECTOR_MISSING", reason: audit.reason, audit };
    }

    const url = `${boxConn.gateway_base_url.replace(/\/$/, "")}${path.startsWith("/") ? path : "/" + path}`;

    // Zero Authorization header attached: Fly Sprites gateway injects OAuth token off-Sprite.
    const res = await fetch(url, {
      method: method.toUpperCase(),
      headers,
      body: fetchBody
    });

    const contentType = res.headers.get("content-type") || "";
    const payload = contentType.includes("application/json") ? await res.json() : await res.text();
    const audit = this.recordAudit({
      connector: "BOX",
      method: method.toUpperCase(),
      path,
      decision: res.ok ? "ALLOW" : "DENY",
      status: res.status,
      latencyMs: Date.now() - started,
      reason: res.ok ? decision.reason : `Gateway returned HTTP ${res.status}`
    });

    return { ok: res.ok, status: res.status, blocked: !res.ok, data: payload, audit };
  }

  async callGithub({ method = "GET", path, body = null }) {
    const started = Date.now();
    const decision = evaluateGithubPolicy(this.policy, { method, path });
    if (!decision.allowed) {
      const audit = this.recordAudit({
        connector: "GITHUB",
        method: method.toUpperCase(),
        path,
        decision: "DENY",
        status: 403,
        latencyMs: Date.now() - started,
        reason: decision.reason
      });
      return { ok: false, status: 403, blocked: true, code: decision.code, reason: decision.reason, audit };
    }

    const ghConn = this.findConnector("github");
    if (!ghConn || !ghConn.gateway_base_url) {
      const audit = this.recordAudit({
        connector: "GITHUB",
        method: method.toUpperCase(),
        path,
        decision: "DENY",
        status: 503,
        latencyMs: Date.now() - started,
        reason: "GitHub Sprites connector not connected to this Sprite"
      });
      return { ok: false, status: 503, blocked: true, code: "CONNECTOR_MISSING", reason: audit.reason, audit };
    }

    const url = `${ghConn.gateway_base_url.replace(/\/$/, "")}${path.startsWith("/") ? path : "/" + path}`;
    const bodyString = body ? JSON.stringify(body) : null;
    const headers = { Accept: "application/vnd.github+json" };
    if (bodyString) headers["Content-Type"] = "application/json";

    // Zero Authorization header attached: Fly Sprites gateway injects GitHub OAuth token off-Sprite.
    const res = await fetch(url, {
      method: method.toUpperCase(),
      headers,
      body: bodyString
    });

    const payload = await res.json();
    const audit = this.recordAudit({
      connector: "GITHUB",
      method: method.toUpperCase(),
      path,
      decision: res.ok ? "ALLOW" : "DENY",
      status: res.status,
      latencyMs: Date.now() - started,
      reason: res.ok ? decision.reason : `Gateway returned HTTP ${res.status}`
    });

    return { ok: res.ok, status: res.status, blocked: !res.ok, data: payload, audit };
  }
}

export async function probeLiveSpritesGateway(origin = DEFAULT_SPRITE_GATEWAY, timeoutMs = 450) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(`${origin.replace(/\/$/, "")}/v1/gateway/list`, {
      method: "GET",
      signal: controller.signal
    });
    return res.ok;
  } catch {
    return false;
  } finally {
    clearTimeout(timer);
  }
}
