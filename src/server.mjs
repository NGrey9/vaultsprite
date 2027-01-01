/**
 * VaultSprite HTTP Server (Fly.io Sprite Service -- binds 0.0.0.0:8080)
 *
 * Zero external runtime dependencies (pure Node.js >= 20 stdlib).
 * Auto-detects live Fly Sprites 2 Gateway (http://sprite.internal/v1/gateway)
 * or falls back cleanly to the built-in loopback Sprites Gateway Simulator
 * when running locally for demo preview and automated testing.
 */

import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { createPolicyConfig } from "./policy.mjs";
import { scanContent } from "./scanner.mjs";
import { SpritesGatewayClient, probeLiveSpritesGateway } from "./gateway.mjs";
import { startLocalSpritesGateway } from "./localGateway.mjs";
import { VaultSpriteAgent } from "./agent.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.resolve(__dirname, "..", "public");

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".svg": "image/svg+xml",
  ".json": "application/json; charset=utf-8",
  ".ico": "image/x-icon"
};

const SECURITY_HEADERS = {
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Content-Security-Policy":
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'"
};

function sendJson(res, status, data) {
  res.writeHead(status, {
    ...SECURITY_HEADERS,
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store"
  });
  res.end(JSON.stringify(data));
}

async function readJsonBody(req, maxBytes = 256 * 1024) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > maxBytes) {
      throw new Error("Request body exceeds 256 KiB limit");
    }
    chunks.push(chunk);
  }
  const raw = Buffer.concat(chunks).toString("utf8").trim();
  if (!raw) return {};
  return JSON.parse(raw);
}

function serveStatic(reqPath, res) {
  const cleanRel = reqPath === "/" ? "index.html" : reqPath.replace(/^\/+/, "");
  if (cleanRel.includes("..") || cleanRel.includes("\\") || cleanRel.includes("\0")) {
    res.writeHead(400, SECURITY_HEADERS);
    return res.end("Bad request");
  }
  const filePath = path.resolve(PUBLIC_DIR, cleanRel);
  const relCheck = path.relative(PUBLIC_DIR, filePath);
  if (relCheck.startsWith("..") || path.isAbsolute(relCheck)) {
    res.writeHead(403, SECURITY_HEADERS);
    return res.end("Forbidden");
  }
  if (!fs.existsSync(filePath) || !fs.statSync(filePath).isFile()) {
    res.writeHead(404, SECURITY_HEADERS);
    return res.end("Not found");
  }
  const ext = path.extname(filePath).toLowerCase();
  res.writeHead(200, {
    ...SECURITY_HEADERS,
    "Content-Type": MIME_TYPES[ext] || "application/octet-stream",
    "Cache-Control": "no-cache"
  });
  fs.createReadStream(filePath).pipe(res);
}

export async function createVaultSpriteServer({
  port = Number(process.env.PORT || 8080),
  host = process.env.HOST || "0.0.0.0",
  forceLocalGateway = process.env.VAULTSPRITE_LOCAL_GATEWAY === "1"
} = {}) {
  const policy = createPolicyConfig(process.env);
  let localGateway = null;
  let gatewayOrigin = process.env.SPRITES_GATEWAY_URL || "http://sprite.internal";
  let mode = "live-sprite";

  const liveReachable = !forceLocalGateway && (await probeLiveSpritesGateway(gatewayOrigin));
  if (!liveReachable) {
    localGateway = await startLocalSpritesGateway(0);
    gatewayOrigin = localGateway.baseUrl;
    mode = "local-sandbox";
  }

  const gateway = new SpritesGatewayClient({ policy, gatewayOrigin, mode });
  await gateway.discoverConnectors();
  const agent = new VaultSpriteAgent({ gateway, policy });

  // Run initial baseline read-only triage so dashboard opens populated immediately
  await agent.runFullTriage({ publishDigestToBox: false });

  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url || "/", "http://127.0.0.1");
      const pathname = url.pathname;

      if (req.method === "GET" && pathname === "/health") {
        return sendJson(res, 200, {
          status: "ok",
          service: "vaultsprite",
          gatewayMode: gateway.mode,
          zeroSecretsVerified: agent.getOverview().envAudit.zeroSecretsVerified
        });
      }

      if (req.method === "GET" && pathname === "/api/overview") {
        return sendJson(res, 200, agent.getOverview());
      }

      if (req.method === "POST" && pathname === "/api/triage/run") {
        const body = await readJsonBody(req);
        const triage = await agent.runFullTriage({
          publishDigestToBox: Boolean(body.publishDigestToBox)
        });
        return sendJson(res, 200, { triage, overview: agent.getOverview() });
      }

      if (req.method === "POST" && pathname === "/api/box/folder") {
        const body = await readJsonBody(req);
        const folderId = String(body.folderId ?? "").trim();
        const result = await agent.triageBoxFolder(folderId);
        return sendJson(res, result.ok ? 200 : result.status || 403, {
          result,
          overview: agent.getOverview()
        });
      }

      if (req.method === "POST" && pathname === "/api/scenarios/run") {
        const body = await readJsonBody(req);
        const scenarioId = String(body.scenarioId || "").trim();
        const scenario = await agent.runBoundaryScenario(scenarioId);
        return sendJson(res, 200, { scenario, overview: agent.getOverview() });
      }

      if (req.method === "POST" && pathname === "/api/scan") {
        const body = await readJsonBody(req);
        const text = String(body.text || "");
        const openSharedLink = Boolean(body.openSharedLink);
        const scan = scanContent(text, {
          shared_link: openSharedLink ? { access: "open", url: "https://app.box.com/s/custom-test" } : null
        });
        return sendJson(res, 200, { scan });
      }

      if (req.method === "GET" && pathname === "/favicon.ico") {
        return serveStatic("/favicon.svg", res);
      }

      if (req.method === "GET") {
        return serveStatic(pathname, res);
      }

      return sendJson(res, 405, { error: "Method not allowed" });
    } catch (err) {
      return sendJson(res, 400, { error: err instanceof Error ? err.message : "Bad request" });
    }
  });

  await new Promise((resolve) => server.listen(port, host, resolve));
  const addr = server.address();
  return {
    server,
    agent,
    gateway,
    localGateway,
    port: addr.port,
    url: `http://${host === "0.0.0.0" ? "127.0.0.1" : host}:${addr.port}`,
    close: async () => {
      await new Promise((resolve) => server.close(resolve));
      if (localGateway) await localGateway.close();
    }
  };
}

const isDirectEntry =
  process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isDirectEntry) {
  createVaultSpriteServer()
    .then(({ url, gateway }) => {
      console.log(`VaultSprite listening on ${url} (gatewayMode=${gateway.mode})`);
    })
    .catch((err) => {
      console.error("Failed to start VaultSprite:", err);
      process.exit(1);
    });
}
