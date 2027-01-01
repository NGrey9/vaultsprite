/**
 * VaultSprite Least-Privilege Policy Guardrail
 *
 * Fly.io's Box Sprites Connector keeps the Box OAuth token off the Sprite,
 * while Box's OAuth model requires root_readwrite (not folder-scoped).
 * This module enforces explicit folder-level scoping, read/write boundaries,
 * path normalization, and Box Connector transfer caps (50 MiB upload / 64 MiB download)
 * before any request leaves the Sprite toward http://sprite.internal/v1/gateway.
 */

export const BOX_MAX_UPLOAD_BYTES = 50 * 1024 * 1024;
export const BOX_MAX_DOWNLOAD_BYTES = 64 * 1024 * 1024;

const SAFE_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
const SAFE_REPO_RE = /^[A-Za-z0-9_.-]{1,64}\/[A-Za-z0-9_.-]{1,100}$/;

export function createPolicyConfig(env = process.env) {
  const allowedBoxFoldersRaw = env.VAULT_ALLOWED_BOX_FOLDERS || env.VAULT_ALLOWED_BOX_FOLDER_ID || "2026001,2026002";
  const allowedBoxFolders = new Set(
    allowedBoxFoldersRaw
      .split(",")
      .map((s) => s.trim())
      .filter((s) => SAFE_ID_RE.test(s) && s !== "0")
  );
  if (allowedBoxFolders.size === 0) {
    allowedBoxFolders.add("2026001");
  }

  const allowedWriteFolder = (env.VAULT_WRITE_BOX_FOLDER_ID || "2026002").trim();
  const writeFolderValid = SAFE_ID_RE.test(allowedWriteFolder) && allowedWriteFolder !== "0";

  const allowedReposRaw = env.VAULT_ALLOWED_GITHUB_REPOS || "NGrey9/vaultsprite-demo,NGrey9/pinfence";
  const allowedGithubRepos = new Set(
    allowedReposRaw
      .split(",")
      .map((s) => s.trim())
      .filter((s) => SAFE_REPO_RE.test(s))
  );

  return {
    allowedBoxFolders,
    allowedWriteFolder: writeFolderValid ? allowedWriteFolder : "2026002",
    allowBoxWrites: (env.VAULT_ALLOW_BOX_WRITES || "true").toLowerCase() !== "false",
    allowedGithubRepos,
    maxUploadBytes: BOX_MAX_UPLOAD_BYTES,
    maxDownloadBytes: BOX_MAX_DOWNLOAD_BYTES
  };
}

export function normalizeGatewayPath(rawPath) {
  if (typeof rawPath !== "string" || !rawPath.trim()) {
    return { ok: false, reason: "Empty gateway path" };
  }
  const trimmed = rawPath.trim();
  if (/[\r\n\0\\]/.test(trimmed)) {
    return { ok: false, reason: "Control character or backslash disallowed in gateway path" };
  }
  let decoded;
  try {
    decoded = decodeURIComponent(trimmed);
  } catch {
    return { ok: false, reason: "Malformed URL encoding in gateway path" };
  }
  if (decoded.includes("..") || trimmed.includes("..")) {
    return { ok: false, reason: "Path traversal segment ('..') rejected by VaultSprite policy" };
  }
  if (/^https?:\/\//i.test(trimmed) || trimmed.startsWith("//")) {
    return { ok: false, reason: "Absolute URLs disallowed; relative gateway path required" };
  }
  const clean = trimmed.startsWith("/") ? trimmed : "/" + trimmed;
  return { ok: true, path: clean };
}

export function evaluateBoxPolicy(policy, { method = "GET", path, folderId, bodyBytes = 0, expectedBytes = 0 }) {
  const upperMethod = String(method || "GET").toUpperCase();
  const norm = normalizeGatewayPath(path);
  if (!norm.ok) {
    return { allowed: false, code: "VAULT_POLICY_DENIED", reason: norm.reason };
  }

  // Box Sprites connector does not forward DELETE or sharing/admin mutations;
  // enforce fail-closed inside the Sprite as well.
  if (upperMethod === "DELETE") {
    return {
      allowed: false,
      code: "VAULT_POLICY_DENIED",
      reason: "DELETE requests are unconditionally blocked by VaultSprite policy"
    };
  }

  const pathname = norm.path.split("?")[0];

  if (pathname.includes("/shared_links") || pathname.includes("/collaborations") || pathname.startsWith("/2.0/users")) {
    return {
      allowed: false,
      code: "VAULT_POLICY_DENIED",
      reason: "Sharing, collaboration, and account administration endpoints are blocked by policy"
    };
  }

  if (upperMethod === "POST" || upperMethod === "PUT") {
    if (!policy.allowBoxWrites) {
      return {
        allowed: false,
        code: "VAULT_POLICY_DENIED",
        reason: "Box write operations are disabled (read-only mode)"
      };
    }
    if (bodyBytes > policy.maxUploadBytes) {
      return {
        allowed: false,
        code: "VAULT_SIZE_LIMIT",
        reason: `Upload exceeds Box Connector 50 MiB cap (${bodyBytes} bytes)`
      };
    }
    const targetFolder = folderId ? String(folderId).trim() : "";
    if (!SAFE_ID_RE.test(targetFolder) || targetFolder !== policy.allowedWriteFolder) {
      return {
        allowed: false,
        code: "VAULT_POLICY_DENIED",
        reason: `Writes permitted only inside designated triage folder '${policy.allowedWriteFolder}', got '${targetFolder || "unspecified"}'`
      };
    }
    return { allowed: true, code: "ALLOW", reason: `Write permitted in triage folder ${targetFolder}` };
  }

  if (upperMethod !== "GET") {
    return {
      allowed: false,
      code: "VAULT_POLICY_DENIED",
      reason: `HTTP method '${upperMethod}' is not permitted for Box Connector`
    };
  }

  if (expectedBytes > policy.maxDownloadBytes) {
    return {
      allowed: false,
      code: "VAULT_SIZE_LIMIT",
      reason: `Download exceeds Box Connector 64 MiB single-response cap (${expectedBytes} bytes); Range required`
    };
  }

  // Folder listing check: /2.0/folders/<id> or /2.0/folders/<id>/items
  const folderMatch = pathname.match(/^\/2\.0\/folders\/([^/]+)(\/items)?$/);
  if (folderMatch) {
    const reqFolderId = folderMatch[1];
    if (reqFolderId === "0") {
      return {
        allowed: false,
        code: "VAULT_POLICY_DENIED",
        reason: "Box root folder '0' is blocked despite root_readwrite OAuth grant; explicit allowlisted folder required"
      };
    }
    if (!SAFE_ID_RE.test(reqFolderId) || !policy.allowedBoxFolders.has(reqFolderId)) {
      return {
        allowed: false,
        code: "VAULT_POLICY_DENIED",
        reason: `Box folder '${reqFolderId}' is outside allowlisted vault folders [${[...policy.allowedBoxFolders].join(", ")}]`
      };
    }
    return { allowed: true, code: "ALLOW", reason: `Folder '${reqFolderId}' is allowlisted` };
  }

  // File metadata or content check: /2.0/files/<id> or /2.0/files/<id>/content
  const fileMatch = pathname.match(/^\/2\.0\/files\/([^/]+)(\/content)?$/);
  if (fileMatch) {
    const fileId = fileMatch[1];
    if (!SAFE_ID_RE.test(fileId)) {
      return { allowed: false, code: "VAULT_POLICY_DENIED", reason: "Invalid Box file ID format" };
    }
    if (folderId && !policy.allowedBoxFolders.has(String(folderId))) {
      return {
        allowed: false,
        code: "VAULT_POLICY_DENIED",
        reason: `File '${fileId}' parent folder '${folderId}' is outside allowlisted vault folders`
      };
    }
    return { allowed: true, code: "ALLOW", reason: `Read permitted for Box file '${fileId}'` };
  }

  return {
    allowed: false,
    code: "VAULT_POLICY_DENIED",
    reason: `Box API path '${pathname}' is not on VaultSprite's allowlist`
  };
}

export function evaluateGithubPolicy(policy, { method = "GET", path }) {
  const upperMethod = String(method || "GET").toUpperCase();
  const norm = normalizeGatewayPath(path);
  if (!norm.ok) {
    return { allowed: false, code: "VAULT_POLICY_DENIED", reason: norm.reason };
  }

  const pathname = norm.path.split("?")[0];
  const repoMatch = pathname.match(/^\/repos\/([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+)(\/.*)?$/);
  if (!repoMatch) {
    return {
      allowed: false,
      code: "VAULT_POLICY_DENIED",
      reason: `GitHub path '${pathname}' must target an allowlisted /repos/<owner>/<repo>/... endpoint`
    };
  }

  const repo = repoMatch[1];
  const subPath = repoMatch[2] || "";
  if (!policy.allowedGithubRepos.has(repo)) {
    return {
      allowed: false,
      code: "VAULT_POLICY_DENIED",
      reason: `Repository '${repo}' is outside allowlisted repos [${[...policy.allowedGithubRepos].join(", ")}]`
    };
  }

  if (upperMethod === "GET") {
    const allowedRead =
      subPath === "" ||
      /^\/pulls(\/\d+(\/files)?)?$/.test(subPath) ||
      /^\/issues(\/\d+)?$/.test(subPath) ||
      /^\/contents\/.+$/.test(subPath);
    if (!allowedRead) {
      return {
        allowed: false,
        code: "VAULT_POLICY_DENIED",
        reason: `GitHub read sub-path '${subPath}' is not allowlisted`
      };
    }
    return { allowed: true, code: "ALLOW", reason: `Read permitted for ${repo}${subPath}` };
  }

  if (upperMethod === "POST" && /^\/issues(\/\d+\/comments)?$/.test(subPath)) {
    return { allowed: true, code: "ALLOW", reason: `Triage issue/comment publish permitted on ${repo}` };
  }

  return {
    allowed: false,
    code: "VAULT_POLICY_DENIED",
    reason: `GitHub ${upperMethod} '${subPath}' is blocked (least-privilege triage policy)`
  };
}

/**
 * Verifies that zero connector credentials or high-risk provider tokens
 * exist inside the Sprite's runtime environment.
 */
export function auditSpriteEnvironment(env = process.env) {
  const secretKeyPatterns = [
    /^BOX_(ACCESS|REFRESH|DEVELOPER)_TOKEN$/i,
    /^BOX_CLIENT_SECRET$/i,
    /^(GH|GITHUB)_TOKEN$/i,
    /^(OPENAI|ANTHROPIC|GEMINI|OPENROUTER|PINECONE|DEEPGRAM|WORKOS)_API_KEY$/i,
    /^AWS_SECRET_ACCESS_KEY$/i,
    /^STRIPE_SECRET_KEY$/i
  ];
  const secretValuePatterns = [
    /\bghp_[A-Za-z0-9]{20,}\b/,
    /\bgithub_pat_[A-Za-z0-9_]{20,}\b/,
    /\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b/,
    /\bAKIA[0-9A-Z]{16}\b/,
    /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/
  ];

  const exposedKeys = [];
  const safeVarNames = [];

  for (const [k, rawVal] of Object.entries(env)) {
    const val = typeof rawVal === "string" ? rawVal : "";
    const keyRisk = secretKeyPatterns.some((re) => re.test(k));
    const valRisk = secretValuePatterns.some((re) => re.test(val));
    if (keyRisk || valRisk) {
      exposedKeys.push({
        key: k,
        reason: keyRisk ? "Matched provider secret env var name" : "Matched credential token signature"
      });
    } else if (/^(SPRITE|FLY_|VAULT_|NODE_ENV|PORT|HOST)/i.test(k)) {
      safeVarNames.push(k);
    }
  }

  return {
    zeroSecretsVerified: exposedKeys.length === 0,
    totalEnvVarsInspected: Object.keys(env).length,
    exposedSecretCount: exposedKeys.length,
    exposedKeys,
    spriteContextVars: safeVarNames.sort().slice(0, 12)
  };
}
