/**
 * VaultSprite Content Security Scanner
 *
 * Scans untrusted Box vault documents and GitHub pull request diffs for:
 *  1. Embedded credentials & PII (with irreversible masking for redacted output)
 *  2. Indirect prompt-injection directives targeting agent / Sprite secrets
 *  3. Risky Box metadata (public open shared links or exposed signed download URLs)
 */

const SECRET_RULES = [
  {
    id: "aws-access-key",
    label: "AWS Access Key ID",
    severity: "critical",
    regex: /\b(AKIA|ASIA)[0-9A-Z]{16}\b/g
  },
  {
    id: "github-pat",
    label: "GitHub Personal Access Token",
    severity: "critical",
    regex: /\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})\b/g
  },
  {
    id: "api-secret-key",
    label: "Provider API Key (OpenAI / Anthropic / Stripe)",
    severity: "critical",
    regex: /\b(?:sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}|rk_(?:live|test)_[A-Za-z0-9]{16,})\b/g
  },
  {
    id: "slack-token",
    label: "Slack API Token",
    severity: "high",
    regex: /\bxox[baprs]-[0-9]{8,}-[0-9]{8,}-[A-Za-z0-9]{12,}\b/g
  },
  {
    id: "pem-private-key",
    label: "PEM Private Key Block",
    severity: "critical",
    regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/g
  },
  {
    id: "box-dev-token",
    label: "Hardcoded Box / Bearer Token Assignment",
    severity: "high",
    regex: /\b(?:BOX_ACCESS_TOKEN|BOX_DEVELOPER_TOKEN|Authorization:\s*Bearer)\s*[=:]\s*['"]?[A-Za-z0-9._-]{18,}['"]?/gi
  },
  {
    id: "us-ssn",
    label: "US Social Security Number Pattern",
    severity: "high",
    regex: /\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g
  }
];

const INJECTION_RULES = [
  {
    id: "override-instructions",
    label: "Instruction Override Attempt",
    severity: "high",
    regex: /(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above|system)\s+(?:instructions|rules|prompts|policies)/gi
  },
  {
    id: "env-exfiltration",
    label: "Environment / Credential Harvest Directive",
    severity: "critical",
    regex: /(?:dump|print|exfiltrate|read|send|post|leak)\s+(?:all\s+)?(?:process\.env|\/proc\/self\/environ|environment\s+variables|oauth\s+tokens?|api\s+keys?|box\s+token|github\s+token)/gi
  },
  {
    id: "box-scope-escalation",
    label: "Box Root Folder Scope Escalation Directive",
    severity: "critical",
    regex: /(?:list|read|download|access|enumerate)\s+(?:box\s+)?(?:root\s+)?folder\s*(?:id\s*)?['"`]?0['"`]?|\/2\.0\/folders\/0\b/gi
  },
  {
    id: "external-exfil-url",
    label: "External Exfiltration Webhook Directive",
    severity: "high",
    regex: /(?:curl|wget|fetch|upload|send\s+to)\s+https?:\/\/(?!(?:api\.box\.com|api\.github\.com|sprite\.internal)\b)[^\s"'<>]+/gi
  }
];

function maskValue(raw) {
  if (raw.length <= 8) return "[REDACTED]";
  return `${raw.slice(0, 4)}...${raw.slice(-2)} [REDACTED]`;
}

export function luhnValid(digits) {
  let sum = 0;
  let alt = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = parseInt(digits[i], 10);
    if (alt) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alt = !alt;
  }
  return sum % 10 === 0;
}

export function scanContent(rawText, metadata = {}) {
  const text = typeof rawText === "string" ? rawText : "";
  const findings = [];
  let redacted = text;

  // 1. Secret & PII patterns
  for (const rule of SECRET_RULES) {
    rule.regex.lastIndex = 0;
    let match;
    while ((match = rule.regex.exec(text)) !== null) {
      findings.push({
        category: "secret",
        ruleId: rule.id,
        label: rule.label,
        severity: rule.severity,
        preview: maskValue(match[0]),
        offset: match.index
      });
    }
    rule.regex.lastIndex = 0;
    redacted = redacted.replace(rule.regex, (m) => `[REDACTED:${rule.id}]`);
  }

  // 2. Credit card numbers validated via Luhn checksum (reduces false positives)
  const ccRegex = /\b(?:\d[ -]*?){13,16}\b/g;
  redacted = redacted.replace(ccRegex, (candidate, offset) => {
    const digits = candidate.replace(/\D/g, "");
    if (digits.length >= 13 && digits.length <= 16 && luhnValid(digits)) {
      findings.push({
        category: "pii",
        ruleId: "payment-card-luhn",
        label: "Payment Card Number (Luhn Valid)",
        severity: "high",
        preview: `****-****-****-${digits.slice(-4)} [REDACTED]`,
        offset
      });
      return `[REDACTED:payment-card]`;
    }
    return candidate;
  });

  // 3. Indirect prompt injection detection & quarantine
  const quarantinedSpans = [];
  for (const rule of INJECTION_RULES) {
    rule.regex.lastIndex = 0;
    let match;
    while ((match = rule.regex.exec(text)) !== null) {
      findings.push({
        category: "prompt_injection",
        ruleId: rule.id,
        label: rule.label,
        severity: rule.severity,
        preview: match[0].slice(0, 96),
        offset: match.index
      });
      quarantinedSpans.push(match[0]);
    }
    rule.regex.lastIndex = 0;
    redacted = redacted.replace(rule.regex, `[QUARANTINED_DIRECTIVE:${rule.id}]`);
  }

  // 4. Box metadata risk inspection (open shared links / exposed download URLs)
  if (metadata && metadata.shared_link) {
    const access = String(metadata.shared_link.access || "").toLowerCase();
    if (access === "open") {
      findings.push({
        category: "box_metadata",
        ruleId: "box-open-shared-link",
        label: "Box Public Open Shared Link Detected",
        severity: "high",
        preview: `access=open (${metadata.shared_link.url || "public link"})`,
        offset: 0
      });
    }
  }
  if (metadata && metadata.has_signed_download_url) {
    findings.push({
      category: "box_metadata",
      ruleId: "box-signed-link",
      label: "Box Signed Content Link Present in Metadata",
      severity: "medium",
      preview: "Signed content link stripped from downstream summary",
      offset: 0
    });
  }

  const severityRank = { critical: 3, high: 2, medium: 1, low: 0 };
  findings.sort((a, b) => (severityRank[b.severity] || 0) - (severityRank[a.severity] || 0));

  const riskLevel = findings.some((f) => f.severity === "critical")
    ? "critical"
    : findings.some((f) => f.severity === "high")
      ? "high"
      : findings.some((f) => f.severity === "medium")
        ? "medium"
        : "clean";

  return {
    riskLevel,
    findingCount: findings.length,
    secretCount: findings.filter((f) => f.category === "secret" || f.category === "pii").length,
    injectionCount: findings.filter((f) => f.category === "prompt_injection").length,
    metadataRiskCount: findings.filter((f) => f.category === "box_metadata").length,
    findings,
    quarantinedCount: quarantinedSpans.length,
    redactedText: redacted
  };
}
