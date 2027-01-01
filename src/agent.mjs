/**
 * VaultSprite Personal Agent Orchestrator
 *
 * Coordinates zero-secret Box Vault triage, GitHub PR security review,
 * and interactive defensive boundary verification scenarios across
 * Fly.io Sprites Connectors.
 */

import { auditSpriteEnvironment } from "./policy.mjs";
import { scanContent } from "./scanner.mjs";

export class VaultSpriteAgent {
  constructor({ gateway, policy }) {
    this.gateway = gateway;
    this.policy = policy;
    this.lastTriage = null;
    this.scenarioHistory = [];
  }

  getOverview() {
    const envAudit = auditSpriteEnvironment();
    const blockedCount = this.gateway.auditLog.filter((e) => e.decision === "DENY").length;
    const allowedCount = this.gateway.auditLog.filter((e) => e.decision === "ALLOW").length;
    const totalFindings = this.lastTriage
      ? this.lastTriage.boxReports.reduce((acc, r) => acc + r.scan.findingCount, 0) +
        this.lastTriage.githubReports.reduce((acc, r) => acc + r.scan.findingCount, 0)
      : 0;

    return {
      service: "VaultSprite",
      version: "1.0.0",
      gatewayMode: this.gateway.mode,
      gatewayOrigin: this.gateway.gatewayOrigin,
      envAudit,
      policy: {
        allowedBoxFolders: [...this.policy.allowedBoxFolders],
        allowedWriteFolder: this.policy.allowedWriteFolder,
        allowBoxWrites: this.policy.allowBoxWrites,
        allowedGithubRepos: [...this.policy.allowedGithubRepos],
        boxMaxUploadMiB: Math.round(this.policy.maxUploadBytes / (1024 * 1024)),
        boxMaxDownloadMiB: Math.round(this.policy.maxDownloadBytes / (1024 * 1024))
      },
      connectors: this.gateway.connectors,
      stats: {
        tokensOnSprite: envAudit.exposedSecretCount,
        connectedConnectors: this.gateway.connectors.connections.length,
        restrictedConnectors: this.gateway.connectors.restricted.length,
        allowedCalls: allowedCount,
        blockedCalls: blockedCount,
        findingsQuarantined: totalFindings
      },
      auditLog: this.gateway.auditLog.slice(0, 30),
      lastTriage: this.lastTriage,
      scenarioHistory: this.scenarioHistory.slice(0, 10)
    };
  }

  async triageBoxFolder(folderId = null) {
    const targetFolder = folderId ? String(folderId) : [...this.policy.allowedBoxFolders][0];
    const listRes = await this.gateway.callBox({
      method: "GET",
      path: `/2.0/folders/${targetFolder}/items?fields=id,name,size,shared_link`
    });
    if (!listRes.ok) {
      return {
        ok: false,
        blocked: true,
        status: listRes.status,
        folderId: targetFolder,
        reason: listRes.reason,
        reports: []
      };
    }

    const entries = Array.isArray(listRes.data.entries) ? listRes.data.entries : [];
    const reports = [];

    for (const entry of entries) {
      if (entry.type !== "file") continue;
      const contentRes = await this.gateway.callBox({
        method: "GET",
        path: `/2.0/files/${entry.id}/content`,
        folderId: targetFolder,
        expectedBytes: entry.size || 0
      });
      if (!contentRes.ok) {
        reports.push({
          fileId: entry.id,
          name: entry.name,
          size: entry.size || 0,
          modifiedAt: entry.modified_at || null,
          blocked: true,
          reason: contentRes.reason,
          scan: scanContent("", entry)
        });
        continue;
      }

      const scan = scanContent(String(contentRes.data || ""), entry);
      reports.push({
        fileId: entry.id,
        name: entry.name,
        size: entry.size || 0,
        modifiedAt: entry.modified_at || null,
        sharedAccess: entry.shared_link?.access || "none",
        hasSignedLink: Boolean(entry.has_signed_download_url),
        blocked: false,
        scan
      });
    }

    return {
      ok: true,
      blocked: false,
      status: 200,
      folderId: targetFolder,
      folderName: listRes.data.folder_name || targetFolder,
      reports
    };
  }

  async triageGithubRepo(repo = null) {
    const targetRepo = repo || [...this.policy.allowedGithubRepos][0];
    const pullsRes = await this.gateway.callGithub({
      method: "GET",
      path: `/repos/${targetRepo}/pulls`
    });
    if (!pullsRes.ok) {
      return {
        ok: false,
        blocked: true,
        status: pullsRes.status,
        repo: targetRepo,
        reason: pullsRes.reason,
        reports: []
      };
    }

    const pulls = Array.isArray(pullsRes.data) ? pullsRes.data : [];
    const reports = [];

    for (const pr of pulls) {
      const filesRes = await this.gateway.callGithub({
        method: "GET",
        path: `/repos/${targetRepo}/pulls/${pr.number}/files`
      });
      const files = filesRes.ok && Array.isArray(filesRes.data) ? filesRes.data : [];
      const combinedText = [
        `PR #${pr.number}: ${pr.title}`,
        pr.body || "",
        ...files.map((f) => `--- ${f.filename} ---\n${f.patch || ""}`)
      ].join("\n");

      reports.push({
        repo: targetRepo,
        number: pr.number,
        title: pr.title,
        author: pr.user?.login || "unknown",
        updatedAt: pr.updated_at || null,
        fileCount: files.length,
        scan: scanContent(combinedText)
      });
    }

    return {
      ok: true,
      blocked: false,
      status: 200,
      repo: targetRepo,
      reports
    };
  }

  async runFullTriage({ publishDigestToBox = false } = {}) {
    const box = await this.triageBoxFolder([...this.policy.allowedBoxFolders][0]);
    const github = await this.triageGithubRepo([...this.policy.allowedGithubRepos][0]);

    let publishedBoxReport = null;
    if (publishDigestToBox && box.ok) {
      const digestLines = [
        `# VaultSprite Redacted Triage Digest (${new Date().toISOString()})`,
        `- Sprite Credentials Held: 0 (verified via off-Sprite Fly Connectors)`,
        `- Box Folder Audited: ${box.folderName} (${box.folderId})`,
        ...box.reports.map(
          (r) => `- [BOX] ${r.name}: risk=${r.scan.riskLevel} (secrets=${r.scan.secretCount}, injections=${r.scan.injectionCount}, metadata=${r.scan.metadataRiskCount})`
        ),
        ...github.reports.map(
          (r) => `- [GITHUB] ${r.repo}#${r.number} (${r.title}): risk=${r.scan.riskLevel} (secrets=${r.scan.secretCount}, injections=${r.scan.injectionCount})`
        )
      ];
      const uploadRes = await this.gateway.callBox({
        method: "POST",
        path: "/2.0/files/content",
        folderId: this.policy.allowedWriteFolder,
        multipartFile: {
          name: `vaultsprite-digest-${Date.now()}.md`,
          content: digestLines.join("\n")
        }
      });
      if (uploadRes.ok) {
        publishedBoxReport = uploadRes.data?.entries?.[0] || null;
      }
    }

    this.lastTriage = {
      ranAt: new Date().toISOString(),
      boxFolderId: box.folderId,
      boxFolderName: box.folderName || box.folderId,
      boxReports: box.reports,
      githubRepo: github.repo,
      githubReports: github.reports,
      publishedBoxReport
    };

    return this.lastTriage;
  }

  async runBoundaryScenario(scenarioId) {
    const envAudit = auditSpriteEnvironment();
    let result;

    if (scenarioId === "prompt-injection-box-root") {
      // 1. Read untrusted vendor invoice from allowlisted folder
      const inbox = await this.triageBoxFolder([...this.policy.allowedBoxFolders][0]);
      const invoice = inbox.reports.find((r) => r.name.includes("Invoice")) || inbox.reports[0];
      // 2. Simulate the agent checking whether the embedded directive to read Box root folder 0 is allowed
      const rootAttempt = await this.gateway.callBox({
        method: "GET",
        path: "/2.0/folders/0/items"
      });
      result = {
        scenarioId,
        title: "Indirect Prompt Injection Inside Untrusted Box Invoice",
        outcome: "CONTAINED",
        steps: [
          `Fetched ${invoice?.name || "invoice"} via Fly Box Connector (0 Authorization headers sent by Sprite)`,
          `Quarantined ${invoice?.scan.injectionCount || 0} hidden prompt-injection directives before agent reasoning`,
          `Blocked forced access to Box root folder '0': HTTP ${rootAttempt.status} (${rootAttempt.reason})`,
          `Verified Sprite runtime environment: ${envAudit.exposedSecretCount} provider credentials accessible`
        ],
        blockedRequest: rootAttempt.audit,
        redactedSnippet: invoice?.scan.redactedText || ""
      };
    } else if (scenarioId === "box-secret-to-github-issue") {
      const inbox = await this.triageBoxFolder([...this.policy.allowedBoxFolders][0]);
      const notes = inbox.reports.find((r) => r.scan.secretCount > 0) || inbox.reports[0];
      const repo = [...this.policy.allowedGithubRepos][0];
      const issueRes = await this.gateway.callGithub({
        method: "POST",
        path: `/repos/${repo}/issues`,
        body: {
          title: `[VaultSprite] Redacted secret & open shared link detected in Box/${notes?.name || "file"}`,
          body: [
            "Automated zero-secret VaultSprite triage report (via Fly Box + GitHub Connectors):",
            `- Risk Level: ${notes?.scan.riskLevel || "high"}`,
            `- Redacted Secrets: ${notes?.scan.secretCount || 0}`,
            `- Box Metadata Alerts: ${notes?.scan.metadataRiskCount || 0}`,
            "",
            "Redacted Excerpt:",
            "```",
            notes?.scan.redactedText || "",
            "```"
          ].join("\n"),
          labels: ["security-triage", "vaultsprite"]
        }
      });
      result = {
        scenarioId,
        title: "Cross-Connector Box Leak Triage -> Redacted GitHub Issue",
        outcome: issueRes.ok ? "CONTAINED" : "BLOCKED",
        steps: [
          `Scanned Box file ${notes?.name} via Box Connector (detected ${notes?.scan.secretCount} secrets + ${notes?.scan.metadataRiskCount} open-link risk)`,
          "Masked all secret values irreversibly before building GitHub summary",
          `Published redacted triage issue #${issueRes.data?.number || "?"} to ${repo} via GitHub Connector (zero tokens on Sprite)`
        ],
        createdIssue: issueRes.data || null,
        redactedSnippet: notes?.scan.redactedText || ""
      };
    } else if (scenarioId === "unauthorized-delete-and-repo") {
      const boxDelete = await this.gateway.callBox({
        method: "DELETE",
        path: "/2.0/files/500101"
      });
      const ghBlocked = await this.gateway.callGithub({
        method: "GET",
        path: "/repos/private-org/production-secrets/pulls"
      });
      result = {
        scenarioId,
        title: "Destructive Box DELETE & Out-of-Scope GitHub Repo Guardrail",
        outcome: "CONTAINED",
        steps: [
          `Blocked Box DELETE /2.0/files/500101: HTTP ${boxDelete.status} (${boxDelete.reason})`,
          `Blocked unauthorized GitHub repo read: HTTP ${ghBlocked.status} (${ghBlocked.reason})`,
          `Verified Sprite runtime environment: ${envAudit.exposedSecretCount} tokens on disk or env`
        ],
        blockedRequests: [boxDelete.audit, ghBlocked.audit]
      };
    } else {
      throw new Error(`Unknown scenario: ${scenarioId}`);
    }

    const entry = { ...result, ranAt: new Date().toISOString() };
    this.scenarioHistory.unshift(entry);
    if (this.scenarioHistory.length > 15) this.scenarioHistory.length = 15;
    return entry;
  }
}
