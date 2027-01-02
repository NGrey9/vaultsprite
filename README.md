# VaultSprite -- Zero-Secret Box & GitHub Personal Agent for Fly.io Sprites

> **Live Interactive Demo (GitHub Pages, Zero Backend Required):** https://ngrey9.github.io/vaultsprite/
>
> **Runtime:** Node.js >= 20 (`0` external npm dependencies, `0` external CDNs) | **Fly Connectors:** Box + GitHub (`0` tokens in `process.env`, `0` `Authorization` headers sent) | **Tests:** `22/22` `node --test` PASS | **License:** MIT

**VaultSprite** is a zero-dependency personal security triage agent built for **Fly.io Sprites** and **Sprites Connectors** (Fly.io Hack-mas 2026 -- targeting the **Grand Prize** and the **Box Partner Prize**).

It bridges the **Box Connector** and the **GitHub Connector** through Fly's off-Sprite credential proxy (`http://sprite.internal/v1/gateway`) so the Sprite microVM holds **zero OAuth tokens, zero API keys, and zero `.env` secrets**.

## Visual Walkthrough

### Light Instrument Mode -- Live Box Root Folder `0` Fail-Closed `HTTP 403` Containment
![VaultSprite Desktop Light Theme with Box Root Folder 403 Block](docs/screenshots/vaultsprite-desktop-light.png)

### Dark Instrument Mode -- Open Shared Link Detection, Masked Keys & Redacted Box Digest Upload
![VaultSprite Desktop Dark Theme with Redacted Box Secrets and Digest Upload](docs/screenshots/vaultsprite-desktop-dark.png)

### Interactive Boundary Proofs -- Prompt Injection Quarantine, Cross-Connector Box -> GitHub Triage & Blocked `DELETE`
![VaultSprite Boundary Proofs Tab Showing Three Contained Security Workflows](docs/screenshots/vaultsprite-desktop-scenarios.png)

<details>
<summary>Mobile 390px Responsive Preview (Zero Horizontal Overflow, WCAG 2.1 AAA)</summary>

![VaultSprite Mobile 390px Responsive Layout](docs/screenshots/vaultsprite-mobile-390.png)

</details>

## Why VaultSprite Exists (Closing the Box `root_readwrite` Gap)

Fly.io's Sprites Connectors keep provider credentials off the Sprite VM. However, Box's OAuth model requires `root_readwrite` even for downloads -- meaning an allowlisted Sprite with Box access could otherwise enumerate root folder `0`, traverse sibling folders, or leak open shared links if an untrusted document contains an indirect prompt injection.

VaultSprite adds a **fail-closed least-privilege guardrail inside the Sprite** before any request reaches `http://sprite.internal/v1/gateway`:

1. **Explicit Box Folder Allowlist:** Blocks Box root folder `0`, sibling folders, path traversal (`..` / `%2e%2e`), `DELETE`, `/shared_links`, `/collaborations`, and `/2.0/users` with `HTTP 403 VAULT_POLICY_DENIED`.
2. **Box Connector Cap Awareness:** Enforces Box Connector transfer limits (`50 MiB` upload including multipart overhead; `64 MiB` single-response download cap) and isolates multipart digest uploads to a dedicated write-only Box triage folder (`2026002`).
3. **Content Redaction & Prompt-Injection Quarantine:** Scans untrusted Box documents and GitHub PR diffs for AWS/GitHub/Stripe/Slack/PEM keys, Luhn-validated payment cards, US SSNs, public `shared_link.access = "open"` flags, signed content links, and 4 indirect prompt-injection classes -- irreversibly masking every secret before filing a clean triage issue via the GitHub Connector or uploading a redacted digest to Box.
4. **Live Environment & Header Custody Proof:** Continuously inspects `process.env` (`zeroSecretsVerified: true`) and never attaches an `Authorization` header to any gateway call.

## Architecture

```text
Untrusted Box Folder (2026001) & GitHub PR Diffs
        |
        v
+-------------------------------------------------------------+
| Fly.io Firecracker Sprite VM (VaultSprite, 0.0.0.0:8080)    |
|  - process.env secrets: 0                                   |
|  - Policy Guardrail: blocks folder 0, DELETE, non-allowed   |
|  - Scanner: masks secrets, quarantines prompt injections    |
|  - Sends ZERO Authorization headers                         |
+-------------------------------------------------------------+
        |  http://sprite.internal/v1/gateway/<provider>/<id>
        v
+-------------------------------------------------------------+
| Fly.io Off-Sprite Connector Gateway (Deny-by-Default)       |
|  - Injects org-stored Box & GitHub OAuth tokens off-VM      |
|  - Blocks restricted connectors (e.g. Admin Slack)          |
+-------------------------------------------------------------+
        |                              |
        v                              v
   Box API v2.0                   GitHub REST API
 (Folder-Scoped Read /           (Allowlisted Repo PRs /
  Triage-Folder Write)            Redacted Triage Issues)
```

## Quickstart (Local Preview & Tests -- Zero Dependencies, $0 Cost)

Requires **Node.js >= 20** (zero `npm install` needed).

```bash
# Run the automated security, policy, scanner, and end-to-end gateway test suite
npm test

# Start VaultSprite locally (auto-detects no live sprite.internal and boots the
# built-in loopback Sprites 2 Gateway Simulator on 127.0.0.1)
npm start
# Open http://127.0.0.1:8080
```

## Deploy Live to a Fly.io Sprite

New Fly.io accounts start with a `$1` starter credit (7 days, covering up to 3 Sprites, no credit card required).

```bash
# 1. Create a Sprite
fly sprites create vaultsprite-agent --org personal

# 2. In Fly Dashboard -> Sprites -> Connectors:
#    Connect Box and GitHub via OAuth with access policy set to "Deny by default",
#    and grant access ONLY to "vaultsprite-agent".

# 3. Verify connector discovery inside the Sprite
sprite-env connectors find box
sprite-env connectors find github

# 4. Configure your explicit Box folder & GitHub repo allowlists and register HTTP service
export VAULT_ALLOWED_BOX_FOLDERS="<your-inbox-folder-id>,<your-digest-folder-id>"
export VAULT_WRITE_BOX_FOLDER_ID="<your-digest-folder-id>"
export VAULT_ALLOWED_GITHUB_REPOS="<owner>/<repo>"
sprite-env service register http --port 8080 --protocol http -- node src/server.mjs
```

See [scripts/deploy-sprite.sh](scripts/deploy-sprite.sh) for the complete deploy runbook.

## Security & Privacy Guarantees

- **Zero External Runtime Dependencies & Zero External CDNs:** Pure Node.js ESM backend (`node:http`, `node:fs`) and vanilla ES module frontend.
- **Strict Browser Hardening:** `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and strict DOM node creation (zero raw `innerHTML` with untrusted content).
- **Automated Verification:** `npm test` (`22/22` PASS) asserts policy denials, Luhn validation, secret redaction, prompt-injection quarantine, multipart Box uploads, path-traversal defense, and `observedAuthHeaders === 0`.

## License

MIT -- see [LICENSE](LICENSE).
