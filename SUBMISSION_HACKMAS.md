# Fly.io Hack-mas 2026 -- VaultSprite Submission Pack

- **Event:** Fly.io Hack-mas 2026 (`https://fly.io/hackmas/`)
- **Deadline:** Midnight PST, Friday, January 1, 2027 (`2027-01-02T07:59:59Z`)
- **Target Prize Tracks:** Grand Prize ($2,500), 2nd Place ($1,500), and Box Partner Prize ($1,500)
- **Official Submission Form:** `https://docs.google.com/forms/d/e/1FAIpQLSfyfa0GMCBakU0rt54H54aFKYaVroS7R0yL96fNtbItREuRxg/viewform`

---

## 1. Google Form Submission Fields (Copy-Ready)

### Project Name
`VaultSprite -- Zero-Secret Box & GitHub Personal Security Agent`

### Public Code Repository URL
`https://github.com/NGrey9/vaultsprite` *(push local repo before submitting)*

### Live Sprite URL (Optional / Recommended after deploy)
`https://<your-vaultsprite-sprite-id>.sprites.app` *(registered via `sprite-env service register http --port 8080 --protocol http -- node src/server.mjs`)*

### Connectors Used
- **Box Connector** (`http://sprite.internal/v1/gateway/box/<id>/2.0/...`)
- **GitHub Connector** (`http://sprite.internal/v1/gateway/github/<id>/repos/...`)

### Short Project Description (What It Does & Why It Uses Sprites Connectors)
VaultSprite is a zero-dependency Node.js personal security triage agent running on a Fly.io Sprite that connects **Box** and **GitHub** through **Sprites Connectors** while holding **zero OAuth tokens or API keys inside the Sprite**.

Reading Fly.io's Box Connector documentation surfaced a real architectural edge case: Box OAuth requires `root_readwrite` even for downloads, metadata can carry open shared or signed links, and uploads/downloads have 50 MiB / 64 MiB gateway limits. VaultSprite solves that gap by pairing Fly's off-Sprite credential proxy with a fail-closed policy guardrail and sanitizer inside the Sprite:

1. **Box Folder Allowlisting over `root_readwrite`:** Blocks Box root folder `0`, sibling folders, `DELETE`, `/shared_links`, `/collaborations`, `/2.0/users`, and path traversal (`..` / `%2e%2e`) with `HTTP 403 VAULT_POLICY_DENIED` before any request reaches `sprite.internal/v1/gateway`.
2. **Cross-Connector Triage (Box -> GitHub + Box Digest):** Audits untrusted Box inbox documents and GitHub PR diffs for leaked keys (AWS, GitHub, Stripe, Slack, PEM), Luhn-valid payment cards, open Box shared links (`shared_link.access = "open"`), and 4 indirect prompt-injection classes, irreversibly masking every secret before filing a redacted triage issue via the GitHub Connector or uploading a clean Markdown digest to a designated write-only Box folder via multipart upload.
3. **Verifiable Zero-Secret Custody:** Live `process.env` audit (`0 tokens on Sprite`), real-time gateway audit ledger proving `Authorization: NONE` on every call, interactive 3-scenario boundary proof suite, and a zero-dependency loopback Sprites 2 Gateway Simulator so judges can run `npm test` and `npm start` locally in seconds.

### AI Tools Used (Transparent Disclosure)
Built with AI coding assistance for rapid architecture prototyping, UI refinement, and automated test coverage, with full manual verification of Fly.io Sprites 2 gateway contracts, Box Connector limits, CSP/XSS hardening, and end-to-end automated tests (`node --test`).

---

## 2. Social Demo Post (X / Bluesky / LinkedIn -- Tagging `@flydotio`)

### Option A -- X / Bluesky (Concise, High-Signal)
```text
Built VaultSprite for @flydotio Hack-mas: a zero-secret Box + GitHub personal security triage agent running on a Fly Sprite with Sprites Connectors.

Box OAuth requires root_readwrite even for reads. VaultSprite pairs Fly's off-Sprite OAuth proxy (0 tokens in process.env, Authorization: NONE on every gateway call) with a fail-closed Box folder allowlist that blocks root folder 0, flags open shared links, quarantines indirect prompt injections in untrusted docs, and files redacted triage issues via the GitHub Connector.

Zero npm runtime deps. Run `npm test && npm start` or deploy straight onto a Sprite:
https://github.com/NGrey9/vaultsprite
```

### Option B -- LinkedIn / Longer Walkthrough Post
```text
For @flydotio Hack-mas, I built VaultSprite -- a zero-secret personal security agent running on a Fly.io Sprite across both the Box and GitHub Sprites Connectors.

Why this problem matters:
Fly's Sprites Connectors keep OAuth credentials off the microVM via http://sprite.internal/v1/gateway. Because Box's OAuth model requires root_readwrite even for downloads, an agent reading untrusted invoices or shared notes from Box still needs strict scoping so a prompt injection cannot enumerate Box root folder 0 or exfiltrate secrets.

What VaultSprite enforces:
- Zero tokens inside the Sprite (verified live against process.env; zero Authorization headers ever sent)
- Explicit Box folder allowlist + write-only digest folder + 50 MiB upload / 64 MiB download cap checks
- Real-time redaction of leaked keys, Luhn-checked payment cards, open Box shared links, and 4 prompt-injection classes
- Cross-connector workflow: Box inbox leak -> irreversible redaction -> clean GitHub triage issue + Box digest upload

Code + local Sprites 2 Gateway Simulator + automated node:test suite (zero external dependencies):
https://github.com/NGrey9/vaultsprite
```

---

## 3. 60-Second Video / GIF Demo Script

1. **0:00-0:12 -- Zero-Secret Hero View:** Show the VaultSprite UI (`0 TOKENS ON SPRITE`, custom security boundary SVG, Box + GitHub connected, Admin Slack denied by deny-by-default policy).
2. **0:12-0:26 -- Box `root_readwrite` Containment:** Click **"Probe Box Root Folder 0 (403)"** -> highlight the crimson `HTTP 403 VAULT_POLICY_DENIED` banner and the new `DENY` entry (`Auth: NONE`) appearing live in the Connector Gateway Audit Ledger.
3. **0:26-0:42 -- Quarantine & Redaction:** Click `Q1-Vendor-Invoice-7842.md` and `staging-deploy-notes.txt` in the Artifact Inspector -> show the quarantined prompt-injection tags (`[QUARANTINED_DIRECTIVE:box-scope-escalation]`), `OPEN SHARED LINK` warning, and masked credentials (`[REDACTED:aws-access-key]`).
4. **0:42-0:54 -- Cross-Connector Boundary Proofs:** Switch to **Boundary Proofs (3)** and click **"Run All 3 Proofs"** -> show all 3 `CONTAINED` results, including a redacted GitHub triage issue filed via the GitHub Connector and blocked `DELETE` / out-of-scope repo calls.
5. **0:54-1:00 -- Digest Upload & Deploy:** Click **"Publish Digest to Box"** to upload a clean Markdown summary to folder `2026002` and pan to the 4-line `fly sprites create` / `sprite-env service register` deploy bar.

---

## 4. Pre-Submit Launch Checklist (For Repo Owner)

1. Push local repo to public GitHub repository (`https://github.com/NGrey9/vaultsprite`).
2. Optional live deploy on Fly.io Free starter credit (`$1`, no card needed): run `scripts/deploy-sprite.sh`, connect Box + GitHub Connectors with deny-by-default policy, and verify live Sprite URL.
3. Attach screenshots (`vaultsprite-desktop-light.png`, `vaultsprite-desktop-dark.png`, `vaultsprite-desktop-scenarios.png`) or 60-second screen recording to your social post tagging `@flydotio`.
4. Submit repo URL + social post URL (+ live Sprite URL if deployed) in the official Hack-mas Google Form before **midnight PST Friday, January 1, 2027**.
