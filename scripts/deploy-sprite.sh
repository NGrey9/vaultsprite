#!/usr/bin/env bash
set -euo pipefail

# VaultSprite -- Fly.io Sprites 2 Deployment Runbook
# Official docs: https://docs.fly.io/sprites/quickstart/
# Connectors docs: https://docs.fly.io/sprites/sprites-2/connectors/

SPRITE_NAME="${1:-vaultsprite-agent}"
FLY_ORG="${FLY_ORG:-personal}"

echo "[1/4] Creating Fly.io Sprite: ${SPRITE_NAME} (org: ${FLY_ORG})"
fly sprites create "${SPRITE_NAME}" --org "${FLY_ORG}"

echo ""
echo "[2/4] Next, connect Box and GitHub Connectors in the Fly.io Dashboard:"
echo "      https://fly.io/dashboard/${FLY_ORG}/sprites/connectors"
echo "      1. Connect Box + GitHub via OAuth (tokens stay off-Sprite in the Fly gateway)."
echo "      2. Keep Sprite Access Policy set to 'Deny by default'."
echo "      3. Allow ONLY '${SPRITE_NAME}' on your Box and GitHub connections."
echo ""
echo "[3/4] Verify connectors inside the Sprite (zero Authorization headers or API keys needed):"
echo "      fly sprites exec -s ${SPRITE_NAME} -- sprite-env connectors find box"
echo "      fly sprites exec -s ${SPRITE_NAME} -- sprite-env connectors find github"
echo ""
echo "[4/4] Copy this repo into the Sprite and register the persistent HTTP service on port 8080:"
echo "      fly sprites exec -s ${SPRITE_NAME} -- bash -lc '"
echo "        export VAULT_ALLOWED_BOX_FOLDERS=2026001,2026002"
echo "        export VAULT_WRITE_BOX_FOLDER_ID=2026002"
echo "        export VAULT_ALLOWED_GITHUB_REPOS=NGrey9/vaultsprite-demo"
echo "        sprite-env service register http --port 8080 --protocol http -- node src/server.mjs"
echo "      '"
echo ""
echo "VaultSprite will be served over HTTPS at your Sprite URL and auto-wake on HTTP requests."
