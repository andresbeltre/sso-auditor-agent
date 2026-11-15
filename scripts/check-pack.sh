#!/usr/bin/env bash
# Packs @sso-auditor/core, /cli and /mcp, installs the tarballs into a fresh
# project, and smoke-tests them. Never publishes; never calls the API.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PACK_DIR="$(mktemp -d)"
PROJ_DIR="$(mktemp -d)"
trap 'rm -rf "$PACK_DIR" "$PROJ_DIR"' EXIT

cd "$ROOT"
npm run build

npm pack --pack-destination "$PACK_DIR" -w packages/core -w packages/cli -w packages/mcp >/dev/null
CORE_TGZ="$(ls "$PACK_DIR"/sso-auditor-core-*.tgz)"
CLI_TGZ="$(ls "$PACK_DIR"/sso-auditor-cli-*.tgz)"
MCP_TGZ="$(ls "$PACK_DIR"/sso-auditor-mcp-*.tgz)"

for tgz in "$CORE_TGZ" "$CLI_TGZ" "$MCP_TGZ"; do
  LISTING="$PACK_DIR/listing.txt"
  tar -tzf "$tgz" > "$LISTING"   # set -e fails the script if tar fails
  if grep -E '^package/(src|tests)/' "$LISTING" >/dev/null; then
    echo "FAIL: $tgz contains src/ or tests/" >&2
    exit 1
  fi
done

cd "$PROJ_DIR"
npm init -y >/dev/null
npm install --no-audit --no-fund --prefer-offline "$CORE_TGZ" "$CLI_TGZ" "$MCP_TGZ"

HELP_OUT="$(npx --no-install sso-auditor --help)"
echo "$HELP_OUT" | grep -q "sso-auditor"

node --input-type=module -e 'import { TOOL_DEFINITIONS, executeTool } from "@sso-auditor/core"; const names = TOOL_DEFINITIONS.map((t) => t.name); if (TOOL_DEFINITIONS.length < 10 || !names.includes("triage_error") || !names.includes("collect_evidence_instructions")) process.exit(1); const r = await executeTool("lookup_error_code", { code: "AADSTS50105" }); if (!r.success) process.exit(1); const t = await executeTool("triage_error", { error_code: "AADSTS50105" }); if (!t.success || t.data.match !== "exact") process.exit(1);'

test -f node_modules/@sso-auditor/core/dist/index.d.ts

test -x node_modules/.bin/sso-auditor-mcp
TOOL_COUNT="$(node --input-type=module -e 'import { TOOL_DEFINITIONS } from "@sso-auditor/core"; console.log(TOOL_DEFINITIONS.length)')"
node "$ROOT/scripts/mcp-roundtrip.mjs" node_modules/.bin/sso-auditor-mcp "$TOOL_COUNT"

echo "PACK CHECK PASSED"
