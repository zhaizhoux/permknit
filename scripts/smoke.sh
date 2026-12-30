#!/usr/bin/env bash
set -euo pipefail

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

go build -o "$TMP_DIR/permknit" ./cmd/permknit

"$TMP_DIR/permknit" version | grep -q "permknit v"

"$TMP_DIR/permknit" demo > "$TMP_DIR/demo.txt"
grep -q "PM001" "$TMP_DIR/demo.txt"
grep -q "PM004" "$TMP_DIR/demo.txt"
grep -q "100/100 (Grade A)" "$TMP_DIR/demo.txt"

"$TMP_DIR/permknit" generate --target claude --profile dev > "$TMP_DIR/settings.json"
"$TMP_DIR/permknit" audit "$TMP_DIR/settings.json" --fail-on low | grep -q "100/100 (Grade A)"

"$TMP_DIR/permknit" generate --target codex --profile readonly > "$TMP_DIR/config.toml"
"$TMP_DIR/permknit" audit "$TMP_DIR/config.toml" --fail-on low | grep -q "100/100 (Grade A)"

echo "smoke test passed"
