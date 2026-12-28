#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
root="$(mktemp -d)"
trap 'rm -rf -- "$root"' EXIT
(
  TEST_ROOT="$root" SOURCE_ONLY=1
  source ./install-singbox.sh
  mkdir -p "$(dirname "$CORE_BIN_FILE")" "$(dirname "$SINGBOX_PLUS_BIN")"
  printf 'original' > "$root/old"
  printf '#!/bin/sh\nexit 1\n' > "$root/bad"
  for bin in "$CORE_BIN_FILE" "$SINGBOX_PLUS_BIN"; do
    cp "$root/old" "$bin"
    if activate_binary "$root/bad" "$bin" 1.2.3; then exit 1; fi
    cmp "$root/old" "$bin"
  done
)
