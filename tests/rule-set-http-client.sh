#!/usr/bin/env bash
# Run with bash tests/rule-set-http-client.sh. Requires jq, no network or live service.
set -euo pipefail
cd "$(dirname "$0")/.."
test_root="$(mktemp -d)"
trap 'rm -rf -- "$test_root"' EXIT

# Source in a subshell so the installer's EXIT trap also runs.
(
  YSQ_TEST_ROOT="$test_root"
  YSQ_SOURCE_ONLY=1
  source ./install-singbox-ysq.sh
  YSQ_ACTION_WRITE_LOCKED=1
  check_config_file() { jq -e . "$1" >/dev/null; }
  mkdir -p "$CONFIG_DIR"
  cat > "$STATE_FILE" <<'JSON'
{
  "users": [],
  "ss2022_pass": "test-only",
  "nodes": [
    {"type":"ss2022-direct","tag":"filtered","port":20003,"block_cn":true},
    {"type":"ss2022-direct","tag":"unfiltered","port":20004}
  ],
  "routing_rule_sets": [
    {"tag":"custom","action":"block","format":"source","url":"https://example.org/rules.json","update_interval":"6h"}
  ]
}
JSON

  render_config
  # sing-box check accepts a detour to a bare direct outbound, but startup fails.
  jq -e '
    (.route.rule_set | map(.tag) | sort) == ["custom", "ysq-geoip-cn"] and
    all(.route.rule_set[]; .http_client.engine == "go" and .http_client.detour == null) and
    any(.route.rule_set[]; .tag == "custom" and .update_interval == "6h") and
    (.route.rules[0] | .inbound == ["filtered"] and .rule_set == ["ysq-geoip-cn"]
      and .rule_set_ip_cidr_match_source == true and .action == "reject")
  ' "$CONFIG_FILE"

  jq 'del(.nodes[].block_cn, .routing_rule_sets)' "$STATE_FILE" > "$STATE_FILE.new"
  mv "$STATE_FILE.new" "$STATE_FILE"
  render_config
  jq -e '.route.rule_set == [] and .route.rules == [] and .experimental.cache_file == null' "$CONFIG_FILE"
)
