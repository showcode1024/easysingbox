#!/usr/bin/env bash
# Run with bash tests/rule-set-http-client.sh. Requires jq, no network or live service.
set -euo pipefail
cd "$(dirname "$0")/.."
TEST_PLUS="${TEST_PLUS:-}"
test_root="$(mktemp -d)"
trap 'rm -rf -- "$test_root"' EXIT

# Source in a subshell so the installer's EXIT trap also runs.
(
  TEST_ROOT="$test_root"
  SOURCE_ONLY=1
  source ./install-singbox.sh
  ACTION_WRITE_LOCKED=1
  render_config() {
    local state="$STATE_FILE"
    if command -v cygpath >/dev/null 2>&1; then state="$(cygpath -w "$state")"; fi
    if [ -n "$TEST_PLUS" ]; then
      "$TEST_PLUS" config render --state "$state" > "$CONFIG_FILE"
    else
      (cd singbox-plus && go run ./cmd/singbox-plus config render --state "$state") > "$CONFIG_FILE"
    fi
  }
  mkdir -p "$CONFIG_DIR"
  cat > "$STATE_FILE" <<'JSON'
{
  "users": [
    {"name":"myself","uuid":"550e8400-e29b-41d4-a716-446655440000","tuic_pass":"password01","ss2022_pass":"TKNvIY1ASXkj1+pGGEDCJg==","snell_userkey":"5e5f889d423e4eb4507717a5e0d4face"}
  ],
  "ss2022_pass": "iE4r2V8mKp1sQ9xLw7tZnA==",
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
    (.route.rule_set | map(.tag) | sort) == ["custom", "geoip-cn"] and
    all(.route.rule_set[]; .http_client.engine == "go" and .http_client.detour == null) and
    any(.route.rule_set[]; .tag == "custom" and .update_interval == "6h") and
    (.route.rules[0] | .inbound == ["filtered"] and .rule_set == ["geoip-cn"]
      and .rule_set_ip_cidr_match_source == true and .action == "reject")
  ' "$CONFIG_FILE"

  jq 'del(.nodes[].block_cn, .routing_rule_sets)' "$STATE_FILE" > "$STATE_FILE.new"
  mv "$STATE_FILE.new" "$STATE_FILE"
  render_config
  jq -e '.route.rule_set == [] and .route.rules == [] and .experimental.cache_file == null' "$CONFIG_FILE"
)
