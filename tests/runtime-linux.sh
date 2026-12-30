#!/usr/bin/env bash
# Run in an isolated network namespace as tests/runtime-linux.sh PLUS CORE.
set -euo pipefail
cd "$(dirname "$0")/.."
plus="$(realpath "$1")"
core="$(realpath "$2")"
if [ -z "${PRIVATE_NETNS:-}" ]; then
  exec unshare -n env PRIVATE_NETNS=1 bash tests/runtime-linux.sh "$plus" "$core"
fi
ip link set lo up
export TEST_ROOT="$(mktemp -d)"
root="$TEST_ROOT"
cleanup() {
  if [ -s "$root/run/sing-box.pid" ]; then kill "$(cat "$root/run/sing-box.pid")" 2>/dev/null || true; fi
  rm -rf -- "$root"
}
trap cleanup EXIT
mkdir -p "$root"/{etc/sing-box,usr/local/bin,usr/local/libexec,var/lib/sing-box,var/log/sing-box,run,root}
cp "$plus" "$root/usr/local/libexec/singbox-plus"
cp "$core" "$root/usr/local/bin/sing-box"
state="$root/etc/sing-box/sb.json"
conf="$root/etc/sing-box/config.json"
# Use real release binaries. Only external discovery and service management
# are simulated; all configuration, recovery, restarts and stats are real.
(
  SOURCE_ONLY=1
  source ./install-singbox.sh install -y vless=41454 tuic=41454 snell=41456
  SERVICE_MANAGER=test
  detect_public_ip(){ echo 203.0.113.1; }
  detect_location(){ echo 'JP|JP|Tokyo'; }
  install_github_release(){ die "unexpected download"; }
  install_wizard
  # unshare -n has no internet, so add the SS-2022 node with block_cn disabled here.
  state_cli node-add --type ss2022 --port 41455 --block-cn=false >/dev/null
  test -x "$PANEL_FILE"
  jq -e '.nodes | length == 4' "$STATE_FILE" >/dev/null
  domain_list_add blocked_domains block <<<'example.org,*.example.net'
  jq -e '.blocked_domains | sort == ["example.net","example.org"]' "$STATE_FILE" >/dev/null
  "$core" check -c "$CONFIG_FILE"
  original="$(sha256sum "$STATE_FILE")"
  SINGBOX_PLUS_VERSION="$(singbox_plus_current_version)"
  test -n "$SINGBOX_PLUS_VERSION"
  upgrade_action
  test "$original" = "$(sha256sum "$STATE_FILE")"
  test ! -e "$CONFIG_DIR/backups"
)

jq 'del(.routing_rule_sets,.nodes[].block_cn,.nodes[].backup_landing_id) | .nodes[].outbound_type="direct"' tests/fixtures/runtime.json > "$state"
"$plus" config apply
pid="$(cat "$root/run/sing-box.pid")"
"$core" check -c "$conf"
"$plus" stats | jq -e '.stat | type=="array"' >/dev/null
"$plus" stats --table | grep -Eq '当前核心运行期间|暂无流量记录'
for family in ipv4 ipv6; do
  jq --arg v "$family" '.ip_version=$v' tests/fixtures/runtime.json > "$root/full"
  "$plus" config render --state "$root/full" | jq --arg dir "$root/etc/sing-box/cert/" '(.inbounds[]|select(.type=="tuic").tls) |= .+{certificate_path:($dir+"tuic.crt"),key_path:($dir+"tuic.key")}' > "$root/full.json"
  "$core" check -c "$root/full.json"
done
jq '.users|=map(.+{enabled:true,id:("u_"+(.uuid|gsub("-";""))),stats_key:("u_"+(.uuid|gsub("-";"")))}) | .management={mode:"managed",revision:1,node_id:"n_00000000000000000000000000000000"}' "$state" > "$root/candidate"
"$plus" config apply --candidate "$root/candidate"
"$core" check -c "$conf"
[ "$pid" != "$(cat "$root/run/sing-box.pid")" ]
pid="$(cat "$root/run/sing-box.pid")"
"$plus" config apply
[ "$pid" = "$(cat "$root/run/sing-box.pid")" ]
[ "$(stat -c %a "$state")" = 600 ]
[ "$(stat -c %a "$conf")" = 640 ]
[ "$(stat -c %a "$root/etc/sing-box/cert/tuic.key")" = 640 ]
echo "Linux core check and startup OK"
