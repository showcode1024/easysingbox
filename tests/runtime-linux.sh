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
state="$root/etc/sing-box/state.db"
conf="$root/etc/sing-box/config.json"
jq 'del(.routing_rule_sets,.nodes[].block_cn,.nodes[].backup_landing_id) | .nodes[].outbound_type="direct"' tests/fixtures/runtime.json > "$state"
"$plus" config apply
pid="$(cat "$root/run/sing-box.pid")"
"$core" check -c "$conf"
"$plus" stats >/dev/null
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
