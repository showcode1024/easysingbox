#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
root="$(mktemp -d)"
trap 'rm -rf -- "$root"' EXIT
(
  TEST_ROOT="$root" SOURCE_ONLY=1
  source ./install-singbox.sh
  SERVICE_MANAGER=test
  mkdir -p "$AGENT_DATA_DIR" "$CONFIG_DIR"
  touch "$AGENT_DATA_DIR/test-running"
  show_menu() {
    agent_cli() { printf '%s\n' "$fixture_data"; }
    central_management_menu <<<0
  }
  fixture_data='{"management":"managed","configured":true,"service_running":true,"applied_revision":2,"target_revision":2,"stale":false}'
  out="$(show_menu)"
  [[ "$out" == *立即同步* && "$out" == *"Agent 运行中"* ]]
  fixture_data='{"management":"managed","configured":true,"stale":true}'
  out="$(show_menu)"
  [[ "$out" == *状态已过期* ]]
  rm "$AGENT_DATA_DIR/test-running"
  out="$(show_menu)"
  [[ "$out" == *"启动 Agent 并同步"* && "$out" == *"Agent 已停止"* ]]
  fixture_data='{"management":"standalone","editable":true}'
  out="$(show_menu)"
  [[ "$out" == *"HTTPS 连接中控"* ]]
  echo '{"landings":[]}' > "$STATE_FILE"
  ensure_singbox_plus(){ return 0; }
  set +e
  create_landing_inline <<<0
  result=$?
  set -e
  [ "$result" = "$CANCEL_RC" ]
  [ "$(landing_count)" = 0 ]
  singbox_bin_works(){ return 0; }
  singbox_plus_works(){ return 0; }
  get_latest_singbox_plus_version(){ echo 1.2.3; }
  singbox_plus_current_version(){ echo 1.0.0; }
  install_github_release(){ return 0; }
  prepare_releases force
  ensure_singbox_service(){
    mkdir -p "$CONFIG_DIR" "$(dirname "$CORE_SYSTEMD_FILE")"
    printf '[Service]\nRestart=always\n' > "$CORE_SYSTEMD_FILE"
  }
  out="$(autostart_wizard <<<1)"
  [[ "$out" == *"已配置并开启开机自启"* ]]
  is_named_service_enabled sing-box
  out="$(autostart_wizard <<<2)"
  [[ "$out" == *"已关闭开机自启"* ]]
  ! is_named_service_enabled sing-box
  mkdir -p "${TEST_ROOT}/run"
  touch "${TEST_ROOT}/run/test-singbox-running"
  out="$(stop_singbox_wizard <<<y)"
  [[ "$out" == *"sing-box 已关闭"* ]]
  ! is_singbox_running
)

(
  TEST_ROOT="$root/edit" SOURCE_ONLY=1
  source ./install-singbox.sh
  mkdir -p "$CONFIG_DIR"
  echo '{"nodes":[{"type":"vless-direct"}],"landings":[{"id":"landing_a"},{"id":"landing_b"}]}' > "$STATE_FILE"
  state_cli(){
    case "$1" in
      list-*) return 0 ;;
      next-port) echo 10000 ;;
      check-port) return 0 ;;
      *) echo "$*" > "$root/action" ;;
    esac
  }
  sync_failover_service(){ :; }
  create_landing_inline(){ echo landing_new; }
  add_node_wizard <<< $'1\n\ny\n2\n1'
  grep -q -- '--landing landing_b --backup landing_a' "$root/action"
  modify_node_wizard <<< $'1\n\n\nlanding\nlanding_b\nnew\n'
  grep -q -- '--landing landing_b --backup landing_new' "$root/action"
  rm "$root/action"
  if modify_node_wizard <<< $'1\n\n\n2'; then exit 1; fi
  if modify_node_wizard <<< $'1\n0'; then exit 1; fi
  if add_node_wizard <<< $'1\n\ny\n3\n'; then exit 1; fi
  test ! -f "$root/action"
  detect_public_ip(){ echo 203.0.113.1; }
  detect_location(){ echo "$1" > "$root/lookup"; echo 'XX|🌐|XX'; }
  refresh_ip_wizard <<< $'1\nnode.example.org'
  test ! -f "$root/lookup"
  grep -qx 'set-ip --ip node.example.org --ip-version ipv4' "$root/action"
  refresh_ip_wizard <<< $'1\n'
  grep -qx 'set-ip --ip 203.0.113.1 --ip-version ipv4' "$root/action"
  detect_location(){ echo 'JP|🇯🇵|日本'; }
  refresh_ip_wizard <<< $'2\n2001:db8::1'
  grep -q -- '--country JP --flag 🇯🇵 --loc 日本' "$root/action"
  # New flags are only passed when the installed binary advertises them.
  ensure_singbox_plus(){ :; }
  SINGBOX_PLUS_BIN=fake_plus
  fake_plus(){
    if [ "$1" = --help ]; then echo "${features:-legacy}"; else echo "$*"; fi
  }
  test "$(show_traffic_stats)" = stats
  features='stats [--table]  state node-edit --index N [--name NAME]'
  test "$(show_traffic_stats)" = "stats --table --state $STATE_FILE"
  modify_node_wizard <<< $'1\n\n\ndirect\n日本专线'
  grep -q -- '--name 日本专线' "$root/action"
  # Forward node menu: add (default tcp+udp / explicit tcp / cancel) and edit.
  features='state node-add --type forward --port P --target HOST --target-port TP [--proto tcp+udp]  state node-edit --index N [--name NAME]'
  rm -f "$root/action"
  add_node_wizard <<< $'5\n\n\n198.51.100.8\n443'
  grep -Fxq 'node-add --type forward --port 10000 --proto tcp+udp --target 198.51.100.8 --target-port 443' "$root/action"
  add_node_wizard <<< $'5\n2\n\nrelay.example.org\n8443'
  grep -Fxq 'node-add --type forward --port 10000 --proto tcp --target relay.example.org --target-port 8443' "$root/action"
  rm -f "$root/action"
  rc=0
  add_node_wizard <<< $'5\n0' || rc=$?
  test "$rc" = "$CANCEL_RC"
  test ! -f "$root/action"
  echo '{"nodes":[{"type":"forward","protocol":"tcp+udp","port":10000,"target":"198.51.100.8","target_port":443}]}' > "$STATE_FILE"
  modify_node_wizard <<< $'1\n20000\n198.51.100.9\n9443\nudp\n中转入口'
  grep -Fxq 'node-edit --index 1 --port 20000 --target 198.51.100.9 --target-port 9443 --proto udp --name 中转入口' "$root/action"
)

(
  TEST_ROOT="$root/landing" SOURCE_ONLY=1
  source ./install-singbox.sh
  mkdir -p "$CONFIG_DIR"

  # failover_configured reads sb.json even when users is empty and config.json has no selectors
  rm -f "$CONFIG_FILE"
  echo '{"users":[],"nodes":[{"outbound_type":"landing","landing_id":"landing_a","backup_landing_id":"landing_b"}]}' > "$STATE_FILE"
  failover_configured
  echo '{"users":[],"nodes":[{"outbound_type":"landing","landing_id":"landing_a"}]}' > "$STATE_FILE"
  ! failover_configured
  echo '{"users":[],"nodes":[{"outbound_type":"direct","backup_landing_id":"landing_b"}]}' > "$STATE_FILE"
  ! failover_configured

  # Manual SOCKS5 landing entry and landing_pool_menu edit/rename/delete
  echo '{"landings":[{"id":"landing_a"},{"id":"landing_b"}]}' > "$STATE_FILE"
  ensure_singbox_plus(){ :; }
  SINGBOX_PLUS_BIN=fake_plus
  fake_plus(){
    if [ "$1" = --help ]; then
      echo "${plus_help:-state landing-edit --index N [--json-stdin] [--display NAME]}"
    elif [ "$1" = parse-landing ]; then
      local payload
      payload="$(cat)"
      printf '%s\n' "$payload" > "$root/parsed-landing"
      if [ "${fail_parse:-0}" = 1 ]; then echo "parse failed" >&2; return 1; fi
      printf '%s\n' "$payload"
    else
      echo "$*"
    fi
  }
  state_cli(){
    case "$1" in
      list-*) return 0 ;;
      landing-add|landing-edit)
        if [[ " $* " == *" --json-stdin "* ]]; then
          cat > "$root/stdin-payload"
        fi
        echo "$*" > "$root/action"
        if [ "$1" = landing-add ]; then echo '{"id":"landing_socks"}'; fi ;;
      *) echo "$*" > "$root/action" ;;
    esac
  }

  id="$(create_landing_inline <<< $'SOCKS5\n1.2.3.4\n1080\nalice\np@s:w\nMySocks')"
  test "$id" = "landing_socks"
  jq -e '.type == "socks" and .server == "1.2.3.4" and .port == 1080 and .username == "alice" and .password == "p@s:w"' "$root/parsed-landing" >/dev/null
  grep -Fxq 'landing-add --json-stdin --display MySocks' "$root/action"

  id="$(create_landing_inline <<< $'socks5\n2.3.4.5\n2080\n\nNoAuth')"
  test "$id" = "landing_socks"
  jq -e '.type == "socks" and .server == "2.3.4.5" and .port == 2080 and (has("username") | not)' "$root/parsed-landing" >/dev/null

  rm -f "$root/action" "$root/parsed-landing" "$root/stdin-payload"
  out="$(landing_pool_menu <<< $'2\n9\n\n0' 2>&1)"
  [[ "$out" == *"落地序号无效: 9"* ]]
  test ! -f "$root/action"
  test ! -f "$root/parsed-landing"

  out="$(fail_parse=1 landing_pool_menu <<< $'2\n1\nbad://link\n\n0' 2>&1)"
  [[ "$out" == *"parse failed"* ]]
  test ! -f "$root/action"

  out="$(landing_pool_menu <<< $'2\n1\nvless://example\n新落地\n\n0')"
  [[ "$out" == *"落地节点已修改"* ]]
  grep -Fxq 'landing-edit --index 1 --json-stdin --display 新落地' "$root/action"
  grep -Fxq 'vless://example' "$root/stdin-payload"

  out="$(landing_pool_menu <<< $'2\n1\n\n香港节点\n\n0')"
  [[ "$out" == *"落地节点已修改"* ]]
  grep -Fxq 'landing-edit --index 1 --display 香港节点' "$root/action"

  rm -f "$root/stdin-payload"
  out="$(plus_help='legacy' landing_pool_menu <<< $'2\n1\n\n兼容改名\n\n0')"
  [[ "$out" == *"落地节点已修改"* ]]
  grep -Fxq 'landing-edit --index 1 --json-stdin --display 兼容改名' "$root/action"
  jq -e '.id == "landing_a"' "$root/stdin-payload" >/dev/null

  out="$(landing_pool_menu <<< $'3\n1\n\n0')"
  [[ "$out" == *"落地节点已删除"* ]]
  grep -Fxq 'landing-del --index 1' "$root/action"
)

(
  TEST_ROOT="$root/deps" SOURCE_ONLY=1
  source ./install-singbox.sh
  TEST_ROOT="" PKG_MANAGER=apt
  pkg_install(){ echo "$*" > "$root/packages"; }
  command(){ [[ " ${missing:-} " != *" $2 "* ]]; }
  install_deps
  test ! -f "$root/packages"
  missing='flock ss' install_deps
  grep -qx 'util-linux iproute2' "$root/packages"
)
