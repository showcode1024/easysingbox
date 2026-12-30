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
  modify_node_wizard <<< $'1\n3\n2\nlanding_b\nnew\n0' || test $? -eq "$CANCEL_RC"
  grep -q -- '--outbound landing --landing landing_b --backup landing_new' "$root/action"
  rm "$root/action"
  rc=0
  modify_node_wizard <<< $'1\n3\n9\n0' || rc=$?
  test "$rc" = "$CANCEL_RC"
  test ! -f "$root/action"
  rc=0
  modify_node_wizard <<< $'1\n1\n0\n0' || rc=$?
  test "$rc" = "$CANCEL_RC"
  test ! -f "$root/action"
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
  # stats always uses --table --state.
  ensure_singbox_plus(){ :; }
  SINGBOX_PLUS_BIN=fake_plus
  fake_plus(){
    echo "$*"
  }
  test "$(show_traffic_stats)" = "stats --table --state $STATE_FILE"
  modify_node_wizard <<< $'1\n5\n日本专线\n0' || test $? -eq "$CANCEL_RC"
  grep -q -- '--name 日本专线' "$root/action"
  # Forward node menu: default tcp+udp with no protocol prompt, and option-based edit.
  rm -f "$root/action"
  add_node_wizard <<< $'5\n\n198.51.100.8\n443'
  grep -Fxq 'node-add --type forward --port 10000 --target 198.51.100.8 --target-port 443' "$root/action"
  rm -f "$root/action"
  rc=0
  add_node_wizard <<< $'5\n\n0' || rc=$?
  test "$rc" = "$CANCEL_RC"
  test ! -f "$root/action"
  echo '{"nodes":[{"type":"forward","protocol":"tcp+udp","port":10000,"target":"198.51.100.8","target_port":443}]}' > "$STATE_FILE"
  modify_node_wizard <<< $'1\n1\n20000\n2\n198.51.100.9\n3\n9443\n4\n中转入口\n0' || test $? -eq "$CANCEL_RC"
  grep -Fxq 'node-edit --index 1 --name 中转入口' "$root/action"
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
      echo "state landing-edit --index N [--json-stdin] [--display NAME]"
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

  # Blank display auto-detects landing IP/domain region (without polluting stdout id).
  detect_location(){ echo "$1" > "$root/land-lookup"; echo 'JP|🇯🇵|日本'; }
  id="$(create_landing_inline <<< $'socks5\n1.2.3.4\n1080\n\n' 2>"$root/land-err")"
  test "$id" = "landing_socks"
  grep -Fxq '1.2.3.4' "$root/land-lookup"
  grep -Fxq 'landing-add --json-stdin --display 🇯🇵日本：1.2.3.4' "$root/action"
  out="$(landing_pool_menu <<< $'1\nsocks5\n1.2.3.4\n1080\n\n\n0' 2>&1)"
  [[ "$out" != *$'\nlanding_socks\n'* ]]

  resolve_host_ip(){ echo 8.8.8.8; }
  id="$(create_landing_inline <<< $'socks5\njp.example.com\n1080\n\n')"
  test "$id" = "landing_socks"
  grep -Fxq '8.8.8.8' "$root/land-lookup"
  grep -Fxq 'landing-add --json-stdin --display 🇯🇵日本：jp.example.com' "$root/action"

  detect_location(){ echo 'XX|🌐|XX'; }
  id="$(create_landing_inline <<< $'socks5\n9.9.9.9\n1080\n\n')"
  test "$id" = "landing_socks"
  grep -Fxq 'landing-add --json-stdin --display ' "$root/action"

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

(
  TEST_ROOT="$root/bbr" SOURCE_ONLY=1
  source ./install-singbox.sh
  SERVICE_MANAGER=test
  mkdir -p "$CONFIG_DIR" "$SYSCTL_PROC_ROOT/net/ipv4" "$SYSCTL_PROC_ROOT/net/core" "$SYSCTL_CONF_DIR"
  echo '{}' > "$STATE_FILE"
  printf 'cubic\n' > "$SYSCTL_PROC_ROOT/net/ipv4/tcp_congestion_control"
  printf 'fq_codel\n' > "$SYSCTL_PROC_ROOT/net/core/default_qdisc"
  printf 'reno cubic bbr\n' > "$SYSCTL_PROC_ROOT/net/ipv4/tcp_available_congestion_control"
  printf 'net.core.default_qdisc = fq_codel\nnet.ipv4.tcp_congestion_control = cubic\n# keep me\n' > "$SYSCTL_MAIN_FILE"
  orig_sysctl="$(cat "$SYSCTL_MAIN_FILE")"
  print_status_bar(){ :; }
  print_listen_summary(){ :; }

  # Secondary menu lists BBR+fq cleanly; status is displayed inside bbr_wizard.
  out="$(singbox_management_menu <<< 0)"
  [[ "$out" == *"8) BBR + fq"* && "$out" != *"8) BBR + fq（"* && "$out" == *"9) 卸载 sing-box"* ]]
  out="$(bbr_wizard <<< 0 || true)"
  [[ "$out" == *"当前状态: ○ 未开启"* ]]

  # Enable persists sysctl + modules-load, comments conflicting sysctl.conf, and updates status.
  out="$(bbr_wizard <<< 1)"
  [[ "$out" == *"已开启 BBR + fq"* ]]
  test "$(cat "$SYSCTL_PROC_ROOT/net/ipv4/tcp_congestion_control")" = "bbr"
  test "$(cat "$SYSCTL_PROC_ROOT/net/core/default_qdisc")" = "fq"
  grep -qx 'net.core.default_qdisc = fq' "$SYSCTL_CONF_FILE"
  grep -qx 'net.ipv4.tcp_congestion_control = bbr' "$SYSCTL_CONF_FILE"
  grep -qx 'tcp_bbr' "$MODULES_LOAD_FILE"
  grep -qx 'sch_fq' "$MODULES_LOAD_FILE"
  grep -qx '# (disabled by easysingbox bbr) net.ipv4.tcp_congestion_control = cubic' "$SYSCTL_MAIN_FILE"
  out="$(bbr_wizard <<< 0 || true)"
  [[ "$out" == *"当前状态: ● 已开启"* ]]

  # Partial / unpersisted states reported accurately.
  rm "$SYSCTL_CONF_FILE"
  out="$(bbr_wizard <<< 0 || true)"
  [[ "$out" == *"当前状态: ● 已开启（未持久化）"* ]]
  printf 'fq_codel\n' > "$SYSCTL_PROC_ROOT/net/core/default_qdisc"
  out="$(bbr_wizard <<< 0 || true)"
  [[ "$out" == *"当前状态: ◐ 部分开启（bbr/fq_codel）"* ]]

  # Disable restores original values and original sysctl.conf, removing persistence files.
  printf 'fq\n' > "$SYSCTL_PROC_ROOT/net/core/default_qdisc"
  out="$(bbr_wizard <<< 2)"
  [[ "$out" == *"已关闭 BBR + fq"* ]]
  test "$(cat "$SYSCTL_PROC_ROOT/net/ipv4/tcp_congestion_control")" = "cubic"
  test "$(cat "$SYSCTL_PROC_ROOT/net/core/default_qdisc")" = "fq_codel"
  test ! -e "$SYSCTL_CONF_FILE"
  test ! -e "$MODULES_LOAD_FILE"
  test ! -e "$BBR_BACKUP_FILE"
  test "$(cat "$SYSCTL_MAIN_FILE")" = "$orig_sysctl"

  # Unsupported kernel rejects cleanly without creating persistence files.
  printf 'reno cubic\n' > "$SYSCTL_PROC_ROOT/net/ipv4/tcp_available_congestion_control"
  if bbr_wizard <<< 1 2>"$root/bbr-err"; then exit 1; fi
  grep -q '不支持 BBR' "$root/bbr-err"
  test ! -e "$SYSCTL_CONF_FILE"
  test "$(cat "$SYSCTL_PROC_ROOT/net/ipv4/tcp_congestion_control")" = "cubic"
)
