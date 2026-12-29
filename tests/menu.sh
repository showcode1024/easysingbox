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
