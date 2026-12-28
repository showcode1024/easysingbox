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
  fixture_data='{"management":"managed","health":"online","service_running":true,"sync":"synced"}'
  out="$(show_menu)"
  [[ "$out" == *立即同步* && "$out" == *"Agent 运行中"* ]]
  fixture_data='{"management":"managed","health":"offline","configured":true,"stale":true}'
  out="$(show_menu)"
  [[ "$out" == *立即重连* && "$out" == *状态已过期* ]]
  rm "$AGENT_DATA_DIR/test-running"
  out="$(show_menu)"
  [[ "$out" == *"启动 Agent 并重连"* && "$out" == *"Agent 已停止"* ]]
  fixture_data='{"management":"registering","editable":true}'
  out="$(show_menu)"
  [[ "$out" == *取消接入* && "$out" == *可编辑* ]]
  fixture_data='{"management":"standalone","history":true}'
  out="$(show_menu)"
  [[ "$out" == *重绑原服务器* ]]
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
  install_singbox_release(){ [ "$ACTION_WRITE_LOCKED" = 0 ]; }
  install_singbox_plus_release(){ [ "$ACTION_WRITE_LOCKED" = 0 ]; }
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
  ACTION_WRITE_LOCKED=1
  out="$(stop_singbox_wizard <<<y)"
  [[ "$out" == *"sing-box 已关闭"* ]]
  ! is_singbox_running
)
