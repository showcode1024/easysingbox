#!/usr/bin/env bash
# Exercise the shell boundary without service managers, root or network access.
set -euo pipefail
cd "$(dirname "$0")/.."
root="$(mktemp -d)"
trap 'rm -rf -- "$root"' EXIT
(
  TEST_ROOT="$root" SOURCE_ONLY=1
  source ./install-singbox.sh
  SERVICE_MANAGER=test
  TMPDIR="$root"
  ensure_singbox_user(){ touch "$root/user"; }
  ensure_dirs
  test -f "$root/user"
  echo '{}' > "$CONFIG_FILE"
  if backup_upgrade; then exit 1; fi
  cmp "$CONFIG_FILE" "$UPGRADE_BACKUP/$CONFIG_FILE"
  test ! -f "$STATE_FILE"

  mkdir -p "$(dirname "$SINGBOX_PLUS_BIN")"
  printf '#!/bin/sh\nprintf "  state ...\\n  config ...\\n"\n' > "$SINGBOX_PLUS_BIN"
  chmod +x "$SINGBOX_PLUS_BIN"
  if singbox_plus_works; then exit 1; fi
  cat > "$SINGBOX_PLUS_BIN" <<'FAKE'
#!/bin/bash
case "$1" in
  --help) printf '  state node-add-batch ...\n  state node-edit --index N --random-short-id --random-tuic-pass --random-ss2022-key --random-psk\n  config ...\n';;
  version) echo 'singbox-plus 2026.12.31.2';;
  state) printf '%s\n' "$@" > "$TEST_ROOT/args";;
esac
FAKE
  singbox_plus_works
  # Old binary missing new node-edit flags must fail singbox_plus_works.
  cat > "$SINGBOX_PLUS_BIN" <<'OLD'
#!/bin/bash
case "$1" in
  --help) printf '  state node-add-batch ...\n  config ...\n';;
  version) echo 'singbox-plus 2026.12.31.1';;
esac
OLD
  if singbox_plus_works; then exit 1; fi
  cat > "$SINGBOX_PLUS_BIN" <<'FAKE'
#!/bin/bash
case "$1" in
  --help) printf '  state node-add-batch ...\n  state node-edit --index N --random-short-id --random-tuic-pass --random-ss2022-key --random-psk\n  config ...\n';;
  version) echo 'singbox-plus 2026.12.31.2';;
  state) printf '%s\n' "$@" > "$TEST_ROOT/args";;
esac
FAKE
  domain_list_add blocked_domains block <<<'example.org,*.example.net'
  printf '%s\n' state domain-add --state "$STATE_FILE" --list block -- example.org '*.example.net' | cmp - "$root/args"

  touch "$STATE_FILE"
  unset SCRIPT_URL SINGBOX_PLUS_VERSION
  get_latest_singbox_plus_version(){ echo "2026.12.31.2"; }
  curl(){
    local output
    while [ "$1" != -o ]; do shift; done
    output="$2"
    case "$3" in
      */singbox-plus-v2026.12.31.2/install-singbox.sh)
        printf '#!/bin/bash\n[[ "$1" == upgrade && -z "${SINGBOX_PLUS_VERSION:-}" ]] || exit 1\ntouch "$TEST_ROOT/upgraded"\n' > "$output" ;;
      */singbox-plus-v2026.12.31.2/SHA256SUMS)
        (cd "$(dirname "$output")" && sha256sum install-singbox.sh) > "$output"
        if [ "${bad:-0}" = 1 ]; then echo '# changed' >> "$(dirname "$output")/install-singbox.sh"; fi ;;
      *) return 1 ;;
    esac
  }
  if (bad=1; update_panel_wizard <<<y); then exit 1; fi
  test ! -f "$root/upgraded"
  rc=0
  update_panel_wizard <<<y || rc=$?
  test "$rc" = "$RESTART_PANEL_RC"
  test -f "$root/upgraded"
)

# A single batch owns the apply, even with all protocols enabled.
(
  TEST_ROOT="$root/new" SOURCE_ONLY=1
  source ./install-singbox.sh install -y vless=20001 tuic=20001 ss2022=20002 snell=20003
  install_deps(){ :; }
  backup_upgrade(){ :; }
  prepare_releases(){ :; }
  install_prepared_binaries(){ :; }
  ensure_dirs(){ :; }
  ensure_singbox_service(){ :; }
  service_enable(){ :; }
  sync_failover_service(){ :; }
  save_self(){ :; }
  install_panel_wrapper(){ :; }
  detect_public_ip(){ echo 203.0.113.1; }
  detect_location(){ echo 'JP|JP|Tokyo'; }
  state_cli(){ echo "state $*" >> "$root/calls"; }
  config_cli(){ echo "config $*" >> "$root/calls"; }
  install_wizard
  grep -q '^state init --defaults .* --sni www\.yahoo\.co\.jp$' "$root/calls"
  test "$(default_sni_for_country JP)" = "www.yahoo.co.jp"
  test "$(default_sni_for_country sg)" = "www.grab.com"
  test "$(default_sni_for_country KR)" = "www.naver.com"
  test "$(default_sni_for_country HK)" = "www.hku.hk"
  test "$(default_sni_for_country ' us ')" = "www.airbnb.com"
  test "$(default_sni_for_country TW)" = "www.gskill.com"
  test "$(default_sni_for_country DE)" = "www.python.org"
  test "$(default_sni_for_country '')" = "www.python.org"
  test "$(grep -E '^state node-add|^config apply' "$root/calls")" = 'state node-add-batch vless=20001 tuic=20001 ss2022=20002 snell=20003'
  CLI_YES=0
  : > "$root/calls"
  install_wizard
  test "$(grep -E '^state node-add|^config apply' "$root/calls")" = 'state node-add-batch vless=20001 tuic=20001 ss2022=20002 snell=20003'
  CLI_VLESS_PORT=0 CLI_TUIC_PORT=0 CLI_SS2022_PORT=0 CLI_SNELL_PORT=0
  : > "$root/calls"
  install_wizard
  test "$(grep -E '^state node-add|^config apply' "$root/calls")" = 'config apply'

  # add_node_wizard: always uses default keys, and SS-2022 always blocks CN with no prompt.
  mkdir -p "$CONFIG_DIR"
  echo '{}' > "$STATE_FILE"
  ask_free_port(){ echo 20004; }
  : > "$root/calls"
  add_node_wizard <<< $'1\nn\n'
  grep -Fxq 'state node-add --type vless --port 20004' "$root/calls"
  : > "$root/calls"
  add_node_wizard <<< $'2\nn\n'
  grep -Fxq 'state node-add --type tuic --port 20004' "$root/calls"
  : > "$root/calls"
  add_node_wizard <<< $'3\nn\n'
  grep -Fxq 'state node-add --type ss2022 --port 20004 --block-cn' "$root/calls"
  : > "$root/calls"
  add_node_wizard <<< $'4\nn\n'
  grep -Fxq 'state node-add --type snell --port 20004' "$root/calls"
)

# 4-part version detection, core/panel update prompts, and Rule Set format auto-detection.
(
  TEST_ROOT="$root/misc" SOURCE_ONLY=1
  source ./install-singbox.sh
  SERVICE_MANAGER=test
  TMPDIR="$root"
  mkdir -p "$CONFIG_DIR" "$(dirname "$INSTALLER_FILE")" "$(dirname "$CORE_BIN_FILE")" "$(dirname "$SINGBOX_PLUS_BIN")"

  # get_latest_version: /releases/latest redirect with 4-part version
  curl(){
    case "$*" in
      *"/releases/latest"*) printf 'https://github.com/org/repo/releases/tag/v1.14.3.2' ;;
      *) return 1 ;;
    esac
  }
  test "$(get_latest_version org/repo v)" = "1.14.3.2"

  # get_latest_version: /tags fallback with mixed 3-part and 4-part numeric sorting
  curl(){
    case "$*" in
      *"/tags"*)
        printf '%s\n' \
          'href="/org/repo/releases/tag/v1.14.3"' \
          'href="/org/repo/releases/tag/v1.14.3.2"' \
          'href="/org/repo/releases/tag/v1.14.3.10"' \
          'href="/org/repo/releases/tag/v1.14.2.9"' \
          'href="/org/repo/releases/tag/singbox-plus-v0.2.0"' \
          'href="/org/repo/releases/tag/singbox-plus-v0.2.0.3"' \
          'href="/org/repo/releases/tag/singbox-plus-v0.2.0.12"' ;;
      *) return 1 ;;
    esac
  }
  test "$(get_latest_version org/repo v)" = "1.14.3.10"
  test "$(get_latest_version org/repo singbox-plus-v)" = "0.2.0.12"

  if command -v jq >/dev/null 2>&1; then
    curl(){
      case "$*" in
        *"/releases?per_page=100"*)
          printf '%s\n' '[{"tag_name":"v1.14.3","draft":false,"prerelease":false},{"tag_name":"v1.14.3.2","draft":false,"prerelease":false},{"tag_name":"v1.14.3.10","draft":false,"prerelease":false},{"tag_name":"v1.14.4.1","draft":false,"prerelease":true}]' ;;
        *) return 1 ;;
      esac
    }
    test "$(get_latest_version org/repo v)" = "1.14.3.10"
  fi

  # update_core_wizard: shows current & latest version, defaults to n when already latest
  touch "$STATE_FILE"
  printf '#!/bin/sh\necho "sing-box version 1.14.3.1"\n' > "$CORE_BIN_FILE"
  chmod +x "$CORE_BIN_FILE"
  get_latest_version(){ echo "1.14.3.1"; }
  rc=0
  out="$(update_core_wizard <<< '')" || rc=$?
  test "$rc" = "$CANCEL_RC"
  [[ "$out" == *"当前 sing-box 版本：v1.14.3.1，最新版本：v1.14.3.1"* && "$out" == *"当前已是最新版本"* ]]

  get_latest_version(){ echo "1.14.4"; }
  rc=0
  out="$(update_core_wizard <<< 'n')" || rc=$?
  test "$rc" = "$CANCEL_RC"
  [[ "$out" == *"当前 sing-box 版本：v1.14.3.1，最新版本：v1.14.4"* && "$out" != *"当前已是最新版本"* ]]

  # update_panel_wizard: identical script still prompts y when singbox-plus has a newer release
  printf '#!/bin/bash\nVERSION="2026.12.31.8"\ntouch "$TEST_ROOT/panel-upgraded"\n' > "$INSTALLER_FILE"
  unset SCRIPT_URL SINGBOX_PLUS_VERSION
  curl(){
    local output=""
    while [ $# -gt 0 ]; do
      if [ "$1" = -o ]; then output="$2"; shift 2; break; fi
      shift
    done
    [ -n "$output" ] || return 1
    case "$1" in
      */singbox-plus-v*/install-singbox.sh)
        cp "$INSTALLER_FILE" "$output" ;;
      */singbox-plus-v*/SHA256SUMS)
        (cd "$(dirname "$output")" && sha256sum install-singbox.sh) > "$output" ;;
      *) return 1 ;;
    esac
  }
  singbox_plus_current_version(){ echo "0.2.0"; }
  get_latest_singbox_plus_version(){ echo "0.2.0"; }
  rc=0
  out="$(update_panel_wizard <<< '')" || rc=$?
  test "$rc" = "$CANCEL_RC"
  [[ "$out" == *"远端脚本与当前脚本完全一致"* ]]
  test ! -f "$TEST_ROOT/panel-upgraded"

  get_latest_singbox_plus_version(){ echo "0.2.1"; }
  rc=0
  out="$(update_panel_wizard <<< '')" || rc=$?
  test "$rc" = "$RESTART_PANEL_RC"
  [[ "$out" == *"检测到 singbox-plus 有新版：v0.2.0 -> v0.2.1"* ]]
  test -f "$TEST_ROOT/panel-upgraded"

  # routing_menu option 5: early cancel & auto-detected format from URL (.srs -> binary)
  state_cli(){
    if [ "$1" = list-rules ]; then return 0; fi
    echo "$*" >> "$root/rule-calls"
  }
  : > "$root/rule-calls"
  routing_menu <<< $'5\n\n5\n0\n5\nads\n0\n5\ncn\nhttps://example.com/geoip-cn.SRS?raw=1#top\ndirect\n\n\n\n5\nplain\nhttps://example.com/rules.json?v=1\nblock\n\n2h\n\n0'
  grep -Fxq 'rule-add --name cn --url https://example.com/geoip-cn.SRS?raw=1#top --action direct --format binary --interval 1d' "$root/rule-calls"
  grep -Fxq 'rule-add --name plain --url https://example.com/rules.json?v=1 --action block --format source --interval 2h' "$root/rule-calls"
  test "$(wc -l < "$root/rule-calls")" -eq 2

  # ask_free_port starts suggesting from 41454 and falls back to the returned port on Enter.
  state_cli(){
    echo "state $*" >> "$root/port-calls"
    if [ "$1" = next-port ]; then echo 41455; fi
    return 0
  }
  : > "$root/port-calls"
  test "$(ask_free_port tcp <<< $'\n')" = "41455"
  grep -Fxq 'state next-port --start 41454 --proto tcp' "$root/port-calls"
  grep -Fxq 'state check-port --port 41455 --proto tcp' "$root/port-calls"

  # Single-user host exports full info (including forward nodes) without --user.
  if command -v jq >/dev/null 2>&1; then
    mkdir -p "$CONFIG_DIR"
    printf '{"users":[{"name":"myself"}]}\n' > "$STATE_FILE"
    config_cli(){ echo "config $*" > "$root/export-call"; }
    show_info
    grep -Fxq "config info --state $STATE_FILE" "$root/export-call"
  fi

  # failover_configured fallback when STATE_FILE is absent
  rm -f "$STATE_FILE"
  ! failover_configured
  echo '{"outbounds":[{"tag":"failover-1"}]}' > "$CONFIG_FILE"
  failover_configured
)

# Upgrade the old unit while the agent is paused. Keep the old file in the backup.
(
  TEST_ROOT="$root/service" SOURCE_ONLY=1
  source ./install-singbox.sh
  SERVICE_MANAGER=systemd
  systemctl(){ [ "$1" != is-active ]; }
  mkdir -p "$CONFIG_DIR" "$(dirname "$AGENT_CONFIG_FILE")" "$(dirname "$AGENT_SYSTEMD_FILE")"
  echo '{}' > "$STATE_FILE"
  echo '{"node_token":"test"}' > "$AGENT_CONFIG_FILE"
  printf '[Unit]\n[Service]\nExecStart=%s agent run --config %s\nRestart=always\nNice=5\n' "$SINGBOX_PLUS_BIN" "$AGENT_CONFIG_FILE" > "$AGENT_SYSTEMD_FILE"
  backup_upgrade
  grep -Fxq "ConditionPathExists=$AGENT_CONFIG_FILE" "$AGENT_SYSTEMD_FILE"
  grep -qx Restart=on-failure "$AGENT_SYSTEMD_FILE"
  grep -qx Nice=5 "$AGENT_SYSTEMD_FILE"
  grep -qx Restart=always "$UPGRADE_BACKUP$AGENT_SYSTEMD_FILE"
  SERVICE_MANAGER=openrc
  openrc_has_supervise_daemon(){ return 0; }
  mkdir -p "$(dirname "$AGENT_OPENRC_FILE")"
  printf 'description="sing-box center agent"\ncommand_args="agent run --config %s"\nrespawn_max=0\n' "$AGENT_CONFIG_FILE" > "$AGENT_OPENRC_FILE"
  migrate_agent_service
  grep -qx respawn_max=1 "$AGENT_OPENRC_FILE"
  source "$AGENT_OPENRC_FILE"
  start_pre
  rm "$AGENT_CONFIG_FILE"
  if start_pre; then exit 1; fi
  test "$command" = /bin/sh
  [[ "$command_args" == *"test -s $AGENT_CONFIG_FILE || exit 0;"* ]]
)

# Successful upgrade cleans up temporary/historical upgrade backups; failed upgrade preserves them.
(
  TEST_ROOT="$root/upgrade_cleanup" SOURCE_ONLY=1
  source ./install-singbox.sh
  SERVICE_MANAGER=test
  mkdir -p "$CONFIG_DIR/backups/upgrade.old1" "$(dirname "$CORE_BIN_FILE")"
  echo '{}' > "$STATE_FILE"
  echo '{}' > "$CONFIG_FILE"
  touch "$CONFIG_DIR/backups/upgrade.old1/old"
  need_root(){ :; }
  install_deps(){ :; }
  prepare_releases(){ :; }
  install_prepared_binaries(){ :; }
  ensure_dirs(){ :; }
  ensure_singbox_service(){ :; }
  service_enable(){ :; }
  sync_failover_service(){ :; }
  save_self(){ :; }
  install_panel_wrapper(){ :; }
  config_cli(){ [ "$1" = "apply" ] && [ "${fail_apply:-0}" = 1 ] && return 1 || return 0; }

  # Failure preserves the newly created backup.
  if (fail_apply=1; upgrade_action) 2>/dev/null; then exit 1; fi
  test "$(find "$CONFIG_DIR/backups" -maxdepth 1 -name 'upgrade.*' | wc -l)" -ge 2

  # Success removes both the current backup and stale upgrade.* backups.
  upgrade_action
  test ! -e "$CONFIG_DIR/backups"
  test -z "$UPGRADE_BACKUP"
)
