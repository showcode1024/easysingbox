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
  echo old > "$LEGACY_STATE"
  if backup_upgrade; then exit 1; fi
  cmp "$LEGACY_STATE" "$UPGRADE_BACKUP/$LEGACY_STATE"
  test ! -f "$STATE_FILE"

  mkdir -p "$(dirname "$SINGBOX_PLUS_BIN")"
  printf '#!/bin/sh\nprintf "  state ...\\n  config ...\\n"\n' > "$SINGBOX_PLUS_BIN"
  chmod +x "$SINGBOX_PLUS_BIN"
  if singbox_plus_works; then exit 1; fi
  cat > "$SINGBOX_PLUS_BIN" <<'FAKE'
#!/bin/bash
case "$1" in
  --help) printf '  state node-add-batch ...\n  config ...\n';;
  version) echo 'singbox-plus 0.2.0';;
  state) printf '%s\n' "$@" > "$TEST_ROOT/args";;
esac
FAKE
  singbox_plus_works
  domain_list_add blocked_domains block <<<'example.org,*.example.net'
  printf '%s\n' state domain-add --state "$STATE_FILE" --list block -- example.org '*.example.net' | cmp - "$root/args"

  touch "$STATE_FILE"
  get_latest_singbox_plus_version(){ echo 0.2.1; }
  unset SCRIPT_URL SINGBOX_PLUS_VERSION
  curl(){
    local output
    while [ "$1" != -o ]; do shift; done
    output="$2"
    case "$3" in
      */singbox-plus-v0.2.1/install-singbox.sh)
        printf '#!/bin/bash\n[[ "$1" == upgrade && "$SINGBOX_PLUS_VERSION" == 0.2.1 ]] || exit 1\ntouch "$TEST_ROOT/upgraded"\n' > "$output" ;;
      */singbox-plus-v0.2.1/SHA256SUMS)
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
  grep -q '^state init --defaults ' "$root/calls"
  test "$(grep -E '^state node-add|^config apply' "$root/calls")" = 'state node-add-batch vless=20001 tuic=20001 ss2022=20002 snell=20003'
  CLI_VLESS_PORT=0 CLI_TUIC_PORT=0 CLI_SS2022_PORT=0 CLI_SNELL_PORT=0
  : > "$root/calls"
  install_wizard
  test "$(grep -E '^state node-add|^config apply' "$root/calls")" = 'config apply'
)
