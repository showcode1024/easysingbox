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

  # Share-link landing creation and landing_pool_menu edit/rename/delete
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
      if [ -n "${fake_parsed_json:-}" ]; then
        printf '%s\n' "$fake_parsed_json"
      else
        printf '%s\n' "$payload"
      fi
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

  id="$(create_landing_inline <<< $'socks5://alice:pass@1.2.3.4:1080\nMySocks')"
  test "$id" = "landing_socks"
  grep -Fxq 'socks5://alice:pass@1.2.3.4:1080' "$root/parsed-landing"
  grep -Fxq 'landing-add --json-stdin --display MySocks' "$root/action"

  # Blank display auto-detects landing IP/domain region (without polluting stdout id).
  detect_location(){ echo "$1" > "$root/land-lookup"; echo 'JP|🇯🇵|日本'; }
  id="$(fake_parsed_json='{"type":"socks","server":"1.2.3.4","port":1080}' create_landing_inline <<< $'socks5://1.2.3.4:1080\n' 2>"$root/land-err")"
  test "$id" = "landing_socks"
  grep -Fxq '1.2.3.4' "$root/land-lookup"
  grep -Fxq 'landing-add --json-stdin --display 🇯🇵日本：1.2.3.4' "$root/action"
  out="$(fake_parsed_json='{"type":"socks","server":"1.2.3.4","port":1080}' landing_pool_menu <<< $'1\nsocks5://1.2.3.4:1080\n\n\n0' 2>&1)"
  [[ "$out" != *$'\nlanding_socks\n'* ]]

  resolve_host_ip(){ echo 8.8.8.8; }
  id="$(fake_parsed_json='{"type":"vless","server":"jp.example.com","port":443}' create_landing_inline <<< $'vless://uuid@jp.example.com:443\n')"
  test "$id" = "landing_socks"
  grep -Fxq '8.8.8.8' "$root/land-lookup"
  grep -Fxq 'landing-add --json-stdin --display 🇯🇵日本：jp.example.com' "$root/action"

  detect_location(){ echo 'XX|🌐|XX'; }
  id="$(fake_parsed_json='{"type":"socks","server":"9.9.9.9","port":1080}' create_landing_inline <<< $'socks5://9.9.9.9:1080\n')"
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

  # External persistence recognition (sysctl.d drop-ins, /etc/sysctl.conf, load order, masking).
  printf 'reno cubic bbr\n' > "$SYSCTL_PROC_ROOT/net/ipv4/tcp_available_congestion_control"
  printf 'bbr\n' > "$SYSCTL_PROC_ROOT/net/ipv4/tcp_congestion_control"
  printf 'fq\n' > "$SYSCTL_PROC_ROOT/net/core/default_qdisc"
  : > "$SYSCTL_MAIN_FILE"

  # External /etc/sysctl.d/99-z-bbr.conf (e.g. Alpine/manual setup) is recognized and shown as source.
  printf 'net.core.default_qdisc = fq\nnet.ipv4.tcp_congestion_control = bbr\n' > "$SYSCTL_CONF_DIR/99-z-bbr.conf"
  out="$(bbr_wizard <<< 0 || true)"
  [[ "$out" == *"持久化配置: 已配置（${SYSCTL_CONF_DIR}/99-z-bbr.conf）"* ]]
  [[ "$out" == *"当前状态: ● 已开启"* && "$out" != *"未持久化"* ]]

  # Disabling warns when external sysctl.d still persists BBR/fq.
  out="$(bbr_wizard <<< 2 2>&1)"
  [[ "$out" == *"${SYSCTL_CONF_DIR}/99-z-bbr.conf 中仍存在 BBR/fq 手动配置"* ]]
  printf 'bbr\n' > "$SYSCTL_PROC_ROOT/net/ipv4/tcp_congestion_control"
  printf 'fq\n' > "$SYSCTL_PROC_ROOT/net/core/default_qdisc"

  # Later file overriding to cubic makes effective persistence false.
  printf 'net.ipv4.tcp_congestion_control = cubic\n' > "$SYSCTL_CONF_DIR/99-zzz-override.conf"
  out="$(bbr_wizard <<< 0 || true)"
  [[ "$out" == *"持久化配置: 未配置"* ]]
  [[ "$out" == *"当前状态: ● 已开启（未持久化）"* ]]
  rm -f "$SYSCTL_CONF_DIR/99-zzz-override.conf" "$SYSCTL_CONF_DIR/99-z-bbr.conf"

  # /etc/sysctl.conf with slash/dash syntax is recognized, and overridden by 99-z-bbr.conf under systemd 99-sysctl.conf symlink.
  printf -- '-net/core/default_qdisc=fq\nnet/ipv4/tcp_congestion_control = bbr\n' > "$SYSCTL_MAIN_FILE"
  out="$(bbr_wizard <<< 0 || true)"
  [[ "$out" == *"持久化配置: 已配置（${SYSCTL_MAIN_FILE}）"* ]]
  [[ "$out" == *"当前状态: ● 已开启"* && "$out" != *"未持久化"* ]]

  # Split persistence across /usr/lib/sysctl.d and /etc/sysctl.d, plus /etc masking /usr/lib.
  : > "$SYSCTL_MAIN_FILE"
  mkdir -p "${TEST_ROOT}/usr/lib/sysctl.d"
  printf 'net.core.default_qdisc = fq\n' > "${TEST_ROOT}/usr/lib/sysctl.d/50-default.conf"
  printf 'net.ipv4.tcp_congestion_control = bbr\n' > "$SYSCTL_CONF_DIR/90-bbr.conf"
  out="$(bbr_wizard <<< 0 || true)"
  [[ "$out" == *"持久化配置: 已配置（${TEST_ROOT}/usr/lib/sysctl.d/50-default.conf, ${SYSCTL_CONF_DIR}/90-bbr.conf）"* ]]
  [[ "$out" == *"当前状态: ● 已开启"* && "$out" != *"未持久化"* ]]
  printf 'net.core.default_qdisc = fq_codel\n' > "$SYSCTL_CONF_DIR/50-default.conf"
  out="$(bbr_wizard <<< 0 || true)"
  [[ "$out" == *"当前状态: ● 已开启（未持久化）"* ]]

  # OpenRC loads /etc/sysctl.conf after /etc/sysctl.d/*.conf.
  rm -f "$SYSCTL_CONF_DIR/50-default.conf" "$SYSCTL_CONF_DIR/90-bbr.conf" "${TEST_ROOT}/usr/lib/sysctl.d/50-default.conf"
  SERVICE_MANAGER=openrc
  printf 'net.core.default_qdisc = fq\nnet.ipv4.tcp_congestion_control = bbr\n' > "$SYSCTL_CONF_DIR/99-z-bbr.conf"
  printf 'net.ipv4.tcp_congestion_control = cubic\n' > "$SYSCTL_MAIN_FILE"
  out="$(bbr_wizard <<< 0 || true)"
  [[ "$out" == *"当前状态: ● 已开启（未持久化）"* ]]
  : > "$SYSCTL_MAIN_FILE"
  out="$(bbr_wizard <<< 0 || true)"
  [[ "$out" == *"持久化配置: 已配置（${SYSCTL_CONF_DIR}/99-z-bbr.conf）"* ]]
  [[ "$out" == *"当前状态: ● 已开启"* && "$out" != *"未持久化"* ]]

  # Systemd with 99-sysctl.conf -> ../sysctl.conf applies sysctl.conf before 99-z-bbr.conf.
  SERVICE_MANAGER=systemd
  printf 'net.ipv4.tcp_congestion_control = cubic\n' > "$SYSCTL_MAIN_FILE"
  if ln -s ../sysctl.conf "$SYSCTL_CONF_DIR/99-sysctl.conf" 2>/dev/null && [ "$SYSCTL_CONF_DIR/99-sysctl.conf" -ef "$SYSCTL_MAIN_FILE" ]; then
    out="$(bbr_wizard <<< 0 || true)"
    [[ "$out" == *"持久化配置: 已配置（${SYSCTL_CONF_DIR}/99-z-bbr.conf）"* ]]
    [[ "$out" == *"当前状态: ● 已开启"* && "$out" != *"未持久化"* ]]
  fi

  # Enabling warns if a higher-sorting sysctl.d file overrides 99-z-singbox-bbr.conf.
  rm -f "$SYSCTL_CONF_DIR/99-sysctl.conf" "$SYSCTL_CONF_DIR/99-z-bbr.conf"
  : > "$SYSCTL_MAIN_FILE"
  printf 'net.ipv4.tcp_congestion_control = cubic\n' > "$SYSCTL_CONF_DIR/99-zzz-override.conf"
  out="$(bbr_wizard <<< 1 2>&1)"
  [[ "$out" == *"检测到其他持久化配置可能覆盖 BBR/fq"* ]]
  rm -f "$SYSCTL_CONF_DIR/99-zzz-override.conf"
)

(
  TEST_ROOT="$root/relay_landing" SOURCE_ONLY=1
  source ./install-singbox.sh
  mkdir -p "$CONFIG_DIR"
  ensure_singbox_plus(){ :; }
  sync_failover_service(){ :; }
  SINGBOX_PLUS_BIN=fake_plus
  fake_plus(){
    if [ "$1" = parse-landing ]; then
      local payload
      payload="$(cat)"
      printf '%s\n' "$payload" > "$root/relay-parsed"
      printf '%s\n' "$payload"
    fi
  }
  state_cli(){
    case "$1" in
      list-*) return 0 ;;
      next-port) echo 10000 ;;
      check-port) return 0 ;;
      landing-add)
        local seq=0
        cat > "$root/relay-stdin"
        echo "$*" > "$root/relay-landing-action"
        [ -f "$root/relay-seq" ] && seq="$(cat "$root/relay-seq")"
        seq=$((seq + 1))
        printf '%d\n' "$seq" > "$root/relay-seq"
        printf '{"id":"landing_new_%d","display":"Node%d"}\n' "$seq" "$seq" ;;
      *) echo "$*" > "$root/relay-action" ;;
    esac
  }

  # Adding a relay node with zero landings jumps directly into inline landing creation.
  echo '{"nodes":[{"type":"vless-direct","outbound_type":"direct"}],"landings":[]}' > "$STATE_FILE"
  rm -f "$root/relay-action" "$root/relay-landing-action" "$root/relay-parsed"
  out="$(add_node_wizard <<< $'1\n\ny\nvless://uuid@1.2.3.4:443?security=reality#jp\nMyJP\n' 2>&1)"
  [[ "$out" == *"当前暂无落地节点，请先创建主落地"* ]]
  grep -Fxq 'vless://uuid@1.2.3.4:443?security=reality#jp' "$root/relay-parsed"
  grep -Fxq 'landing-add --json-stdin --display MyJP' "$root/relay-landing-action"
  grep -Fxq 'node-add --type vless --port 10000 --landing landing_new_1' "$root/relay-action"

  # Cancelling inline landing creation when no landings exist cancels add_node_wizard cleanly.
  rm -f "$root/relay-action"
  rc=0
  add_node_wizard <<< $'1\n\ny\n0\n' >/dev/null 2>&1 || rc=$?
  test "$rc" = "$CANCEL_RC"
  test ! -f "$root/relay-action"

  # Modifying a direct node to relay when no landings exist also jumps directly into inline creation.
  rm -f "$root/relay-action" "$root/relay-landing-action"
  out="$(modify_node_wizard <<< $'1\n3\n2\nvless://uuid@1.2.3.4:443#jp\nEditJP\n\n0' 2>&1)" || test $? -eq "$CANCEL_RC"
  [[ "$out" == *"当前暂无落地节点，请先创建主落地"* ]]
  grep -Fxq 'node-edit --index 1 --outbound landing --landing landing_new_2' "$root/relay-action"

  # Even when landings already exist, pasting share links creates landings directly.
  echo '{"nodes":[{"type":"vless-direct","outbound_type":"direct"}],"landings":[{"id":"landing_a"}]}' > "$STATE_FILE"
  rm -f "$root/relay-action" "$root/relay-landing-action" "$root/relay-parsed"
  add_node_wizard <<< $'1\n\ny\nvless://uuid@5.6.7.8:443#us\nMyUS\nsocks5://9.9.9.9:1080\nMyBak\n' >/dev/null 2>&1
  grep -Fxq 'node-add --type vless --port 10000 --landing landing_new_3 --backup landing_new_4' "$root/relay-action"
  grep -Fxq 'socks5://9.9.9.9:1080' "$root/relay-parsed"
  grep -Fxq 'landing-add --json-stdin --display MyBak' "$root/relay-landing-action"

  # Unknown non-link ID fails fast before node-add, while none is still allowed to clear backup on edit.
  rm -f "$root/relay-action"
  if add_node_wizard <<< $'1\n\ny\nno_such_landing\n' >"$root/relay-err" 2>&1; then exit 1; fi
  grep -q '落地不存在: no_such_landing' "$root/relay-err"
  test ! -f "$root/relay-action"
  modify_node_wizard <<< $'1\n3\n2\nlanding_a\nnone\n0' >/dev/null 2>&1 || test $? -eq "$CANCEL_RC"
  grep -Fxq 'node-edit --index 1 --outbound landing --landing landing_a --backup none' "$root/relay-action"
)
