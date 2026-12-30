#!/usr/bin/env bash
set -euo pipefail

# ============================================================
# sing-box 一键安装 / 管理脚本（轻量壳，状态与校验统一委托 singbox-plus）
# ============================================================

VERSION="2026.12.31.8"
INSTALLER_NAME="install-singbox.sh"

SINGBOX_REPO="${SINGBOX_REPO:-showcode1024/easysingbox}"
SINGBOX_FALLBACK_VERSION="${SINGBOX_FALLBACK_VERSION:-1.14.3}"
SINGBOX_PLUS_REPO="${SINGBOX_PLUS_REPO:-$SINGBOX_REPO}"
SINGBOX_PLUS_FALLBACK_VERSION="${SINGBOX_PLUS_FALLBACK_VERSION:-2026.12.31.8}"

MIN_NODE_PORT=10000
DEFAULT_NODE_PORT=41454
VLESS_DIRECT_PORT=20001
TUIC_DIRECT_PORT=20002
SS2022_DIRECT_PORT=20003
SNELL_DIRECT_PORT=20004
V2RAY_API_PORT=41453
FAILOVER_API_PORT=41452
DEFAULT_SNI="www.python.org"

# TEST_ROOT 仅用于隔离测试，不得使用相对路径或含 .. 的路径。
TEST_ROOT="${TEST_ROOT:-}"
if [ -n "$TEST_ROOT" ]; then
  case "$TEST_ROOT" in
    /*) ;;
    *) printf '%s\n' 'TEST_ROOT must be an absolute path.' >&2; exit 2 ;;
  esac
  TEST_ROOT="${TEST_ROOT%/}"
  case "$TEST_ROOT" in
    ""|*'/..'*|*[[:space:]]*) printf '%s\n' 'Unsafe TEST_ROOT.' >&2; exit 2 ;;
  esac
  export TEST_ROOT
fi

SINGBOX_PLUS_BIN="${TEST_ROOT}/usr/local/libexec/singbox-plus"
CONFIG_DIR="${TEST_ROOT}/etc/sing-box"
CONFIG_FILE="${TEST_ROOT}/etc/sing-box/config.json"
STATE_FILE="${TEST_ROOT}/etc/sing-box/sb.json"
CERT_DIR="${TEST_ROOT}/etc/sing-box/cert"
LOG_FILE="${TEST_ROOT}/var/log/sing-box/sing-box.log"
INFO_FILE="${TEST_ROOT}/root/singbox-node-info.txt"
YAML_FILE="${TEST_ROOT}/root/singbox-nodes.yaml"
PANEL_FILE="${TEST_ROOT}/usr/local/bin/sb"
INSTALLER_FILE="${TEST_ROOT}/root/install-singbox.sh"

AGENT_CONFIG_FILE="${TEST_ROOT}/etc/singbox-agent/config.json"
AGENT_DATA_DIR="${TEST_ROOT}/var/lib/singbox-agent"
AGENT_SYSTEMD_FILE="${TEST_ROOT}/etc/systemd/system/singbox-agent.service"
AGENT_OPENRC_FILE="${TEST_ROOT}/etc/init.d/singbox-agent"
AGENT_PID_FILE="${TEST_ROOT}/run/singbox-agent.pid"
CONFIG_LOCK_FILE="${TEST_ROOT}/run/singbox-config.lock"
CORE_DATA_DIR="${TEST_ROOT}/var/lib/sing-box"
CORE_LOG_DIR="${TEST_ROOT}/var/log/sing-box"
CORE_PID_FILE="${TEST_ROOT}/run/sing-box.pid"
CORE_BIN_FILE="${TEST_ROOT}/usr/local/bin/sing-box"
CORE_SYSTEMD_FILE="${TEST_ROOT}/etc/systemd/system/sing-box.service"
CORE_OPENRC_FILE="${TEST_ROOT}/etc/init.d/sing-box"
FAILOVER_SYSTEMD_FILE="${TEST_ROOT}/etc/systemd/system/singbox-failover.service"
FAILOVER_OPENRC_FILE="${TEST_ROOT}/etc/init.d/singbox-failover"
FAILOVER_PID_FILE="${TEST_ROOT}/run/singbox-failover.pid"
FAILOVER_STATUS_FILE="${TEST_ROOT}/var/lib/singbox-failover/status.json"
SYSCTL_PROC_ROOT="${TEST_ROOT}/proc/sys"
SYSCTL_CONF_DIR="${TEST_ROOT}/etc/sysctl.d"
SYSCTL_CONF_FILE="${SYSCTL_CONF_DIR}/99-z-singbox-bbr.conf"
SYSCTL_MAIN_FILE="${TEST_ROOT}/etc/sysctl.conf"
BBR_BACKUP_FILE="${CONFIG_DIR}/bbr-backup.conf"
MODULES_LOAD_DIR="${TEST_ROOT}/etc/modules-load.d"
MODULES_LOAD_FILE="${MODULES_LOAD_DIR}/singbox-bbr.conf"

CANCEL_RC=3
EXIT_PANEL_RC=99
RESTART_PANEL_RC=98
PANEL_READY=0
WORK_TAG="$$-$(date +%s)"
TEMP_DIRS=()
CANDIDATES=""
PREPARED=""
UPGRADE_BACKUP=""

if [ -t 1 ]; then
  C_RESET="\033[0m"; C_RED="\033[31m"; C_GREEN="\033[32m"
  C_YELLOW="\033[33m"; C_BLUE="\033[34m"; C_BOLD="\033[1m"
else
  C_RESET=""; C_RED=""; C_GREEN=""; C_YELLOW=""; C_BLUE=""; C_BOLD=""
fi

ok() { echo -e "${C_GREEN}✅ $*${C_RESET}"; }
warn() { echo -e "${C_YELLOW}⚠️  $*${C_RESET}" >&2; }
err() { echo -e "${C_RED}❌ $*${C_RESET}" >&2; }
info() { echo -e "${C_BLUE}ℹ️  $*${C_RESET}"; }
step() {
  echo
  echo -e "${C_BOLD}==============================${C_RESET}"
  echo -e "${C_BOLD}$*${C_RESET}"
  echo -e "${C_BOLD}==============================${C_RESET}"
}
die() { err "$*"; exit 1; }
pause() { echo; read -rp "按回车返回..." _ || true; }

cleanup_tmp() {
  local d
  for d in "${TEMP_DIRS[@]:-}"; do
    [ -n "$d" ] && rm -rf -- "$d"
  done
  [ -z "$CANDIDATES" ] || rm -rf -- "$CANDIDATES"
  [ -z "$PREPARED" ] || rm -rf -- "$PREPARED"
}
trap cleanup_tmp EXIT

new_work_dir() {
  local d
  d="$(mktemp -d "${TMPDIR:-/tmp}/singbox-work.XXXXXXXX")" || return 1
  printf '%s\n' "$d"
}

trim() {
  local v="${1:-}"
  v="${v#"${v%%[![:space:]]*}"}"
  v="${v%"${v##*[![:space:]]}"}"
  printf '%s' "$v"
}

read_line() {
  local prompt="$1" __var="$2" __val=""
  read -rp "$prompt" __val || return "$CANCEL_RC"
  printf -v "$__var" '%s' "$(trim "$__val")"
}

confirm_or_cancel() {
  local prompt="$1" def="${2:-n}" msg="${3:-已取消。}" ans=""
  if ! read_line "$prompt" ans; then
    [ -z "$msg" ] || info "$msg"
    return "$CANCEL_RC"
  fi
  ans="${ans:-$def}"
  case "${ans,,}" in
    y|yes) return 0 ;;
    *) [ -z "$msg" ] || info "$msg"; return "$CANCEL_RC" ;;
  esac
}

need_root() {
  [ -n "$TEST_ROOT" ] || [ "$(id -u)" -eq 0 ] || die "请使用 root 权限运行本脚本。"
}

need_state() {
  [ -f "$STATE_FILE" ] || die "未找到 ${STATE_FILE}，请先执行安装。"
}

usage() {
  cat <<EOF
用法: bash install-singbox.sh [install|panel|upgrade] [选项]
  vless=端口 / tuic=端口 / ss2022=端口 / snell=端口   安装时创建直出节点
  -y                                                   静默使用预设密钥与默认 SNI
EOF
}

ACTION=""
CLI_YES=0
CLI_NODE_ARGS=0
CLI_VLESS_PORT=""
CLI_TUIC_PORT=""
CLI_SS2022_PORT=""
CLI_SNELL_PORT=""

set_action() {
  if [ -n "$ACTION" ] && [ "$ACTION" != "$1" ]; then
    usage; exit 1
  fi
  ACTION="$1"
}

validate_cli_port() {
  local arg="$1" val="$2"
  if [ -z "$val" ] || ! [[ "$val" =~ ^[0-9]+$ ]]; then
    err "端口参数必须为 0 或 ${MIN_NODE_PORT}-65535: $arg"
    exit 1
  fi
  if [ "$val" != "0" ] && ( [ "$val" -lt "$MIN_NODE_PORT" ] || [ "$val" -gt 65535 ] ); then
    err "端口参数超出范围 (${MIN_NODE_PORT}-65535): $arg"
    exit 1
  fi
}

for arg in "$@"; do
  case "$arg" in
    install|panel|upgrade) set_action "$arg" ;;
    -y|--yes) CLI_YES=1 ;;
    vless=*) CLI_VLESS_PORT="${arg#vless=}"; validate_cli_port "$arg" "$CLI_VLESS_PORT"; CLI_NODE_ARGS=1 ;;
    tuic=*) CLI_TUIC_PORT="${arg#tuic=}"; validate_cli_port "$arg" "$CLI_TUIC_PORT"; CLI_NODE_ARGS=1 ;;
    ss2022=*) CLI_SS2022_PORT="${arg#ss2022=}"; validate_cli_port "$arg" "$CLI_SS2022_PORT"; CLI_NODE_ARGS=1 ;;
    snell=*) CLI_SNELL_PORT="${arg#snell=}"; validate_cli_port "$arg" "$CLI_SNELL_PORT"; CLI_NODE_ARGS=1 ;;
    -h|--help) usage; exit 0 ;;
    *) err "未知参数: $arg"; usage; exit 1 ;;
  esac
done
if [ -z "$ACTION" ]; then
  if [ "$CLI_NODE_ARGS" = 1 ] || [ "$CLI_YES" = 1 ] || [ ! -f "$STATE_FILE" ]; then
    ACTION="install"
  else
    ACTION="panel"
  fi
fi

# -------------------------
# 系统检测与依赖安装
# -------------------------
OS_ID="unknown"
PKG_MANAGER="none"
SERVICE_MANAGER="none"

detect_runtime() {
  if [ -r /etc/os-release ]; then
    OS_ID="$(
      # shellcheck disable=SC1091
      . /etc/os-release
      printf '%s' "${ID:-unknown}"
    )"
  fi
  if command -v apt-get >/dev/null 2>&1; then PKG_MANAGER="apt"
  elif command -v dnf >/dev/null 2>&1; then PKG_MANAGER="dnf"
  elif command -v yum >/dev/null 2>&1; then PKG_MANAGER="yum"
  elif command -v apk >/dev/null 2>&1; then PKG_MANAGER="apk"
  fi
  if [ -n "$TEST_ROOT" ]; then
    SERVICE_MANAGER="test"
  elif [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    SERVICE_MANAGER="systemd"
  elif command -v rc-service >/dev/null 2>&1 && command -v rc-update >/dev/null 2>&1; then
    SERVICE_MANAGER="openrc"
  fi
}

pkg_install() {
  case "$PKG_MANAGER" in
    apt) DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$@" ;;
    dnf) dnf install -y -q "$@" ;;
    yum) yum install -y -q "$@" ;;
    apk) apk add --no-cache "$@" ;;
    *) return 1 ;;
  esac
}

install_deps() {
  [ -z "$TEST_ROOT" ] || return 0
  local tool
  local -a pkgs=()
  for tool in curl tar jq flock ss; do
    command -v "$tool" >/dev/null 2>&1 && continue
    case "$tool-$PKG_MANAGER" in
      flock-apk) pkgs+=(flock) ;;
      flock-*) pkgs+=(util-linux) ;;
      ss-dnf|ss-yum) pkgs+=(iproute) ;;
      ss-*) pkgs+=(iproute2) ;;
      *) pkgs+=("$tool") ;;
    esac
  done
  if [ ! -s /etc/ssl/certs/ca-certificates.crt ] && [ ! -s /etc/pki/tls/certs/ca-bundle.crt ] && [ ! -s /etc/ssl/cert.pem ]; then
    pkgs+=(ca-certificates)
  fi
  [ "${#pkgs[@]}" -gt 0 ] || return 0
  pkg_install "${pkgs[@]}" || warn "部分依赖安装失败，请检查包管理器。"
}

normalize_arch() {
  case "$(uname -m)" in
    x86_64|amd64) echo "amd64" ;;
    aarch64|arm64) echo "arm64" ;;
    *) die "不支持的 CPU 架构: $(uname -m)" ;;
  esac
}

ensure_singbox_user() {
  [ -z "$TEST_ROOT" ] || return 0
  local nologin="/usr/sbin/nologin"
  [ -x "$nologin" ] || nologin="/sbin/nologin"
  [ -x "$nologin" ] || nologin="/bin/false"
  if ! getent group sing-box >/dev/null 2>&1; then
    groupadd -r sing-box 2>/dev/null || addgroup -S sing-box 2>/dev/null || true
  fi
  if ! id -u sing-box >/dev/null 2>&1; then
    useradd -r -g sing-box -s "$nologin" -d "$CORE_DATA_DIR" sing-box 2>/dev/null \
      || adduser -S -D -H -G sing-box -s "$nologin" sing-box 2>/dev/null || true
  fi
}

ensure_dirs() {
  ensure_singbox_user || return 1
  mkdir -p "$CONFIG_DIR" "$CERT_DIR" "$CORE_DATA_DIR" "$CORE_LOG_DIR" "$(dirname "$CORE_PID_FILE")" "$(dirname "$INFO_FILE")" || return 1
  chmod 750 "$CONFIG_DIR" "$CERT_DIR" "$CORE_DATA_DIR" "$CORE_LOG_DIR" || return 1
  if [ -z "$TEST_ROOT" ]; then
    id -u sing-box >/dev/null || die "未能创建 sing-box 服务用户。"
    chown root:sing-box "$CONFIG_DIR" "$CERT_DIR" || die "无法设置配置目录权限。"
    chown sing-box:sing-box "$CORE_DATA_DIR" "$CORE_LOG_DIR" || die "无法设置服务目录权限。"
  fi
}

# -------------------------
# 二进制校验与 GitHub Release 下载
# -------------------------
resolve_singbox_bin() {
  if [ -x "$CORE_BIN_FILE" ]; then echo "$CORE_BIN_FILE"
  elif command -v sing-box >/dev/null 2>&1; then command -v sing-box; fi
}

singbox_bin_works() {
  local bin="${1:-$(resolve_singbox_bin)}" out
  [ -n "$bin" ] && [ -x "$bin" ] || return 1
  out="$("$bin" version 2>/dev/null)" || return 1
  printf '%s\n' "$out" | grep -q 'with_quic' && printf '%s\n' "$out" | grep -q 'with_utls'
}

singbox_plus_works() {
  local bin="${1:-$SINGBOX_PLUS_BIN}"
  local help
  [ -x "$bin" ] && "$bin" version >/dev/null 2>&1 || return 1
  help="$("$bin" --help 2>/dev/null)" || return 1
  [[ "$help" == *"  state node-add-batch "* && "$help" == *"  config "* \
    && "$help" == *"--random-short-id"* && "$help" == *"--random-tuic-pass"* \
    && "$help" == *"--random-ss2022-key"* && "$help" == *"--random-psk"* ]]
}

singbox_plus_current_version() {
  local bin="${1:-$SINGBOX_PLUS_BIN}" ver=""
  [ -n "$bin" ] && [ -x "$bin" ] || return 0
  ver="$("$bin" version 2>/dev/null | head -n 1 | awk '{print ($2 != "" ? $2 : $1)}' || true)"
  printf '%s\n' "${ver#v}"
}

valid_version() { [[ "${1:-}" =~ ^[0-9]+\.[0-9]+\.[0-9]+([-.][0-9A-Za-z.]+)?$ ]]; }

get_latest_version() {
  local repo="${1:-$SINGBOX_REPO}" prefix="${2:-v}" version="" esc_prefix=""
  esc_prefix="${prefix//./\\.}"
  if command -v jq >/dev/null 2>&1; then
    version="$(curl -fsSL --max-time 15 "https://api.github.com/repos/${repo}/releases?per_page=100" 2>/dev/null \
      | jq -r '.[] | select((.draft | not) and (.prerelease | not)) | .tag_name' 2>/dev/null \
      | grep -oE "^${esc_prefix}[0-9]+\.[0-9]+\.[0-9]+(\.[0-9]+)?$" \
      | sed "s/^${esc_prefix}//" \
      | sort -t. -k1,1n -k2,2n -k3,3n -k4,4n | tail -n 1 || true)"
  fi
  if ! valid_version "$version" && [ "$prefix" = "v" ]; then
    version="$(curl -fsSL -o /dev/null -w '%{url_effective}' --max-time 15 "https://github.com/${repo}/releases/latest" 2>/dev/null \
      | grep -oE "/tag/${esc_prefix}[0-9]+\.[0-9]+\.[0-9]+(\.[0-9]+)?$" \
      | sed "s|^/tag/${esc_prefix}||" || true)"
  fi
  if ! valid_version "$version"; then
    version="$(curl -fsSL --max-time 15 "https://github.com/${repo}/tags" 2>/dev/null \
      | grep -oE "/releases/tag/${esc_prefix}[0-9]+\.[0-9]+\.[0-9]+(\.[0-9]+)?\"" \
      | sed "s|^/releases/tag/${esc_prefix}||; s|\"$||" \
      | sort -t. -k1,1n -k2,2n -k3,3n -k4,4n | tail -n 1 || true)"
  fi
  valid_version "$version" || version=""
  echo "$version"
}

get_latest_singbox_plus_version() {
  get_latest_version "$SINGBOX_PLUS_REPO" "singbox-plus-v"
}

activate_binary() {
  local src="$1" dest="$2" ver="$3" stage="$2.new.$WORK_TAG" actual
  install -m 755 "$src" "$stage" || return 1
  if [ "$dest" = "$CORE_BIN_FILE" ]; then
    singbox_bin_works "$stage" || return 1
    actual="$("$stage" version | awk 'NR==1{print $3}')"
    if [ -s "$CONFIG_FILE" ]; then
      "$stage" -D "$CORE_DATA_DIR" -c "$CONFIG_FILE" check || return 1
    fi
  else
    singbox_plus_works "$stage" || return 1
    actual="$(singbox_plus_current_version "$stage")"
  fi
  [ "$actual" = "$ver" ] || { err "下载程序版本与请求不符。"; return 1; }
  if [ -n "$CANDIDATES" ]; then
    mv -f "$stage" "$CANDIDATES/$(basename "$dest")" || return 1
    printf '%s' "$ver" > "$CANDIDATES/$(basename "$dest").version"
    return 0
  fi
  mv -f "$stage" "$dest"
}

release_checksum() {
  awk -v f="$1" '{n=$2; sub(/^\*/,"",n); sub(/^\.\//,"",n); if (n==f) {print $1; exit}}' "$2"
}

install_github_release() {
  local kind="$1" arch version tag_prefix repo fallback bin_name dest fatal=0
  local base tar_name tmp_dir tar_file sums_file expect actual found_bin

  if [ "$kind" = "core" ]; then
    repo="$SINGBOX_REPO"; tag_prefix="v"; fallback="$SINGBOX_FALLBACK_VERSION"
    bin_name="sing-box"; dest="$CORE_BIN_FILE"
    version="${SINGBOX_VERSION:-$(get_latest_version "$SINGBOX_REPO" "v")}"; fatal=1
  else
    [ -z "$TEST_ROOT" ] || { err "隔离测试模式禁止联网下载 singbox-plus。"; return 1; }
    repo="$SINGBOX_PLUS_REPO"; tag_prefix="singbox-plus-v"; fallback="$SINGBOX_PLUS_FALLBACK_VERSION"
    bin_name="singbox-plus"; dest="$SINGBOX_PLUS_BIN"
    version="${SINGBOX_PLUS_VERSION:-$(get_latest_singbox_plus_version)}"
  fi

  arch="$(normalize_arch)"
  tmp_dir="$(new_work_dir)" || return 1
  TEMP_DIRS+=("$tmp_dir")
  if ! valid_version "$version"; then
    warn "无法获取 ${bin_name} 最新版本号，使用默认 ${fallback}。"
    version="$fallback"
  fi
  tar_name="${bin_name}-${version}-linux-${arch}.tar.gz"
  base="https://github.com/${repo}/releases/download/${tag_prefix}${version}"
  tar_file="${tmp_dir}/${tar_name}"
  sums_file="${tmp_dir}/SHA256SUMS"

  _fail_dl() {
    rm -rf "$tmp_dir"
    if [ "$fatal" = 1 ]; then die "$1"; fi
    err "$1"; return 1
  }

  info "正在下载 ${bin_name} ${version} / ${arch}"
  curl --proto '=https' --tlsv1.2 -fL --connect-timeout 10 --max-time 300 --retry 3 -o "$tar_file" "${base}/${tar_name}" \
    || { _fail_dl "${bin_name} 下载失败：${base}/${tar_name}"; return 1; }
  curl --proto '=https' --tlsv1.2 -fsSL --connect-timeout 10 --max-time 30 --retry 2 -o "$sums_file" "${base}/SHA256SUMS" \
    || { _fail_dl "无法下载 ${bin_name} SHA256SUMS 校验文件，已拒绝安装。"; return 1; }

  expect="$(release_checksum "$tar_name" "$sums_file")"
  actual="$(sha256sum "$tar_file" | awk '{print $1}')"
  if ! [[ "$expect" =~ ^[0-9a-fA-F]{64}$ ]] || [ "${expect,,}" != "${actual,,}" ]; then
    _fail_dl "${bin_name} SHA256 校验失败。"
    return 1
  fi
  tar -xzf "$tar_file" -C "$tmp_dir" || { _fail_dl "${bin_name} 解压失败。"; return 1; }
  found_bin="$(find "$tmp_dir" -type f -name "$bin_name" | head -n 1)"
  [ -n "$found_bin" ] || { _fail_dl "下载包里未找到 ${bin_name} 可执行文件。"; return 1; }
  mkdir -p "$(dirname "$dest")" || { rm -rf "$tmp_dir"; return 1; }
  activate_binary "$found_bin" "$dest" "$version" || { _fail_dl "${bin_name} 校验失败。"; return 1; }
  rm -rf "$tmp_dir"
  hash -r 2>/dev/null || true
  ok "${bin_name} ${version} 校验完成。"
}

ensure_singbox_plus() {
  local force="${1:-}"
  if [ "$force" != "force" ] && singbox_plus_works "$SINGBOX_PLUS_BIN"; then return 0; fi
  install_github_release plus
}

prepare_releases() {
  local force="$1" cur_ver="" latest_ver=""
  CANDIDATES="$(new_work_dir)" || return 1
  if [ "$force" = force ] || ! singbox_bin_works; then install_github_release core || return 1; fi
  if ! singbox_plus_works; then
    install_github_release plus || return 1
  elif [ "$force" != install ]; then
    cur_ver="$(singbox_plus_current_version)"
    latest_ver="${SINGBOX_PLUS_VERSION:-$(get_latest_singbox_plus_version)}"
    if valid_version "$latest_ver" && [ "$cur_ver" != "$latest_ver" ]; then
      SINGBOX_PLUS_VERSION="$latest_ver" install_github_release plus || return 1
    fi
  fi
  PREPARED="$CANDIDATES"
  CANDIDATES=""
}

install_prepared_binaries() {
  [ -n "$PREPARED" ] || return 0
  local name dest restart_agent=0
  if [ -f "$PREPARED/singbox-plus" ] && agent_binding_present && agent_service_is_active; then restart_agent=1; fi
  for name in sing-box singbox-plus; do
    [ -f "$PREPARED/$name" ] || continue
    dest="$CORE_BIN_FILE"
    [ "$name" = "singbox-plus" ] && dest="$SINGBOX_PLUS_BIN"
    mkdir -p "$(dirname "$dest")"
    install -m 755 "$PREPARED/$name" "$dest.new.$WORK_TAG" && mv -f "$dest.new.$WORK_TAG" "$dest" || return 1
  done
  rm -rf "$PREPARED"
  PREPARED=""
  if [ "$restart_agent" = 1 ]; then agent_service_start || return 1; fi
}

state_cli() {
  ensure_singbox_plus || return 1
  "$SINGBOX_PLUS_BIN" state "$1" --state "$STATE_FILE" "${@:2}"
}

config_cli() {
  ensure_singbox_plus || return 1
  "$SINGBOX_PLUS_BIN" config "$@"
}

agent_cli() {
  ensure_singbox_plus || return 1
  "$SINGBOX_PLUS_BIN" agent "$@" --config "$AGENT_CONFIG_FILE"
}

# -------------------------
# 服务管理（systemd / OpenRC / test）
# -------------------------
systemd_uses_unit_start_limit() {
  local ver
  ver="$(systemctl --version 2>/dev/null | awk 'NR==1{print $2}' || true)"
  ! { [[ "$ver" =~ ^[0-9]+$ ]] && [ "$ver" -lt 230 ]; }
}

openrc_has_supervise_daemon() { command -v supervise-daemon >/dev/null 2>&1; }

write_unit_file() {
  local path="$1" mode="$2" content="$3" tmp
  mkdir -p "$(dirname "$path")"
  tmp="$(mktemp "${path}.XXXXXX")"
  printf '%s' "$content" > "$tmp"
  chmod "$mode" "$tmp"
  mv -f "$tmp" "$path"
}

ensure_singbox_service() {
  [ "$SERVICE_MANAGER" != "test" ] || {
    mkdir -p "$CONFIG_DIR" "$(dirname "$CORE_SYSTEMD_FILE")"
    printf '[Service]\nRestart=always\n' > "$CORE_SYSTEMD_FILE"
    return 0
  }
  local sb_bin unit_limit="" svc_limit=""
  sb_bin="$(resolve_singbox_bin)"
  [ -n "$sb_bin" ] || die "未找到 sing-box 可执行文件。"
  if [ "$SERVICE_MANAGER" = "systemd" ]; then
    if systemd_uses_unit_start_limit; then unit_limit=$'StartLimitIntervalSec=0\n'
    else svc_limit=$'StartLimitInterval=0\n'; fi
    write_unit_file "$CORE_SYSTEMD_FILE" 644 "[Unit]
Description=sing-box service
After=network-online.target
Wants=network-online.target
${unit_limit}[Service]
Type=simple
User=sing-box
Group=sing-box
UMask=0027
ExecStart=${SINGBOX_PLUS_BIN} wrap --dir ${CORE_LOG_DIR} --name sing-box.log --max 4M --keep 2 -- ${sb_bin} -D ${CORE_DATA_DIR} -c ${CONFIG_FILE} run
Restart=always
RestartSec=5s
${svc_limit}LimitNOFILE=1048576
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
[Install]
WantedBy=multi-user.target
"
    systemctl daemon-reload 2>/dev/null || true
  elif [ "$SERVICE_MANAGER" = "openrc" ]; then
    local sup='command_background="yes"'
    openrc_has_supervise_daemon && sup=$'supervisor="supervise-daemon"\nrespawn_delay=5\nrespawn_max=0'
    write_unit_file "$CORE_OPENRC_FILE" 755 "#!/sbin/openrc-run
description=\"sing-box service\"
${sup}
command=\"${SINGBOX_PLUS_BIN}\"
command_args=\"wrap --dir ${CORE_LOG_DIR} --name sing-box.log --max 4M --keep 2 -- ${sb_bin} -D ${CORE_DATA_DIR} -c ${CONFIG_FILE} run\"
command_user=\"sing-box:sing-box\"
pidfile=\"${CORE_PID_FILE}\"
depend() { need net; after firewall; }
"
  fi
}

install_agent_service() {
  [ "$SERVICE_MANAGER" != "test" ] || return 0
  if [ "$SERVICE_MANAGER" = "systemd" ]; then
    write_unit_file "$AGENT_SYSTEMD_FILE" 644 "[Unit]
Description=sing-box center agent
After=network-online.target
Wants=network-online.target
ConditionPathExists=${AGENT_CONFIG_FILE}
[Service]
Type=simple
User=root
Group=root
UMask=0077
ExecStart=${SINGBOX_PLUS_BIN} agent run --config ${AGENT_CONFIG_FILE}
Restart=on-failure
RestartSec=5s
NoNewPrivileges=true
[Install]
WantedBy=multi-user.target
"
    systemctl daemon-reload 2>/dev/null || true
  elif [ "$SERVICE_MANAGER" = "openrc" ]; then
    local sup='command_background="yes"'
    local cmd="$SINGBOX_PLUS_BIN" args="agent run --config ${AGENT_CONFIG_FILE}"
    # supervise-daemon retries even clean exits without rerunning start_pre.
    if openrc_has_supervise_daemon; then
      sup=$'supervisor="supervise-daemon"\nrespawn_delay=5\nrespawn_max=1\nrespawn_period=30'
      cmd=/bin/sh
      args="-c 'test -s ${AGENT_CONFIG_FILE} || exit 0; exec ${SINGBOX_PLUS_BIN} $args'"
    fi
    write_unit_file "$AGENT_OPENRC_FILE" 755 "#!/sbin/openrc-run
description=\"sing-box center agent\"
${sup}
command=\"${cmd}\"
command_args=\"${args}\"
pidfile=\"${AGENT_PID_FILE}\"
umask=\"0077\"
start_pre() { [ -s \"${AGENT_CONFIG_FILE}\" ]; }
depend() { need net; after firewall; }
"
  fi
}

failover_configured() {
  if [ -f "$STATE_FILE" ] && command -v jq >/dev/null 2>&1; then
    jq -e 'any(.nodes[]?; .outbound_type == "landing" and ((.backup_landing_id // "") != ""))' "$STATE_FILE" >/dev/null 2>&1
  else
    [ -f "$CONFIG_FILE" ] && grep -q '"failover-' "$CONFIG_FILE" 2>/dev/null
  fi
}

install_failover_bundle() {
  [ "$SERVICE_MANAGER" != "test" ] || return 0
  ensure_singbox_plus || return 1
  mkdir -p "$(dirname "$FAILOVER_STATUS_FILE")"
  if [ "$SERVICE_MANAGER" = "systemd" ]; then
    write_unit_file "$FAILOVER_SYSTEMD_FILE" 644 "[Unit]
Description=sing-box landing failover monitor
After=network-online.target sing-box.service
[Service]
Type=simple
ExecStart=${SINGBOX_PLUS_BIN} failover --config ${CONFIG_FILE} --status ${FAILOVER_STATUS_FILE}
Restart=always
RestartSec=5s
[Install]
WantedBy=multi-user.target
"
    systemctl daemon-reload 2>/dev/null || true
  elif [ "$SERVICE_MANAGER" = "openrc" ]; then
    local sup='command_background="yes"'
    openrc_has_supervise_daemon && sup=$'supervisor="supervise-daemon"\nrespawn_delay=5\nrespawn_max=0'
    write_unit_file "$FAILOVER_OPENRC_FILE" 755 "#!/sbin/openrc-run
description=\"sing-box landing failover monitor\"
${sup}
command=\"${SINGBOX_PLUS_BIN}\"
command_args=\"failover --config ${CONFIG_FILE} --status ${FAILOVER_STATUS_FILE}\"
pidfile=\"${FAILOVER_PID_FILE}\"
depend() { need net; }
"
  fi
}

enable_named_service() {
  local svc="$1"
  case "$SERVICE_MANAGER" in
    systemd) systemctl enable "$svc" >/dev/null 2>&1 ;;
    openrc) rc-update add "$svc" default >/dev/null 2>&1 ;;
    test) mkdir -p "$CONFIG_DIR"; touch "$CONFIG_DIR/test-enabled-$svc" ;;
    *) return 1 ;;
  esac
}

disable_named_service() {
  local svc="$1"
  case "$SERVICE_MANAGER" in
    systemd) systemctl disable "$svc" >/dev/null 2>&1 ;;
    openrc) rc-update del "$svc" default >/dev/null 2>&1 ;;
    test) rm -f "$CONFIG_DIR/test-enabled-$svc" ;;
    *) return 1 ;;
  esac
}

is_named_service_enabled() {
  local svc="$1"
  case "$SERVICE_MANAGER" in
    systemd) systemctl is-enabled --quiet "$svc" 2>/dev/null ;;
    openrc) rc-update show default 2>/dev/null | grep -qw "$svc" ;;
    test) [ -f "$CONFIG_DIR/test-enabled-$svc" ] ;;
    *) return 1 ;;
  esac
}

is_named_service_autorespawn() {
  local sys_file="$1" orc_file="$2"
  if [ -f "$sys_file" ] && grep -qE '^Restart=(always|on-failure)$' "$sys_file"; then return 0; fi
  if [ -f "$orc_file" ] && grep -q 'supervise-daemon' "$orc_file"; then return 0; fi
  return 1
}

service_enable() { enable_named_service sing-box; }
service_disable() { disable_named_service sing-box; }

pid_alive() {
  local pidf="$1" pid
  [ -s "$pidf" ] || return 1
  pid="$(cat "$pidf" 2>/dev/null || true)"
  [[ "$pid" =~ ^[0-9]+$ ]] && kill -0 "$pid" 2>/dev/null
}

stop_pid() {
  local pidf="$1" pid
  if pid_alive "$pidf"; then
    pid="$(cat "$pidf")"
    kill "$pid" 2>/dev/null || true
    sleep 0.3
    pid_alive "$pidf" && kill -9 "$pid" 2>/dev/null || true
  fi
  rm -f "$pidf"
}

start_bg() {
  local pidf="$1"
  shift
  stop_pid "$pidf"
  mkdir -p "$(dirname "$pidf")"
  nohup "$@" </dev/null >/dev/null 2>&1 &
  echo $! > "$pidf"
}

stop_failover_service() {
  case "$SERVICE_MANAGER" in
    systemd) systemctl stop singbox-failover 2>/dev/null || true ;;
    openrc) rc-service singbox-failover stop 2>/dev/null || true ;;
    none) stop_pid "$FAILOVER_PID_FILE" ;;
    test) rm -f "${TEST_ROOT}/run/test-failover-running" ;;
  esac
}

sync_failover_service() {
  if failover_configured; then
    install_failover_bundle || return 1
    case "$SERVICE_MANAGER" in
      systemd)
        systemctl enable singbox-failover >/dev/null 2>&1 || true
        systemctl restart singbox-failover || return 1
        ;;
      openrc)
        rc-update add singbox-failover default >/dev/null 2>&1 || true
        rc-service singbox-failover restart || return 1
        ;;
      none)
        ensure_singbox_plus || return 1
        start_bg "$FAILOVER_PID_FILE" "$SINGBOX_PLUS_BIN" failover --config "$CONFIG_FILE" --status "$FAILOVER_STATUS_FILE"
        ;;
      test)
        mkdir -p "${TEST_ROOT}/run"
        : > "${TEST_ROOT}/run/test-failover-running"
        ;;
    esac
  else
    stop_failover_service
    disable_named_service singbox-failover 2>/dev/null || true
  fi
}

is_singbox_running() {
  case "$SERVICE_MANAGER" in
    systemd) systemctl is-active --quiet sing-box 2>/dev/null ;;
    openrc) rc-service sing-box status >/dev/null 2>&1 ;;
    none) pid_alive "$CORE_PID_FILE" ;;
    test) [ -f "${TEST_ROOT}/run/test-singbox-running" ] ;;
    *) return 1 ;;
  esac
}

service_stop() {
  case "$SERVICE_MANAGER" in
    systemd) systemctl stop sing-box 2>/dev/null || true ;;
    openrc) rc-service sing-box stop 2>/dev/null || true ;;
    none) stop_pid "$CORE_PID_FILE" ;;
    test) rm -f "${TEST_ROOT}/run/test-singbox-running" ;;
  esac
}

service_restart() {
  local sb_bin=""
  case "$SERVICE_MANAGER" in
    systemd) systemctl restart sing-box ;;
    openrc) rc-service sing-box restart ;;
    none)
      ensure_singbox_plus || return 1
      sb_bin="$(resolve_singbox_bin)"
      [ -n "$sb_bin" ] || { err "未找到 sing-box 可执行文件。"; return 1; }
      mkdir -p "$CORE_LOG_DIR" "$CORE_DATA_DIR"
      start_bg "$CORE_PID_FILE" "$SINGBOX_PLUS_BIN" wrap --dir "$CORE_LOG_DIR" --name sing-box.log --max 4M --keep 2 -- "$sb_bin" -D "$CORE_DATA_DIR" -c "$CONFIG_FILE" run
      sleep 0.3
      pid_alive "$CORE_PID_FILE"
      ;;
    test) mkdir -p "${TEST_ROOT}/run"; : > "${TEST_ROOT}/run/test-singbox-running" ;;
    *) return 1 ;;
  esac
}

agent_service_is_active() {
  case "$SERVICE_MANAGER" in
    systemd) systemctl is-active --quiet singbox-agent 2>/dev/null ;;
    openrc) rc-service singbox-agent status >/dev/null 2>&1 ;;
    none) pid_alive "$AGENT_PID_FILE" ;;
    test) [ -f "$AGENT_DATA_DIR/test-running" ] ;;
    *) return 1 ;;
  esac
}

agent_service_stop() {
  case "$SERVICE_MANAGER" in
    systemd) systemctl stop singbox-agent 2>/dev/null || true ;;
    openrc) rc-service singbox-agent stop 2>/dev/null || true ;;
    none) stop_pid "$AGENT_PID_FILE" ;;
    test) rm -f "$AGENT_DATA_DIR/test-running" ;;
  esac
}

agent_service_start() {
  case "$SERVICE_MANAGER" in
    systemd) systemctl enable singbox-agent >/dev/null 2>&1 || true; systemctl restart singbox-agent ;;
    openrc) rc-update add singbox-agent default >/dev/null 2>&1 || true; rc-service singbox-agent restart ;;
    none)
      ensure_singbox_plus || return 1
      start_bg "$AGENT_PID_FILE" "$SINGBOX_PLUS_BIN" agent run --config "$AGENT_CONFIG_FILE"
      sleep 0.2
      pid_alive "$AGENT_PID_FILE"
      ;;
    test) mkdir -p "$AGENT_DATA_DIR"; : > "$AGENT_DATA_DIR/test-running" ;;
    *) return 1 ;;
  esac
}

agent_service_disable() {
  agent_service_stop
  disable_named_service singbox-agent || true
}

agent_binding_present() {
  [ -s "$AGENT_CONFIG_FILE" ] && grep -q '"node_token"' "$AGENT_CONFIG_FILE" 2>/dev/null
}

# -------------------------
# 公网 IP / 地区检测
# -------------------------
detect_public_ip() {
  local fam="$1" url ip=""
  for url in "https://api${fam}.ipify.org" "https://ifconfig.co" "https://ipv${fam}.icanhazip.com"; do
    ip="$(curl "-${fam}" -fsSL --max-time 6 "$url" 2>/dev/null | tr -d '[:space:]' || true)"
    if [ -n "$ip" ]; then printf '%s\n' "$ip"; return 0; fi
  done
  return 1
}

country_to_name() {
  local code="${1:-}"
  code="${code^^}"
  case "$code" in
    SG) echo "🇸🇬|新加坡" ;; HK) echo "🇭🇰|香港" ;; TW) echo "🇹🇼|台湾" ;;
    JP) echo "🇯🇵|日本" ;; KR) echo "🇰🇷|韩国" ;; MY) echo "🇲🇾|马来西亚" ;;
    TH) echo "🇹🇭|泰国" ;; VN) echo "🇻🇳|越南" ;; US) echo "🇺🇸|美国" ;;
    CA) echo "🇨🇦|加拿大" ;; GB|UK) echo "🇬🇧|英国" ;; DE) echo "🇩🇪|德国" ;;
    FR) echo "🇫🇷|法国" ;; NL) echo "🇳🇱|荷兰" ;; FI) echo "🇫🇮|芬兰" ;;
    SE) echo "🇸🇪|瑞典" ;; AU) echo "🇦🇺|澳大利亚" ;; IN) echo "🇮🇳|印度" ;;
    CN) echo "🇨🇳|中国" ;; RU) echo "🇷🇺|俄罗斯" ;; *) echo "🌐|${code:-未知}" ;;
  esac
}

detect_location() {
  local ip="${1:-}" cc="" url
  for url in \
    "https://ipinfo.io/${ip}/country" \
    "https://ipapi.co/${ip}/country/" \
    "http://ip-api.com/line/${ip}?fields=countryCode"; do
    cc="$(curl -fsSL --max-time 6 "$url" 2>/dev/null | tr -d '[:space:]' || true)"
    if [[ "$cc" =~ ^[A-Za-z]{2}$ ]]; then
      break
    fi
    cc=""
  done
  if [ -z "$cc" ]; then cc="XX"; fi
  printf '%s|%s\n' "${cc^^}" "$(country_to_name "$cc")"
}

resolve_host_ip() {
  local host="$1" ip=""
  [ -n "$host" ] || return 1
  if [[ "$host" == *:* || "$host" =~ ^[0-9]+(\.[0-9]+){3}$ ]]; then
    printf '%s\n' "$host"
    return 0
  fi
  if command -v getent >/dev/null 2>&1; then
    ip="$(getent ahosts "$host" 2>/dev/null | awk 'NR==1{print $1}' || true)"
    [ -n "$ip" ] || ip="$(getent hosts "$host" 2>/dev/null | awk 'NR==1{print $1}' || true)"
  fi
  if [ -z "$ip" ] && command -v dig >/dev/null 2>&1; then
    ip="$(dig +short "$host" A "$host" AAAA 2>/dev/null | grep -E '^[0-9a-fA-F:.]+$' | head -n 1 || true)"
  fi
  if [ -z "$ip" ] && command -v host >/dev/null 2>&1; then
    ip="$(host "$host" 2>/dev/null | awk '/has (IPv6 )?address/{print $NF; exit}' || true)"
  fi
  if [ -z "$ip" ] && command -v nslookup >/dev/null 2>&1; then
    ip="$(nslookup "$host" 2>/dev/null | awk '/^Address( [0-9]+)?: /{addr=$NF} END{print addr}' || true)"
  fi
  [ -n "$ip" ] || return 1
  printf '%s\n' "$ip"
}

detect_landing_display() {
  local server="${1:-}" target cc flag loc
  [ -n "$server" ] || return 0
  target="$(resolve_host_ip "$server" || true)"
  [ -n "$target" ] || return 0
  IFS='|' read -r cc flag loc <<<"$(detect_location "$target")"
  if [ -n "$cc" ] && [ "$cc" != "XX" ]; then
    printf '%s%s：%s\n' "$flag" "$loc" "$server"
  fi
}

# 按两位国家码选择默认 SNI（Reality 与 TUIC 共用）
default_sni_for_country() {
  local code
  code="$(printf '%s' "${1:-}" | tr -d '[:space:]' | tr '[:lower:]' '[:upper:]')"
  case "$code" in
    JP) echo "www.yahoo.co.jp" ;;
    SG) echo "www.grab.com" ;;
    KR) echo "www.naver.com" ;;
    HK) echo "www.hku.hk" ;;
    US) echo "www.airbnb.com" ;;
    TW) echo "www.gskill.com" ;;
    *)  echo "${DEFAULT_SNI:-www.python.org}" ;;
  esac
}

# -------------------------
# 备份 / 下载 / 快捷入口
# -------------------------
migrate_agent_service() {
  local content
  case "$SERVICE_MANAGER" in
    systemd)
      grep -Fxq "ExecStart=${SINGBOX_PLUS_BIN} agent run --config ${AGENT_CONFIG_FILE}" "$AGENT_SYSTEMD_FILE" 2>/dev/null || return 0
      grep -qx 'Restart=always' "$AGENT_SYSTEMD_FILE" || return 0
      # Preserve local unit settings when updating an existing installation.
      content="$(sed -e "s|^\\[Unit\\]$|[Unit]\\nConditionPathExists=${AGENT_CONFIG_FILE}|" -e 's/^Restart=always$/Restart=on-failure/' "$AGENT_SYSTEMD_FILE")" || return 1
      write_unit_file "$AGENT_SYSTEMD_FILE" 644 "$content"$'\n' || return 1
      systemctl daemon-reload || return 1
      ;;
    openrc)
      grep -Fxq "command_args=\"agent run --config ${AGENT_CONFIG_FILE}\"" "$AGENT_OPENRC_FILE" 2>/dev/null || return 0
      grep -qx 'description="sing-box center agent"' "$AGENT_OPENRC_FILE" || return 0
      grep -q '^start_pre()' "$AGENT_OPENRC_FILE" && return 0
      install_agent_service || return 1
      ;;
    *) return 0 ;;
  esac
  [ -f "$AGENT_CONFIG_FILE" ] || agent_service_disable
}

backup_upgrade() {
  [ -f "$STATE_FILE" ] || [ -s "$AGENT_CONFIG_FILE" ] || [ -f "$CONFIG_FILE" ] || return 0
  local dir file active=0 rc=0
  local -a old_backups=()
  mkdir -p "$CONFIG_DIR/backups" && chmod 700 "$CONFIG_DIR/backups" || return 1
  dir="$(mktemp -d "$CONFIG_DIR/backups/upgrade.XXXXXXXX")" || return 1
  if agent_service_is_active; then
    active=1; agent_service_stop
    agent_service_is_active && { err "无法暂停 Agent，已取消升级。"; return 1; }
  fi
  (
    copy_backup() {
      local src="$1"
      [ -f "$src" ] || return 0
      mkdir -p "$dir$(dirname "$src")" && cp -p "$src" "$dir$src"
    }
    for file in "$AGENT_CONFIG_FILE" "$AGENT_DATA_DIR/state.json" "$CONFIG_FILE" "$STATE_FILE" "$CERT_DIR"/* "$INSTALLER_FILE" "$CORE_BIN_FILE" "$SINGBOX_PLUS_BIN" "$AGENT_SYSTEMD_FILE" "$AGENT_OPENRC_FILE" "$CORE_SYSTEMD_FILE" "$CORE_OPENRC_FILE"; do
      copy_backup "$file" || exit 1
    done
  ) || rc=1
  # Migrate the old managed unit after backing it up and before resuming the agent.
  if [ "$rc" = 0 ] && [ -f "$STATE_FILE" ]; then
    migrate_agent_service || rc=1
  fi
  if [ "$active" = 1 ] && [ -s "$AGENT_CONFIG_FILE" ]; then agent_service_start || rc=1; fi
  [ "$rc" = 0 ] || { err "升级备份失败，请检查 $dir"; return 1; }
  mapfile -t old_backups < <(ls -1dt "$CONFIG_DIR/backups"/upgrade.* 2>/dev/null || true)
  if [ "${#old_backups[@]}" -gt 3 ]; then
    rm -rf -- "${old_backups[@]:3}"
  fi
  info "升级备份保存在 $dir"
  UPGRADE_BACKUP="$dir"
  if [ ! -f "$STATE_FILE" ] && { [ -f "$CONFIG_FILE" ] || [ -s "$AGENT_CONFIG_FILE" ]; }; then
    err "已有配置但缺少 sb.json，已备份并停止，未覆盖原配置。"
    return 1
  fi
}

cleanup_upgrade_backups() {
  rm -rf -- "$CONFIG_DIR/backups"/upgrade.* 2>/dev/null || true
  rmdir "$CONFIG_DIR/backups" 2>/dev/null || true
  UPGRADE_BACKUP=""
}

save_self() {
  if [ -f "${BASH_SOURCE[0]}" ] && ! [ "${BASH_SOURCE[0]}" -ef "$INSTALLER_FILE" ]; then
    mkdir -p "$(dirname "$INSTALLER_FILE")"
    install -m 755 "${BASH_SOURCE[0]}" "$INSTALLER_FILE.new.$WORK_TAG" && mv -f "$INSTALLER_FILE.new.$WORK_TAG" "$INSTALLER_FILE"
  fi
  PANEL_READY=1
}

install_panel_wrapper() {
  mkdir -p "$(dirname "$PANEL_FILE")"
  cat > "$PANEL_FILE" <<EOF
#!/usr/bin/env bash
exec bash "${INSTALLER_FILE}" panel "\$@"
EOF
  chmod 755 "$PANEL_FILE"
}

# -------------------------
# 交互辅助：端口 / 落地 / 节点 / 用户 / 分流（逻辑全在 singbox-plus）
# -------------------------
landing_count() {
  jq -r '(.landings // []) | length' "$STATE_FILE" 2>/dev/null || echo 0
}

ask_free_port() {
  local proto="$1" suggested p
  suggested="$(state_cli next-port --start "$DEFAULT_NODE_PORT" --proto "$proto")" || suggested="$DEFAULT_NODE_PORT"
  while true; do
    read_line "监听端口 [${suggested}，0 取消]: " p || return $?
    [ "$p" != "0" ] || return "$CANCEL_RC"
    p="${p:-$suggested}"
    if state_cli check-port --port "$p" --proto "$proto"; then
      printf '%s\n' "$p"
      return 0
    fi
  done
}

create_landing_inline() {
  local raw="${1:-}" disp normalized created id shown server
  if [ -z "$raw" ]; then
    read_line "粘贴落地分享链接 (vless:// tuic:// socks5:// ss://，0 取消): " raw || return $?
  fi
  [ -n "$raw" ] && [ "$raw" != "0" ] || return "$CANCEL_RC"
  ensure_singbox_plus || return 1
  normalized="$(printf '%s\n' "$raw" | "$SINGBOX_PLUS_BIN" parse-landing)" || return 1
  read_line "落地显示名称（留空自动识别 IP 地区）: " disp || return $?
  if [ -z "$disp" ]; then
    server="$(jq -r '.server // empty' <<<"$normalized" 2>/dev/null || true)"
    if [ -n "$server" ]; then
      info "正在检测落地节点地区..." >&2
      disp="$(detect_landing_display "$server")"
      if [ -z "$disp" ]; then
        warn "未能自动识别落地 IP 地区，已默认使用服务器地址。"
      fi
    fi
  fi
  created="$(printf '%s\n' "$normalized" | state_cli landing-add --json-stdin --display "$disp")" || return 1
  id="$(jq -r '.id' <<<"$created")"
  shown="$(jq -r '.display // .id' <<<"$created")"
  ok "已添加落地: ${shown}" >&2
  printf '%s\n' "$id"
}

resolve_landing_id() {
  local value="$1" allow_none="${2:-0}"
  if [ -z "$value" ]; then
    printf '\n'
    return 0
  elif [ "${value,,}" = "new" ]; then
    create_landing_inline
  elif [[ "$value" == *"://"* ]]; then
    create_landing_inline "$value"
  elif [ "$allow_none" = "1" ] && [ "${value,,}" = "none" ]; then
    printf 'none\n'
  elif [[ "$value" =~ ^[0-9]+$ ]]; then
    jq -er --arg n "$value" '($n | tonumber) as $i | if $i > 0 and $i <= ((.landings // []) | length) then .landings[$i-1].id else empty end' "$STATE_FILE" ||
      { err "落地序号无效: $value"; return 1; }
  else
    jq -er --arg id "$value" '((.landings // []) | map(select(.id == $id)) | .[0].id) // empty' "$STATE_FILE" ||
      { err "落地不存在: $value"; return 1; }
  fi
}

add_node_wizard() {
  need_state
  step "添加节点"
  local t_choice kind proto="tcp" port out_choice landing_id="" backup_id="" target="" target_port=""
  local -a flags=()
  echo "1) VLESS Reality"
  echo "2) TUIC v5"
  echo "3) SS-2022"
  echo "4) Snell v6"
  echo "5) 端口转发"
  echo "0) 取消"
  read_line "选择协议: " t_choice || return $?
  case "$t_choice" in
    1) kind=vless ;; 2) kind=tuic ;; 3) kind=ss2022 ;; 4) kind=snell ;; 5) kind=forward ;; 0|"") return "$CANCEL_RC" ;; *) return 1 ;;
  esac
  if [ "$kind" = "forward" ]; then
    ensure_singbox_plus || return 1
    port="$(ask_free_port "tcp+udp")" || return $?
    read_line "目标地址（IP 或域名，0 取消）: " target || return $?
    [ -n "$target" ] && [ "$target" != "0" ] || return "$CANCEL_RC"
    read_line "目标端口（1-65535，0 取消）: " target_port || return $?
    [ "$target_port" != "0" ] || return "$CANCEL_RC"
    if ! [[ "$target_port" =~ ^[1-9][0-9]{0,4}$ ]] || [ "$target_port" -gt 65535 ]; then
      err "目标端口必须为 1-65535。"
      return 1
    fi
    state_cli node-add --type forward --port "$port" --target "$target" --target-port "$target_port" >/dev/null || return 1
    ok "端口转发节点已添加并生效。"
    return 0
  fi
  [ "$kind" = "tuic" ] && proto=udp
  [ "$kind" = "ss2022" ] && proto=tcp+udp
  port="$(ask_free_port "$proto")" || return $?
  flags=(--type "$kind" --port "$port")
  read_line "是否使用落地中转？[y/N]: " out_choice || return $?
  if [[ "${out_choice,,}" =~ ^(y|yes)$ ]]; then
    if [ "$(landing_count)" -eq 0 ]; then
      info "当前暂无落地节点，请先创建主落地。"
      landing_id="$(create_landing_inline)" || return $?
    else
      state_cli list-landings
      read_line "输入主落地序号（直接粘贴链接 / 留空或 new 新建，0 取消）: " landing_id || return $?
      [ "$landing_id" != "0" ] || return "$CANCEL_RC"
      landing_id="$(resolve_landing_id "${landing_id:-new}")" || return $?
    fi
    flags+=(--landing "$landing_id")
    if [ "$(landing_count)" -le 1 ]; then
      read_line "添加备用落地？粘贴分享链接或输入 new 新建（回车跳过）: " backup_id || return $?
    else
      read_line "备用落地序号（直接粘贴链接 / new 新建，回车跳过）: " backup_id || return $?
    fi
    backup_id="$(resolve_landing_id "$backup_id")" || return $?
    [ -z "$backup_id" ] || flags+=(--backup "$backup_id")
  fi
  if [ "$kind" = "ss2022" ]; then
    flags+=(--block-cn)
  fi
  state_cli node-add "${flags[@]}" >/dev/null || return 1
  sync_failover_service || warn "singbox-failover 服务同步失败，请检查日志。"
  ok "节点已添加并生效。"
}

modify_node_wizard() {
  need_state
  step "修改节点"
  local count idx node_type node_name node_port cur_out out_label cur_target cur_tport
  local choice port sni ss_key psk out_choice lid bak cn_choice block_cn name short_id tuic_pass
  local opt_cn="" opt_name="" opt_sid="" opt_tpass="" next_opt=4
  local -a flags=()
  count="$(jq -r '(.nodes // []) | length' "$STATE_FILE" 2>/dev/null || echo 0)"
  if [ "$count" -eq 0 ]; then
    info "当前还没有节点。"
    return "$CANCEL_RC"
  fi
  state_cli list-nodes
  read_line "输入要修改的节点序号（0 取消）: " idx || return $?
  [ -n "$idx" ] && [ "$idx" != "0" ] || return "$CANCEL_RC"
  if ! [[ "$idx" =~ ^[0-9]+$ ]] || [ "$idx" -lt 1 ] || [ "$idx" -gt "$count" ]; then
    err "节点序号无效: $idx"
    return 1
  fi

  while true; do
    node_name="$(jq -r --argjson i "$idx" '(.nodes // [])[$i-1].name // ""' "$STATE_FILE")"
    node_port="$(jq -r --argjson i "$idx" '(.nodes // [])[$i-1].port // ""' "$STATE_FILE")"
    node_type="$(jq -r --argjson i "$idx" '(.nodes // [])[$i-1].type // ""' "$STATE_FILE")"
    cur_out="$(jq -r --argjson i "$idx" '(.nodes // [])[$i-1].outbound_type // "direct"' "$STATE_FILE")"
    flags=(--index "$idx")
    echo
    if [ "$node_type" = "forward" ]; then
      cur_target="$(jq -r --argjson i "$idx" '(.nodes // [])[$i-1].target // ""' "$STATE_FILE")"
      cur_tport="$(jq -r --argjson i "$idx" '(.nodes // [])[$i-1].target_port // ""' "$STATE_FILE")"
      echo "当前节点: ${node_name} | 端口 ${node_port} | 转发:${cur_target}:${cur_tport}"
      echo "1) 端口"
      echo "2) 目标地址"
      echo "3) 目标端口"
      echo "4) 名称"
      echo "0) 返回"
      read_line "选择修改项: " choice || return "$CANCEL_RC"
      case "$choice" in
        1)
          read_line "新端口 [10000-65535，0 取消]: " port || return "$CANCEL_RC"
          [ -n "$port" ] && [ "$port" != "0" ] || continue
          if ! [[ "$port" =~ ^[1-9][0-9]{4}$ ]] || [ "$port" -gt 65535 ]; then
            err "端口必须为 ${MIN_NODE_PORT}-65535。"
            continue
          fi
          flags+=(--port "$port") ;;
        2)
          read_line "新目标地址（0 取消）: " cur_target || return "$CANCEL_RC"
          [ -n "$cur_target" ] && [ "$cur_target" != "0" ] || continue
          flags+=(--target "$cur_target") ;;
        3)
          read_line "新目标端口 [1-65535，0 取消]: " cur_tport || return "$CANCEL_RC"
          [ -n "$cur_tport" ] && [ "$cur_tport" != "0" ] || continue
          if ! [[ "$cur_tport" =~ ^[1-9][0-9]{0,4}$ ]] || [ "$cur_tport" -gt 65535 ]; then
            err "目标端口必须为 1-65535。"
            continue
          fi
          flags+=(--target-port "$cur_tport") ;;
        4)
          read_line "新名称（0 取消）: " name || return "$CANCEL_RC"
          [ -n "$name" ] && [ "$name" != "0" ] || continue
          flags+=(--name "$name") ;;
        0|"") return "$CANCEL_RC" ;;
        *) warn "输入错误。"; continue ;;
      esac
      if state_cli node-edit "${flags[@]}"; then
        ok "端口转发节点已修改并生效。"
      fi
      continue
    fi

    out_label="直出"
    [ "$cur_out" = "landing" ] && out_label="落地中转"
    echo "当前节点: ${node_name} | 端口 ${node_port} | ${out_label}"
    echo "1) 端口"
    if [[ "$node_type" == vless* || "$node_type" == tuic* ]]; then
      echo "2) SNI"
    elif [[ "$node_type" == ss2022* ]]; then
      echo "2) 服务端密钥"
    elif [[ "$node_type" == snell* ]]; then
      echo "2) Snell PSK"
    fi
    echo "3) 出口与落地"
    opt_cn=""; opt_name=""; opt_sid=""; opt_tpass=""; next_opt=4
    if [[ "$node_type" == vless* ]]; then
      opt_sid="$next_opt"; echo "${next_opt}) ShortID"; next_opt=$((next_opt + 1))
    elif [[ "$node_type" == tuic* ]]; then
      opt_tpass="$next_opt"; echo "${next_opt}) Password"; next_opt=$((next_opt + 1))
    elif [[ "$node_type" == ss2022* ]]; then
      opt_cn="$next_opt"; echo "${next_opt}) 禁 CN"; next_opt=$((next_opt + 1))
    fi
    opt_name="$next_opt"; echo "${next_opt}) 名称"
    echo "0) 返回"
    read_line "选择修改项: " choice || return "$CANCEL_RC"
    case "$choice" in
      1)
        read_line "新端口 [10000-65535，0 取消]: " port || return "$CANCEL_RC"
        [ -n "$port" ] && [ "$port" != "0" ] || continue
        if ! [[ "$port" =~ ^[1-9][0-9]{4}$ ]] || [ "$port" -gt 65535 ]; then
          err "端口必须为 ${MIN_NODE_PORT}-65535。"
          continue
        fi
        flags+=(--port "$port") ;;
      2)
        if [[ "$node_type" == vless* || "$node_type" == tuic* ]]; then
          read_line "新 SNI（0 取消）: " sni || return "$CANCEL_RC"
          [ -n "$sni" ] && [ "$sni" != "0" ] || continue
          flags+=(--sni "$sni")
        elif [[ "$node_type" == ss2022* ]]; then
          read_line "新 SS-2022 服务端密钥（留空随机生成，0 取消）: " ss_key || return "$CANCEL_RC"
          [ "$ss_key" != "0" ] || continue
          if [ -z "$ss_key" ]; then
            flags+=(--random-ss2022-key)
          else
            flags+=(--ss2022-key "$ss_key")
          fi
        elif [[ "$node_type" == snell* ]]; then
          read_line "新 Snell PSK（留空随机生成，0 取消）: " psk || return "$CANCEL_RC"
          [ "$psk" != "0" ] || continue
          if [ -z "$psk" ]; then
            flags+=(--random-psk)
          else
            flags+=(--psk "$psk")
          fi
        else
          warn "输入错误。"; continue
        fi ;;
      3)
        echo "1) 直出"
        echo "2) 落地中转"
        echo "0) 取消"
        read_line "选择出口模式: " out_choice || return "$CANCEL_RC"
        case "$out_choice" in
          1) flags+=(--outbound direct) ;;
          2)
            flags+=(--outbound landing)
            if [ "$(landing_count)" -eq 0 ]; then
              info "当前暂无落地节点，请先创建主落地。"
              lid="$(create_landing_inline)" || continue
              flags+=(--landing "$lid")
            else
              state_cli list-landings
              read_line "主落地序号（直接粘贴链接 / new 新建，留空不改，0 取消）: " lid || return "$CANCEL_RC"
              [ "$lid" != "0" ] || continue
              if [ -n "$lid" ]; then
                lid="$(resolve_landing_id "$lid")" || continue
                flags+=(--landing "$lid")
              elif [ "$cur_out" != "landing" ]; then
                err "切换到中转需要指定主落地。"
                continue
              fi
            fi
            if [ "$(landing_count)" -le 1 ]; then
              read_line "备落地（直接粘贴链接 / new 新建，none 清除，留空不改，0 取消）: " bak || return "$CANCEL_RC"
            else
              read_line "备落地序号（直接粘贴链接 / new 新建，none 清除，留空不改，0 取消）: " bak || return "$CANCEL_RC"
            fi
            [ "$bak" != "0" ] || continue
            if [ -n "$bak" ]; then
              bak="$(resolve_landing_id "$bak" 1)" || continue
              flags+=(--backup "$bak")
            fi ;;
          0|"") continue ;;
          *) warn "输入错误。"; continue ;;
        esac ;;
      0|"") return "$CANCEL_RC" ;;
      *)
        if [ -n "$opt_sid" ] && [ "$choice" = "$opt_sid" ]; then
          read_line "新 Reality ShortID（留空随机生成，0 取消）: " short_id || return "$CANCEL_RC"
          [ "$short_id" != "0" ] || continue
          if [ -z "$short_id" ]; then
            flags+=(--random-short-id)
          else
            flags+=(--short-id "$short_id")
          fi
        elif [ -n "$opt_tpass" ] && [ "$choice" = "$opt_tpass" ]; then
          read_line "新 TUIC Password（留空随机生成，0 取消）: " tuic_pass || return "$CANCEL_RC"
          [ "$tuic_pass" != "0" ] || continue
          if [ -z "$tuic_pass" ]; then
            flags+=(--random-tuic-pass)
          else
            flags+=(--tuic-pass "$tuic_pass")
          fi
        elif [ -n "$opt_cn" ] && [ "$choice" = "$opt_cn" ]; then
          read_line "1) 开启  2) 关闭  0) 取消: " cn_choice || return "$CANCEL_RC"
          case "$cn_choice" in
            1) block_cn=true ;; 2) block_cn=false ;; 0|"") continue ;; *) warn "输入错误。"; continue ;;
          esac
          flags+=(--block-cn "$block_cn")
        elif [ -n "$opt_name" ] && [ "$choice" = "$opt_name" ]; then
          read_line "新名称（0 取消）: " name || return "$CANCEL_RC"
          [ -n "$name" ] && [ "$name" != "0" ] || continue
          flags+=(--name "$name")
        else
          warn "输入错误。"; continue
        fi ;;
    esac
    if state_cli node-edit "${flags[@]}"; then
      sync_failover_service || warn "singbox-failover 服务同步失败，请检查日志。"
      ok "节点已修改并生效。"
    fi
  done
}

delete_node_wizard() {
  need_state
  step "删除节点"
  state_cli list-nodes
  local idx
  read_line "输入要删除的节点序号（多个用逗号分隔，0 取消）: " idx || return $?
  [ -n "$idx" ] && [ "$idx" != "0" ] || return "$CANCEL_RC"
  confirm_or_cancel "确认删除节点 ${idx}？输入 y: " n || return $?
  state_cli node-del --indices "$idx" || return 1
  sync_failover_service || warn "singbox-failover 服务同步失败，请检查日志。"
  ok "节点已删除。"
}

landing_edit_action() {
  local idx="$1" disp="$2" normalized="${3:-}"
  if [ -n "$normalized" ]; then
    printf '%s\n' "$normalized" | state_cli landing-edit --index "$idx" --json-stdin --display "$disp" || return 1
  else
    state_cli landing-edit --index "$idx" --display "$disp" || return 1
  fi
  ok "落地节点已修改。"
}

landing_delete_action() {
  local idx="$1"
  state_cli landing-del --index "$idx" || return 1
  ok "落地节点已删除。"
}

landing_pool_menu() {
  need_state
  local choice count idx raw disp normalized old_server new_server
  while true; do
    step "落地管理"
    state_cli list-landings
    echo
    echo "1) 添加落地节点"
    echo "2) 修改落地节点"
    echo "3) 删除落地节点"
    echo "0) 返回"
    read_line "请输入选项: " choice || return 0
    case "$choice" in
      1) act create_landing_inline >/dev/null ;;
      2)
        count="$(landing_count)"
        read_line "落地序号（0 取消）: " idx || continue
        [ -n "$idx" ] && [ "$idx" != "0" ] || continue
        if ! [[ "$idx" =~ ^[1-9][0-9]{0,8}$ ]] || [ "$idx" -gt "$count" ]; then
          err "落地序号无效: $idx"
          pause
          continue
        fi
        read_line "粘贴新落地分享链接（留空仅修改显示名称，0 取消）: " raw || continue
        [ "$raw" != "0" ] || continue
        if [ -n "$raw" ]; then
          ensure_singbox_plus || { pause; continue; }
          if ! normalized="$(printf '%s\n' "$raw" | "$SINGBOX_PLUS_BIN" parse-landing)"; then
            pause
            continue
          fi
          read_line "显示名称（留空自动识别新地址地区，未变化则保持）: " disp || continue
          if [ -z "$disp" ]; then
            old_server="$(jq -r --argjson i "$idx" '(.landings // [])[$i-1].server // ""' "$STATE_FILE" 2>/dev/null || true)"
            new_server="$(jq -r '.server // empty' <<<"$normalized" 2>/dev/null || true)"
            if [ -n "$new_server" ] && [ "$new_server" != "$old_server" ]; then
              info "正在检测落地节点地区..."
              disp="$(detect_landing_display "$new_server")"
            fi
          fi
          act landing_edit_action "$idx" "$disp" "$normalized"
        else
          read_line "新显示名称（0 或留空取消）: " disp || continue
          [ -n "$disp" ] && [ "$disp" != "0" ] || continue
          act landing_edit_action "$idx" "$disp"
        fi ;;
      3)
        read_line "要删除的落地序号（0 取消）: " idx || continue
        [ -n "$idx" ] && [ "$idx" != "0" ] || continue
        act landing_delete_action "$idx" ;;
      0|"") return 0 ;;
      *) warn "输入错误。" ;;
    esac
  done
}

user_management_menu() {
  need_state
  if agent_binding_present; then
    step "用户管理（中控托管）"
    state_cli list-users
    info "请在中控网页添加、修改或停用用户；本机继续保留节点与落地管理。"
    pause
    return 0
  fi
  local choice name idx payload
  while true; do
    step "用户管理"
    state_cli list-users
    echo
    echo "1) 添加用户"
    echo "2) 修改用户"
    echo "3) 删除用户"
    echo "0) 返回"
    read_line "请选择: " choice || return 0
    case "$choice" in
      1)
        read_line "用户名（0 取消）: " name || continue
        [ -n "$name" ] && [ "$name" != "0" ] || continue
        payload="$(jq -nc --arg n "$name" '{name:$n}')"
        act bash -c 'printf "%s\n" "$1" | "$2" state user-add --state "$3" --json-stdin' _ "$payload" "$SINGBOX_PLUS_BIN" "$STATE_FILE" ;;
      2)
        read_line "用户序号（0 取消）: " idx || continue
        [ -n "$idx" ] && [ "$idx" != "0" ] || continue
        read_line "新用户名（留空不改）: " name || continue
        local reset=false r_ans=""
        read_line "是否重置全部凭据？[y/N]: " r_ans || continue
        [[ "${r_ans,,}" =~ ^(y|yes)$ ]] && reset=true
        payload="$(jq -nc --arg n "$name" --argjson r "$reset" '{name:$n,reset:$r}')"
        act bash -c 'printf "%s\n" "$1" | "$2" state user-edit --state "$3" --index "$4" --json-stdin' _ "$payload" "$SINGBOX_PLUS_BIN" "$STATE_FILE" "$idx" ;;
      3)
        read_line "用户序号（0 取消）: " idx || continue
        [ -n "$idx" ] && [ "$idx" != "0" ] || continue
        confirm_or_cancel "确认删除用户 ${idx}？输入 y: " n || continue
        act state_cli user-del --index "$idx" ;;
      0|"") return 0 ;;
      *) warn "输入错误。" ;;
    esac
  done
}

domain_list_add() {
  local field="$1" label="$2" list="block" raw
  [ "$field" = "direct_domains" ] && list="direct"
  read_line "输入要${label}的域名（空格或逗号分隔，0 返回）: " raw || return $?
  raw="${raw//,/ }"
  [ -n "$(trim "$raw")" ] && [ "$(trim "$raw")" != "0" ] || return "$CANCEL_RC"
  local -a domains
  read -ra domains <<<"$raw"
  state_cli domain-add --list "$list" -- "${domains[@]}" >/dev/null || return 1
  ok "已更新${label}列表。"
}

domain_list_remove() {
  local field="$1" label="$2" list="block" raw
  [ "$field" = "direct_domains" ] && list="direct"
  read_line "输入要移除的序号（all 清空，0 返回）: " raw || return $?
  [ -n "$raw" ] && [ "$raw" != "0" ] || return "$CANCEL_RC"
  if [ "${raw,,}" = "all" ]; then
    confirm_or_cancel "确认清空全部${label}域名？输入 y: " n || return $?
    state_cli domain-del --list "$list" --all || return 1
  else
    state_cli domain-del --list "$list" --indices "$raw" || return 1
  fi
  ok "已更新${label}列表。"
}

routing_menu() {
  need_state
  local choice name url url_path def_fmt action format interval idx
  while true; do
    step "分流与 Rule Set"
    state_cli list-rules
    echo
    echo "1) 添加屏蔽域名"
    echo "2) 删除屏蔽域名"
    echo "3) 添加直连域名"
    echo "4) 删除直连域名"
    echo "5) 添加 Rule Set"
    echo "6) 删除 Rule Set"
    echo "0) 返回"
    read_line "请选择: " choice || return 0
    case "$choice" in
      1) act domain_list_add blocked_domains 屏蔽 ;;
      2) act domain_list_remove blocked_domains 屏蔽 ;;
      3) act domain_list_add direct_domains 直连 ;;
      4) act domain_list_remove direct_domains 直连 ;;
      5)
        read_line "规则集名称（0 或留空取消）: " name || continue
        [ -n "$name" ] && [ "$name" != "0" ] || continue
        read_line "HTTPS URL（0 取消）: " url || continue
        [ -n "$url" ] && [ "$url" != "0" ] || continue
        url_path="${url%%[?#]*}"
        def_fmt="source"
        if [[ "${url_path,,}" == *.srs ]]; then def_fmt="binary"; fi
        read_line "动作 (direct/block): " action || continue
        read_line "格式 (source/binary) [${def_fmt}]: " format || continue
        read_line "更新周期 [1d]: " interval || continue
        act state_cli rule-add --name "$name" --url "$url" --action "$action" --format "${format:-$def_fmt}" --interval "${interval:-1d}" ;;
      6)
        read_line "Rule Set 序号: " idx || continue
        [ -n "$idx" ] && [ "$idx" != "0" ] || continue
        act state_cli rule-del --index "$idx" ;;
      0|"") return 0 ;;
      *) warn "输入错误。" ;;
    esac
  done
}

refresh_ip_wizard() {
  need_state
  step "刷新配置 IP"
  local ip_ver="ipv4" ip="" loc_info cc flag loc
  read_line "选择 IP 版本 1) IPv4  2) IPv6 [1]: " ip_ver
  case "$ip_ver" in
    2) ip_ver="ipv6"; ip="$(detect_public_ip 6 || true)" ;;
    *) ip_ver="ipv4"; ip="$(detect_public_ip 4 || true)" ;;
  esac
  read_line "公网 IP 或域名 [${ip}]: " input_ip
  ip="${input_ip:-$ip}"
  [ -n "$ip" ] || { err "IP 不能为空"; return 1; }
  local -a location=()
  if [[ "$ip" == *:* || "$ip" =~ ^[0-9.]+$ ]]; then
    loc_info="$(detect_location "$ip")"
    IFS='|' read -r cc flag loc <<<"$loc_info"
    if [ "$cc" != XX ] && [ -n "$cc" ]; then
      location=(--country "$cc" --flag "$flag" --loc "$loc")
    else
      warn "地区探测失败，保留原有地区。"
    fi
  fi
  state_cli set-ip --ip "$ip" --ip-version "$ip_ver" ${location[@]+"${location[@]}"} || return 1
  ok "已刷新展示 IP 与导出文件（未重启 sing-box）。"
}

show_traffic_stats() {
  ensure_singbox_plus || return 1
  "$SINGBOX_PLUS_BIN" stats --table --state "$STATE_FILE"
}

pick_export_user() {
  local kind="$1" count idx
  count="$(jq -r '(.users // []) | length' "$STATE_FILE" 2>/dev/null || echo 0)"
  if [ "$count" -le 1 ]; then
    printf '\n'
    return 0
  fi
  state_cli list-users >&2
  if [ "$kind" = "info" ]; then
    warn "输入 0 导出全部用户（包含服务端 REALITY PrivateKey）；输入序号仅导出单个用户。"
  fi
  read_line "选择用户序号 [1-${count}，0 全部]: " idx || return $?
  [ -n "$idx" ] || idx="1"
  if [ "$idx" = "0" ]; then
    printf '\n'
    return 0
  fi
  if ! [[ "$idx" =~ ^[0-9]+$ ]] || [ "$idx" -lt 1 ] || [ "$idx" -gt "$count" ]; then
    err "用户序号无效: $idx"
    return 1
  fi
  jq -r --argjson i "$idx" '(.users // [])[$i-1].name // ""' "$STATE_FILE"
}

show_export() {
  local kind="$1" selected=""
  need_state
  selected="$(pick_export_user "$kind")" || return $?
  if [ -n "$selected" ]; then
    config_cli "$kind" --state "$STATE_FILE" --user "$selected"
  else
    config_cli "$kind" --state "$STATE_FILE"
  fi
}

show_info() { show_export info; }
show_yaml() { show_export yaml; }
show_logs() { [ -f "$LOG_FILE" ] && tail -n 80 "$LOG_FILE" || warn "暂无日志文件。"; }

restart_wizard() {
  ensure_singbox_service
  config_cli restart || return 1
  ok "sing-box 已重启。"
}

# -------------------------
# 自启 / 停服 / 更新 / 卸载
# -------------------------
print_autostart_line() {
  local label="$1" unit="$2" sys_file="$3" orc_file="$4" boot_str respawn_str
  is_named_service_enabled "$unit" && boot_str="${C_GREEN}● 已开启${C_RESET}" || boot_str="${C_YELLOW}○ 未开启${C_RESET}"
  is_named_service_autorespawn "$sys_file" "$orc_file" && respawn_str="${C_GREEN}● 已启用${C_RESET}" || respawn_str="${C_YELLOW}○ 未启用${C_RESET}"
  echo -e "  ${label}: 开机自启 ${boot_str}  |  崩溃自动拉起 ${respawn_str}"
}

autostart_enable_all() {
  [ "$SERVICE_MANAGER" != "none" ] || { err "未检测到 systemd 或 OpenRC。"; return 1; }
  ensure_singbox_service
  service_enable || { err "开启 sing-box 开机自启失败。"; return 1; }
  if [ -f "$STATE_FILE" ] && failover_configured; then
    install_failover_bundle && enable_named_service singbox-failover || warn "开启 failover 自启失败。"
  fi
  if agent_binding_present; then
    install_agent_service && enable_named_service singbox-agent || warn "开启 agent 自启失败。"
  fi
  ok "已配置并开启开机自启与崩溃自动拉起（${SERVICE_MANAGER}）。"
}

autostart_disable_all() {
  [ "$SERVICE_MANAGER" != "none" ] || return 0
  service_disable || { err "关闭 sing-box 开机自启失败。"; return 1; }
  disable_named_service singbox-failover 2>/dev/null || true
  disable_named_service singbox-agent 2>/dev/null || true
  ok "已关闭开机自启（当前运行的服务不会被停止）。"
}

autostart_wizard() {
  local choice
  step "开机自启与崩溃自动拉起"
  [ "$SERVICE_MANAGER" != "none" ] || { warn "当前环境无 systemd/OpenRC。"; return 1; }
  print_autostart_line "sing-box" "sing-box" "$CORE_SYSTEMD_FILE" "$CORE_OPENRC_FILE"
  echo
  echo "1) 一键配置并开启开机自启"
  echo "2) 关闭开机自启"
  echo "0) 返回"
  read_line "请选择: " choice
  case "$choice" in
    1) autostart_enable_all ;;
    2) autostart_disable_all ;;
    0) return "$CANCEL_RC" ;;
    *) warn "输入错误。"; return 1 ;;
  esac
}

# -------------------------
# BBR + fq（兼容多发行版与重启持久化）
# -------------------------
bbr_sysctl_get() {
  local key="$1" path val=""
  path="${SYSCTL_PROC_ROOT}/${key//./\/}"
  if [ -r "$path" ]; then
    IFS= read -r val < "$path" || true
  elif [ -z "$TEST_ROOT" ] && command -v sysctl >/dev/null 2>&1; then
    val="$(sysctl -n "$key" 2>/dev/null || true)"
  fi
  trim "$val"
}

bbr_sysctl_set() {
  local key="$1" val="$2" path
  path="${SYSCTL_PROC_ROOT}/${key//./\/}"
  if [ -n "$TEST_ROOT" ]; then
    [ -d "$(dirname "$path")" ] || return 1
    printf '%s\n' "$val" > "$path" || return 1
    return 0
  fi
  if command -v sysctl >/dev/null 2>&1 && sysctl -w "${key}=${val}" >/dev/null 2>&1; then
    return 0
  fi
  if [ -w "$path" ]; then
    printf '%s\n' "$val" > "$path" || return 1
    return 0
  fi
  return 1
}

bbr_word_in() {
  local needle="$1" haystack="$2" item
  for item in $haystack; do
    [ "$item" = "$needle" ] && return 0
  done
  return 1
}

bbr_emit_dropin_files() {
  local skip_dir="" dir f base idx found sorted_names
  local -a names=() paths=()
  if [ "${1:-}" = "--skip-dir" ]; then
    skip_dir="$2"
    shift 2
  fi
  for dir in "$@"; do
    [ -d "$dir" ] || continue
    for f in "$dir"/*.conf; do
      [ -e "$f" ] || [ -L "$f" ] || continue
      [ ! -d "$f" ] || continue
      base="${f##*/}"
      if [ -n "$skip_dir" ] && { [ -e "${skip_dir}/${base}" ] || [ -L "${skip_dir}/${base}" ]; }; then
        continue
      fi
      found=-1
      for ((idx = 0; idx < ${#names[@]}; idx++)); do
        if [ "${names[$idx]}" = "$base" ]; then found="$idx"; break; fi
      done
      if [ "$found" -ge 0 ]; then
        paths[$found]="$f"
      else
        names+=("$base")
        paths+=("$f")
      fi
    done
  done
  [ "${#names[@]}" -gt 0 ] || return 0
  sorted_names="$(printf '%s\n' "${names[@]}" | LC_ALL=C sort)"
  while IFS= read -r base; do
    [ -n "$base" ] || continue
    for ((idx = 0; idx < ${#names[@]}; idx++)); do
      if [ "${names[$idx]}" = "$base" ]; then
        f="${paths[$idx]}"
        if [ -f "$f" ] && [ -r "$f" ]; then
          printf '%s\n' "$f"
        fi
        break
      fi
    done
  done <<< "$sorted_names"
}

bbr_collect_sysctl_files() {
  local f seen_main=0 dropins=""
  if [ "${SERVICE_MANAGER:-}" = "openrc" ]; then
    bbr_emit_dropin_files --skip-dir "$SYSCTL_CONF_DIR" "${TEST_ROOT}/lib/sysctl.d" "${TEST_ROOT}/usr/lib/sysctl.d"
    bbr_emit_dropin_files "$SYSCTL_CONF_DIR"
    if [ -f "$SYSCTL_MAIN_FILE" ] && [ -r "$SYSCTL_MAIN_FILE" ]; then
      printf '%s\n' "$SYSCTL_MAIN_FILE"
    fi
    return 0
  fi
  dropins="$(bbr_emit_dropin_files \
    "${TEST_ROOT}/lib/sysctl.d" \
    "${TEST_ROOT}/usr/lib/sysctl.d" \
    "${TEST_ROOT}/usr/local/lib/sysctl.d" \
    "$SYSCTL_CONF_DIR")"
  while IFS= read -r f; do
    [ -n "$f" ] || continue
    if [ -f "$SYSCTL_MAIN_FILE" ] && [ "$f" -ef "$SYSCTL_MAIN_FILE" ]; then
      seen_main=1
      if [ -r "$SYSCTL_MAIN_FILE" ]; then printf '%s\n' "$SYSCTL_MAIN_FILE"; fi
    else
      printf '%s\n' "$f"
    fi
  done <<< "$dropins"
  if [ "$seen_main" = 0 ] && [ -f "$SYSCTL_MAIN_FILE" ] && [ -r "$SYSCTL_MAIN_FILE" ]; then
    printf '%s\n' "$SYSCTL_MAIN_FILE"
  fi
}

bbr_persisted_info() {
  local files_out f line key val
  local cc="" cc_file="" qdisc="" qdisc_file=""
  files_out="$(bbr_collect_sysctl_files)"
  while IFS= read -r f; do
    [ -n "$f" ] && [ -r "$f" ] || continue
    while IFS= read -r line || [ -n "$line" ]; do
      line="${line%$'\r'}"
      line="${line#"${line%%[![:space:]]*}"}"
      case "$line" in
        ""|\#*|";"*) continue ;;
        *=*) ;;
        *) continue ;;
      esac
      key="${line%%=*}"
      val="${line#*=}"
      key="${key#-}"
      key="${key%"${key##*[![:space:]]}"}"
      key="${key//\//.}"
      val="${val#"${val%%[![:space:]]*}"}"
      val="${val%"${val##*[![:space:]]}"}"
      case "$key" in
        net.ipv4.tcp_congestion_control)
          cc="$val"
          cc_file="$f"
          ;;
        net.core.default_qdisc)
          qdisc="$val"
          qdisc_file="$f"
          ;;
      esac
    done < "$f"
  done <<< "$files_out"
  printf '%s\n%s\n%s\n%s\n' "$cc" "$cc_file" "$qdisc" "$qdisc_file"
}

bbr_persisted_sources() {
  local info cc="" cc_file="" qdisc="" qdisc_file=""
  info="$(bbr_persisted_info)"
  {
    IFS= read -r cc || true
    IFS= read -r cc_file || true
    IFS= read -r qdisc || true
    IFS= read -r qdisc_file || true
  } <<< "$info"
  [ "$cc" = "bbr" ] && [ "$qdisc" = "fq" ] || return 1
  if [ "$cc_file" = "$qdisc_file" ]; then
    printf '%s\n' "$cc_file"
  else
    printf '%s, %s\n' "$qdisc_file" "$cc_file"
  fi
}

bbr_is_persisted() {
  bbr_persisted_sources >/dev/null
}

bbr_status_code() {
  local cc qdisc
  cc="$(bbr_sysctl_get net.ipv4.tcp_congestion_control)"
  qdisc="$(bbr_sysctl_get net.core.default_qdisc)"
  if [ "$cc" = "bbr" ] && [ "$qdisc" = "fq" ]; then
    if bbr_is_persisted; then echo "enabled"; else echo "enabled_temp"; fi
  elif [ "$cc" = "bbr" ] || [ "$qdisc" = "fq" ]; then
    echo "partial"
  else
    echo "disabled"
  fi
}

bbr_status_label() {
  local code cc qdisc
  code="$(bbr_status_code)"
  case "$code" in
    enabled) echo -e "${C_GREEN}● 已开启${C_RESET}" ;;
    enabled_temp) echo -e "${C_YELLOW}● 已开启（未持久化）${C_RESET}" ;;
    partial)
      cc="$(bbr_sysctl_get net.ipv4.tcp_congestion_control)"
      qdisc="$(bbr_sysctl_get net.core.default_qdisc)"
      echo -e "${C_YELLOW}◐ 部分开启（${cc:-未知}/${qdisc:-未知}）${C_RESET}"
      ;;
    *) echo -e "${C_YELLOW}○ 未开启${C_RESET}" ;;
  esac
}

bbr_save_backup() {
  local prev_cc="$1" prev_qdisc="$2" tmp
  [ -f "$BBR_BACKUP_FILE" ] && return 0
  [ -n "$prev_cc" ] || [ -n "$prev_qdisc" ] || return 0
  if [ "$prev_cc" = "bbr" ] && [ "$prev_qdisc" = "fq" ]; then return 0; fi
  mkdir -p "$CONFIG_DIR" || return 1
  tmp="${BBR_BACKUP_FILE}.tmp.$$"
  {
    printf 'prev_cc=%s\n' "$prev_cc"
    printf 'prev_qdisc=%s\n' "$prev_qdisc"
  } > "$tmp" && chmod 600 "$tmp" && mv -f "$tmp" "$BBR_BACKUP_FILE"
}

bbr_comment_sysctl_main() {
  [ -f "$SYSCTL_MAIN_FILE" ] || return 0
  grep -qE '^[[:space:]]*-?net[./](core[./]default_qdisc|ipv4[./]tcp_congestion_control)[[:space:]]*=' "$SYSCTL_MAIN_FILE" 2>/dev/null || return 0
  local tmp
  tmp="$(mktemp "${TMPDIR:-/tmp}/singbox-sysctl.XXXXXXXX")" || return 1
  if awk '/^[[:space:]]*-?net[.\/](core[.\/]default_qdisc|ipv4[.\/]tcp_congestion_control)[[:space:]]*=/{print "# (disabled by easysingbox bbr) " $0; next} {print}' "$SYSCTL_MAIN_FILE" > "$tmp"; then
    cat "$tmp" > "$SYSCTL_MAIN_FILE" || { rm -f -- "$tmp"; return 1; }
  else
    rm -f -- "$tmp"
    return 1
  fi
  rm -f -- "$tmp"
}

bbr_restore_sysctl_main() {
  [ -f "$SYSCTL_MAIN_FILE" ] || return 0
  grep -q '^# (disabled by easysingbox bbr) ' "$SYSCTL_MAIN_FILE" 2>/dev/null || return 0
  local tmp
  tmp="$(mktemp "${TMPDIR:-/tmp}/singbox-sysctl.XXXXXXXX")" || return 1
  if awk '{sub(/^# \(disabled by easysingbox bbr\) /, ""); print}' "$SYSCTL_MAIN_FILE" > "$tmp"; then
    cat "$tmp" > "$SYSCTL_MAIN_FILE" || { rm -f -- "$tmp"; return 1; }
  else
    rm -f -- "$tmp"
    return 1
  fi
  rm -f -- "$tmp"
}

bbr_enable() {
  local prev_cc prev_qdisc avail new_cc new_qdisc tmp_conf tmp_mod had_backup=0
  prev_cc="$(bbr_sysctl_get net.ipv4.tcp_congestion_control)"
  prev_qdisc="$(bbr_sysctl_get net.core.default_qdisc)"
  avail="$(bbr_sysctl_get net.ipv4.tcp_available_congestion_control)"

  if ! bbr_word_in "bbr" "$avail" && [ -z "$TEST_ROOT" ] && command -v modprobe >/dev/null 2>&1; then
    modprobe tcp_bbr 2>/dev/null || true
    avail="$(bbr_sysctl_get net.ipv4.tcp_available_congestion_control)"
  fi
  if ! bbr_word_in "bbr" "$avail"; then
    err "当前内核不支持 BBR（可用拥塞控制: ${avail:-未知}；通常需要 Linux 内核 >= 4.9，且部分 OpenVZ/LXC 容器不可用）。"
    return 1
  fi
  if [ -z "$TEST_ROOT" ] && command -v modprobe >/dev/null 2>&1; then
    modprobe sch_fq 2>/dev/null || true
  fi

  [ -f "$BBR_BACKUP_FILE" ] && had_backup=1
  bbr_save_backup "$prev_cc" "$prev_qdisc" || { err "保存原网络参数备份失败。"; return 1; }

  if ! bbr_sysctl_set net.core.default_qdisc fq; then
    [ "$had_backup" = 1 ] || rm -f -- "$BBR_BACKUP_FILE"
    err "设置 net.core.default_qdisc=fq 失败（当前内核可能不支持 fq 队列调度）。"
    return 1
  fi
  if ! bbr_sysctl_set net.ipv4.tcp_congestion_control bbr; then
    [ -n "$prev_qdisc" ] && bbr_sysctl_set net.core.default_qdisc "$prev_qdisc" >/dev/null 2>&1 || true
    [ "$had_backup" = 1 ] || rm -f -- "$BBR_BACKUP_FILE"
    err "设置 net.ipv4.tcp_congestion_control=bbr 失败。"
    return 1
  fi

  new_qdisc="$(bbr_sysctl_get net.core.default_qdisc)"
  new_cc="$(bbr_sysctl_get net.ipv4.tcp_congestion_control)"
  if [ "$new_qdisc" != "fq" ] || [ "$new_cc" != "bbr" ]; then
    [ -n "$prev_qdisc" ] && bbr_sysctl_set net.core.default_qdisc "$prev_qdisc" >/dev/null 2>&1 || true
    [ -n "$prev_cc" ] && bbr_sysctl_set net.ipv4.tcp_congestion_control "$prev_cc" >/dev/null 2>&1 || true
    [ "$had_backup" = 1 ] || rm -f -- "$BBR_BACKUP_FILE"
    err "校验失败（实际值: 拥塞控制=${new_cc:-未知}，队列调度=${new_qdisc:-未知}）。"
    return 1
  fi

  mkdir -p "$SYSCTL_CONF_DIR" || { err "创建 ${SYSCTL_CONF_DIR} 失败。"; return 1; }
  tmp_conf="${SYSCTL_CONF_FILE}.tmp.$$"
  cat > "$tmp_conf" <<'EOF'
# Managed by easysingbox
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
EOF
  chmod 644 "$tmp_conf" && mv -f "$tmp_conf" "$SYSCTL_CONF_FILE" || { rm -f -- "$tmp_conf"; err "写入 ${SYSCTL_CONF_FILE} 失败。"; return 1; }

  # 避免 /etc/sysctl.conf 中的同名旧配置在部分发行版重启时覆盖本配置。
  bbr_comment_sysctl_main || warn "未能注释 ${SYSCTL_MAIN_FILE} 中的冲突配置，请手动检查。"

  if mkdir -p "$MODULES_LOAD_DIR" 2>/dev/null; then
    tmp_mod="${MODULES_LOAD_FILE}.tmp.$$"
    printf '# Managed by easysingbox\ntcp_bbr\nsch_fq\n' > "$tmp_mod" && chmod 644 "$tmp_mod" && mv -f "$tmp_mod" "$MODULES_LOAD_FILE" || rm -f -- "$tmp_mod"
  fi
  if [ -z "$TEST_ROOT" ] && [ "$SERVICE_MANAGER" = "openrc" ] && command -v rc-update >/dev/null 2>&1; then
    rc-update add modules boot >/dev/null 2>&1 || true
    rc-update add sysctl boot >/dev/null 2>&1 || true
  fi
  if [ -z "$TEST_ROOT" ] && command -v sysctl >/dev/null 2>&1; then
    sysctl -p "$SYSCTL_CONF_FILE" >/dev/null 2>&1 || true
  fi
  if ! bbr_is_persisted; then
    local eff_info eff_cc="" eff_cc_file="" eff_qdisc="" eff_qdisc_file=""
    eff_info="$(bbr_persisted_info)"
    {
      IFS= read -r eff_cc || true
      IFS= read -r eff_cc_file || true
      IFS= read -r eff_qdisc || true
      IFS= read -r eff_qdisc_file || true
    } <<< "$eff_info"
    warn "检测到其他持久化配置可能覆盖 BBR/fq（cc=${eff_cc:-未设置}@${eff_cc_file:-无}, qdisc=${eff_qdisc:-未设置}@${eff_qdisc_file:-无}），请按需检查。"
  fi

  ok "已开启 BBR + fq 并写入持久化配置（${SYSCTL_CONF_FILE}），重启后自动生效。"
}

bbr_disable() {
  local avail prev_cc="" prev_qdisc="" target_cc="" target_qdisc="" k v item

  if [ -f "$BBR_BACKUP_FILE" ]; then
    while IFS='=' read -r k v; do
      case "$k" in
        prev_cc) prev_cc="$(trim "$v")" ;;
        prev_qdisc) prev_qdisc="$(trim "$v")" ;;
      esac
    done < "$BBR_BACKUP_FILE"
  fi

  rm -f -- "$SYSCTL_CONF_FILE" "$MODULES_LOAD_FILE"
  bbr_restore_sysctl_main || warn "未能恢复 ${SYSCTL_MAIN_FILE} 中原注释配置，请手动检查。"

  avail="$(bbr_sysctl_get net.ipv4.tcp_available_congestion_control)"
  if [[ "$prev_cc" =~ ^[A-Za-z0-9_-]+$ ]] && [ "$prev_cc" != "bbr" ] && { [ -z "$avail" ] || bbr_word_in "$prev_cc" "$avail"; }; then
    target_cc="$prev_cc"
  elif bbr_word_in "cubic" "$avail"; then
    target_cc="cubic"
  elif bbr_word_in "reno" "$avail"; then
    target_cc="reno"
  else
    for item in $avail; do
      if [ "$item" != "bbr" ]; then target_cc="$item"; break; fi
    done
    [ -n "$target_cc" ] || target_cc="cubic"
  fi

  if [[ "$prev_qdisc" =~ ^[A-Za-z0-9_-]+$ ]] && [ "$prev_qdisc" != "fq" ]; then
    target_qdisc="$prev_qdisc"
  else
    target_qdisc="fq_codel"
  fi

  if ! bbr_sysctl_set net.ipv4.tcp_congestion_control "$target_cc"; then
    err "恢复拥塞控制为 ${target_cc} 失败。"
    return 1
  fi
  if ! bbr_sysctl_set net.core.default_qdisc "$target_qdisc"; then
    if [ "$target_qdisc" != "pfifo_fast" ] && bbr_sysctl_set net.core.default_qdisc pfifo_fast; then
      target_qdisc="pfifo_fast"
    else
      err "恢复队列调度失败（尝试 ${target_qdisc} / pfifo_fast）。"
      return 1
    fi
  fi

  rm -f -- "$BBR_BACKUP_FILE"
  local rem_info rem_cc="" rem_cc_file="" rem_qdisc="" rem_qdisc_file="" rem_files=""
  rem_info="$(bbr_persisted_info)"
  {
    IFS= read -r rem_cc || true
    IFS= read -r rem_cc_file || true
    IFS= read -r rem_qdisc || true
    IFS= read -r rem_qdisc_file || true
  } <<< "$rem_info"
  if [ "$rem_qdisc" = "fq" ] && [ -n "$rem_qdisc_file" ]; then
    rem_files="$rem_qdisc_file"
  fi
  if [ "$rem_cc" = "bbr" ] && [ -n "$rem_cc_file" ] && [ "$rem_cc_file" != "$rem_files" ]; then
    rem_files="${rem_files:+${rem_files}, }${rem_cc_file}"
  fi
  if [ -n "$rem_files" ]; then
    warn "${rem_files} 中仍存在 BBR/fq 手动配置，重启后可能重新开启，请按需检查。"
  fi
  ok "已关闭 BBR + fq 并移除持久化配置（当前: ${target_cc} / ${target_qdisc}）。"
}

bbr_wizard() {
  local choice cc qdisc avail persist_str persist_src=""
  step "BBR + fq 网络加速"
  cc="$(bbr_sysctl_get net.ipv4.tcp_congestion_control)"
  qdisc="$(bbr_sysctl_get net.core.default_qdisc)"
  avail="$(bbr_sysctl_get net.ipv4.tcp_available_congestion_control)"
  if persist_src="$(bbr_persisted_sources)"; then
    persist_str="${C_GREEN}已配置${C_RESET}（${persist_src}）"
  else
    persist_str="${C_YELLOW}未配置${C_RESET}"
  fi
  echo "拥塞控制: ${cc:-未知}（可用: ${avail:-未知}）"
  echo "队列调度: ${qdisc:-未知}"
  echo -e "持久化配置: ${persist_str}"
  echo -e "当前状态: $(bbr_status_label)"
  echo
  echo "1) 开启 BBR + fq"
  echo "2) 关闭 BBR + fq"
  echo "0) 返回"
  read_line "请选择: " choice || return "$CANCEL_RC"
  case "$choice" in
    1) bbr_enable ;;
    2) bbr_disable ;;
    0|"") return "$CANCEL_RC" ;;
    *) warn "输入错误。"; return 1 ;;
  esac
}

stop_singbox_wizard() {
  step "关闭 sing-box"
  is_singbox_running || { info "sing-box 当前未运行。"; return "$CANCEL_RC"; }
  confirm_or_cancel "确认关闭 sing-box？输入 y: " n "已取消关闭。" || return $?
  service_stop || return $?
  ! is_singbox_running || { warn "sing-box 似乎仍在运行。"; return 1; }
  ok "sing-box 已关闭。"
}

update_core_wizard() {
  need_root; need_state
  local sb_bin="" cur_ver="" latest=""
  sb_bin="$(resolve_singbox_bin)"
  if [ -n "$sb_bin" ]; then
    cur_ver="$("$sb_bin" version 2>/dev/null | awk 'NR==1 {print $3}' || true)"
    cur_ver="${cur_ver#v}"
  fi
  latest="$(get_latest_version "$SINGBOX_REPO" "v")"
  valid_version "$latest" || { err "无法获取最新版本。"; return 1; }
  info "当前 sing-box 版本：v${cur_ver:-未知}，最新版本：v${latest}"
  if [ -n "$cur_ver" ] && [ "$cur_ver" = "$latest" ]; then
    info "当前已是最新版本。"
    confirm_or_cancel "仍要重新安装并重启 sing-box？输入 y 确认: " n || return $?
  else
    confirm_or_cancel "确认将 sing-box 从 v${cur_ver:-未知} 更新至 v${latest}？输入 y: " y || return $?
  fi
  SINGBOX_VERSION="$latest" prepare_releases force || return 1
  backup_upgrade || return 1
  install_prepared_binaries || return 1
  ensure_dirs || return 1
  ensure_singbox_service
  config_cli restart || return 1
  ok "核心已更新至 v${latest}。"
}

script_version_of() {
  sed -n 's/^VERSION="\([^"]*\)"/\1/p' "$1" | head -n 1
}

update_panel_wizard() {
  need_state
  step "更新面板"
  local url sums_url wd tmp sums expect actual new_ver confirm_prompt confirm_default cur_plus="" latest_plus="" base
  if [ -n "${SCRIPT_URL:-}" ]; then
    url="$SCRIPT_URL"
    sums_url="${url}.sha256"
  else
    latest_plus="${SINGBOX_PLUS_VERSION:-$(get_latest_singbox_plus_version || true)}"
    valid_version "$latest_plus" || die "无法获取最新 Release 版本号。"
    base="https://github.com/${SINGBOX_PLUS_REPO}/releases/download/singbox-plus-v${latest_plus}"
    url="${base}/${INSTALLER_NAME}"
    sums_url="${base}/SHA256SUMS"
  fi
  info "当前面板版本：${VERSION}"
  info "下载地址：${url}"
  wd="$(new_work_dir)" || return 1
  TEMP_DIRS+=("$wd")
  tmp="${wd}/${INSTALLER_NAME}"
  sums="${wd}/SHA256SUMS"
  curl --proto '=https' --tlsv1.2 -fsSL --max-time 30 -o "$tmp" "$url" || die "下载失败。"
  curl --proto '=https' --tlsv1.2 -fsSL --max-time 15 -o "$sums" "$sums_url" || die "无法下载校验文件，已拒绝覆盖。"
  if [ -n "${SCRIPT_URL:-}" ]; then
    expect="$(awk 'NR==1{print $1}' "$sums")"
  else
    expect="$(release_checksum "$INSTALLER_NAME" "$sums")"
  fi
  actual="$(sha256sum "$tmp" | awk '{print $1}')"
  if ! [[ "$expect" =~ ^[0-9a-fA-F]{64}$ ]] || [ "${expect,,}" != "${actual,,}" ]; then
    die "install-singbox.sh SHA256 校验失败，已拒绝覆盖。"
  fi
  head -n 1 "$tmp" | grep -qE '^#!/.*bash' || die "下载内容不是有效的 bash 脚本。"
  bash -n "$tmp" || die "候选脚本语法错误。"
  ok "install-singbox.sh SHA256 校验通过。"
  new_ver="$(script_version_of "$tmp")"
  info "最新面板版本：${new_ver:-未标注版本号}"
  if [ -f "$INSTALLER_FILE" ] && cmp -s "$tmp" "$INSTALLER_FILE"; then
    cur_plus="$(singbox_plus_current_version)"
    if [ -z "$latest_plus" ]; then
      latest_plus="${SINGBOX_PLUS_VERSION:-$(get_latest_singbox_plus_version || true)}"
    fi
    if valid_version "$latest_plus" && [ "$cur_plus" != "$latest_plus" ]; then
      info "脚本已是最新，但检测到 singbox-plus 有新版：v${cur_plus:-未知} -> v${latest_plus}"
      confirm_prompt="确认更新 singbox-plus？输入 y: "
      confirm_default="y"
    else
      info "远端脚本与当前脚本完全一致。"
      confirm_prompt="仍要重新安装一遍？输入 y 确认: "
      confirm_default="n"
    fi
  else
    confirm_prompt="确认将面板从 v${VERSION} 更新到 v${new_ver:-未知}？输入 y: "
    confirm_default="y"
  fi
  confirm_or_cancel "$confirm_prompt" "$confirm_default" || return $?
  bash "$tmp" upgrade || return 1
  ok "面板已更新${new_ver:+至 v${new_ver}}。"
  return "$RESTART_PANEL_RC"
}

uninstall_all() {
  step "卸载 sing-box"
  local mode
  echo "1) 彻底删除全部配置与程序"
  echo "2) 仅移除程序（保留配置与数据）"
  echo "0) 取消"
  read_line "请选择: " mode || return $?
  [ "$mode" = "1" ] || [ "$mode" = "2" ] || return "$CANCEL_RC"
  confirm_or_cancel "确认卸载？输入 y: " n || return $?
  service_stop; service_disable || true
  stop_failover_service; disable_named_service singbox-failover || true
  agent_service_disable || true
  rm -f "$CORE_BIN_FILE" "$SINGBOX_PLUS_BIN" "$PANEL_FILE" "$CORE_SYSTEMD_FILE" "$CORE_OPENRC_FILE" "$AGENT_SYSTEMD_FILE" "$AGENT_OPENRC_FILE" "$FAILOVER_SYSTEMD_FILE" "$FAILOVER_OPENRC_FILE"
  if [ "$SERVICE_MANAGER" = "systemd" ]; then
    systemctl daemon-reload 2>/dev/null || true
  fi
  if [ "$mode" = "1" ]; then
    rm -rf "$CONFIG_DIR" "$CORE_DATA_DIR" "$CORE_LOG_DIR" "$AGENT_DATA_DIR" "$(dirname "$AGENT_CONFIG_FILE")" "$INFO_FILE" "$YAML_FILE" "$INSTALLER_FILE"
  fi
  ok "卸载完成。"
  return "$EXIT_PANEL_RC"
}

# -------------------------
# 中控连接管理（Protocol v2）
# -------------------------
install_agent_bundle() {
  ensure_singbox_plus || return 1
  mkdir -p "$(dirname "$AGENT_CONFIG_FILE")" "$AGENT_DATA_DIR"
  chmod 700 "$(dirname "$AGENT_CONFIG_FILE")" "$AGENT_DATA_DIR"
  rm -f "${TEST_ROOT}/usr/local/libexec/singbox-agent.py"
  install_agent_service || return 1
}

valid_agent_join_code() {
  local value="${1:-}" LC_ALL=C
  [ "${#value}" -ge 32 ] && [ "${#value}" -le 256 ] || return 1
  case "$value" in *[!A-Za-z0-9_-]*) return 1 ;; esac
}

agent_join_wizard() {
  need_state
  local line url code import_ans res imported skipped was_active=0
  local -a flags=()
  read_line "粘贴 HTTPS地址|一次性接入码，回车取消: " line || return $?
  [ -n "$line" ] || return "$CANCEL_RC"
  [[ "$line" == https://*'|'* ]] || { err "连接信息格式错误。"; return 1; }
  url="$(trim "${line%%|*}")"
  code="$(trim "${line#*|}")"
  valid_agent_join_code "$code" || { err "接入码格式不正确。"; return 1; }
  read_line "是否将本机现有用户导入中控？[y/N]: " import_ans || return $?
  case "${import_ans,,}" in
    y|yes) flags+=(--import-local) ;;
  esac
  install_agent_bundle || return 1
  if agent_service_is_active; then
    was_active=1
  fi
  agent_service_stop
  if ! res="$(printf '%s\n' "$code" | agent_cli join --url="$url" --code-stdin ${flags[@]+"${flags[@]}"})"; then
    if [ "$was_active" = 1 ] && agent_binding_present; then
      agent_service_start || warn "原 Agent 未能自动恢复，请检查服务状态。"
    fi
    warn "接入未完成，请核对地址与接入码。"
    return 1
  fi
  imported="$(jq -r '.imported_count // 0' <<<"$res")"
  skipped="$(jq -r '(.skipped // []) | join("；")' <<<"$res")"
  ok "已接入中控（导入 ${imported} 位用户）。"
  [ -z "$skipped" ] || warn "以下用户已跳过：${skipped}"
  agent_service_start || { err "已注册，请启动 Agent 完成同步。"; return 1; }
}

agent_status_wizard() {
  local snapshot="$1" running="已停止"
  agent_service_is_active && running="运行中"
  echo "Agent $running"
  jq -r '
    (if .stale and .configured then "状态已过期，请检查 Agent 和本机接口" else empty end),
    "管理模式 " + ({"standalone":"单机管理","managed":"中控托管"}[.management] // "未知"),
    "代理核心 " + (if .service_running then "运行中" else "未运行或无法验证" end),
    (if .management == "managed" then
      "中控 \(.center_url // "-")",
      "已应用 / 目标 \(.applied_revision // 0) / \(.target_revision // 0)",
      "上次成功 " + (if (.last_sync_at // 0) > 0 then (.last_sync_at|todate) else "尚未同步" end),
      "本机用户 " + (if .editable then "可编辑" else "由中控管理，入口、路由和落地仍可本机编辑" end),
      (.last_error | select(.!=null and .!=""))
    else empty end)' <<<"$snapshot"
}

agent_detach_wizard() {
  confirm_or_cancel "确认解绑并恢复单机管理？输入 y: " n "" || return $?
  if ! agent_cli detach; then
    warn "常规解绑未完成，可能无法联系中控。"
    confirm_or_cancel "强制仅本机解绑？输入 y: " n "" || return $?
    agent_cli detach --force || return 1
  fi
  agent_service_disable
  ok "已恢复单机管理。"
}

central_management_menu() {
  local snapshot mode choice
  while true; do
    step "中控连接管理"
    snapshot="$(agent_cli status)" || { err "无法读取状态。"; return 1; }
    mode="$(jq -r .management <<<"$snapshot")"
    agent_status_wizard "$snapshot"
    case "$mode" in
      standalone)
        echo "1) HTTPS 连接中控"
        echo "0) 返回" ;;
      managed)
        if ! agent_service_is_active; then
          echo "1) 启动 Agent 并同步"
        else
          echo "1) 立即同步"
        fi
        echo "2) 详细状态"
        echo "3) 重启 Agent"
        echo "4) 解绑"
        echo "0) 返回" ;;
    esac
    read_line "选择（0 返回）: " choice || return 0
    case "$mode-$choice" in
      *-0|*-) return 0 ;;
      standalone-1) act agent_join_wizard ;;
      managed-1)
        if ! agent_service_is_active; then act agent_service_start; fi
        act agent_cli sync-once ;;
      managed-2) act agent_cli status ;;
      managed-3) act agent_service_start ;;
      managed-4) act agent_detach_wizard ;;
      *) warn "请选择菜单中列出的操作。" ;;
    esac
  done
}

# -------------------------
# 面板与安装/升级主流程
# -------------------------
run_action() {
  local rc=0
  set +e
  ( set -e; "$@" )
  rc=$?
  set -e
  return "$rc"
}

act() {
  local rc=0
  run_action "$@" || rc=$?
  case "$rc" in
    0|"$CANCEL_RC") ;;
    "$EXIT_PANEL_RC"|"$RESTART_PANEL_RC") return "$rc" ;;
    *) warn "操作失败（退出码 ${rc}）。" ;;
  esac
  [ "$rc" -eq "$CANCEL_RC" ] || pause
  return 0
}

get_singbox_pid() {
  [ "$SERVICE_MANAGER" != "test" ] || return 0
  local main_pid="" pid="" cpid comm=""
  case "$SERVICE_MANAGER" in
    systemd)
      main_pid="$(systemctl show -p MainPID --value sing-box 2>/dev/null || true)"
      [ "$main_pid" = "0" ] && main_pid=""
      ;;
    openrc|none)
      if [ -f "$CORE_PID_FILE" ]; then
        main_pid="$(cat "$CORE_PID_FILE" 2>/dev/null || true)"
      fi
      ;;
  esac

  if [[ "$main_pid" =~ ^[0-9]+$ ]] && [ -d "/proc/${main_pid}" ]; then
    comm="$(cat "/proc/${main_pid}/comm" 2>/dev/null || true)"
    if [ "$comm" = "sing-box" ]; then
      pid="$main_pid"
    else
      # OpenRC supervise-daemon -> singbox-plus wrap -> sing-box 可能有多层子进程
      local -a queue=("$main_pid")
      local visited=" ${main_pid} " qidx=0 depth_limit=64 cur=""
      while [ "$qidx" -lt "${#queue[@]}" ] && [ "$qidx" -lt "$depth_limit" ]; do
        cur="${queue[$qidx]}"
        qidx=$((qidx + 1))
        for cpid in $(cat "/proc/${cur}/task/"*/children 2>/dev/null || true); do
          [[ "$cpid" =~ ^[0-9]+$ ]] || continue
          [[ "$visited" == *" ${cpid} "* ]] && continue
          visited="${visited}${cpid} "
          if [ "$(cat "/proc/${cpid}/comm" 2>/dev/null || true)" = "sing-box" ]; then
            pid="$cpid"
            break 2
          fi
          queue+=("$cpid")
        done
      done
      if [ -z "$pid" ] && command -v pgrep >/dev/null 2>&1; then
        pid="$(pgrep -P "$main_pid" -x sing-box 2>/dev/null | head -n 1 || true)"
      fi
    fi
  fi

  if [ -z "$pid" ] && command -v pidof >/dev/null 2>&1; then
    pid="$(pidof sing-box 2>/dev/null | awk '{print $1}' || true)"
  fi
  if [ -z "$pid" ] && command -v pgrep >/dev/null 2>&1; then
    pid="$(pgrep -f "sing-box.*-[cC] ${CONFIG_FILE}.*run" 2>/dev/null | head -n 1 || true)"
  fi
  echo "$pid"
}

get_singbox_memory() {
  local pid rss_kb=""
  pid="$(get_singbox_pid)"
  if [ -z "$pid" ]; then
    echo "-"
    return 0
  fi

  if [ -r "/proc/${pid}/status" ]; then
    rss_kb="$(awk '/^VmRSS:/ {print $2}' "/proc/${pid}/status" 2>/dev/null || true)"
  fi
  if [ -z "$rss_kb" ] && command -v ps >/dev/null 2>&1; then
    rss_kb="$(ps -o rss= -p "$pid" 2>/dev/null | awk '{print $1}' || true)"
  fi

  if [[ "$rss_kb" =~ ^[0-9]+$ ]] && [ "$rss_kb" -gt 0 ]; then
    awk -v kb="$rss_kb" 'BEGIN { printf "%.1f MB", kb / 1024 }'
  else
    echo "-"
  fi
}

print_status_bar() {
  local status_str ver_str mem_str sb_bin=""
  sb_bin="$(resolve_singbox_bin)"
  if [ -n "$sb_bin" ]; then
    ver_str="$("$sb_bin" version 2>/dev/null | awk 'NR==1 {print $3}' || true)"
    ver_str="${ver_str:+v${ver_str#v}}"
    ver_str="${ver_str:-未知}"
  else
    ver_str="未安装"
  fi

  if is_singbox_running; then
    status_str="${C_GREEN}● 运行中${C_RESET}"
    mem_str="$(get_singbox_memory)"
  else
    status_str="${C_RED}○ 未运行${C_RESET}"
    mem_str="-"
  fi

  echo -e "运行状态: ${status_str}  |  版本: ${C_BLUE}${ver_str}${C_RESET}  |  内存占用: ${C_YELLOW}${mem_str}${C_RESET}"
}

print_listen_summary() {
  local tcp_bound="" udp_bound="" p
  local tcp_missing="" udp_missing="" issues=""
  local active_users=0 node_count=0

  if ! command -v ss >/dev/null 2>&1; then
    echo -e "监听端口: ${C_RED}○ 无法检测（缺少 ss）${C_RESET}"
    return 0
  fi

  tcp_bound="$(ss -H -lnt 2>/dev/null | awk '{s=$4; sub(/^.*:/,"",s); if(s~/^[0-9]+$/) print s}' | sort -u || true)"
  udp_bound="$(ss -H -lnu 2>/dev/null | awk '{s=$4; sub(/^.*:/,"",s); if(s~/^[0-9]+$/) print s}' | sort -u || true)"

  if [ -f "$STATE_FILE" ]; then
    local forward_count=0
    active_users="$(jq -r '[.users[]? | select(.enabled != false)] | length' "$STATE_FILE" 2>/dev/null || echo 0)"
    node_count="$(jq -r '(.nodes // []) | length' "$STATE_FILE" 2>/dev/null || echo 0)"
    forward_count="$(jq -r '[.nodes[]? | select(.type == "forward")] | length' "$STATE_FILE" 2>/dev/null || echo 0)"
    [[ "$active_users" =~ ^[0-9]+$ ]] || active_users=0
    [[ "$node_count" =~ ^[0-9]+$ ]] || node_count=0
    [[ "$forward_count" =~ ^[0-9]+$ ]] || forward_count=0

    if [ "$active_users" -gt 0 ] || [ "$forward_count" -gt 0 ]; then
      while IFS= read -r p; do
        [ -n "$p" ] || continue
        if ! printf '%s\n' "$tcp_bound" | grep -Fxq "$p"; then
          tcp_missing="${tcp_missing:+${tcp_missing},}${p}"
        fi
      done < <(jq -r --argjson has_users "$active_users" '
        .nodes[]?
        | select(.type == "forward" or $has_users > 0)
        | select((.protocol // (if .type | startswith("tuic") then "udp" elif .type | startswith("ss2022") or .type == "forward" then "tcp+udp" else "tcp" end)) as $pr | $pr == "tcp" or $pr == "tcp+udp")
        | .port' "$STATE_FILE" | sort -nu)

      while IFS= read -r p; do
        [ -n "$p" ] || continue
        if ! printf '%s\n' "$udp_bound" | grep -Fxq "$p"; then
          udp_missing="${udp_missing:+${udp_missing},}${p}"
        fi
      done < <(jq -r --argjson has_users "$active_users" '
        .nodes[]?
        | select(.type == "forward" or $has_users > 0)
        | select((.protocol // (if .type | startswith("tuic") then "udp" elif .type | startswith("ss2022") or .type == "forward" then "tcp+udp" else "tcp" end)) as $pr | $pr == "udp" or $pr == "tcp+udp")
        | .port' "$STATE_FILE" | sort -nu)
    fi
  fi

  [ -z "$tcp_missing" ] || issues="TCP ${tcp_missing} 未监听"
  [ -z "$udp_missing" ] || issues="${issues:+${issues} | }UDP ${udp_missing} 未监听"
  if ! printf '%s\n' "$tcp_bound" | grep -Fxq "$V2RAY_API_PORT"; then
    issues="${issues:+${issues} | }API ${V2RAY_API_PORT} 未监听"
  fi

  if [ -z "$issues" ]; then
    if [ "$active_users" -eq 0 ] && [ "$node_count" -gt "$forward_count" ]; then
      echo -e "监听端口: ${C_GREEN}● 正常${C_RESET}（当前无启用用户，代理入站监听已暂停）"
    else
      echo -e "监听端口: ${C_GREEN}● 正常${C_RESET}"
    fi
  else
    echo -e "监听端口: ${C_RED}○ 异常${C_RESET} | ${issues}"
  fi
}

singbox_management_menu() {
  local choice rc=0
  while true; do
    step "sing-box 管理"
    print_status_bar
    print_listen_summary
    echo "状态文件: ${STATE_FILE}"
    echo "配置文件: ${CONFIG_FILE}"
    echo
    echo "1) 查看 sing-box 日志"
    echo "2) 重启 sing-box"
    echo "3) 关闭 sing-box"
    echo "4) 刷新配置 IP"
    echo "5) 更新 sing-box 内核"
    echo "6) 更新面板"
    echo "7) 开机自启"
    echo "8) BBR + fq"
    echo "9) 卸载 sing-box"
    echo "0) 返回"
    read_line "请输入选项: " choice || return 0
    case "$choice" in
      1) act show_logs ;;
      2) act restart_wizard ;;
      3) act stop_singbox_wizard ;;
      4) act refresh_ip_wizard ;;
      5) act update_core_wizard ;;
      6) rc=0; act update_panel_wizard || rc=$?; [ "$rc" = "$RESTART_PANEL_RC" ] && return "$rc" ;;
      7) act autostart_wizard ;;
      8) act bbr_wizard ;;
      9) rc=0; act uninstall_all || rc=$?; [ "$rc" = "$EXIT_PANEL_RC" ] && return "$rc" ;;
      0|"") return 0 ;;
      *) warn "输入错误。" ;;
    esac
  done
}

panel_menu() {
  need_root
  need_state
  config_cli recover || die "状态文件恢复失败，请检查 ${STATE_FILE}。"

  local choice rc=0
  while true; do
    echo
    echo -e "${C_BOLD}==============================${C_RESET}"
    echo -e "${C_BOLD} sing-box 管理面板  v${VERSION}${C_RESET}"
    echo -e "${C_BOLD}==============================${C_RESET}"
    print_status_bar
    print_listen_summary
    echo

    state_cli list-nodes || true
    echo

    echo "1)  查看节点直链"
    echo "2)  查看 Clash YAML"
    echo "3)  添加节点"
    echo "4)  删除节点"
    echo "5)  修改节点"
    echo "6)  落地管理"
    echo "7)  用户管理"
    echo "8)  流量统计"
    echo "9)  分流管理"
    echo "10) 中控连接管理"
    echo "11) sing-box 管理"
    echo "0)  退出"
    echo "=============================="
    read_line "请输入选项: " choice || exit 0
    case "$choice" in
      1) act show_info ;;
      2) act show_yaml ;;
      3) act add_node_wizard ;;
      4) act delete_node_wizard ;;
      5) act modify_node_wizard ;;
      6) landing_pool_menu ;;
      7) user_management_menu ;;
      8) act show_traffic_stats ;;
      9) routing_menu ;;
      10) central_management_menu ;;
      11) rc=0; singbox_management_menu || rc=$?; [ "$rc" = "$RESTART_PANEL_RC" ] && exec bash "$INSTALLER_FILE" panel; [ "$rc" = "$EXIT_PANEL_RC" ] && exit 0 ;;
      0|"") exit 0 ;;
      *) warn "输入错误。" ;;
    esac
  done
}

install_wizard() {
  need_root
  install_deps
  backup_upgrade || return 1
  prepare_releases install || return 1
  install_prepared_binaries || return 1
  ensure_dirs || return 1
  ensure_singbox_service
  service_enable || warn "未能自动开启 sing-box 开机自启。"

  config_cli recover || return 1
  if [ -f "$STATE_FILE" ]; then
    state_cli validate || die "已有 sb.json 校验失败，拒绝重新初始化。"
    ok "沿用已有有效状态文件 ${STATE_FILE}。"
  else
    local ip_ver="ipv4" ip="" loc_info cc flag loc sni=""
    local -a init_flags=()
    if ip="$(detect_public_ip 4)"; then ip_ver="ipv4"
    elif ip="$(detect_public_ip 6)"; then ip_ver="ipv6"
    elif [ "$CLI_YES" = 1 ]; then
      die "无法自动探测公网 IP，请检查网络或去除 -y 手动输入。"
    else
      read_line "未能自动探测公网 IP，请输入服务器公网 IP 或域名: " ip || die "已取消安装。"
      [ -n "$ip" ] || die "服务器 IP 不能为空。"
      [[ "$ip" == *:* ]] && ip_ver="ipv6" || ip_ver="ipv4"
    fi
    if [ "$CLI_YES" = 1 ]; then
      init_flags+=(--defaults)
    fi
    loc_info="$(detect_location "$ip")"
    IFS='|' read -r cc flag loc <<<"$loc_info"
    sni="$(default_sni_for_country "$cc")"
    state_cli init ${init_flags[@]+"${init_flags[@]}"} --server-ip "$ip" --ip-version "$ip_ver" --country "$cc" --flag "$flag" --loc "$loc" --sni "$sni" || die "初始化 sb.json 失败。"
  fi

  local entry
  local -a nodes=()
  for entry in "vless=$CLI_VLESS_PORT" "tuic=$CLI_TUIC_PORT" "ss2022=$CLI_SS2022_PORT" "snell=$CLI_SNELL_PORT"; do
    case "${entry#*=}" in ''|0) continue ;; esac
    nodes+=("$entry")
  done
  if [ "${#nodes[@]}" -gt 0 ]; then
    state_cli node-add-batch "${nodes[@]}" || die "批量添加节点失败。"
  else
    config_cli apply || die "首次应用配置失败。"
  fi
  sync_failover_service || warn "singbox-failover 服务同步失败，请检查日志。"
  save_self
  install_panel_wrapper
  cleanup_upgrade_backups
  ok "安装完成！输入 sb 打开管理面板。"
}

upgrade_action() {
  need_root
  step "更新面板"
  install_deps
  backup_upgrade || return 1
  need_state
  prepare_releases upgrade || return 1
  install_prepared_binaries || return 1
  ensure_dirs || return 1
  ensure_singbox_service
  service_enable || warn "未能自动开启 sing-box 开机自启。"
  config_cli recover || return 1
  config_cli apply || die "升级应用失败，请检查备份 ${UPGRADE_BACKUP}。"
  sync_failover_service || warn "singbox-failover 服务同步失败，请检查日志。"
  save_self
  install_panel_wrapper
  cleanup_upgrade_backups
  ok "升级完成。"
}

main() {
  detect_runtime
  if [ -n "$TEST_ROOT" ]; then err "隔离测试请使用 SOURCE_ONLY。"; return 2; fi
  case "$ACTION" in
    install) need_root; install_wizard ;;
    panel) panel_menu ;;
    upgrade) need_root; upgrade_action ;;
    *) usage; exit 1 ;;
  esac
}

if [ "${SOURCE_ONLY:-0}" = "1" ]; then
  :
elif [ ! -t 0 ] && ( : </dev/tty ) 2>/dev/null; then
  main </dev/tty
else
  main
fi
