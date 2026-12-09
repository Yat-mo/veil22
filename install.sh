#!/usr/bin/env bash
# Veil22 VPS one-click installer & manager
# Repo: https://github.com/Yat-mo/veil22
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/Yat-mo/veil22/main/install.sh | sudo bash
#   curl -fsSL https://raw.githubusercontent.com/Yat-mo/veil22/main/install.sh | sudo bash -s -- --port 8443 --sni www.microsoft.com
#   curl -fsSL https://raw.githubusercontent.com/Yat-mo/veil22/main/install.sh | sudo bash -s -- --mode direct-aead --port 10448
#   sudo bash install.sh --upgrade | --show-uri | --status | --uninstall

set -euo pipefail

REPO="${VEIL22_REPO:-Yat-mo/veil22}"
BIN_PATH="/usr/local/bin/veil22"
CONF_DIR="/etc/veil22"
CONF_FILE="$CONF_DIR/server.json"
URI_FILE="$CONF_DIR/client.uri"
UNIT_FILE="/etc/systemd/system/veil22.service"
SERVICE_USER="veil22"

ACTION="install"
VERSION="latest"
MODE="phantom-tls"
PORT=""
SNI="www.microsoft.com"
DECOY=""
PUBLIC_HOST=""
CIPHER="aes-256-gcm"
PADDING="default"
POOL_CONNS="2"
STREAM_WIN_KB="8192"
BLOCK_UDP443="false"
MULTI_USER="false"
NON_INTERACTIVE="false"
SKIP_AUDIT="false"
OPEN_FIREWALL="false"
FORCE_RECONFIG="false"
FROM_SOURCE="false"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

info()  { echo -e "${CYAN}[veil22]${NC} $*"; }
ok()    { echo -e "${GREEN}[  ok  ]${NC} $*"; }
warn()  { echo -e "${YELLOW}[ warn ]${NC} $*"; }
die()   { echo -e "${RED}[ fail ]${NC} $*" >&2; exit 1; }

usage() {
  cat <<'EOF'
Veil22 VPS One-Click Installer

Actions:
  (default)             Install Veil22 server, generate keys, enable systemd service
  --upgrade             Upgrade /usr/local/bin/veil22 only (preserves existing config & keys)
  --uninstall           Stop & remove service and binary (add --purge to delete /etc/veil22)
  --show-uri            Print saved client veil22:// URI (requires root)
  --status              Show systemd status and recent logs
  -h, --help            Show this help

Options:
  --version <tag>       Release tag to install (default: latest, e.g. v1.1.0)
  --mode <mode>         phantom-tls (default, direct GFW) | direct-aead (relay/IX, no TLS)
  --port <1-65535>      TCP listen port (default: 443 for phantom-tls, 10448 for direct-aead)
  --sni <domain>        Decoy TLS 1.3 SNI hostname (default: www.microsoft.com)
  --decoy <host:port>   Decoy target address (default: <sni>:443)
  --host <ip-or-domain> Public IP or domain placed in generated veil22:// URI
  --cipher <name>       aes-256-gcm (default) | aes-128-gcm | chacha20-poly1305
  --padding <preset>    default | strict | light | off
  --conns <1-16>        Suggested client parallel connections in URI (default: 2)
  --win-kb <n>          Per-stream flow-control window in KiB (default: 8192 = 8 MiB)
  --block-udp443        Drop outbound UDP/443 (QUIC) on server
  --multi               Generate separate identity_psk + per-user uPSK (multi-user format)
  --open-firewall       Open TCP port in ufw / firewalld if currently active
  --skip-audit          Skip live decoy TLS 1.3 check during install
  --force-reconfig      Overwrite existing /etc/veil22/server.json (backs up old file)
  --from-source         Build from GitHub source (requires Go >= 1.24 + git)
  -y, --yes             Non-interactive mode (use flags / defaults without prompting)
EOF
}

PURGE="false"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --upgrade)        ACTION="upgrade"; shift ;;
    --uninstall)      ACTION="uninstall"; shift ;;
    --purge)          PURGE="true"; shift ;;
    --show-uri)       ACTION="show-uri"; shift ;;
    --status)         ACTION="status"; shift ;;
    --version)        VERSION="${2:?missing value for --version}"; shift 2 ;;
    --mode)           MODE="${2:?missing value for --mode}"; shift 2 ;;
    --port)           PORT="${2:?missing value for --port}"; shift 2 ;;
    --sni)            SNI="${2:?missing value for --sni}"; shift 2 ;;
    --decoy)          DECOY="${2:?missing value for --decoy}"; shift 2 ;;
    --host)           PUBLIC_HOST="${2:?missing value for --host}"; shift 2 ;;
    --cipher)         CIPHER="${2:?missing value for --cipher}"; shift 2 ;;
    --padding)        PADDING="${2:?missing value for --padding}"; shift 2 ;;
    --conns)          POOL_CONNS="${2:?missing value for --conns}"; shift 2 ;;
    --win-kb)         STREAM_WIN_KB="${2:?missing value for --win-kb}"; shift 2 ;;
    --block-udp443)   BLOCK_UDP443="true"; shift ;;
    --multi)          MULTI_USER="true"; shift ;;
    --open-firewall)  OPEN_FIREWALL="true"; shift ;;
    --skip-audit)     SKIP_AUDIT="true"; shift ;;
    --force-reconfig) FORCE_RECONFIG="true"; shift ;;
    --from-source)    FROM_SOURCE="true"; shift ;;
    -y|--yes)         NON_INTERACTIVE="true"; shift ;;
    -h|--help)        usage; exit 0 ;;
    *)                die "Unknown argument: $1 (use --help)" ;;
  esac
done

require_root() {
  if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    die "Please run as root (e.g. sudo bash ...)"
  fi
}

detect_arch() {
  local os arch
  os="$(uname -s)"
  [[ "$os" == "Linux" ]] || die "This server installer only supports Linux (detected: $os)"
  arch="$(uname -m)"
  case "$arch" in
    x86_64|amd64)   echo "amd64" ;;
    aarch64|arm64)  echo "arm64" ;;
    *)              die "Unsupported CPU architecture: $arch (supported: amd64, arm64)" ;;
  esac
}

require_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "Required command '$1' not found. Please install it first."
}

download_binary() {
  local arch="$1"
  local asset="veil22-linux-${arch}"
  local tmp
  tmp="$(mktemp -d)"
  local tmp_q
  printf -v tmp_q '%q' "$tmp"
  trap "rm -rf -- ${tmp_q}; trap - RETURN EXIT" RETURN EXIT

  if [[ "$FROM_SOURCE" == "true" ]]; then
    require_cmd go
    require_cmd git
    info "Building veil22 from source (https://github.com/${REPO})..."
    if [[ "$VERSION" != "latest" ]]; then
      git clone --depth 1 --branch "$VERSION" "https://github.com/${REPO}.git" "$tmp/src"
    else
      git clone --depth 1 "https://github.com/${REPO}.git" "$tmp/src"
    fi
    (cd "$tmp/src" && CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -ldflags="-s -w" -o "$tmp/$asset" ./cmd/veil22)
  else
    require_cmd curl
    local base_url
    if [[ "$VERSION" == "latest" ]]; then
      base_url="https://github.com/${REPO}/releases/latest/download"
    else
      base_url="https://github.com/${REPO}/releases/download/${VERSION}"
    fi
    info "Downloading ${asset} (${VERSION}) from github.com/${REPO}..."
    curl -fsSL --retry 3 --connect-timeout 15 -o "$tmp/$asset" "${base_url}/${asset}" \
      || die "Failed to download ${base_url}/${asset}"

    require_cmd sha256sum
    curl -fsSL --retry 2 --connect-timeout 10 -o "$tmp/SHA256SUMS.txt" "${base_url}/SHA256SUMS.txt" \
      || die "Failed to download SHA256SUMS.txt (refusing to install unverified binary)"
    local expected actual
    expected="$(awk -v f="$asset" '$2==f || $2=="*"f {print $1}' "$tmp/SHA256SUMS.txt" | head -n1)"
    [[ -n "$expected" ]] || die "Asset ${asset} not listed in SHA256SUMS.txt"
    actual="$(sha256sum "$tmp/$asset" | awk '{print $1}')"
    [[ "$actual" == "$expected" ]] || die "SHA-256 mismatch! expected=$expected actual=$actual"
    ok "SHA-256 verified: ${actual:0:16}..."
  fi

  install -m 0755 "$tmp/$asset" "$BIN_PATH.new"
  mv -f "$BIN_PATH.new" "$BIN_PATH"
  ok "Installed $BIN_PATH ($("$BIN_PATH" version))"
}

detect_public_ip() {
  local ip=""
  for url in "https://api.ipify.org" "https://ifconfig.me/ip" "https://api-ipv4.ip.sb/ip"; do
    ip="$(curl -4 -fsSL --max-time 4 "$url" 2>/dev/null | tr -d '[:space:]' || true)"
    if [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
      echo "$ip"
      return 0
    fi
  done
  return 1
}

port_in_use() {
  local p="$1"
  if command -v ss >/dev/null 2>&1; then
    ss -H -tln "sport = :${p}" 2>/dev/null | grep -q .
  else
    return 1
  fi
}

json_get() {
  local json="$1" key="$2"
  if command -v python3 >/dev/null 2>&1; then
    JSON_IN="$json" python3 -c 'import json,os,sys; print(json.loads(os.environ["JSON_IN"])[sys.argv[1]])' "$key"
  elif command -v jq >/dev/null 2>&1; then
    printf '%s' "$json" | jq -r --arg k "$key" '.[$k]'
  else
    printf '%s\n' "$json" | sed -n "s/.*\"${key}\"[[:space:]]*:[[:space:]]*\"\([^\"]*\)\".*/\1/p" | head -n1
  fi
}

ensure_service_user() {
  if ! id -u "$SERVICE_USER" >/dev/null 2>&1; then
    local nologin="/usr/sbin/nologin"
    [[ -x "$nologin" ]] || nologin="/sbin/nologin"
    [[ -x "$nologin" ]] || nologin="/bin/false"
    useradd --system --no-create-home --shell "$nologin" "$SERVICE_USER"
    ok "Created unprivileged system user: $SERVICE_USER"
  fi
}

write_systemd_unit() {
  local port="$1"
  local caps=""
  if (( port < 1024 )); then
    caps=$'AmbientCapabilities=CAP_NET_BIND_SERVICE\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE'
  else
    caps=$'CapabilityBoundingSet='
  fi
  cat > "$UNIT_FILE" <<EOF
[Unit]
Description=Veil22 Censorship-Resistant Proxy Server
Documentation=https://github.com/${REPO}
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${SERVICE_USER}
Group=${SERVICE_USER}
ExecStart=${BIN_PATH} server -c ${CONF_FILE}
Restart=on-failure
RestartSec=3
LimitNOFILE=65535
NoNewPrivileges=true
${caps}
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ReadOnlyPaths=${CONF_DIR}

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
}

maybe_open_firewall() {
  local port="$1"
  [[ "$OPEN_FIREWALL" == "true" ]] || return 0
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"; then
    ufw allow "${port}/tcp" comment "veil22" >/dev/null
    ok "Opened TCP/${port} in ufw"
  elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd --permanent --add-port="${port}/tcp" >/dev/null
    firewall-cmd --reload >/dev/null
    ok "Opened TCP/${port} in firewalld"
  else
    info "No active ufw/firewalld detected; make sure your cloud security group allows TCP/${port}."
  fi
}

prompt_if_tty() {
  [[ "$NON_INTERACTIVE" == "false" && -t 0 ]] || return 0
  echo -e "${BOLD}=== Veil22 Interactive Setup ===${NC}"
  read -r -p "Transport mode [phantom-tls / direct-aead] (default: ${MODE}): " ans || true
  [[ -n "${ans:-}" ]] && MODE="$ans"

  local def_port="443"
  [[ "$MODE" == "direct-aead" ]] && def_port="10448"
  [[ -n "$PORT" ]] && def_port="$PORT"
  read -r -p "TCP listen port (default: ${def_port}): " ans || true
  PORT="${ans:-$def_port}"

  if [[ "$MODE" == "phantom-tls" ]]; then
    read -r -p "Decoy TLS 1.3 SNI domain (default: ${SNI}): " ans || true
    [[ -n "${ans:-}" ]] && SNI="$ans"
  fi

  read -r -p "Cipher [aes-256-gcm / aes-128-gcm / chacha20-poly1305] (default: ${CIPHER}): " ans || true
  [[ -n "${ans:-}" ]] && CIPHER="$ans"
}

do_show_uri() {
  require_root
  [[ -f "$URI_FILE" ]] || die "No saved URI found at $URI_FILE"
  cat "$URI_FILE"
}

do_status() {
  require_cmd systemctl
  systemctl status veil22 --no-pager || true
  echo ""
  journalctl -u veil22 -n 20 --no-pager || true
}

do_upgrade() {
  require_root
  local arch
  arch="$(detect_arch)"
  download_binary "$arch"
  if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet veil22 2>/dev/null; then
    systemctl restart veil22
    sleep 1
    systemctl is-active --quiet veil22 || die "veil22 failed to restart; check: journalctl -u veil22 -n 30"
    ok "Restarted veil22 service (existing config & keys preserved)"
  fi
}

do_uninstall() {
  require_root
  if command -v systemctl >/dev/null 2>&1; then
    systemctl stop veil22 2>/dev/null || true
    systemctl disable veil22 2>/dev/null || true
    rm -f "$UNIT_FILE"
    systemctl daemon-reload
  fi
  rm -f "$BIN_PATH"
  if [[ "$PURGE" == "true" ]]; then
    rm -rf "$CONF_DIR"
    userdel "$SERVICE_USER" 2>/dev/null || true
    ok "Removed Veil22 binary, service, user, and $CONF_DIR"
  else
    ok "Removed Veil22 binary and service (kept $CONF_DIR; pass --purge to delete keys)"
  fi
}

validate_install_args() {
  case "$MODE" in
    phantom-tls|direct-aead) ;;
    *) die "Invalid --mode '$MODE' (must be phantom-tls or direct-aead)" ;;
  esac
  case "$CIPHER" in
    aes-256-gcm|aes-128-gcm|chacha20-poly1305) ;;
    *) die "Invalid --cipher '$CIPHER'" ;;
  esac
  case "$PADDING" in
    default|balanced|strict|heavy|light|relay|off|none) ;;
    *) die "Invalid --padding '$PADDING' (must be default, strict, light, or off)" ;;
  esac
  [[ "$POOL_CONNS" =~ ^[1-9][0-9]*$ ]] && (( 10#$POOL_CONNS >= 1 && 10#$POOL_CONNS <= 16 )) \
    || die "Invalid --conns '$POOL_CONNS' (must be 1-16)"
  [[ "$STREAM_WIN_KB" =~ ^[1-9][0-9]*$ ]] && (( 10#$STREAM_WIN_KB >= 64 && 10#$STREAM_WIN_KB <= 65536 )) \
    || die "Invalid --win-kb '$STREAM_WIN_KB' (must be 64-65536)"
  [[ "$SNI" != *['"'\''\\'$'\n\r']* ]] || die "Invalid characters in --sni"

  if [[ -z "$PORT" ]]; then
    if [[ "$MODE" == "phantom-tls" ]]; then PORT="443"; else PORT="10448"; fi
  fi
  [[ "$PORT" =~ ^[1-9][0-9]*$ ]] && (( 10#$PORT >= 1 && 10#$PORT <= 65535 )) || die "Invalid port: $PORT"
  [[ -z "$DECOY" ]] && DECOY="${SNI}:443"
  [[ "$DECOY" != *['"'\''\\'$'\n\r']* ]] || die "Invalid characters in --decoy"
}

do_install() {
  [[ "$NON_INTERACTIVE" == "true" ]] && validate_install_args
  require_root
  require_cmd systemctl
  local arch
  arch="$(detect_arch)"

  prompt_if_tty
  validate_install_args

  download_binary "$arch"
  ensure_service_user

  mkdir -p "$CONF_DIR"
  chown root:"$SERVICE_USER" "$CONF_DIR"
  chmod 0750 "$CONF_DIR"

  if [[ -f "$CONF_FILE" && "$FORCE_RECONFIG" != "true" ]]; then
    warn "Existing config found at $CONF_FILE; preserving keys (use --force-reconfig to overwrite)."
    local existing_port
    existing_port="$(sed -n 's/.*"listen"[[:space:]]*:[[:space:]]*".*:\([0-9]*\)".*/\1/p' "$CONF_FILE" | head -n1)"
    [[ -n "$existing_port" ]] && PORT="$existing_port"
  else
    if [[ -f "$CONF_FILE" ]]; then
      local bak="${CONF_FILE}.bak.$(date +%Y%m%d%H%M%S)"
      cp -p "$CONF_FILE" "$bak"
      warn "Backed up previous config to $bak"
    fi

    if port_in_use "$PORT"; then
      die "TCP port ${PORT} is already in use! Re-run with --port <free_port> to avoid colliding with existing services."
    fi

    if [[ "$MODE" == "phantom-tls" && "$SKIP_AUDIT" != "true" ]]; then
      info "Auditing candidate decoy ${DECOY} (SNI: ${SNI})..."
      if ! "$BIN_PATH" audit -decoy "$DECOY" -sni "$SNI"; then
        warn "Decoy audit returned an error; try another nearby TLS 1.3 + h2 host via --sni, or pass --skip-audit."
        exit 1
      fi
    fi

    if [[ -z "$PUBLIC_HOST" ]]; then
      PUBLIC_HOST="$(detect_public_ip || true)"
      [[ -n "$PUBLIC_HOST" ]] || PUBLIC_HOST="YOUR_SERVER_IP"
    fi

    local url_host="$PUBLIC_HOST"
    if [[ "$url_host" == *:* && "$url_host" != \[*\] ]]; then
      url_host="[${url_host}]"
    fi
    local kg_args=("-server" "${url_host}:${PORT}" "-sni" "$SNI")
    [[ "$MULTI_USER" == "true" ]] && kg_args+=("-multi")
    local kg_json priv_key pub_key i_psk u_psk
    kg_json="$("$BIN_PATH" keygen "${kg_args[@]}")"
    priv_key="$(json_get "$kg_json" private_key)"
    pub_key="$(json_get "$kg_json" server_public_key)"
    i_psk="$(json_get "$kg_json" identity_psk)"
    u_psk="$(json_get "$kg_json" user_psk)"

    local users_block=""
    if [[ "$MULTI_USER" == "true" ]]; then
      users_block=$(cat <<EOF
  "users": [
    {
      "name": "default",
      "psk": "${u_psk}"
    }
  ],
EOF
)
    fi

    local decoy_block=""
    if [[ "$MODE" == "phantom-tls" ]]; then
      decoy_block=$(cat <<EOF
  "server_names": [
    "${SNI}"
  ],
  "decoy": "${DECOY}",
  "nst_grace_ms": 120,
EOF
)
    fi

    (
      umask 077
      cat > "$CONF_FILE" <<EOF
{
  "listen": "0.0.0.0:${PORT}",
  "mode": "${MODE}",
  "private_key": "${priv_key}",
  "identity_psk": "${i_psk}",
${users_block}
${decoy_block}
  "padding": "${PADDING}",
  "inner_tls_shaping": true,
  "bulk_record_jitter": false,
  "max_time_diff_sec": 30,
  "max_streams": 64,
  "stream_window_kb": ${STREAM_WIN_KB},
  "block_udp_443": ${BLOCK_UDP443}
}
EOF
    )
    chown root:"$SERVICE_USER" "$CONF_FILE"
    chmod 0640 "$CONF_FILE"

    # Build client share URI
    local query="cipher=${CIPHER}&mode=${MODE}&pad=${PADDING}&pq=1&pub=${pub_key}"
    if [[ "$MODE" == "phantom-tls" ]]; then
      query="${query}&sni=${SNI}&fp=chrome"
    fi
    if [[ "$MULTI_USER" == "true" && "$i_psk" != "$u_psk" ]]; then
      query="${query}&ipsk=${i_psk}"
    fi
    if (( 10#$POOL_CONNS > 1 )); then
      query="${query}&conns=${POOL_CONNS}"
    fi
    local remark="Veil22-${MODE}"
    local client_uri="veil22://${u_psk}@${url_host}:${PORT}?${query}#${remark}"
    ( umask 077; printf '%s\n' "$client_uri" > "$URI_FILE" )
    chown root:root "$URI_FILE"
    chmod 0600 "$URI_FILE"
  fi

  write_systemd_unit "$PORT"
  maybe_open_firewall "$PORT"

  systemctl enable veil22 >/dev/null
  systemctl restart veil22
  sleep 1
  if ! systemctl is-active --quiet veil22; then
    journalctl -u veil22 -n 25 --no-pager >&2 || true
    die "veil22 service failed to start."
  fi

  echo ""
  echo -e "${GREEN}${BOLD}=== Veil22 Server Installed & Running ===${NC}"
  echo -e "  Mode       : ${BOLD}${MODE}${NC}"
  echo -e "  Listen     : ${BOLD}0.0.0.0:${PORT}${NC} (TCP only)"
  [[ "$MODE" == "phantom-tls" ]] && echo -e "  Decoy SNI  : ${BOLD}${SNI}${NC} -> ${DECOY}"
  echo -e "  Window/Pool: ${STREAM_WIN_KB} KiB/stream · ${POOL_CONNS} conns"
  echo -e "  Config     : ${CONF_FILE} (0640 root:${SERVICE_USER})"
  echo ""
  if [[ -f "$URI_FILE" ]]; then
    printf '%bClient URI (paste into Veil22.app / Android APK):%b\n' "$BOLD" "$NC"
    printf '%b%s%b\n\n' "$GREEN" "$(cat "$URI_FILE")" "$NC"
  fi
  echo "Management:"
  echo "  systemctl status veil22"
  echo "  journalctl -u veil22 -f"
  echo "  cat $URI_FILE"
  echo "  Upgrade   : curl -fsSL https://raw.githubusercontent.com/${REPO}/main/install.sh | sudo bash -s -- --upgrade"
  echo "  Uninstall : curl -fsSL https://raw.githubusercontent.com/${REPO}/main/install.sh | sudo bash -s -- --uninstall"
  echo ""
  warn "Remember to allow TCP/${PORT} in your VPS provider's firewall / security group (UDP port is NOT needed)."
}

case "$ACTION" in
  install)   do_install ;;
  upgrade)   do_upgrade ;;
  uninstall) do_uninstall ;;
  show-uri)  do_show_uri ;;
  status)    do_status ;;
  *)         die "Unknown action: $ACTION" ;;
esac
