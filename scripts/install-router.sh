#!/usr/bin/env bash
# Preflight & safe installer for deploying nflogd + archive-logs.sh to a DD-WRT router.
# Does NOT overwrite your existing rc_startup / rc_firewall NVRAM hooks automatically;
# prints the exact snippets to merge once deployment succeeds.
#
# Usage:
#   ./scripts/install-router.sh --router root@192.168.1.1 --ssh-port 2222 --ssh-key ~/.ssh/id_ed25519_router
#   ./scripts/install-router.sh --router root@192.168.1.1 --prefix /opt/telemetry
#   ./scripts/install-router.sh --router root@192.168.1.1 --dry-run

set -euo pipefail

usage() {
  cat <<'EOF'
Usage: install-router.sh [OPTIONS]

Options:
  --router <user@host>   Router SSH target (default: root@192.168.1.1)
  --ssh-port <port>      Router SSH port (default: 22)
  --ssh-key <path>       SSH private key path
  --token-file <path>    Local Bearer token path (default: ~/.ddwrt/nflogd.token)
  --prefix <dir>         Router install base prefix (default: /jffs)
  --bin-dir <dir>        Router binary directory (default: <prefix>/bin)
  --etc-dir <dir>        Router config/token directory (default: <prefix>/etc)
  --scripts-dir <dir>    Router scripts directory (default: <prefix>/scripts)
  --logs-dir <dir>       Router archive logs directory (default: <prefix>/logs)
  --listen <addr>        LAN HTTP/SSE listen address (default: 192.168.1.1:8789)
  --tz <iana-tz>         IANA timezone for nflogd timestamps (default: America/Los_Angeles)
  --min-free-kb <N>      Minimum free KB required on target mount(s) (default: 8192)
  --dry-run              Run compatibility and space preflight without modifying router
  -h, --help             Show this help
EOF
}

require_arg() {
  if [[ $# -lt 2 ]]; then
    echo "ERROR: $1 requires an argument." >&2
    exit 2
  fi
}

validate_remote_path() {
  local label="$1"
  local raw="$2"
  if [[ -z "${raw}" ]]; then
    echo "ERROR: ${label} must not be empty." >&2
    exit 2
  fi
  if [[ ! "${raw}" =~ ^/[A-Za-z0-9._/@+-]+$ ]]; then
    echo "ERROR: ${label} must be an absolute path without whitespace or shell metacharacters: ${raw}" >&2
    exit 2
  fi
  if [[ "${raw}" =~ (^|/)\.\.(/|$) ]]; then
    echo "ERROR: ${label} must not contain '..' path segments: ${raw}" >&2
    exit 2
  fi
  local norm="${raw}"
  while [[ "${norm}" == *//* ]]; do
    norm="${norm//\/\//\/}"
  done
  if [[ "${norm}" != "/" ]]; then
    norm="${norm%/}"
  fi
  printf '%s' "${norm}"
}

validate_safe_value() {
  local label="$1"
  local val="$2"
  if [[ -z "${val}" ]]; then
    echo "ERROR: ${label} must not be empty." >&2
    exit 2
  fi
  if [[ ! "${val}" =~ ^[][A-Za-z0-9._:/@+-]+$ ]]; then
    echo "ERROR: ${label} contains unsupported characters: ${val}" >&2
    exit 2
  fi
}

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ROUTER="${ROUTER:-root@192.168.1.1}"
SSH_PORT="${SSH_PORT:-22}"
SSH_KEY="${SSH_KEY:-}"
TOKEN_FILE="${TOKEN_FILE:-$HOME/.ddwrt/nflogd.token}"
INSTALL_PREFIX="${INSTALL_PREFIX:-/jffs}"
MIN_FREE_KB="${MIN_FREE_KB:-8192}"
NFLOGD_LISTEN="${NFLOGD_LISTEN:-192.168.1.1:8789}"
NFLOGD_TZ="${NFLOGD_TZ:-America/Los_Angeles}"
DRY_RUN=0

BIN_DIR_SET="${BIN_DIR+1}"
ETC_DIR_SET="${ETC_DIR+1}"
SCRIPTS_DIR_SET="${SCRIPTS_DIR+1}"
LOGS_DIR_SET="${LOGS_DIR+1}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --router)      require_arg "$@"; ROUTER="$2"; shift 2 ;;
    --ssh-port)    require_arg "$@"; SSH_PORT="$2"; shift 2 ;;
    --ssh-key)     require_arg "$@"; SSH_KEY="$2"; shift 2 ;;
    --token-file)  require_arg "$@"; TOKEN_FILE="$2"; shift 2 ;;
    --prefix)      require_arg "$@"; INSTALL_PREFIX="$2"; shift 2 ;;
    --bin-dir)     require_arg "$@"; BIN_DIR="$2"; BIN_DIR_SET=1; shift 2 ;;
    --etc-dir)     require_arg "$@"; ETC_DIR="$2"; ETC_DIR_SET=1; shift 2 ;;
    --scripts-dir) require_arg "$@"; SCRIPTS_DIR="$2"; SCRIPTS_DIR_SET=1; shift 2 ;;
    --logs-dir)    require_arg "$@"; LOGS_DIR="$2"; LOGS_DIR_SET=1; shift 2 ;;
    --listen)      require_arg "$@"; NFLOGD_LISTEN="$2"; shift 2 ;;
    --tz)          require_arg "$@"; NFLOGD_TZ="$2"; shift 2 ;;
    --min-free-kb) require_arg "$@"; MIN_FREE_KB="$2"; shift 2 ;;
    --dry-run)     DRY_RUN=1; shift ;;
    -h|--help)     usage; exit 0 ;;
    *)             echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

INSTALL_PREFIX="$(validate_remote_path "--prefix" "${INSTALL_PREFIX}")"
BASE_PREFIX="${INSTALL_PREFIX%/}"
[[ -z "${BIN_DIR_SET}" ]] && BIN_DIR="${BASE_PREFIX}/bin"
[[ -z "${ETC_DIR_SET}" ]] && ETC_DIR="${BASE_PREFIX}/etc"
[[ -z "${SCRIPTS_DIR_SET}" ]] && SCRIPTS_DIR="${BASE_PREFIX}/scripts"
[[ -z "${LOGS_DIR_SET}" ]] && LOGS_DIR="${BASE_PREFIX}/logs"

BIN_DIR="$(validate_remote_path "--bin-dir" "${BIN_DIR}")"
ETC_DIR="$(validate_remote_path "--etc-dir" "${ETC_DIR}")"
SCRIPTS_DIR="$(validate_remote_path "--scripts-dir" "${SCRIPTS_DIR}")"
LOGS_DIR="$(validate_remote_path "--logs-dir" "${LOGS_DIR}")"

validate_safe_value "--listen" "${NFLOGD_LISTEN}"
validate_safe_value "--tz" "${NFLOGD_TZ}"
if [[ ! "${MIN_FREE_KB}" =~ ^[0-9]+$ ]]; then
  echo "ERROR: --min-free-kb must be a non-negative integer: ${MIN_FREE_KB}" >&2
  exit 2
fi

UNIQUE_DIRS=()
for d in "${BIN_DIR}" "${ETC_DIR}" "${SCRIPTS_DIR}" "${LOGS_DIR}"; do
  seen=0
  for existing in "${UNIQUE_DIRS[@]+"${UNIQUE_DIRS[@]}"}"; do
    if [[ "${existing}" == "${d}" ]]; then
      seen=1
      break
    fi
  done
  [[ "${seen}" -eq 0 ]] && UNIQUE_DIRS+=("${d}")
done

SSH_CMD=(ssh -p "${SSH_PORT}" -o BatchMode=yes -o ConnectTimeout=10)
[[ -n "${SSH_KEY}" ]] && SSH_CMD+=(-i "${SSH_KEY}")
SSH_CMD+=("${ROUTER}")

echo "[1/5] Checking router compatibility (${ROUTER}:${SSH_PORT})..."
echo "Target paths: bin=${BIN_DIR} etc=${ETC_DIR} scripts=${SCRIPTS_DIR} logs=${LOGS_DIR}"

REMOTE_PREFLIGHT=$(cat <<'EOF'
echo "ARCH=$(uname -m)"
grep -q nfnetlink_log /proc/net/netfilter/nf_log 2>/dev/null && echo "NFLOG=yes" || echo "NFLOG=no"
for p in "$@"; do
  cur="$p"
  while [ "$cur" != "/" ] && [ ! -d "$cur" ]; do
    cur=$(dirname "$cur")
  done
  [ -d "$cur" ] || cur="/"
  avail=$( (df -P -k "$cur" 2>/dev/null || df -k "$cur" 2>/dev/null) | awk 'NR>1 && NF>=5 {a=$(NF-2)} END{print a}')
  echo "AVAIL=${p}|${cur}|${avail}"
done
EOF
)

INFO="$("${SSH_CMD[@]}" "sh -s -- ${UNIQUE_DIRS[*]}" <<< "${REMOTE_PREFLIGHT}")"
echo "${INFO}"

ARCH="$(echo "${INFO}" | awk -F= '/^ARCH=/{print $2}')"
NFLOG="$(echo "${INFO}" | awk -F= '/^NFLOG=/{print $2}')"

if [[ "${NFLOG}" != "yes" ]]; then
  echo "ERROR: nfnetlink_log not detected in /proc/net/netfilter/nf_log on router." >&2
  exit 1
fi

AVAIL_COUNT=0
while IFS= read -r line; do
  [[ "${line}" == AVAIL=* ]] || continue
  AVAIL_COUNT=$((AVAIL_COUNT + 1))
  payload="${line#AVAIL=}"
  target_dir="${payload%%|*}"
  rest="${payload#*|}"
  mount_dir="${rest%%|*}"
  avail_kb="${rest#*|}"
  if [[ -z "${avail_kb}" || ! "${avail_kb}" =~ ^[0-9]+$ || "${avail_kb}" -lt "${MIN_FREE_KB}" ]]; then
    echo "ERROR: ${target_dir} (checked at ${mount_dir}) needs at least ${MIN_FREE_KB} KB free (detected: ${avail_kb:-0} KB)." >&2
    exit 1
  fi
done <<< "${INFO}"

if [[ "${AVAIL_COUNT}" -lt "${#UNIQUE_DIRS[@]}" ]]; then
  echo "ERROR: Incomplete space preflight response from router." >&2
  exit 1
fi

case "${ARCH}" in
  armv7*) TARGET="armv7" ;;
  aarch64|arm64) TARGET="arm64" ;;
  mips*) TARGET="mipsle" ;;
  *) echo "ERROR: Unsupported router architecture: ${ARCH}" >&2; exit 1 ;;
esac

BIN_PATH="${ROOT_DIR}/nflogd/dist/nflogd-${TARGET}"
echo "[2/5] Selected binary target: ${TARGET} (${BIN_PATH})"

if [[ "${DRY_RUN}" -eq 1 ]]; then
  echo "[dry-run] Preflight passed. Skipping build and upload."
  exit 0
fi

if [[ ! -x "${BIN_PATH}" ]]; then
  echo "[3/5] Building nflogd-${TARGET} via make build-${TARGET}..."
  make -C "${ROOT_DIR}" "build-${TARGET}"
else
  echo "[3/5] Using existing binary: ${BIN_PATH}"
fi

echo "[4/5] Ensuring local Bearer token at ${TOKEN_FILE}..."
mkdir -p "$(dirname "${TOKEN_FILE}")"
chmod 700 "$(dirname "${TOKEN_FILE}")"
if [[ ! -f "${TOKEN_FILE}" ]]; then
  python3 -c "import os, secrets, sys; p=sys.argv[1]; open(p,'w').write(secrets.token_hex(32)+'\n'); os.chmod(p, 0o600)" "${TOKEN_FILE}"
  echo "      Generated new 256-bit Bearer token."
fi

REMOTE_BIN="${BIN_DIR}/nflogd"
REMOTE_TOKEN="${ETC_DIR}/nflogd.token"
REMOTE_ARCHIVE_SCRIPT="${SCRIPTS_DIR}/archive-logs.sh"
REMOTE_ENV="${SCRIPTS_DIR}/install-paths.env"
REMOTE_LAUNCHER="${SCRIPTS_DIR}/nflogd-launch.sh"

INSTALL_ENV_CONTENT=$(cat <<EOF
# Generated by scripts/install-router.sh — defaults only (explicit env vars take precedence).
: "\${NFLOGD_BIN:=${REMOTE_BIN}}"
: "\${NFLOGD_TOKEN_FILE:=${REMOTE_TOKEN}}"
: "\${NFLOGD_ARCHIVE_DIR:=${LOGS_DIR}}"
: "\${NFLOGD_LISTEN:=${NFLOGD_LISTEN}}"
: "\${NFLOGD_TZ:=${NFLOGD_TZ}}"
: "\${LOG_DIR:=${LOGS_DIR}}"
: "\${NFLOGD_LAUNCHER:=${REMOTE_LAUNCHER}}"
EOF
)

LAUNCHER_CONTENT=$(cat <<'EOF'
#!/bin/sh
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
INSTALL_ENV="${INSTALL_ENV:-${SCRIPT_DIR}/install-paths.env}"
if [ -r "$INSTALL_ENV" ]; then
  . "$INSTALL_ENV"
fi
exec "${NFLOGD_BIN:-/jffs/bin/nflogd}" \
  -http-listen "${NFLOGD_LISTEN:-192.168.1.1:8789}" \
  -tz "${NFLOGD_TZ:-America/Los_Angeles}" \
  -token-file "${NFLOGD_TOKEN_FILE:-/jffs/etc/nflogd.token}" \
  -archive-dir "${NFLOGD_ARCHIVE_DIR:-/jffs/logs}" \
  "$@"
EOF
)

echo "[5/5] Uploading token, nflogd binary, and scripts (bin=${BIN_DIR}, etc=${ETC_DIR}, scripts=${SCRIPTS_DIR}, logs=${LOGS_DIR})..."
"${SSH_CMD[@]}" "mkdir -p '${BIN_DIR}' '${SCRIPTS_DIR}' '${LOGS_DIR}' && { [ -d '${ETC_DIR}' ] || (umask 077 && mkdir -p '${ETC_DIR}'); }" </dev/null
"${SSH_CMD[@]}" "umask 077 && TMP=\$(mktemp '${ETC_DIR}/.nflogd.token.XXXXXX') || exit 1; if cat > \"\$TMP\" && mv -f \"\$TMP\" '${REMOTE_TOKEN}'; then exit 0; fi; rm -f \"\$TMP\"; exit 1" < "${TOKEN_FILE}"
"${SSH_CMD[@]}" "kill \$(pidof nflogd) 2>/dev/null || true; sleep 1; cat > '${REMOTE_BIN}' && chmod 755 '${REMOTE_BIN}'" < "${BIN_PATH}"
"${SSH_CMD[@]}" "cat > '${REMOTE_ARCHIVE_SCRIPT}' && chmod 755 '${REMOTE_ARCHIVE_SCRIPT}'" < "${ROOT_DIR}/router-scripts/archive-logs.sh"
"${SSH_CMD[@]}" "cat > '${REMOTE_ENV}' && chmod 644 '${REMOTE_ENV}'" <<< "${INSTALL_ENV_CONTENT}"
"${SSH_CMD[@]}" "cat > '${REMOTE_LAUNCHER}' && chmod 755 '${REMOTE_LAUNCHER}'" <<< "${LAUNCHER_CONTENT}"

echo ""
echo "Deployment complete. Next, merge the DD-WRT hooks from router-scripts/:"
echo "  - Startup:  NFLOGD_LAUNCHER=\"${REMOTE_LAUNCHER}\" (set before router-scripts/rc_startup.sh)"
echo "  - Firewall: NFLOGD_LAUNCHER=\"${REMOTE_LAUNCHER}\" (set before router-scripts/rc_firewall.sh)"
echo "  - Shutdown: ${REMOTE_ARCHIVE_SCRIPT} >/dev/null 2>&1"
echo "  - Dnsmasq:  router-scripts/dnsmasq_options.conf"
echo "  - Cron:"
echo "      55 3 * * * root ${REMOTE_ARCHIVE_SCRIPT} >/dev/null 2>&1"
echo "      15 * * * * root ${REMOTE_ARCHIVE_SCRIPT} ramcheck >/dev/null 2>&1"
echo ""
echo "Then start both local dashboards with:"
if [[ "${NFLOGD_LISTEN}" != "192.168.1.1:8789" ]]; then
  echo "  ROUTER_API=http://${NFLOGD_LISTEN} make run"
else
  echo "  make run"
fi
