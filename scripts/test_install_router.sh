#!/usr/bin/env bash
# Automated tests for scripts/install-router.sh and generated router hooks.
# Uses a mock ssh shim + stub nflogd daemon in a temporary directory.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP_ROOT="$(mktemp -d)"
trap 'chmod -R u+w "$TMP_ROOT" 2>/dev/null || true; rm -rf "$TMP_ROOT"' EXIT

# Stage a self-contained repo copy so we can supply a stub nflogd-armv7 binary
# without modifying the real nflogd/dist/ directory.
STAGE_REPO="${TMP_ROOT}/repo"
mkdir -p "${STAGE_REPO}/scripts" "${STAGE_REPO}/router-scripts" "${STAGE_REPO}/nflogd/dist"
cp "${ROOT_DIR}/scripts/install-router.sh" "${STAGE_REPO}/scripts/install-router.sh"
cp "${ROOT_DIR}/router-scripts/archive-logs.sh" "${STAGE_REPO}/router-scripts/archive-logs.sh"
cp "${ROOT_DIR}/router-scripts/rc_startup.sh" "${STAGE_REPO}/router-scripts/rc_startup.sh"
cp "${ROOT_DIR}/router-scripts/rc_firewall.sh" "${STAGE_REPO}/router-scripts/rc_firewall.sh"
chmod +x "${STAGE_REPO}/scripts/install-router.sh"

cat > "${STAGE_REPO}/nflogd/dist/nflogd-armv7" <<'EOF'
#!/bin/sh
if [ -n "${STUB_NFLOGD_LOG:-}" ]; then
  printf '%s' "$0" >> "$STUB_NFLOGD_LOG"
  for arg in "$@"; do
    printf '|%s' "$arg" >> "$STUB_NFLOGD_LOG"
  done
  printf '\n' >> "$STUB_NFLOGD_LOG"
fi
exit 0
EOF
chmod 755 "${STAGE_REPO}/nflogd/dist/nflogd-armv7"

MOCK_BIN="${TMP_ROOT}/mock-bin"
MOCK_FS="${TMP_ROOT}/mock-fs"
mkdir -p "${MOCK_BIN}" "${MOCK_FS}/proc/net/netfilter" "${MOCK_FS}/jffs" "${MOCK_FS}/opt"
echo "nfnetlink_log" > "${MOCK_FS}/proc/net/netfilter/nf_log"

# Mock tools (uname, pidof, df, iptables, ssh)
cat > "${MOCK_BIN}/uname" <<'EOF'
#!/bin/sh
echo "armv7l"
EOF
chmod 755 "${MOCK_BIN}/uname"

cat > "${MOCK_BIN}/pidof" <<'EOF'
#!/bin/sh
# Simulate stopped daemon unless MOCK_PIDOF_RUNNING=1
if [ "${MOCK_PIDOF_RUNNING:-0}" = "1" ]; then
  echo "12345"
  exit 0
fi
exit 1
EOF
chmod 755 "${MOCK_BIN}/pidof"

cat > "${MOCK_BIN}/df" <<'EOF'
#!/bin/sh
target=""
for a in "$@"; do
  target="$a"
done
if [ -n "${MOCK_DF_LOG:-}" ]; then
  printf '%s\n' "$*" >> "$MOCK_DF_LOG"
fi
avail="${MOCK_DF_AVAIL_KB:-65536}"
pct="${MOCK_DF_USE_PCT:-20%}"
printf 'Filesystem           1K-blocks      Used Available Use%% Mounted on\n'
if [ "${MOCK_DF_WRAPPED:-0}" = "1" ]; then
  printf '/dev/mapper/very-long-router-volume-name\n'
  printf '                        131072     32768 %9s %s %s\n' "$avail" "$pct" "${target:-/}"
else
  printf '/dev/mock0              131072     32768 %9s %s %s\n' "$avail" "$pct" "${target:-/}"
fi
EOF
chmod 755 "${MOCK_BIN}/df"

cat > "${MOCK_BIN}/iptables" <<'EOF'
#!/bin/sh
exit 0
EOF
chmod 755 "${MOCK_BIN}/iptables"

cat > "${MOCK_BIN}/ssh" <<'EOF'
#!/usr/bin/env python3
import os
import re
import subprocess
import sys

args = sys.argv[1:]
i = 0
while i < len(args):
    if args[i] in ("-p", "-o", "-i") and i + 1 < len(args):
        i += 2
    else:
        break
if i + 1 >= len(args):
    sys.exit(2)
# args[i] is user@host, remaining is remote command
remote_cmd = " ".join(args[i + 1 :])
mock_fs = os.environ["MOCK_FS"]

if os.environ.get("MOCK_SSH_LOG"):
    with open(os.environ["MOCK_SSH_LOG"], "a", encoding="utf-8") as fh:
        fh.write(remote_cmd + "\n")

# Map virtual router root prefixes (/proc/net/netfilter/nf_log, /jffs, /opt) into mock_fs
# when not already prefixed by tmp_root/mock_fs.
def map_paths(text: str) -> str:
    text = text.replace("/proc/net/netfilter/nf_log", f"{mock_fs}/proc/net/netfilter/nf_log")
    for prefix in ("/jffs", "/opt"):
        text = re.sub(rf"(?<![A-Za-z0-9_.-]){re.escape(prefix)}(?=/|'|\s|$)", f"{mock_fs}{prefix}", text)
    return text

mapped_cmd = map_paths(remote_cmd)
stdin_data = sys.stdin.buffer.read()
if b"sh -s --" in remote_cmd.encode() or "/proc/net/netfilter/nf_log" in remote_cmd:
    stdin_data = map_paths(stdin_data.decode("utf-8")).encode("utf-8")

proc = subprocess.run(["/bin/sh", "-c", mapped_cmd], input=stdin_data)
sys.exit(proc.returncode)
EOF
chmod 755 "${MOCK_BIN}/ssh"

mode_of() {
  python3 -c 'import os, sys; print(oct(os.stat(sys.argv[1]).st_mode & 0o777))' "$1"
}

assert_eq() {
  local got="$1" want="$2" msg="$3"
  if [[ "$got" != "$want" ]]; then
    echo "FAIL: ${msg}: got '${got}', want '${want}'" >&2
    exit 1
  fi
}

export PATH="${MOCK_BIN}:${PATH}"
export MOCK_FS
export MOCK_DF_AVAIL_KB=65536
TOKEN_FILE="${TMP_ROOT}/local.token"

# --- Test 1: Default /jffs dry-run and deploy (backwards compatibility) ---
DRY_OUT="$(bash "${STAGE_REPO}/scripts/install-router.sh" --router root@192.0.2.1 --token-file "${TOKEN_FILE}" --dry-run)"
echo "${DRY_OUT}" | grep -q "bin=/jffs/bin etc=/jffs/etc scripts=/jffs/scripts logs=/jffs/logs" || {
  echo "FAIL: dry-run missing default /jffs paths" >&2
  exit 1
}
echo "${DRY_OUT}" | grep -q "\[dry-run\] Preflight passed" || {
  echo "FAIL: dry-run did not report success" >&2
  exit 1
}

DEF_OUT="$(bash "${STAGE_REPO}/scripts/install-router.sh" --router root@192.0.2.1 --token-file "${TOKEN_FILE}")"
[[ -x "${MOCK_FS}/jffs/bin/nflogd" ]] || { echo "FAIL: default nflogd missing" >&2; exit 1; }
[[ -f "${MOCK_FS}/jffs/etc/nflogd.token" ]] || { echo "FAIL: default token missing" >&2; exit 1; }
[[ -x "${MOCK_FS}/jffs/scripts/archive-logs.sh" ]] || { echo "FAIL: default archive-logs.sh missing" >&2; exit 1; }
[[ -x "${MOCK_FS}/jffs/scripts/nflogd-launch.sh" ]] || { echo "FAIL: default nflogd-launch.sh missing" >&2; exit 1; }
[[ -f "${MOCK_FS}/jffs/scripts/install-paths.env" ]] || { echo "FAIL: default install-paths.env missing" >&2; exit 1; }
[[ -d "${MOCK_FS}/jffs/logs" ]] || { echo "FAIL: default logs dir missing" >&2; exit 1; }
assert_eq "$(mode_of "${MOCK_FS}/jffs/etc/nflogd.token")" "0o600" "default token mode"
echo "${DEF_OUT}" | grep -q "/jffs/scripts/archive-logs.sh" || {
  echo "FAIL: default output missing archive-logs.sh hook" >&2
  exit 1
}
echo "${DEF_OUT}" | grep -qx "  make run" || {
  echo "FAIL: default output should print 'make run'" >&2
  exit 1
}

# --- Test 2: Custom --prefix /opt/telemetry (including wrapped df device output) ---
MOCK_DF_WRAPPED=1 MOCK_DF_AVAIL_KB=65536 bash "${STAGE_REPO}/scripts/install-router.sh" \
  --router root@192.0.2.1 \
  --token-file "${TOKEN_FILE}" \
  --prefix /opt/telemetry \
  --dry-run >/dev/null

if MOCK_DF_WRAPPED=1 MOCK_DF_AVAIL_KB=2048 bash "${STAGE_REPO}/scripts/install-router.sh" \
  --router root@192.0.2.1 \
  --prefix /opt/telemetry \
  --min-free-kb 8192 \
  --dry-run >/dev/null 2>&1; then
  echo "FAIL: wrapped df output with insufficient space should fail preflight" >&2
  exit 1
fi
DF_LOG_OPT="${TMP_ROOT}/df-opt.log"
MOCK_DF_LOG="${DF_LOG_OPT}" bash "${STAGE_REPO}/scripts/install-router.sh" \
  --router root@192.0.2.1 \
  --token-file "${TOKEN_FILE}" \
  --prefix /opt/telemetry >/dev/null

grep -q "${MOCK_FS}/opt" "${DF_LOG_OPT}" || {
  echo "FAIL: preflight df -k did not check /opt mount" >&2
  exit 1
}
[[ -x "${MOCK_FS}/opt/telemetry/bin/nflogd" ]] || { echo "FAIL: /opt/telemetry/bin/nflogd missing" >&2; exit 1; }
[[ -f "${MOCK_FS}/opt/telemetry/etc/nflogd.token" ]] || { echo "FAIL: /opt/telemetry token missing" >&2; exit 1; }
[[ -x "${MOCK_FS}/opt/telemetry/scripts/nflogd-launch.sh" ]] || { echo "FAIL: /opt/telemetry launcher missing" >&2; exit 1; }
[[ -d "${MOCK_FS}/opt/telemetry/logs" ]] || { echo "FAIL: /opt/telemetry/logs missing" >&2; exit 1; }

# --- Test 3: Preserve existing shared ETC_DIR permissions; 0700 for new private ETC_DIR ---
SHARED_ETC="${TMP_ROOT}/shared-etc"
mkdir -p "${SHARED_ETC}"
chmod 755 "${SHARED_ETC}"

bash "${STAGE_REPO}/scripts/install-router.sh" \
  --router root@192.0.2.1 \
  --token-file "${TOKEN_FILE}" \
  --bin-dir "${TMP_ROOT}/t3/bin" \
  --etc-dir "${SHARED_ETC}" \
  --scripts-dir "${TMP_ROOT}/t3/scripts" \
  --logs-dir "${TMP_ROOT}/t3/logs" >/dev/null

assert_eq "$(mode_of "${SHARED_ETC}")" "0o755" "existing shared ETC_DIR mode must be preserved"
assert_eq "$(mode_of "${SHARED_ETC}/nflogd.token")" "0o600" "token mode inside shared ETC_DIR"

PRIVATE_ETC="${TMP_ROOT}/t3-priv/private-etc"
bash "${STAGE_REPO}/scripts/install-router.sh" \
  --router root@192.0.2.1 \
  --token-file "${TOKEN_FILE}" \
  --bin-dir "${TMP_ROOT}/t3p/bin" \
  --etc-dir "${PRIVATE_ETC}" \
  --scripts-dir "${TMP_ROOT}/t3p/scripts" \
  --logs-dir "${TMP_ROOT}/t3p/logs" >/dev/null

assert_eq "$(mode_of "${PRIVATE_ETC}")" "0o700" "newly created private ETC_DIR mode"
assert_eq "$(mode_of "${PRIVATE_ETC}/nflogd.token")" "0o600" "token mode inside private ETC_DIR"

# --- Test 4: E2E separate dirs + non-default --listen/--tz across all 3 launch paths & pruning ---
E2E_BIN="${TMP_ROOT}/e2e/custom-bin"
E2E_ETC="${TMP_ROOT}/e2e/custom-etc"
E2E_SCRIPTS="${TMP_ROOT}/e2e/custom-scripts"
E2E_LOGS="${TMP_ROOT}/e2e/custom-logs"

INSTALL_OUT="$(bash "${STAGE_REPO}/scripts/install-router.sh" \
  --router root@192.0.2.1 \
  --token-file "${TOKEN_FILE}" \
  --bin-dir "${E2E_BIN}" \
  --etc-dir "${E2E_ETC}" \
  --scripts-dir "${E2E_SCRIPTS}" \
  --logs-dir "${E2E_LOGS}" \
  --listen "10.0.0.1:9789" \
  --tz "Europe/Berlin")"

# Parse operator-facing hook commands directly from install-router.sh output
STARTUP_LAUNCHER="$(printf '%s\n' "${INSTALL_OUT}" | sed -n 's/.*Startup:[[:space:]]*NFLOGD_LAUNCHER="\([^"]*\)".*/\1/p')"
FIREWALL_LAUNCHER="$(printf '%s\n' "${INSTALL_OUT}" | sed -n 's/.*Firewall:[[:space:]]*NFLOGD_LAUNCHER="\([^"]*\)".*/\1/p')"
CRON_RAMCHECK_LINE="$(printf '%s\n' "${INSTALL_OUT}" | sed -n 's/^[[:space:]]*15 \* \* \* \* root \(.*archive-logs\.sh ramcheck\).*/\1/p')"
CRON_DAILY_LINE="$(printf '%s\n' "${INSTALL_OUT}" | sed -n 's/^[[:space:]]*55 3 \* \* \* root \(.*archive-logs\.sh\).*/\1/p')"

assert_eq "${STARTUP_LAUNCHER}" "${E2E_SCRIPTS}/nflogd-launch.sh" "printed Startup NFLOGD_LAUNCHER"
assert_eq "${FIREWALL_LAUNCHER}" "${E2E_SCRIPTS}/nflogd-launch.sh" "printed Firewall NFLOGD_LAUNCHER"
assert_eq "${CRON_RAMCHECK_LINE}" "${E2E_SCRIPTS}/archive-logs.sh ramcheck" "printed Cron ramcheck command"
assert_eq "${CRON_DAILY_LINE}" "${E2E_SCRIPTS}/archive-logs.sh" "printed Cron daily command"
echo "${INSTALL_OUT}" | grep -qx "  ROUTER_API=http://10.0.0.1:9789 make run" || {
  echo "FAIL: custom --listen output missing 'ROUTER_API=http://10.0.0.1:9789 make run'" >&2
  exit 1
}

STUB_LOG="${TMP_ROOT}/e2e/stub-launches.log"
E2E_DNS_LOG="${TMP_ROOT}/e2e/dns.log"
E2E_DF_LOG="${TMP_ROOT}/e2e/df-e2e.log"
: > "${E2E_DNS_LOG}"

# 4a) Run rc_startup.sh with stopped daemon
STUB_NFLOGD_LOG="${STUB_LOG}" NFLOGD_LAUNCHER="${STARTUP_LAUNCHER}" \
  sh "${STAGE_REPO}/router-scripts/rc_startup.sh"
sleep 0.2

# 4b) Run rc_firewall.sh with stopped daemon
STUB_NFLOGD_LOG="${STUB_LOG}" NFLOGD_LAUNCHER="${FIREWALL_LAUNCHER}" \
  IPTABLES_BIN="${MOCK_BIN}/iptables" \
  NF_LOG_PROC="${MOCK_FS}/proc/net/netfilter/nf_log" \
  BACKUP_FILE="${TMP_ROOT}/e2e/fw.backup" \
  SLEEP_SEC=0 SKIP_DAEMON=0 \
  sh "${STAGE_REPO}/router-scripts/rc_firewall.sh"
sleep 0.2

# 4c) Run cron ramcheck in a fresh cron-like environment (no pre-set NFLOGD_* or LOG_DIR)
env -i PATH="${MOCK_BIN}:/usr/bin:/bin" \
  STUB_NFLOGD_LOG="${STUB_LOG}" \
  DNS_LOG="${E2E_DNS_LOG}" \
  MOCK_DF_LOG="${E2E_DF_LOG}" \
  sh -c "${CRON_RAMCHECK_LINE}"
sleep 0.2

EXPECTED_LAUNCH="${E2E_BIN}/nflogd|-http-listen|10.0.0.1:9789|-tz|Europe/Berlin|-token-file|${E2E_ETC}/nflogd.token|-archive-dir|${E2E_LOGS}"
LAUNCH_COUNT="$(wc -l < "${STUB_LOG}" | tr -d ' ')"
assert_eq "${LAUNCH_COUNT}" "3" "expected 3 daemon launches (startup, firewall, ramcheck)"

idx=0
while IFS= read -r line; do
  idx=$((idx + 1))
  assert_eq "${line}" "${EXPECTED_LAUNCH}" "launch #${idx} arguments mismatch"
done < "${STUB_LOG}"

# 4d) Run daily archive/prune in fresh cron-like env and confirm df -k targets E2E_LOGS (not /jffs)
printf 'Nov 22 03:00:01 dnsmasq[1]: query[A] example.com from 10.0.0.50\n' > "${E2E_DNS_LOG}"
: > "${E2E_DF_LOG}"
env -i PATH="${MOCK_BIN}:/usr/bin:/bin" \
  DNS_LOG="${E2E_DNS_LOG}" \
  FW_ACCEPT_LOG="${TMP_ROOT}/e2e/fw-accept.log" \
  FW_DROP_LOG="${TMP_ROOT}/e2e/fw-drop.log" \
  SYSLOG_DIR="${TMP_ROOT}/e2e/varlog" \
  SKIP_SIGNALS=1 MAX_JFFS_PCT=100 \
  MOCK_DF_LOG="${E2E_DF_LOG}" \
  sh -c "${CRON_DAILY_LINE}"

ls "${E2E_LOGS}"/dns-*.log.gz >/dev/null 2>&1 || {
  echo "FAIL: daily archive did not write dns-*.log.gz into ${E2E_LOGS}" >&2
  exit 1
}
grep -qE -- "^(-P )?-k ${E2E_LOGS}$" "${E2E_DF_LOG}" || {
  echo "FAIL: prune_archives did not run df -k on ${E2E_LOGS} (df log: $(cat "${E2E_DF_LOG}"))" >&2
  exit 1
}
if grep -q "/jffs" "${E2E_DF_LOG}"; then
  echo "FAIL: prune_archives unexpectedly ran df -k on /jffs" >&2
  exit 1
fi

# --- Test 5: Validation & preflight failure cases ---
assert_fails() {
  local desc="$1"
  shift
  if bash "${STAGE_REPO}/scripts/install-router.sh" --router root@192.0.2.1 "$@" >/dev/null 2>&1; then
    echo "FAIL: expected failure for: ${desc}" >&2
    exit 1
  fi
}

assert_fails "empty --logs-dir" --logs-dir ""
assert_fails "relative --prefix" --prefix "relative/path"
assert_fails "whitespace in --bin-dir" --bin-dir "/tmp/bad dir"
assert_fails "parent traversal in --prefix" --prefix "/tmp/../etc"
assert_fails "shell metacharacter in --tz" --tz "UTC;rm"

if MOCK_DF_AVAIL_KB=2048 bash "${STAGE_REPO}/scripts/install-router.sh" \
  --router root@192.0.2.1 \
  --prefix /opt/telemetry \
  --min-free-kb 8192 \
  --dry-run >/dev/null 2>&1; then
  echo "FAIL: expected insufficient free space preflight to fail" >&2
  exit 1
fi

echo "PASS: install-router.sh verified (defaults, custom prefix, shared ETC_DIR perms, all 3 launch paths, pruning target, validation)"
