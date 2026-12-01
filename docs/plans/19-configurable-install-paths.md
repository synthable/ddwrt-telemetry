# Implementation Plan: Configurable Router Install Paths in `install-router.sh` (#19)

**Issue:** [#19 — Allow configurable router install paths in install-router.sh instead of hardcoding /jffs](https://github.com/synthable/ddwrt-telemetry/issues/19)  
**Branch:** `fix/configurable-install-paths` (branched from `origin/main` at `816404a`)  
**Status:** Draft PR for plan review before implementation begins

---

## Problem & Goal

`scripts/install-router.sh` currently assumes all router-side files live under `/jffs`:
- Preflight hardcodes `df -k /jffs` and fails unless `/jffs` has at least `8192` KB free.
- Uploads hardcode `/jffs/bin/nflogd`, `/jffs/etc/nflogd.token`, `/jffs/scripts/archive-logs.sh`, and `/jffs/logs`.
- Post-install hook reminders reference hardcoded `/jffs/...` paths without showing the overrides needed when deployed elsewhere.

This prevents deploying to routers with small `/jffs` partitions or users installing to Entware (`/opt`), USB storage (`/mnt/...`), or `/tmp`.

This plan introduces configurable install paths via CLI flags and environment variables while keeping `/jffs` as the backwards-compatible default, and stays cleanly isolated from in-flight PRs ([#15](https://github.com/synthable/ddwrt-telemetry/pull/15) on `nflogd/` and [#16](https://github.com/synthable/ddwrt-telemetry/pull/16) on `dashboard/`).

---

## Proposed Changes

### 1. Installer Configuration & Validation (`scripts/install-router.sh`)

Add CLI flags (with environment-variable defaults preserving current `/jffs` behavior):

| CLI Flag | Env Var | Default | Notes |
| --- | --- | --- | --- |
| `--prefix <dir>` | `INSTALL_PREFIX` | `/jffs` | Base prefix for derived subdirs |
| `--bin-dir <dir>` | `BIN_DIR` | `${INSTALL_PREFIX}/bin` | Target dir for `nflogd` binary |
| `--etc-dir <dir>` | `ETC_DIR` | `${INSTALL_PREFIX}/etc` | Target dir for `nflogd.token` |
| `--scripts-dir <dir>` | `SCRIPTS_DIR` | `${INSTALL_PREFIX}/scripts` | Target dir for `archive-logs.sh` |
| `--logs-dir <dir>` | `LOGS_DIR` | `${INSTALL_PREFIX}/logs` | Target dir for compressed archives (empty skips creation) |
| `--no-logs-dir` | — | — | Sets `LOGS_DIR=""` (skip creating persistent archive dir) |
| `--min-free-kb <N>` | `MIN_FREE_KB` | `8192` | Minimum free KB required on target mount(s) |

**Path validation:**
- Validate every configured remote path (`BIN_DIR`, `ETC_DIR`, `SCRIPTS_DIR`, and non-empty `LOGS_DIR`) before running remote commands:
  - Must start with `/` (absolute path, normalized without trailing slash except `/`).
  - Must not contain whitespace or shell metacharacters (e.g., reject anything outside `[A-Za-z0-9._/@+-]`).
- Validate `MIN_FREE_KB` is a non-negative integer.

### 2. Target Filesystem Free-Space Preflight (`scripts/install-router.sh`)

Replace the hardcoded `df -k /jffs` preflight check with a check against the actual filesystem(s) backing the configured target paths:
- On the router, for each unique target directory (`BIN_DIR`, `ETC_DIR`, `SCRIPTS_DIR`, and `LOGS_DIR` if non-empty), walk up parent directories (`dirname`) until an existing directory is found (down to `/`), then query `df -k` on that existing path.
- Enforce `>= MIN_FREE_KB` available on the deduplicated target mount(s) (or report the specific target directory and mount path that failed).
- When `--dry-run` is passed, print the resolved paths and preflight results without modifying the router.

### 3. Upload Targets & Tailored Hook Output (`scripts/install-router.sh`)

- Create `${BIN_DIR}`, `${ETC_DIR}` (`chmod 700`), `${SCRIPTS_DIR}`, and (only when `LOGS_DIR` is non-empty) `${LOGS_DIR}`.
- Upload:
  - `nflogd.token` -> `${ETC_DIR}/nflogd.token` (`chmod 600`)
  - `nflogd-${TARGET}` -> `${BIN_DIR}/nflogd` (`chmod 755`)
  - `router-scripts/archive-logs.sh` -> `${SCRIPTS_DIR}/archive-logs.sh` (`chmod 755`)
- Update post-install instructions to print the exact resolved paths:
  - Shutdown hook using `${SCRIPTS_DIR}/archive-logs.sh` (and `LOG_DIR="${LOGS_DIR}"` / `NFLOGD_BIN="${BIN_DIR}/nflogd"` if non-default, or noting RAM-only mode when `LOGS_DIR` is disabled).
  - Startup/firewall/cron reminders showing `-token-file "${ETC_DIR}/nflogd.token"`, `-archive-dir "${LOGS_DIR}"`, `NFLOGD_BIN="${BIN_DIR}/nflogd"`, and `LOG_DIR="${LOGS_DIR}"` whenever any path differs from `/jffs/*`.

### 4. Automated Tests (`scripts/test_install_router.sh` & `Makefile`)

- **[NEW] `scripts/test_install_router.sh`**:
  - Use a temporary directory and a mock `ssh` executable earlier on `PATH` that logs invoked remote commands, simulates `uname -m`, `/proc/net/netfilter/nf_log`, existing parent paths, and `df -k` output per mount.
  - Cover:
    1. Default `/jffs` dry-run and full upload (verifies backwards compatibility).
    2. Custom `--prefix /opt/telemetry` (verifies `df -k` targets `/opt`, uploads go to `/opt/telemetry/{bin,etc,scripts,logs}`, and output includes custom flag/env hints).
    3. Individual directory overrides (`--bin-dir`, `--etc-dir`, `--scripts-dir`) + `--no-logs-dir` (verifies `LOGS_DIR` is not created).
    4. Rejection of invalid/relative/metacharacter paths (`--prefix relative/path`, `--bin-dir "/tmp/bad dir"`, etc.).
    5. Preflight failure when target filesystem reports less than `--min-free-kb`.
- **[MODIFY] `Makefile`**:
  - Add `scripts/test_install_router.sh` to `bash -n` syntax checks and execute `bash scripts/test_install_router.sh` in the `test` target.

---

## Verification Plan

1. Run `make test` in the worktree (executes Go tests, Python tests, `sh -n`, `sh` script tests, `bash -n`, `bash scripts/test_install_router.sh`, and `node --check`).
2. Verify `git diff origin/main` contains only the scoped `scripts/` and `Makefile` changes (plus this plan or plan cleanup per maintainer preference).
