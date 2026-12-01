# Implementation Plan: Configurable Router Install Paths in `install-router.sh` (#19)

**Issue:** [#19 — Allow configurable router install paths in install-router.sh instead of hardcoding /jffs](https://github.com/synthable/ddwrt-telemetry/issues/19)  
**Branch:** `fix/configurable-install-paths` (branched from `origin/main` at `816404a`)  
**Status:** Revised plan (addressing PR #28 review feedback) — awaiting approval before implementation

---

## Problem & Goal

`scripts/install-router.sh` currently assumes all router-side files live under `/jffs`:
- Preflight hardcodes `df -k /jffs` and fails unless `/jffs` has at least `8192` KB free.
- Uploads hardcode `/jffs/bin/nflogd`, `/jffs/etc/nflogd.token`, `/jffs/scripts/archive-logs.sh`, and `/jffs/logs`.
- `router-scripts/rc_startup.sh`, `router-scripts/rc_firewall.sh`, and `router-scripts/archive-logs.sh` (`ensure_nflogd`, `LOG_DIR`, `JFFS_MOUNT`) hardcode `/jffs/...` paths or drop custom flags when restarting `nflogd`.

This prevents deploying to routers with small `/jffs` partitions or users installing to Entware (`/opt`), USB storage (`/mnt/...`), or `/tmp`.

This plan introduces configurable install paths via CLI flags and environment variables while keeping `/jffs` as the backwards-compatible default, ensures every router hook and daemon restart carries the configured paths, and stays cleanly isolated from in-flight PRs ([#15](https://github.com/synthable/ddwrt-telemetry/pull/15) on `nflogd/` and [#16](https://github.com/synthable/ddwrt-telemetry/pull/16) on `dashboard/`).

> **Scope note (RAM-only / archive-disable semantics):** Archive-disable / RAM-only mode (for `archive-logs.sh` and `nflogd -archive-dir ""`) is intentionally **deferred to [#17](https://github.com/synthable/ddwrt-telemetry/issues/17)**. Issue #19 stays focused on a complete, working custom install with an explicit `LOGS_DIR`.

---

## Proposed Changes

### 1. Installer Configuration & Validation (`scripts/install-router.sh`)

Add CLI flags (with environment-variable defaults preserving current `/jffs` behavior):

| CLI Flag | Env Var | Default | Notes |
| --- | --- | --- | --- |
| `--prefix <dir>` | `INSTALL_PREFIX` | `/jffs` | Base prefix for derived subdirs |
| `--bin-dir <dir>` | `BIN_DIR` | `${INSTALL_PREFIX}/bin` | Target dir for `nflogd` binary |
| `--etc-dir <dir>` | `ETC_DIR` | `${INSTALL_PREFIX}/etc` | Target dir for `nflogd.token` |
| `--scripts-dir <dir>` | `SCRIPTS_DIR` | `${INSTALL_PREFIX}/scripts` | Target dir for `archive-logs.sh`, `nflogd-launch.sh`, `install-paths.env` |
| `--logs-dir <dir>` | `LOGS_DIR` | `${INSTALL_PREFIX}/logs` | Target dir for compressed archives (must be non-empty) |
| `--min-free-kb <N>` | `MIN_FREE_KB` | `8192` | Minimum free KB required on target mount(s) |

**Validation:**
- Require `BIN_DIR`, `ETC_DIR`, `SCRIPTS_DIR`, and `LOGS_DIR` to all be non-empty absolute paths matching `^/[A-Za-z0-9._/@+-]+$` (normalized without trailing slash except `/`), preventing empty values, relative paths, whitespace, and shell metacharacters.
- Validate `MIN_FREE_KB` is a non-negative integer.

### 2. Target Filesystem Free-Space Preflight (`scripts/install-router.sh`)

Replace the hardcoded `df -k /jffs` preflight check with a check against the actual filesystem(s) backing the configured target paths:
- On the router, for each unique target directory (`BIN_DIR`, `ETC_DIR`, `SCRIPTS_DIR`, `LOGS_DIR`), walk up parent directories (`dirname`) until an existing directory is found (down to `/`), then query `df -k` on that existing path.
- Enforce `>= MIN_FREE_KB` available on each deduplicated target mount (reporting the specific target directory and resolved mount path on failure).
- When `--dry-run` is passed, print the resolved paths and preflight results without modifying the router.

### 3. Safe Directory Permissions, Token Creation & Shared Launcher (`scripts/install-router.sh`)

- **Preserve shared `ETC_DIR` permissions & protect token from first write:**
  - Never run `chmod 700` on an already-existing `ETC_DIR` (preserving existing shared directory modes such as `0755` on `/opt/etc`). Only create `ETC_DIR` with `0700` when creating a new private directory:
    ```sh
    [ -d "${ETC_DIR}" ] || (umask 077 && mkdir -p "${ETC_DIR}")
    ```
  - Create `${ETC_DIR}/nflogd.token` with mode `0600` from the very first write using a `umask 077` temp file + atomic `mv -f`:
    ```sh
    (umask 077 && cat > "${ETC_DIR}/nflogd.token.tmp.$$" && mv -f "${ETC_DIR}/nflogd.token.tmp.$$" "${ETC_DIR}/nflogd.token")
    ```
    so there is never a window where the Bearer token exists with broader permissions.
- **Upload targets & generated launcher/env:**
  - Create `${BIN_DIR}`, `${SCRIPTS_DIR}`, and `${LOGS_DIR}` (without altering permissions of existing parent/shared directories).
  - Upload `nflogd-${TARGET}` -> `${BIN_DIR}/nflogd` (`0755`) and `router-scripts/archive-logs.sh` -> `${SCRIPTS_DIR}/archive-logs.sh` (`0755`).
  - Generate and upload a POSIX `/bin/sh` launcher `${SCRIPTS_DIR}/nflogd-launch.sh` (`0755`) that execs `${BIN_DIR}/nflogd` with `-token-file "${ETC_DIR}/nflogd.token"`, `-archive-dir "${LOGS_DIR}"`, `-http-listen "${NFLOGD_LISTEN:-192.168.1.1:8789}"`, `-tz "${NFLOGD_TZ:-UTC}"`, and any extra `"$@"`.
  - Generate and upload a sibling `${SCRIPTS_DIR}/install-paths.env` defining defaults (only when not already set in the caller's environment) for `LOG_DIR`, `NFLOGD_BIN`, and `NFLOGD_LAUNCHER`.
- **Tailored post-install hook output:**
  - Print the exact resolved paths for startup (`${SCRIPTS_DIR}/nflogd-launch.sh` or `rc_startup.sh` overrides), firewall (`NFLOGD_LAUNCHER="${SCRIPTS_DIR}/nflogd-launch.sh"`), shutdown (`${SCRIPTS_DIR}/archive-logs.sh >/dev/null 2>&1`), and cron (`${SCRIPTS_DIR}/archive-logs.sh`).

### 4. Router Hooks & Pruning Capacity Target (`router-scripts/`)

- **[MODIFY] `router-scripts/rc_startup.sh`**:
  - Invoke `NFLOGD_LAUNCHER` (default `/jffs/scripts/nflogd-launch.sh`) when executable, falling back to `NFLOGD_BIN` with explicit `-http-listen`, `-tz`, `-token-file`, and `-archive-dir` flags if the launcher is absent.
- **[MODIFY] `router-scripts/rc_firewall.sh`**:
  - Add `NFLOGD_LAUNCHER` (default `/jffs/scripts/nflogd-launch.sh`), `NFLOGD_TOKEN_FILE`, and `NFLOGD_ARCHIVE_DIR` env defaults.
  - When starting `nflogd` (`SKIP_DAEMON != 1`), invoke `"$NFLOGD_LAUNCHER"` if executable (passing `NFLOGD_LISTEN` / `NFLOGD_TZ`), or fall back to `"$NFLOGD_BIN"` with `-http-listen`, `-tz`, `-token-file`, and `-archive-dir`.
- **[MODIFY] `router-scripts/archive-logs.sh`**:
  - Source optional sibling `install-paths.env` (located beside `$0`, preserving any explicitly exported env vars) so bare cron (`ramcheck` / `03:55`) and `rc_shutdown` invocations automatically use the installed `LOG_DIR`, `NFLOGD_BIN`, and `NFLOGD_LAUNCHER`.
  - Update `ensure_nflogd()` so that when `NFLOGD_LAUNCHER` is executable it restarts the daemon via `"$NFLOGD_LAUNCHER"` instead of calling `"$NFLOGD_BIN"` with zero flags (and when falling back without a launcher, passes `-token-file` / `-archive-dir` / `-http-listen` / `-tz` if configured).
  - In `prune_archives()`, default the `df -k` capacity check target to `"${JFFS_MOUNT:-$LOG_DIR}"` instead of hardcoding `/jffs` (keeping `JFFS_MOUNT` overrides working for existing callers/tests).

### 5. Automated Tests (`scripts/test_install_router.sh`, `router-scripts/test_archive.sh`, `Makefile`)

- **[NEW] `scripts/test_install_router.sh`**:
  - Mock `ssh` earlier on `PATH` backed by a real temporary filesystem root (`BIN_DIR`, `ETC_DIR`, `SCRIPTS_DIR`, `LOGS_DIR`) and simulated `df -k` mount outputs:
    1. **Default `/jffs` install & dry-run**: verifies backwards-compatible defaults.
    2. **Custom `--prefix /opt/telemetry`**: verifies `df -k` checks the mount backing `/opt/telemetry`, uploads land in `/opt/telemetry/{bin,etc,scripts,logs}`, and `nflogd-launch.sh` / `install-paths.env` are generated.
    3. **Existing shared `ETC_DIR` permissions**: pre-create shared `ETC_DIR` with mode `0755`, run install, and assert `ETC_DIR` remains `0755` while `nflogd.token` is created with `0600` (and test a newly created private `ETC_DIR` receives `0700`).
    4. **Daemon restart & pruning end-to-end with separate bin/token/archive dirs**: deploy to separate `BIN_DIR`, `ETC_DIR`, `SCRIPTS_DIR`, and `LOGS_DIR` using a stub `nflogd` binary that logs its exact argv; simulate a stopped daemon and run both `rc_firewall.sh` and `archive-logs.sh ramcheck` + daily archival/pruning, asserting:
       - `nflogd` is launched with `-token-file <ETC_DIR>/nflogd.token` and `-archive-dir <LOGS_DIR>`.
       - `archive-logs.sh`'s `prune_archives()` invokes `df -k <LOGS_DIR>` (not `/jffs`).
    5. **Failure cases**: reject empty, relative, or metacharacter paths (`--logs-dir ""`, `--prefix relative/path`, `--bin-dir "/tmp/bad dir"`), and fail preflight when target mount reports `< --min-free-kb`.
- **[MODIFY] `router-scripts/test_archive.sh`**:
  - Add a test verifying `ensure_nflogd` invokes `NFLOGD_LAUNCHER` and `prune_archives` checks `LOG_DIR` capacity when `JFFS_MOUNT` is unset.
- **[MODIFY] `Makefile`**:
  - Add `scripts/test_install_router.sh` to `bash -n` and run `bash scripts/test_install_router.sh` in `test`.

---

## Verification Plan

1. Run `make test` in the worktree (executes Go tests, Python tests, `sh -n`, `router-scripts/test_archive.sh`, `router-scripts/test_rc_firewall.sh`, `bash -n`, `scripts/test_install_router.sh`, and `node --check`).
2. Verify `git diff origin/main` contains only the scoped changes (`scripts/`, `router-scripts/`, `Makefile`, and plan doc).
