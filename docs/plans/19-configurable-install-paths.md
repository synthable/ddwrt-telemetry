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
| `--listen <addr>` | `NFLOGD_LISTEN` | `192.168.1.1:8789` | LAN-only `nflogd` HTTP/SSE bind address |
| `--tz <tz>` | `NFLOGD_TZ` | `America/Los_Angeles` | IANA timezone for `nflogd` log timestamps (matches existing hooks) |
| `--min-free-kb <N>` | `MIN_FREE_KB` | `8192` | Minimum free KB required on target mount(s) |

**Validation:**
- Require `BIN_DIR`, `ETC_DIR`, `SCRIPTS_DIR`, and `LOGS_DIR` to all be non-empty absolute paths matching `^/[A-Za-z0-9._/@+-]+$` (normalized without trailing slash except `/`), preventing empty values, relative paths, whitespace, and shell metacharacters.
- Validate `NFLOGD_LISTEN` and `NFLOGD_TZ` are non-empty and free of whitespace or shell metacharacters.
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
  - Create `${ETC_DIR}/nflogd.token` with mode `0600` from the very first write using `mktemp` inside `${ETC_DIR}` under `umask 077`, renaming over the destination only after the write succeeds and cleaning up the temporary file on failure:
    ```sh
    (
      umask 077
      TMP=$(mktemp "${ETC_DIR}/.nflogd.token.XXXXXX") || exit 1
      if cat > "$TMP" && mv -f "$TMP" "${ETC_DIR}/nflogd.token"; then
        exit 0
      fi
      rm -f "$TMP"
      exit 1
    )
    ```
    so an existing predictable temp path cannot weaken permissions and there is never a window where the Bearer token is world-readable.
- **Upload targets & generated launcher/env:**
  - Create `${BIN_DIR}`, `${SCRIPTS_DIR}`, and `${LOGS_DIR}` (without altering permissions of existing parent/shared directories).
  - Upload `nflogd-${TARGET}` -> `${BIN_DIR}/nflogd` (`0755`) and `router-scripts/archive-logs.sh` -> `${SCRIPTS_DIR}/archive-logs.sh` (`0755`).
  - Generate and upload `${SCRIPTS_DIR}/install-paths.env` defining defaults (only when not already set in the caller's environment) for `NFLOGD_BIN`, `NFLOGD_TOKEN_FILE`, `NFLOGD_ARCHIVE_DIR`, `NFLOGD_LISTEN`, `NFLOGD_TZ`, `LOG_DIR`, and `NFLOGD_LAUNCHER`.
  - Generate and upload a POSIX `/bin/sh` launcher `${SCRIPTS_DIR}/nflogd-launch.sh` (`0755`) that sources its sibling `install-paths.env` and execs `"${NFLOGD_BIN}"` with `-token-file "${NFLOGD_TOKEN_FILE}"`, `-archive-dir "${NFLOGD_ARCHIVE_DIR}"`, `-http-listen "${NFLOGD_LISTEN}"`, `-tz "${NFLOGD_TZ}"`, and any extra `"$@"`.
- **Tailored post-install hook output:**
  - Print the exact resolved paths for startup (`${SCRIPTS_DIR}/nflogd-launch.sh` or `rc_startup.sh` overrides), firewall (`NFLOGD_LAUNCHER="${SCRIPTS_DIR}/nflogd-launch.sh"`), shutdown (`${SCRIPTS_DIR}/archive-logs.sh >/dev/null 2>&1`), and cron (`${SCRIPTS_DIR}/archive-logs.sh`).

### 4. Router Hooks & Pruning Capacity Target (`router-scripts/`)

- **[MODIFY] `router-scripts/rc_startup.sh`**:
  - Source optional sibling/configured `install-paths.env` (preserving explicit caller overrides) and invoke `NFLOGD_LAUNCHER` (default `/jffs/scripts/nflogd-launch.sh`) when executable, falling back to `NFLOGD_BIN` with explicit `-http-listen`, `-tz`, `-token-file`, and `-archive-dir` flags if the launcher is absent.
- **[MODIFY] `router-scripts/rc_firewall.sh`**:
  - Leave `NFLOGD_LISTEN` and `NFLOGD_TZ` unset until after checking whether `NFLOGD_LAUNCHER` is executable (so `install-paths.env` values aren't clobbered by hardcoded defaults), falling back to `192.168.1.1:8789` and `America/Los_Angeles` only when unset.
  - Add `NFLOGD_LAUNCHER` (default `/jffs/scripts/nflogd-launch.sh`), `NFLOGD_TOKEN_FILE`, and `NFLOGD_ARCHIVE_DIR` support; invoke `"$NFLOGD_LAUNCHER"` when executable, or `"$NFLOGD_BIN"` with explicit flags otherwise.
- **[MODIFY] `router-scripts/archive-logs.sh`**:
  - Source optional sibling `install-paths.env` (located beside `$0`, preserving any explicitly exported env vars) so bare cron (`ramcheck` / `03:55`) and `rc_shutdown` invocations automatically use the installed `LOG_DIR`, `NFLOGD_BIN`, `NFLOGD_LISTEN`, `NFLOGD_TZ`, and `NFLOGD_LAUNCHER`.
  - Update `ensure_nflogd()` so that when `NFLOGD_LAUNCHER` is executable it restarts the daemon via `"$NFLOGD_LAUNCHER"` instead of calling `"$NFLOGD_BIN"` with zero flags (and when falling back without a launcher, passes `-http-listen`, `-tz`, `-token-file`, and `-archive-dir`).
  - In `prune_archives()`, default the `df -k` capacity check target to `"${JFFS_MOUNT:-$LOG_DIR}"` instead of hardcoding `/jffs` (keeping `JFFS_MOUNT` overrides working for existing callers/tests).

### 5. Automated Tests (`scripts/test_install_router.sh`, `router-scripts/test_archive.sh`, `Makefile`)

- **[NEW] `scripts/test_install_router.sh`**:
  - Mock `ssh` earlier on `PATH` backed by a real temporary filesystem root (`BIN_DIR`, `ETC_DIR`, `SCRIPTS_DIR`, `LOGS_DIR`) and simulated `df -k` mount outputs:
    1. **Default `/jffs` install & dry-run**: verifies backwards-compatible defaults.
    2. **Custom `--prefix /opt/telemetry`**: verifies `df -k` checks the mount backing `/opt/telemetry`, uploads land in `/opt/telemetry/{bin,etc,scripts,logs}`, and `nflogd-launch.sh` / `install-paths.env` are generated.
    3. **Existing shared `ETC_DIR` permissions**: pre-create shared `ETC_DIR` with mode `0755`, run install, and assert `ETC_DIR` remains `0755` while `nflogd.token` is created with `0600` via `mktemp` (and test a newly created private `ETC_DIR` receives `0700`).
    4. **Consistent daemon launches & pruning across all three hooks with separate dirs**: deploy once with separate `BIN_DIR`, `ETC_DIR`, `SCRIPTS_DIR`, `LOGS_DIR`, plus non-default `--listen 10.0.0.1:9789` and `--tz Europe/Berlin`, using a stub `nflogd` binary that records its exact argv. Simulate a stopped daemon (`pidof` fails) and run `rc_startup.sh`, `rc_firewall.sh`, and `archive-logs.sh ramcheck` (in a fresh cron-like environment via `env -i PATH=...`) independently, plus daily archival/pruning, asserting:
       - All three launch paths pass the identical `-http-listen 10.0.0.1:9789`, `-tz Europe/Berlin`, `-token-file <ETC_DIR>/nflogd.token`, and `-archive-dir <LOGS_DIR>` arguments.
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
