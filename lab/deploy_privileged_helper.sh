#!/usr/bin/env bash
# ==============================================================================
# PS-028 Trusted Privileged Helper Deployment Specification
# Work Package A10 & Milestone 4 / Gate B Transactional Updater
#
# Deploys / Upgrades the privileged helper and its trusted execution boundary to:
#   /usr/local/libexec/ps028/
#
# Enforces:
# 1. Root ownership (root:root) and strict permissions (0755 / 0750 / 0644 / 0440)
# 2. Complete isolation from unprivileged, user-writable repository checkouts
# 3. Python -I (isolated mode) invocation via sudoers
# 4. Strict provenance verification (clean git tree across entire repo, exact 40-char SHA)
# 5. Non-destructive transactional upgrade with state-machine recovery and automatic rollback
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="${PS028_REPO_ROOT:-$(dirname "${SCRIPT_DIR}")}"
TARGET_DIR="${PS028_TARGET_DIR:-/usr/local/libexec/ps028}"
TARGET_SUDOERS="${PS028_TARGET_SUDOERS:-/etc/sudoers.d/ps028-helper}"
EXPECTED_RELEASE_SHA="${PS028_EXPECTED_RELEASE_SHA:-}"
IS_TEST_FIXTURE="${PS028_TEST_FIXTURE:-0}"
MIGRATE_UNMANIFESTED="${PS028_MIGRATE_UNMANIFESTED:-0}"
LEGACY_BASELINE_COMMIT="${PS028_LEGACY_BASELINE_COMMIT:-}"

DRY_RUN=0
UNINSTALL=0
EXPLICIT_USER=""

show_usage() {
    echo "Usage: $0 [OPTIONS]"
    echo "Deploys or upgrades the PS-028 privileged helper to /usr/local/libexec/ps028/"
    echo ""
    echo "Options:"
    echo "  --dry-run                    Audit deployment specification without modifying the host"
    echo "  --user, -u <USER>            Operating username for sudoers authorization (default: current user)"
    echo "  --target-dir <DIR>           Target deployment directory (default: /usr/local/libexec/ps028)"
    echo "  --target-sudoers <FILE>      Target sudoers drop-in file (default: /etc/sudoers.d/ps028-helper)"
    echo "  --repo-root <DIR>            Repository root path (default: parent of script dir)"
    echo "  --release-sha <SHA>          Expected 40-character Git commit SHA to deploy"
    echo "  --migrate-unmanifested       Explicitly migrate and verify an unmanifested legacy installation"
    echo "  --legacy-baseline-commit <S> Expected historical Git commit SHA for legacy migration verification"
    echo "  --uninstall                  Safely remove installed helper files and sudoers drop-in"
    echo "  -h, --help                   Show this help message and exit"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        --uninstall)
            UNINSTALL=1
            shift
            ;;
        --user|-u)
            if [[ $# -lt 2 || -z "$2" || "$2" == -* ]]; then
                echo "[ERROR] Option $1 requires a non-empty username argument." >&2
                exit 1
            fi
            EXPLICIT_USER="$2"
            shift 2
            ;;
        --user=*)
            EXPLICIT_USER="${1#*=}"
            if [[ -z "${EXPLICIT_USER}" ]]; then
                echo "[ERROR] Option --user= requires a non-empty username argument." >&2
                exit 1
            fi
            shift
            ;;
        --target-dir)
            if [[ $# -lt 2 || -z "$2" || "$2" == -* ]]; then
                echo "[ERROR] Option $1 requires a non-empty directory argument." >&2
                exit 1
            fi
            TARGET_DIR="$2"
            shift 2
            ;;
        --target-dir=*)
            TARGET_DIR="${1#*=}"
            shift
            ;;
        --target-sudoers)
            if [[ $# -lt 2 || -z "$2" || "$2" == -* ]]; then
                echo "[ERROR] Option $1 requires a non-empty file argument." >&2
                exit 1
            fi
            TARGET_SUDOERS="$2"
            shift 2
            ;;
        --target-sudoers=*)
            TARGET_SUDOERS="${1#*=}"
            shift
            ;;
        --repo-root)
            if [[ $# -lt 2 || -z "$2" || "$2" == -* ]]; then
                echo "[ERROR] Option $1 requires a non-empty path argument." >&2
                exit 1
            fi
            REPO_ROOT="$2"
            shift 2
            ;;
        --repo-root=*)
            REPO_ROOT="${1#*=}"
            shift
            ;;
        --release-sha)
            if [[ $# -lt 2 || -z "$2" || "$2" == -* ]]; then
                echo "[ERROR] Option $1 requires a 40-character hex SHA argument." >&2
                exit 1
            fi
            EXPECTED_RELEASE_SHA="$2"
            shift 2
            ;;
        --release-sha=*)
            EXPECTED_RELEASE_SHA="${1#*=}"
            shift
            ;;
        --migrate-unmanifested)
            MIGRATE_UNMANIFESTED=1
            shift
            ;;
        --legacy-baseline-commit)
            if [[ $# -lt 2 || -z "$2" || "$2" == -* ]]; then
                echo "[ERROR] Option $1 requires a 40-character hex SHA argument." >&2
                exit 1
            fi
            LEGACY_BASELINE_COMMIT="$2"
            MIGRATE_UNMANIFESTED=1
            shift 2
            ;;
        --legacy-baseline-commit=*)
            LEGACY_BASELINE_COMMIT="${1#*=}"
            MIGRATE_UNMANIFESTED=1
            shift
            ;;
        -h|--help)
            show_usage
            exit 0
            ;;
        *)
            echo "[ERROR] Unrecognized argument: $1" >&2
            show_usage >&2
            exit 1
            ;;
    esac
done

# Validate operating user
if [[ -n "${EXPLICIT_USER}" ]]; then
    if [[ ! "${EXPLICIT_USER}" =~ ^[a-z_][a-z0-9_-]*[$]?$ ]]; then
        echo "[ERROR] Invalid operating username . Must match POSIX user pattern: ^[a-z_][a-z0-9_-]*[$]?$" >&2
        exit 1
    fi
    OPERATING_USER="${EXPLICIT_USER}"
else
    OPERATING_USER="${SUDO_USER:-$(id -un)}"
fi

# ------------------------------------------------------------------------------
# Production Path Locking & Security Validation (Section E)
# ------------------------------------------------------------------------------
if [[ "${TARGET_DIR}" != /* ]]; then
    echo "[ERROR] TARGET_DIR must be an absolute path: ${TARGET_DIR}" >&2
    exit 1
fi
if [[ "${TARGET_SUDOERS}" != /* ]]; then
    echo "[ERROR] TARGET_SUDOERS must be an absolute path: ${TARGET_SUDOERS}" >&2
    exit 1
fi
if [[ "${REPO_ROOT}" != /* ]]; then
    REPO_ROOT="$(cd "${REPO_ROOT}" && pwd)"
fi

# Path traversal checks
if [[ "${TARGET_DIR}" == *"/.."* || "${TARGET_DIR}" == *"/." || "${TARGET_SUDOERS}" == *"/.."* || "${TARGET_SUDOERS}" == *"/." ]]; then
    echo "[ERROR] Path traversal components (.. or .) are prohibited: TARGET_DIR=${TARGET_DIR}, TARGET_SUDOERS=${TARGET_SUDOERS}" >&2
    exit 1
fi

# Production path locking & Test fixture isolation (Item 1)
if [[ "${IS_TEST_FIXTURE}" -ne 0 ]]; then
    if [[ "$(id -u)" -eq 0 ]]; then
        echo "[ERROR] PS028_TEST_FIXTURE is prohibited when running as root." >&2
        exit 1
    fi
    if [[ -z "${PS028_TEST_ROOT:-}" ]]; then
        echo "[ERROR] PS028_TEST_ROOT must be explicitly set when PS028_TEST_FIXTURE is enabled." >&2
        exit 1
    fi
    if [[ ! -d "${PS028_TEST_ROOT}" ]]; then
        echo "[ERROR] PS028_TEST_ROOT does not exist or is not a directory: ${PS028_TEST_ROOT}" >&2
        exit 1
    fi
    CANONICAL_TEST_ROOT="$(cd "${PS028_TEST_ROOT}" && pwd -P)"
    if [[ "${CANONICAL_TEST_ROOT}" == "/" || "${CANONICAL_TEST_ROOT}" == "/usr" || "${CANONICAL_TEST_ROOT}" == "/etc" || "${CANONICAL_TEST_ROOT}" == "/var" || "${CANONICAL_TEST_ROOT}" == "/home" || "${CANONICAL_TEST_ROOT}" == "/root" ]]; then
        echo "[ERROR] PS028_TEST_ROOT cannot be a system root directory: ${CANONICAL_TEST_ROOT}" >&2
        exit 1
    fi

    if [[ "${TARGET_DIR}" == "/usr/local/libexec/ps028" || "${TARGET_SUDOERS}" == "/etc/sudoers.d/ps028-helper" ]]; then
        echo "[ERROR] Test fixtures must use isolated paths, not real host paths." >&2
        exit 1
    fi

    TARGET_PARENT_DIR="$(dirname "${TARGET_DIR}")"
    if [[ ! -d "${TARGET_PARENT_DIR}" ]]; then
        echo "[ERROR] Parent directory for target does not exist: ${TARGET_PARENT_DIR}" >&2
        exit 1
    fi
    CANONICAL_TARGET_PARENT="$(cd "${TARGET_PARENT_DIR}" && pwd -P)"
    CANONICAL_TARGET_DIR="${CANONICAL_TARGET_PARENT}/$(basename "${TARGET_DIR}")"

    SUDOERS_PARENT_DIR="$(dirname "${TARGET_SUDOERS}")"
    if [[ ! -d "${SUDOERS_PARENT_DIR}" ]]; then
        echo "[ERROR] Parent directory for sudoers does not exist: ${SUDOERS_PARENT_DIR}" >&2
        exit 1
    fi
    CANONICAL_SUDOERS_PARENT="$(cd "${SUDOERS_PARENT_DIR}" && pwd -P)"
    CANONICAL_TARGET_SUDOERS="${CANONICAL_SUDOERS_PARENT}/$(basename "${TARGET_SUDOERS}")"

    if [[ "${CANONICAL_TARGET_DIR}" != "${CANONICAL_TEST_ROOT}"/* || "${CANONICAL_TARGET_SUDOERS}" != "${CANONICAL_TEST_ROOT}"/* ]]; then
        echo "[ERROR] Test fixture target paths must reside strictly within PS028_TEST_ROOT (${CANONICAL_TEST_ROOT})." >&2
        exit 1
    fi
    if [[ "${CANONICAL_TARGET_DIR}" == "/usr/local/libexec/ps028" || "${CANONICAL_TARGET_SUDOERS}" == "/etc/sudoers.d/ps028-helper" ]]; then
        echo "[ERROR] Test fixtures must use isolated paths, not real host paths." >&2
        exit 1
    fi
    TARGET_DIR="${CANONICAL_TARGET_DIR}"
    TARGET_SUDOERS="${CANONICAL_TARGET_SUDOERS}"
else
    # In production
    if [[ "${TARGET_DIR}" != "/usr/local/libexec/ps028" ]]; then
        echo "[ERROR] In production, target directory is strictly locked to /usr/local/libexec/ps028. Custom target directories are prohibited." >&2
        exit 1
    fi
    if [[ "${TARGET_SUDOERS}" != "/etc/sudoers.d/ps028-helper" ]]; then
        echo "[ERROR] In production, target sudoers file is strictly locked to /etc/sudoers.d/ps028-helper. Custom sudoers destinations are prohibited." >&2
        exit 1
    fi
    if [[ -z "${EXPECTED_RELEASE_SHA}" ]]; then
        echo "[ERROR] Production deployment requires explicit --release-sha <SHA>. Refusing unpinned deployment." >&2
        exit 1
    fi
fi

# Disallow dangerous root, system or sensitive destinations
DANGEROUS_TARGETS=("" "/" "/bin" "/sbin" "/usr" "/usr/bin" "/usr/sbin" "/usr/lib" "/usr/local" "/usr/local/bin" "/etc" "/etc/sudoers.d" "/var" "/home" "/root")
for dt in "${DANGEROUS_TARGETS[@]}"; do
    if [[ "${TARGET_DIR}" == "${dt}" ]]; then
        echo "[ERROR] Disallowed system target directory: ${TARGET_DIR}" >&2
        exit 1
    fi
done

DANGEROUS_SUDOERS=("" "/" "/etc" "/etc/sudoers" "/etc/shadow" "/etc/passwd" "/etc/group" "/usr/local/bin")
for ds in "${DANGEROUS_SUDOERS[@]}"; do
    if [[ "${TARGET_SUDOERS}" == "${ds}" ]]; then
        echo "[ERROR] Disallowed target sudoers path: ${TARGET_SUDOERS}" >&2
        exit 1
    fi
done

# Prevent symlink attacks on target locations
if [[ -L "${TARGET_DIR}" ]]; then
    echo "[ERROR] Target directory is a symlink: ${TARGET_DIR}. Refusing to proceed for security." >&2
    exit 1
fi
if [[ -L "${TARGET_SUDOERS}" ]]; then
    echo "[ERROR] Target sudoers file is a symlink: ${TARGET_SUDOERS}. Refusing to proceed for security." >&2
    exit 1
fi

TARGET_PARENT="$(dirname "${TARGET_DIR}")"
TARGET_BASENAME="$(basename "${TARGET_DIR}")"
SUDOERS_PARENT="$(dirname "${TARGET_SUDOERS}")"
STATE_FILE="${TARGET_PARENT}/.ps028_tx_state_${TARGET_BASENAME}"

# Verify parent directory exists and check symlinks
if [[ ! -d "${TARGET_PARENT}" ]]; then
    echo "[ERROR] Parent directory for target does not exist: ${TARGET_PARENT}" >&2
    exit 1
fi
if [[ -L "${TARGET_PARENT}" ]]; then
    echo "[ERROR] Target parent directory is a symlink: ${TARGET_PARENT}" >&2
    exit 1
fi
if [[ ! -d "${SUDOERS_PARENT}" ]]; then
    echo "[ERROR] Parent directory for sudoers does not exist: ${SUDOERS_PARENT}" >&2
    exit 1
fi
if [[ -L "${SUDOERS_PARENT}" ]]; then
    echo "[ERROR] Sudoers parent directory is a symlink: ${SUDOERS_PARENT}" >&2
    exit 1
fi

# Check same-filesystem requirement between target directory and parent
if [[ -d "${TARGET_DIR}" && -d "${TARGET_PARENT}" ]]; then
    dev_target="$(stat -c "%d" "${TARGET_DIR}")"
    dev_parent="$(stat -c "%d" "${TARGET_PARENT}")"
    if [[ "${dev_target}" != "${dev_parent}" ]]; then
        echo "[ERROR] Target directory ${TARGET_DIR} and parent ${TARGET_PARENT} are on different filesystems; atomic directory rename cannot be guaranteed." >&2
        exit 1
    fi
fi

# ------------------------------------------------------------------------------
# Target Root & Parent Directory Mode Audits
# ------------------------------------------------------------------------------
target_parent_mode="$(stat -c "%a" "${TARGET_PARENT}")"
if [[ ${#target_parent_mode} -gt 3 ]]; then
    echo "[ERROR] TARGET_PARENT has special bits set (${target_parent_mode}): ${TARGET_PARENT}" >&2
    exit 1
fi
if [[ "${target_parent_mode}" =~ [2367]$ || "${target_parent_mode}" =~ [2367].$ ]]; then
    echo "[ERROR] TARGET_PARENT cannot be group- or world-writable (${target_parent_mode}): ${TARGET_PARENT}" >&2
    exit 1
fi
if [[ "${target_parent_mode}" != "755" && "${target_parent_mode}" != "750" ]]; then
    echo "[ERROR] TARGET_PARENT mode unsafe (${target_parent_mode}). Allowed modes: 0755 or 0750: ${TARGET_PARENT}" >&2
    exit 1
fi

if [[ "${IS_TEST_FIXTURE}" -eq 1 ]]; then
    if [[ "${PS028_TEST_TARGET_PARENT_UID:-0}" -ne 0 ]]; then
        echo "[ERROR] TARGET_PARENT must be owned by root (uid ${PS028_TEST_TARGET_PARENT_UID}): ${TARGET_PARENT}" >&2
        exit 1
    fi
    if [[ "${PS028_TEST_TARGET_PARENT_GID:-0}" -ne 0 ]]; then
        echo "[ERROR] TARGET_PARENT must have root group (gid ${PS028_TEST_TARGET_PARENT_GID}): ${TARGET_PARENT}" >&2
        exit 1
    fi
elif [[ "$(id -u)" -eq 0 ]]; then
    target_parent_uid="$(stat -c "%u" "${TARGET_PARENT}")"
    target_parent_gid="$(stat -c "%g" "${TARGET_PARENT}")"
    if [[ "${target_parent_uid}" -ne 0 || "${target_parent_gid}" -ne 0 ]]; then
        echo "[ERROR] TARGET_PARENT must be owned by root:root (uid=${target_parent_uid}, gid=${target_parent_gid}): ${TARGET_PARENT}" >&2
        exit 1
    fi
fi

if [[ -d "${TARGET_DIR}" ]]; then
    target_dir_mode="$(stat -c "%a" "${TARGET_DIR}")"
    if [[ ${#target_dir_mode} -gt 3 ]]; then
        echo "[ERROR] TARGET_DIR has special bits set (${target_dir_mode}): ${TARGET_DIR}" >&2
        exit 1
    fi
    if [[ "${target_dir_mode}" =~ [2367]$ || "${target_dir_mode}" =~ [2367].$ ]]; then
        echo "[ERROR] TARGET_DIR cannot be group- or world-writable (${target_dir_mode}): ${TARGET_DIR}" >&2
        exit 1
    fi
    if [[ "${target_dir_mode}" != "755" && "${target_dir_mode}" != "750" ]]; then
        echo "[ERROR] TARGET_DIR mode unsafe (${target_dir_mode}). Allowed modes: 0755 or 0750: ${TARGET_DIR}" >&2
        exit 1
    fi
    if [[ "${IS_TEST_FIXTURE}" -eq 1 ]]; then
        if [[ "${PS028_TEST_TARGET_DIR_UID:-0}" -ne 0 ]]; then
            echo "[ERROR] TARGET_DIR must be owned by root (uid ${PS028_TEST_TARGET_DIR_UID}): ${TARGET_DIR}" >&2
            exit 1
        fi
        if [[ "${PS028_TEST_TARGET_DIR_GID:-0}" -ne 0 ]]; then
            echo "[ERROR] TARGET_DIR must have root group (gid ${PS028_TEST_TARGET_DIR_GID}): ${TARGET_DIR}" >&2
            exit 1
        fi
    elif [[ "$(id -u)" -eq 0 ]]; then
        target_dir_uid="$(stat -c "%u" "${TARGET_DIR}")"
        target_dir_gid="$(stat -c "%g" "${TARGET_DIR}")"
        if [[ "${target_dir_uid}" -ne 0 || "${target_dir_gid}" -ne 0 ]]; then
            echo "[ERROR] TARGET_DIR must be owned by root:root (uid=${target_dir_uid}, gid=${target_dir_gid}): ${TARGET_DIR}" >&2
            exit 1
        fi
    fi
fi

# ------------------------------------------------------------------------------
# Process Crash Hook (Section K)
# ------------------------------------------------------------------------------
check_test_kill_boundary() {
    local boundary="$1"
    if [[ "${IS_TEST_FIXTURE}" -eq 1 && -n "${PS028_TEST_PAUSE_AT:-}" ]]; then
        if [[ "${PS028_TEST_PAUSE_AT}" == "${boundary}" && -n "${PS028_TEST_PAUSE_READY_FILE:-}" && -n "${PS028_TEST_PAUSE_RELEASE_FILE:-}" ]]; then
            touch "${PS028_TEST_PAUSE_READY_FILE}"
            while [[ ! -f "${PS028_TEST_PAUSE_RELEASE_FILE}" ]]; do
                sleep 0.05
            done
        fi
    fi
    if [[ "${IS_TEST_FIXTURE}" -eq 1 && -n "${PS028_TEST_KILL_AT:-}" ]]; then
        if [[ "${PS028_TEST_KILL_AT}" == "${boundary}" ]]; then
            echo "[TEST_SIGKILL] Delivering genuine SIGKILL at boundary ${boundary} (PID $$)" >&2
            kill -9 $$
        fi
    fi
}

# ------------------------------------------------------------------------------
# Exclusive Deployment Lock (Section I)
# ------------------------------------------------------------------------------
if [[ "${IS_TEST_FIXTURE}" -eq 0 ]]; then
    LOCK_FILE="/usr/local/libexec/.ps028_deploy.lock"
else
    LOCK_FILE="${PS028_LOCK_FILE:-${TARGET_PARENT}/.ps028_deploy.lock}"
    LOCK_PARENT_DIR="$(dirname "${LOCK_FILE}")"
    if [[ -d "${LOCK_PARENT_DIR}" ]]; then
        CANONICAL_LOCK_PARENT="$(cd "${LOCK_PARENT_DIR}" && pwd -P)"
        CANONICAL_LOCK_FILE="${CANONICAL_LOCK_PARENT}/$(basename "${LOCK_FILE}")"
        if [[ "${CANONICAL_LOCK_FILE}" != "${CANONICAL_TEST_ROOT}"/* ]]; then
            echo "[ERROR] Test fixture lock file must reside strictly within PS028_TEST_ROOT (${CANONICAL_TEST_ROOT})." >&2
            exit 1
        fi
        LOCK_FILE="${CANONICAL_LOCK_FILE}"
    fi
fi

acquire_deployment_lock() {
    if [[ -L "${LOCK_FILE}" ]]; then
        echo "[ERROR] Deployment lock file is a symlink: ${LOCK_FILE}. Refusing execution for security." >&2
        exit 1
    fi

    exec 200>>"${LOCK_FILE}"

    if [[ "${IS_TEST_FIXTURE}" -eq 1 && "${PS028_TEST_FAIL_LOCK_CHMOD:-0}" -eq 1 ]]; then
        echo "[ERROR] Simulated lock file chmod failure: ${LOCK_FILE}" >&2
        exit 1
    fi
    if [[ "${IS_TEST_FIXTURE}" -eq 1 && "${PS028_TEST_FAIL_LOCK_CHOWN:-0}" -eq 1 ]]; then
        echo "[ERROR] Simulated lock file chown failure: ${LOCK_FILE}" >&2
        exit 1
    fi

    python3 -c '
import os, sys, stat, fcntl

st200 = os.fstat(200)
if not stat.S_ISREG(st200.st_mode):
    sys.stderr.write(f"[ERROR] Lock descriptor 200 is not a regular file: mode {oct(st200.st_mode)}\n")
    sys.exit(1)

flags = fcntl.fcntl(200, fcntl.F_GETFD)
fcntl.fcntl(200, fcntl.F_SETFD, flags | fcntl.FD_CLOEXEC)

lock_path = sys.argv[1]
is_test = (sys.argv[2] == "1")

try:
    fd_nofollow = os.open(lock_path, os.O_RDONLY | os.O_NOFOLLOW)
    st_nofollow = os.fstat(fd_nofollow)
    os.close(fd_nofollow)
    if (st200.st_dev, st200.st_ino) != (st_nofollow.st_dev, st_nofollow.st_ino):
        sys.stderr.write(f"[ERROR] Lock descriptor 200 inode does not match {lock_path} (symlink race detected)\n")
        sys.exit(1)
except OSError as exc:
    sys.stderr.write(f"[ERROR] Lock file O_NOFOLLOW verification failed: {exc}\n")
    sys.exit(1)

if is_test and os.environ.get("PS028_TEST_LOCK_WRONG_MODE", "0") == "1":
    sys.stderr.write(f"[ERROR] Lock descriptor 200 wrong mode: {oct(st200.st_mode & 0o777)} (expected 0600)\n")
    sys.exit(1)

mode_perm = st200.st_mode & 0o777
if mode_perm != 0o600:
    try:
        os.fchmod(200, 0o600)
        st200 = os.fstat(200)
        if (st200.st_mode & 0o777) != 0o600:
            sys.stderr.write("[ERROR] Failed to set mode 0600 on lock descriptor 200\n")
            sys.exit(1)
    except OSError as exc:
        sys.stderr.write(f"[ERROR] Failed to fchmod lock descriptor 200: {exc}\n")
        sys.exit(1)

if (is_test and os.environ.get("PS028_TEST_LOCK_WRONG_OWNER", "0") == "1") or (not is_test and os.geteuid() == 0 and st200.st_uid != 0):
    sys.stderr.write(f"[ERROR] Lock descriptor 200 wrong owner: UID={st200.st_uid} (expected 0)\n")
    sys.exit(1)
if (is_test and os.environ.get("PS028_TEST_LOCK_WRONG_GROUP", "0") == "1") or (not is_test and os.geteuid() == 0 and st200.st_gid != 0):
    sys.stderr.write(f"[ERROR] Lock descriptor 200 wrong group: GID={st200.st_gid} (expected 0)\n")
    sys.exit(1)
' "${LOCK_FILE}" "${IS_TEST_FIXTURE}"

    if ! flock -n 200; then
        echo "[ERROR] Another instance of PS-028 privileged helper deployment or upgrade is currently running (lock held on ${LOCK_FILE})." >&2
        exit 1
    fi

    check_test_kill_boundary "AFTER_LOCK_ACQUISITION"
}

if [[ "${DRY_RUN}" -eq 0 ]]; then
    acquire_deployment_lock
fi

# ------------------------------------------------------------------------------
# Runtime Directory & Privilege Context Resolution (Pre-Recovery)
# ------------------------------------------------------------------------------
HAVE_RUNTIME_DIRS=0
RUNTIME_DIRS=()
if [[ "${IS_TEST_FIXTURE}" -eq 0 ]]; then
    HAVE_RUNTIME_DIRS=1
    RUNTIME_DIRS=("/run/ps028" "/var/log/ps028" "/var/lib/ps028")
elif [[ -n "${PS028_TEST_RUNTIME_DIRS:-}" ]]; then
    HAVE_RUNTIME_DIRS=1
    read -r -a RUNTIME_DIRS <<< "${PS028_TEST_RUNTIME_DIRS}"
fi

AUDIT_ROOT_FLAG="1"
if [[ "${IS_TEST_FIXTURE}" -eq 1 ]]; then
    AUDIT_ROOT_FLAG="0"
elif [[ "$(id -u)" -ne 0 ]]; then
    AUDIT_ROOT_FLAG="0"
fi

LEGACY_LOCK_HELD=0
EXTERNAL_LOCK_HELD=0

acquire_legacy_lock_before_recovery() {
    if [[ "${DRY_RUN}" -ne 0 || "${LEGACY_LOCK_HELD:-0}" -eq 1 ]]; then
        return 0
    fi

    local sf_state="" sf_bak="" sf_staging=""
    if [[ -f "${STATE_FILE}" && ! -L "${STATE_FILE}" ]]; then
        sf_state="$(grep '^STATE=' "${STATE_FILE}" | cut -d= -f2 || true)"
        sf_bak="$(grep '^BACKUP_DIR=' "${STATE_FILE}" | cut -d= -f2 || true)"
        sf_staging="$(grep '^STAGING_DIR=' "${STATE_FILE}" | cut -d= -f2 || true)"
    fi

    local existing_inst_dir=""
    if [[ "${sf_state}" == "COMMITTED" ]]; then
        # In COMMITTED state, acquire FD 201 on active TARGET_DIR/lab/.lab.lock (never solely through BACKUP_DIR).
        # If TARGET_DIR lacks lab/.lab.lock in an older committed tx while BACKUP_DIR has it, preserve it via os.link first.
        if [[ -d "${TARGET_DIR}/lab" && ! -L "${TARGET_DIR}" && ! -L "${TARGET_DIR}/lab" ]]; then
            local t_lock="${TARGET_DIR}/lab/.lab.lock"
            local b_lock=""
            if [[ -n "${sf_bak}" && ! -L "${sf_bak}" && -d "${sf_bak}" && "$(dirname "${sf_bak}")" == "${TARGET_PARENT}" && "$(basename "${sf_bak}")" == .ps028_backup_* ]]; then
                b_lock="${sf_bak}/lab/.lab.lock"
            fi
            if [[ -L "${t_lock}" ]]; then
                echo "[ERROR] Active target legacy lock is a symlink: ${t_lock}. Refusing COMMITTED recovery." >&2
                exit 1
            fi
            if [[ -e "${t_lock}" ]]; then
                existing_inst_dir="${TARGET_DIR}"
            elif [[ -n "${b_lock}" && -e "${b_lock}" ]]; then
                python3 -B -c '
import errno, os, pwd, stat, sys
from pathlib import Path
src_p, dst_p = Path(sys.argv[1]), Path(sys.argv[2])
audit_root = (sys.argv[3] == "1")
nofollow = getattr(os, "O_NOFOLLOW", 0)
if os.path.islink(str(src_p)) or os.path.islink(str(dst_p.parent)):
    sys.stderr.write("[ERROR] COMMITTED legacy lock handoff refused: symlink path.\n")
    sys.exit(1)
try:
    st_s = os.lstat(str(src_p))
except OSError as exc:
    sys.stderr.write(f"[ERROR] COMMITTED legacy lock handoff cannot stat {src_p}: {exc}\n")
    sys.exit(1)
if stat.S_ISLNK(st_s.st_mode) or not stat.S_ISREG(st_s.st_mode):
    sys.stderr.write(f"[ERROR] Backup legacy lock is not a regular file: {src_p}\n")
    sys.exit(1)
if (st_s.st_mode & 0o022) or (st_s.st_mode & 0o7000) or (st_s.st_mode & 0o777) not in (0o644, 0o640, 0o600):
    sys.stderr.write(f"[ERROR] Backup legacy lock unsafe mode: {oct(st_s.st_mode & 0o7777)}\n")
    sys.exit(1)
if audit_root:
    allowed = {(0, 0)}
    try:
        sv = pwd.getpwnam("ps028-sv")
        allowed.add((sv.pw_uid, sv.pw_gid))
    except Exception:
        pass
    if (st_s.st_uid, st_s.st_gid) not in allowed:
        sys.stderr.write(f"[ERROR] Backup legacy lock unexpected ownership UID={st_s.st_uid}, GID={st_s.st_gid}\n")
        sys.exit(1)
st_d = os.lstat(str(dst_p.parent))
if not stat.S_ISDIR(st_d.st_mode) or st_s.st_dev != st_d.st_dev:
    sys.stderr.write("[ERROR] COMMITTED legacy lock handoff cross-device or invalid target dir.\n")
    sys.exit(1)
if os.path.lexists(str(dst_p)):
    sys.stderr.write(f"[ERROR] Unexpected file at {dst_p} during COMMITTED lock handoff.\n")
    sys.exit(1)
os.link(str(src_p), str(dst_p))
st_post = os.lstat(str(dst_p))
if stat.S_ISLNK(st_post.st_mode) or not stat.S_ISREG(st_post.st_mode) or (st_post.st_dev, st_post.st_ino) != (st_s.st_dev, st_s.st_ino):
    sys.stderr.write("[ERROR] COMMITTED legacy lock handoff inode verification failed.\n")
    sys.exit(1)
dfd = os.open(str(dst_p.parent), os.O_RDONLY | nofollow)
try:
    os.fsync(dfd)
except OSError as exc:
    if exc.errno != errno.EINVAL:
        raise
finally:
    os.close(dfd)
' "${b_lock}" "${t_lock}" "${AUDIT_ROOT_FLAG}"
                existing_inst_dir="${TARGET_DIR}"
            fi
        fi
    elif [[ -e "${TARGET_DIR}" ]]; then
        if [[ -L "${TARGET_DIR}" || ! -d "${TARGET_DIR}" ]]; then
            # Let existing target audit handle or fail closed on non-directory
            return 0
        fi
        existing_inst_dir="${TARGET_DIR}"
    elif [[ -n "${sf_bak}" && ! -L "${sf_bak}" && -d "${sf_bak}" ]]; then
        if [[ "$(dirname "${sf_bak}")" == "${TARGET_PARENT}" && "$(basename "${sf_bak}")" == .ps028_backup_* ]]; then
            existing_inst_dir="${sf_bak}"
        fi
    fi

    if [[ -z "${existing_inst_dir}" ]]; then
        return 0
    fi

    local legacy_lab_dir="${existing_inst_dir}/lab"
    if [[ -L "${legacy_lab_dir}" ]]; then
        echo "[ERROR] Legacy directory is a symlink: ${legacy_lab_dir}. Refusing deployment." >&2
        exit 1
    fi
    if [[ ! -e "${legacy_lab_dir}" ]]; then
        return 0
    fi
    if [[ ! -d "${legacy_lab_dir}" ]]; then
        echo "[ERROR] Legacy path is not a directory: ${legacy_lab_dir}. Refusing deployment." >&2
        exit 1
    fi

    # Validate installation root & lab/ directory security and prepare missing lab/.lab.lock safely
    local legacy_lock_p="${legacy_lab_dir}/.lab.lock"
    python3 -B -c '
import errno, os, pwd, stat, sys
inst_dir = sys.argv[1]
lab_dir = sys.argv[2]
lp = sys.argv[3]
audit_root = (sys.argv[4] == "1")
is_test = (sys.argv[5] == "1")
nofollow = getattr(os, "O_NOFOLLOW", 0)

for label, dp in (("target_dir", inst_dir), ("Legacy directory", lab_dir)):
    try:
        st_d = os.lstat(dp)
    except OSError as exc:
        sys.stderr.write(f"[ERROR] Cannot stat {label} {dp}: {exc}\n")
        sys.exit(1)
    if stat.S_ISLNK(st_d.st_mode) or not stat.S_ISDIR(st_d.st_mode):
        sys.stderr.write(f"[ERROR] {label} is not a regular directory: {dp}\n")
        sys.exit(1)
    if st_d.st_mode & 0o022:
        if label == "target_dir":
            sys.stderr.write(f"[ERROR] target_dir cannot be group- or world-writable ({oct(st_d.st_mode & 0o777)}): {dp}\n")
        else:
            sys.stderr.write(f"[ERROR] Legacy directory {dp} is group- or world-writable ({oct(st_d.st_mode & 0o777)})\n")
        sys.exit(1)
    if st_d.st_mode & 0o7000 or (st_d.st_mode & 0o777) not in (0o755, 0o750):
        sys.stderr.write(f"[ERROR] {label} {dp} unsafe mode ({oct(st_d.st_mode & 0o7777)}). Allowed: 0755 or 0750\n")
        sys.exit(1)
    if audit_root and (st_d.st_uid != 0 or st_d.st_gid != 0):
        sys.stderr.write(f"[ERROR] {label} {dp} unexpected ownership UID={st_d.st_uid}, GID={st_d.st_gid}\n")
        sys.exit(1)

if not os.path.lexists(lp):
    try:
        fd = os.open(lp, os.O_CREAT | os.O_EXCL | os.O_WRONLY | nofollow, 0o644)
        try:
            os.fchmod(fd, 0o644)
            if not is_test and os.geteuid() == 0:
                os.fchown(fd, 0, 0)
            os.fsync(fd)
        finally:
            os.close(fd)
        dfd = os.open(lab_dir, os.O_RDONLY | nofollow)
        try:
            os.fsync(dfd)
        except OSError as exc:
            if exc.errno != errno.EINVAL:
                raise
        finally:
            os.close(dfd)
    except FileExistsError:
        pass
    except OSError as exc:
        sys.stderr.write(f"[ERROR] Failed preparing legacy lock {lp} before recovery: {exc}\n")
        sys.exit(1)
' "${existing_inst_dir}" "${legacy_lab_dir}" "${legacy_lock_p}" "${AUDIT_ROOT_FLAG}" "${IS_TEST_FIXTURE}"

    if [[ -L "${legacy_lock_p}" || ! -f "${legacy_lock_p}" ]]; then
        echo "[ERROR] Legacy runtime artifact is a symlink or non-regular file: lab/.lab.lock" >&2
        exit 1
    fi

    exec 201<"${legacy_lock_p}"
    python3 -B -c '
import os, pwd, stat, sys
lock_p = sys.argv[1]
audit_root = (sys.argv[2] == "1")
is_test = (sys.argv[3] == "1")
st201 = os.fstat(201)
if not stat.S_ISREG(st201.st_mode):
    sys.stderr.write("[ERROR] Legacy runtime artifact lab/.lab.lock is not a regular file.\n")
    sys.exit(1)
try:
    fd_nf = os.open(lock_p, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    st_nf = os.fstat(fd_nf)
    os.close(fd_nf)
    if (st201.st_dev, st201.st_ino) != (st_nf.st_dev, st_nf.st_ino):
        sys.stderr.write("[ERROR] Legacy lock inode mismatch (symlink race detected).\n")
        sys.exit(1)
except OSError as exc:
    sys.stderr.write(f"[ERROR] Legacy lock O_NOFOLLOW verification failed: {exc}\n")
    sys.exit(1)
if st201.st_mode & 0o022:
    sys.stderr.write(f"[ERROR] Legacy runtime artifact lab/.lab.lock is group- or world-writable: {oct(st201.st_mode & 0o777)}\n")
    sys.exit(1)
if st201.st_mode & 0o7000:
    sys.stderr.write(f"[ERROR] Legacy runtime artifact lab/.lab.lock has special bits set: {oct(st201.st_mode)}\n")
    sys.exit(1)
if (st201.st_mode & 0o777) not in (0o644, 0o640, 0o600):
    sys.stderr.write(f"[ERROR] Legacy runtime artifact lab/.lab.lock unsafe mode: {oct(st201.st_mode & 0o777)}\n")
    sys.exit(1)
chk_uid = os.environ.get("PS028_TEST_LEGACY_ARTIFACT_UID") if (is_test and not audit_root) else None
chk_gid = os.environ.get("PS028_TEST_LEGACY_ARTIFACT_GID") if (is_test and not audit_root) else None
if audit_root or (is_test and not audit_root and chk_uid is not None and chk_gid is not None):
    u = st201.st_uid if (audit_root or not is_test or chk_uid is None) else int(chk_uid)
    g = st201.st_gid if (audit_root or not is_test or chk_gid is None) else int(chk_gid)
    allowed = {(0, 0)}
    try:
        sv_pw = pwd.getpwnam("ps028-sv")
        allowed.add((sv_pw.pw_uid, sv_pw.pw_gid))
    except Exception:
        pass
    if (u, g) not in allowed:
        sys.stderr.write(f"[ERROR] Legacy runtime artifact lab/.lab.lock unexpected ownership UID={u}, GID={g}\n")
        sys.exit(1)
' "${legacy_lock_p}" "${AUDIT_ROOT_FLAG}" "${IS_TEST_FIXTURE}"

    if ! flock -n 201; then
        echo "[ERROR] Legacy lab lock lab/.lab.lock is actively held by a running process. Refusing deployment." >&2
        exit 1
    fi
    LEGACY_LOCK_HELD=1
    echo "[INFO] Acquired exclusive hold on legacy lab lock (FD 201) prior to recovery/deployment."
}

acquire_external_lock_before_recovery() {
    if [[ "${DRY_RUN}" -ne 0 || "${EXTERNAL_LOCK_HELD:-0}" -eq 1 ]]; then
        return 0
    fi
    local ext_lock_p=""
    if [[ "${HAVE_RUNTIME_DIRS}" -eq 1 && -n "${RUNTIME_DIRS[0]:-}" ]]; then
        ext_lock_p="${RUNTIME_DIRS[0]}/lab.lock"
    elif [[ -f "${STATE_FILE}" && ! -L "${STATE_FILE}" ]]; then
        ext_lock_p="$(grep '^CREATED_LOCK_FILE=' "${STATE_FILE}" | cut -d= -f2 || true)"
    fi
    if [[ -z "${ext_lock_p}" ]]; then
        return 0
    fi

    local has_state="0"
    local sf_lock_file="" sf_lock_dev="" sf_lock_ino=""
    if [[ -e "${STATE_FILE}" ]]; then
        if [[ -L "${STATE_FILE}" || ! -f "${STATE_FILE}" ]]; then
            echo "[ERROR] Transaction state file is invalid or a symlink: ${STATE_FILE}. Refusing external lock acquisition." >&2
            exit 1
        fi
        has_state="1"
        sf_lock_file="$(grep '^CREATED_LOCK_FILE=' "${STATE_FILE}" | cut -d= -f2 || true)"
        sf_lock_dev="$(grep '^CREATED_LOCK_DEV=' "${STATE_FILE}" | cut -d= -f2 || true)"
        sf_lock_ino="$(grep '^CREATED_LOCK_INO=' "${STATE_FILE}" | cut -d= -f2 || true)"
    fi

    if [[ ! -e "${ext_lock_p}" && ! -L "${ext_lock_p}" ]]; then
        # If no prior transaction journal exists, absent lock will be prepared before target exposure.
        if [[ "${has_state}" -eq 0 ]]; then
            return 0
        fi
        # Pending recovery: if runtime dir already exists safely, create the stable coordination inode BEFORE recovery mutations.
        local lock_parent
        lock_parent="$(dirname "${ext_lock_p}")"
        if [[ ! -e "${lock_parent}" ]]; then
            return 0
        fi
        python3 -B -c '
import errno, os, stat, sys
lp = sys.argv[1]
lp_dir = sys.argv[2]
audit_root = (sys.argv[3] == "1")
is_test = (sys.argv[4] == "1")
nofollow = getattr(os, "O_NOFOLLOW", 0)
try:
    st_d = os.lstat(lp_dir)
except OSError as exc:
    sys.stderr.write(f"[ERROR] Cannot stat runtime directory {lp_dir}: {exc}\n")
    sys.exit(1)
if stat.S_ISLNK(st_d.st_mode) or not stat.S_ISDIR(st_d.st_mode):
    sys.stderr.write(f"[ERROR] Runtime path is not a regular directory: {lp_dir}\n")
    sys.exit(1)
if st_d.st_mode & 0o022 or st_d.st_mode & 0o7000 or (st_d.st_mode & 0o777) not in (0o755, 0o750):
    sys.stderr.write(f"[ERROR] Runtime directory {lp_dir} has unsafe mode {oct(st_d.st_mode & 0o777)}\n")
    sys.exit(1)
if audit_root and (st_d.st_uid != 0 or st_d.st_gid != 0):
    sys.stderr.write(f"[ERROR] Runtime directory {lp_dir} unexpected ownership uid={st_d.st_uid}, gid={st_d.st_gid}\n")
    sys.exit(1)
try:
    fd = os.open(lp, os.O_CREAT | os.O_EXCL | os.O_WRONLY | nofollow, 0o644)
    try:
        os.fchmod(fd, 0o644)
        if not is_test and os.geteuid() == 0:
            os.fchown(fd, 0, 0)
        os.fsync(fd)
    finally:
        os.close(fd)
    dfd = os.open(lp_dir, os.O_RDONLY | nofollow)
    try:
        os.fsync(dfd)
    except OSError as exc:
        if exc.errno != errno.EINVAL:
            raise
    finally:
        os.close(dfd)
except FileExistsError:
    pass
except OSError as exc:
    sys.stderr.write(f"[ERROR] Failed creating external lab lock before recovery ({lp}): {exc}\n")
    sys.exit(1)
' "${ext_lock_p}" "${lock_parent}" "${AUDIT_ROOT_FLAG}" "${IS_TEST_FIXTURE}"
    fi

    if [[ -L "${ext_lock_p}" || ! -f "${ext_lock_p}" ]]; then
        echo "[ERROR] External lab lock is a symlink or non-regular file: ${ext_lock_p}" >&2
        exit 1
    fi

    exec 202<"${ext_lock_p}"
    python3 -B -c '
import os, stat, sys
lp = sys.argv[1]
audit_root = (sys.argv[2] == "1")
is_test = (sys.argv[3] == "1")
sf_file = sys.argv[4]
sf_dev = sys.argv[5]
sf_ino = sys.argv[6]
nofollow = getattr(os, "O_NOFOLLOW", 0)
st202 = os.fstat(202)
if not stat.S_ISREG(st202.st_mode):
    sys.stderr.write(f"[ERROR] External lab lock is not a regular file: {lp}\n")
    sys.exit(1)
if st202.st_mode & 0o022:
    sys.stderr.write(f"[ERROR] External lab lock has group/world-writable permissions ({oct(st202.st_mode & 0o777)}): {lp}\n")
    sys.exit(1)
if st202.st_mode & 0o7000:
    sys.stderr.write(f"[ERROR] External lab lock has special bits set ({oct(st202.st_mode)}): {lp}\n")
    sys.exit(1)
if (st202.st_mode & 0o777) != 0o644:
    sys.stderr.write(f"[ERROR] External lab lock unsafe mode {oct(st202.st_mode & 0o777)} at {lp} (allowed: ['\''0o644'\''])\n")
    sys.exit(1)
if audit_root and (st202.st_uid != 0 or st202.st_gid != 0):
    sys.stderr.write(f"[ERROR] External lab lock unexpected ownership (uid={st202.st_uid}, gid={st202.st_gid}, expected root:root): {lp}\n")
    sys.exit(1)
if is_test and not audit_root:
    chk_uid = os.environ.get("PS028_TEST_LOCK_FILE_UID")
    chk_gid = os.environ.get("PS028_TEST_LOCK_FILE_GID")
    if chk_uid or chk_gid:
        u = int(chk_uid) if chk_uid else st202.st_uid
        g = int(chk_gid) if chk_gid else st202.st_gid
        if u != 0 or g != 0:
            sys.stderr.write(f"[ERROR] External lab lock unexpected ownership (uid={u}, gid={g}, expected root:root): {lp}\n")
            sys.exit(1)
fd_nf = os.open(lp, os.O_RDONLY | nofollow)
try:
    st_nf = os.fstat(fd_nf)
    if (st202.st_dev, st202.st_ino) != (st_nf.st_dev, st_nf.st_ino):
        sys.stderr.write(f"[ERROR] External lock inode mismatch (race detected): {lp}\n")
        sys.exit(1)
finally:
    os.close(fd_nf)
if sf_file and os.path.abspath(sf_file) == os.path.abspath(lp) and sf_dev.isdigit() and sf_ino.isdigit():
    if (st202.st_dev, st202.st_ino) != (int(sf_dev), int(sf_ino)):
        sys.stderr.write(f"[ERROR] External lock inode mismatch vs prior transaction journal: {lp}\n")
        sys.exit(1)
' "${ext_lock_p}" "${AUDIT_ROOT_FLAG}" "${IS_TEST_FIXTURE}" "${sf_lock_file}" "${sf_lock_dev}" "${sf_lock_ino}"

    if ! flock -n 202; then
        echo "[ERROR] External lab lock ${ext_lock_p} is actively held by a running process. Refusing deployment." >&2
        exit 1
    fi
    local s5_wlock="${RUNTIME_DIRS[0]}/s5_worker.lock"
    python3 -I -c '
import errno, fcntl, os, stat, sys
wl = sys.argv[1]
audit_root = (sys.argv[2] == "1")
is_test = (sys.argv[3] == "1")
try:
    st_l = os.lstat(wl)
except FileNotFoundError:
    sys.exit(0)
except OSError as exc:
    sys.stderr.write(f"[ERROR] Failed to stat companion S5 worker lock {wl}: {exc}\n")
    sys.exit(1)

if stat.S_ISLNK(st_l.st_mode):
    sys.stderr.write(f"[ERROR] Companion S5 worker lock is a symlink: {wl}\n")
    sys.exit(1)
if not stat.S_ISREG(st_l.st_mode):
    sys.stderr.write(f"[ERROR] Companion S5 worker lock is not a regular file: {wl}\n")
    sys.exit(1)

nofollow = getattr(os, "O_NOFOLLOW", 0)
nonblock = getattr(os, "O_NONBLOCK", 0)
cloexec = getattr(os, "O_CLOEXEC", 0)
try:
    fd = os.open(wl, os.O_RDONLY | nofollow | nonblock | cloexec)
except OSError as exc:
    sys.stderr.write(f"[ERROR] Failed to open companion S5 worker lock {wl}: {exc}\n")
    sys.exit(1)

try:
    st_fd = os.fstat(fd)
    if not stat.S_ISREG(st_fd.st_mode):
        sys.stderr.write(f"[ERROR] Companion S5 worker lock descriptor is not a regular file: {wl}\n")
        sys.exit(1)
    if (st_fd.st_dev, st_fd.st_ino) != (st_l.st_dev, st_l.st_ino):
        sys.stderr.write(f"[ERROR] Companion S5 worker lock identity mismatch (race detected): {wl}\n")
        sys.exit(1)
    if st_fd.st_nlink != 1:
        sys.stderr.write(f"[ERROR] Companion S5 worker lock unexpected hard link count ({st_fd.st_nlink}): {wl}\n")
        sys.exit(1)
    if audit_root and (st_fd.st_uid != 0 or st_fd.st_gid != 0):
        sys.stderr.write(f"[ERROR] Companion S5 worker lock unexpected ownership (uid={st_fd.st_uid}, gid={st_fd.st_gid}): {wl}\n")
        sys.exit(1)
    if (st_fd.st_mode & 0o7777) != 0o644:
        sys.stderr.write(f"[ERROR] Companion S5 worker lock unsafe mode ({oct(st_fd.st_mode & 0o7777)}, expected 0o644): {wl}\n")
        sys.exit(1)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        sys.stderr.write(f"[ERROR] Active S5 measurement worker holds exclusion lock {wl}. Refusing deployment.\n")
        sys.exit(1)
    except OSError as exc:
        sys.stderr.write(f"[ERROR] Failed to flock companion S5 worker lock {wl}: {exc}\n")
        sys.exit(1)
    try:
        fcntl.flock(fd, fcntl.LOCK_UN)
    except OSError:
        pass
finally:
    try:
        os.close(fd)
    except OSError:
        pass
' "${s5_wlock}" "${AUDIT_ROOT_FLAG}" "${IS_TEST_FIXTURE}"
    EXTERNAL_LOCK_HELD=1
    echo "[INFO] Acquired exclusive hold on external lab lock (FD 202) prior to recovery/deployment."
}

acquire_verify_dns_lock_before_recovery() {
    if [[ "${DRY_RUN}" -ne 0 || "${VERIFY_DNS_LOCK_HELD:-0}" -eq 1 ]]; then
        return 0
    fi

    local sf_state="" sf_bak="" sf_staging=""
    if [[ -f "${STATE_FILE}" && ! -L "${STATE_FILE}" ]]; then
        sf_state="$(grep '^STATE=' "${STATE_FILE}" | cut -d= -f2 || true)"
        sf_bak="$(grep '^BACKUP_DIR=' "${STATE_FILE}" | cut -d= -f2 || true)"
        sf_staging="$(grep '^STAGING_DIR=' "${STATE_FILE}" | cut -d= -f2 || true)"
    fi

    local existing_inst_dir=""
    if [[ "${sf_state}" == "COMMITTED" ]]; then
        if [[ -n "${sf_bak}" && "$(dirname "${sf_bak}")" == "${TARGET_PARENT}" && "$(basename "${sf_bak}")" == .ps028_backup_* ]]; then
            if [[ -L "${sf_bak}" ]]; then
                echo "[ERROR] COMMITTED backup directory is a symlink: ${sf_bak}. Refusing COMMITTED recovery." >&2
                exit 1
            fi
            if [[ -e "${sf_bak}" && ! -d "${sf_bak}" ]]; then
                echo "[ERROR] COMMITTED backup path is not a directory: ${sf_bak}. Refusing COMMITTED recovery." >&2
                exit 1
            fi
            if [[ -d "${sf_bak}" ]]; then
                if [[ -L "${sf_bak}/lab" ]]; then
                    echo "[ERROR] COMMITTED backup lab directory is a symlink: ${sf_bak}/lab. Refusing COMMITTED recovery." >&2
                    exit 1
                fi
                if [[ -e "${sf_bak}/lab" && ! -d "${sf_bak}/lab" ]]; then
                    echo "[ERROR] COMMITTED backup lab path is not a directory: ${sf_bak}/lab. Refusing COMMITTED recovery." >&2
                    exit 1
                fi
            fi
        fi

        if [[ -d "${TARGET_DIR}/lab" && ! -L "${TARGET_DIR}" && ! -L "${TARGET_DIR}/lab" ]]; then
            local t_lock="${TARGET_DIR}/lab/.verify_dns.lock"
            local b_lock=""
            if [[ -n "${sf_bak}" && ! -L "${sf_bak}" && -d "${sf_bak}" && ! -L "${sf_bak}/lab" && -d "${sf_bak}/lab" && "$(dirname "${sf_bak}")" == "${TARGET_PARENT}" && "$(basename "${sf_bak}")" == .ps028_backup_* ]]; then
                b_lock="${sf_bak}/lab/.verify_dns.lock"
            fi
            if [[ -L "${t_lock}" ]]; then
                echo "[ERROR] Active target verify_dns lock is a symlink: ${t_lock}. Refusing COMMITTED recovery." >&2
                exit 1
            fi
            if [[ -e "${t_lock}" ]]; then
                existing_inst_dir="${TARGET_DIR}"
            elif [[ -n "${b_lock}" && ( -e "${b_lock}" || -L "${b_lock}" ) ]]; then
                if [[ -L "${b_lock}" || ! -f "${b_lock}" ]]; then
                    echo "[ERROR] Legacy runtime artifact is a symlink or non-regular file: ${b_lock}" >&2
                    exit 1
                fi

                # 1. Open and validate the actual backup lock BEFORE acquiring flock or creating target hard link
                exec 203<"${b_lock}"
                python3 -B -c '
import os, pwd, stat, sys
from pathlib import Path

src_p = Path(sys.argv[1])
audit_root = (sys.argv[2] == "1")
is_test = (sys.argv[3] == "1")
nofollow = getattr(os, "O_NOFOLLOW", 0)
cloexec = getattr(os, "O_CLOEXEC", 0)

bak_dir = src_p.parent.parent
bak_lab = src_p.parent
for label, dp in (("backup_dir", bak_dir), ("backup_lab", bak_lab)):
    if os.path.islink(str(dp)):
        sys.stderr.write(f"[ERROR] COMMITTED {label} is a symlink: {dp}\n")
        sys.exit(1)
    st_d = os.lstat(str(dp))
    if not stat.S_ISDIR(st_d.st_mode):
        sys.stderr.write(f"[ERROR] COMMITTED {label} is not a directory: {dp}\n")
        sys.exit(1)

if os.path.islink(str(src_p)):
    sys.stderr.write(f"[ERROR] Backup verify_dns lock is a symlink: {src_p}\n")
    sys.exit(1)

st203 = os.fstat(203)
if not stat.S_ISREG(st203.st_mode):
    sys.stderr.write(f"[ERROR] Backup verify_dns lock is not a regular file: {src_p}\n")
    sys.exit(1)
if st203.st_nlink != 1:
    sys.stderr.write(f"[ERROR] Backup verify_dns lock unexpected hardlink count (st_nlink={st203.st_nlink}): {src_p}\n")
    sys.exit(1)
try:
    fd_nf = os.open(str(src_p), os.O_RDONLY | nofollow | cloexec)
    try:
        st_nf = os.fstat(fd_nf)
    finally:
        os.close(fd_nf)
    if (st203.st_dev, st203.st_ino) != (st_nf.st_dev, st_nf.st_ino):
        sys.stderr.write("[ERROR] Backup verify_dns lock inode mismatch (symlink race detected).\n")
        sys.exit(1)
except OSError as exc:
    sys.stderr.write(f"[ERROR] Backup verify_dns lock O_NOFOLLOW verification failed: {exc}\n")
    sys.exit(1)
if (st203.st_mode & 0o022) or (st203.st_mode & 0o7000) or (st203.st_mode & 0o777) not in (0o644, 0o640, 0o600):
    sys.stderr.write(f"[ERROR] Backup verify_dns lock unsafe mode: {oct(st203.st_mode & 0o7777)}\n")
    sys.exit(1)
chk_uid = os.environ.get("PS028_TEST_LEGACY_ARTIFACT_UID") if (is_test and not audit_root) else None
chk_gid = os.environ.get("PS028_TEST_LEGACY_ARTIFACT_GID") if (is_test and not audit_root) else None
if audit_root or (is_test and not audit_root and chk_uid is not None and chk_gid is not None):
    u = st203.st_uid if (audit_root or not is_test or chk_uid is None) else int(chk_uid)
    g = st203.st_gid if (audit_root or not is_test or chk_gid is None) else int(chk_gid)
    allowed = {(0, 0)}
    try:
        sv = pwd.getpwnam("ps028-sv")
        allowed.add((sv.pw_uid, sv.pw_gid))
    except Exception:
        pass
    if (u, g) not in allowed:
        sys.stderr.write(f"[ERROR] Backup verify_dns lock unexpected ownership UID={u}, GID={g}\n")
        sys.exit(1)
' "${b_lock}" "${AUDIT_ROOT_FLAG}" "${IS_TEST_FIXTURE}"

                # 2. Acquire exclusive flock on FD 203 BEFORE creating the target hard link
                if ! flock -n 203; then
                    echo "[ERROR] Legacy DNS lock lab/.verify_dns.lock is actively held by a running process. Refusing deployment." >&2
                    { exec 203>&-; } 2>/dev/null || true
                    exit 1
                fi
                VERIFY_DNS_LOCK_HELD=1
                echo "[INFO] Acquired exclusive hold on backup legacy DNS lock (FD 203) prior to COMMITTED handoff."

                # 3. Create no-clobber hard link from backup to active target and verify FD 203 inode identity
                python3 -B -c '
import errno, os, stat, sys
from pathlib import Path
src_p, dst_p = Path(sys.argv[1]), Path(sys.argv[2])
nofollow = getattr(os, "O_NOFOLLOW", 0)
if os.path.islink(str(dst_p.parent.parent)) or os.path.islink(str(dst_p.parent)):
    sys.stderr.write("[ERROR] COMMITTED target directory is a symlink.\n")
    sys.exit(1)
st203 = os.fstat(203)
st_s = os.lstat(str(src_p))
if (st_s.st_dev, st_s.st_ino) != (st203.st_dev, st203.st_ino):
    sys.stderr.write("[ERROR] Backup verify_dns lock changed before link creation.\n")
    sys.exit(1)
st_d = os.lstat(str(dst_p.parent))
if not stat.S_ISDIR(st_d.st_mode) or st203.st_dev != st_d.st_dev:
    sys.stderr.write("[ERROR] COMMITTED verify_dns lock handoff cross-device or invalid target dir.\n")
    sys.exit(1)
if os.path.lexists(str(dst_p)):
    sys.stderr.write(f"[ERROR] Unexpected file at {dst_p} during COMMITTED verify_dns lock handoff.\n")
    sys.exit(1)
os.link(str(src_p), str(dst_p))
st_post = os.lstat(str(dst_p))
if (
    stat.S_ISLNK(st_post.st_mode)
    or not stat.S_ISREG(st_post.st_mode)
    or (st_post.st_dev, st_post.st_ino) != (st203.st_dev, st203.st_ino)
    or st_post.st_nlink != 2
):
    sys.stderr.write("[ERROR] COMMITTED verify_dns lock handoff inode verification failed.\n")
    sys.exit(1)
dfd = os.open(str(dst_p.parent), os.O_RDONLY | nofollow)
try:
    os.fsync(dfd)
except OSError as exc:
    if exc.errno != errno.EINVAL:
        raise
finally:
    os.close(dfd)
' "${b_lock}" "${t_lock}"
                return 0
            fi
        fi
    elif [[ -e "${TARGET_DIR}" ]]; then
        if [[ -L "${TARGET_DIR}" || ! -d "${TARGET_DIR}" ]]; then
            return 0
        fi
        existing_inst_dir="${TARGET_DIR}"
    elif [[ -n "${sf_bak}" && ! -L "${sf_bak}" && -d "${sf_bak}" ]]; then
        if [[ "$(dirname "${sf_bak}")" == "${TARGET_PARENT}" && "$(basename "${sf_bak}")" == .ps028_backup_* ]]; then
            existing_inst_dir="${sf_bak}"
        fi
    fi

    if [[ -z "${existing_inst_dir}" ]]; then
        return 0
    fi

    local dns_lab_dir="${existing_inst_dir}/lab"
    if [[ -L "${dns_lab_dir}" ]]; then
        echo "[ERROR] Legacy directory is a symlink: ${dns_lab_dir}. Refusing deployment." >&2
        exit 1
    fi
    if [[ ! -e "${dns_lab_dir}" ]]; then
        return 0
    fi
    if [[ ! -d "${dns_lab_dir}" ]]; then
        echo "[ERROR] Legacy path is not a directory: ${dns_lab_dir}. Refusing deployment." >&2
        exit 1
    fi

    local dns_lock_p="${dns_lab_dir}/.verify_dns.lock"
    if [[ ! -e "${dns_lock_p}" && ! -L "${dns_lock_p}" ]]; then
        return 0
    fi
    if [[ -L "${dns_lock_p}" || ! -f "${dns_lock_p}" ]]; then
        echo "[ERROR] Legacy runtime artifact is a symlink or non-regular file: lab/.verify_dns.lock" >&2
        exit 1
    fi

    exec 203<"${dns_lock_p}"
    python3 -B -c '
import os, pwd, stat, sys
lock_p = sys.argv[1]
audit_root = (sys.argv[2] == "1")
is_test = (sys.argv[3] == "1")
sf_state = sys.argv[4]
sf_bak = sys.argv[5]
sf_staging = sys.argv[6]
target_parent = sys.argv[7]
st203 = os.fstat(203)
if not stat.S_ISREG(st203.st_mode):
    sys.stderr.write("[ERROR] Legacy runtime artifact lab/.verify_dns.lock is not a regular file.\n")
    sys.exit(1)
expected_nlink = 1
if st203.st_nlink == 2:
    counterpart_dir = None
    if sf_state in ("STAGING_COMPLETED", "TARGET_BACKUP_PREPARED"):
        if (
            sf_staging
            and not os.path.islink(sf_staging)
            and os.path.isdir(sf_staging)
            and os.path.dirname(sf_staging) == target_parent
            and os.path.basename(sf_staging).startswith(".ps028_staging_")
        ):
            counterpart_dir = sf_staging
    elif sf_state == "TARGET_BACKED_UP":
        # Before staging->target rename: existing_inst_dir is BACKUP_DIR, counterpart is STAGING_DIR.
        # After staging->target rename (crash before set_tx_state TARGET_ACTIVATED): existing_inst_dir is target_dir, counterpart is BACKUP_DIR.
        inst_abs = os.path.dirname(os.path.dirname(os.path.abspath(lock_p)))
        if sf_bak and inst_abs == os.path.abspath(sf_bak):
            if (
                sf_staging
                and not os.path.islink(sf_staging)
                and os.path.isdir(sf_staging)
                and os.path.dirname(sf_staging) == target_parent
                and os.path.basename(sf_staging).startswith(".ps028_staging_")
            ):
                counterpart_dir = sf_staging
        else:
            if (
                sf_bak
                and not os.path.islink(sf_bak)
                and os.path.isdir(sf_bak)
                and os.path.dirname(sf_bak) == target_parent
                and os.path.basename(sf_bak).startswith(".ps028_backup_")
            ):
                counterpart_dir = sf_bak
    elif sf_state in ("TARGET_ACTIVATED", "SUDOERS_ACTIVATED", "POST_VERIFY_SUCCESS", "COMMITTED"):
        if (
            sf_bak
            and not os.path.islink(sf_bak)
            and os.path.isdir(sf_bak)
            and os.path.dirname(sf_bak) == target_parent
            and os.path.basename(sf_bak).startswith(".ps028_backup_")
        ):
            counterpart_dir = sf_bak
    if counterpart_dir:
        c_lab = os.path.join(counterpart_dir, "lab")
        c_lock = os.path.join(c_lab, ".verify_dns.lock")
        if (
            not os.path.islink(c_lab)
            and os.path.isdir(c_lab)
            and os.path.lexists(c_lock)
            and not os.path.islink(c_lock)
        ):
            st_c = os.lstat(c_lock)
            if stat.S_ISREG(st_c.st_mode) and (st_c.st_dev, st_c.st_ino) == (st203.st_dev, st203.st_ino):
                expected_nlink = 2
if st203.st_nlink != expected_nlink:
    sys.stderr.write(f"[ERROR] Legacy runtime artifact lab/.verify_dns.lock has invalid hardlink count (st_nlink={st203.st_nlink}).\n")
    sys.exit(1)
try:
    fd_nf = os.open(lock_p, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
    st_nf = os.fstat(fd_nf)
    os.close(fd_nf)
    if (st203.st_dev, st203.st_ino) != (st_nf.st_dev, st_nf.st_ino):
        sys.stderr.write("[ERROR] Legacy DNS lock inode mismatch (symlink race detected).\n")
        sys.exit(1)
except OSError as exc:
    sys.stderr.write(f"[ERROR] Legacy DNS lock O_NOFOLLOW verification failed: {exc}\n")
    sys.exit(1)
if st203.st_mode & 0o022:
    sys.stderr.write(f"[ERROR] Legacy runtime artifact lab/.verify_dns.lock is group- or world-writable: {oct(st203.st_mode & 0o777)}\n")
    sys.exit(1)
if st203.st_mode & 0o7000:
    sys.stderr.write(f"[ERROR] Legacy runtime artifact lab/.verify_dns.lock has special bits set: {oct(st203.st_mode)}\n")
    sys.exit(1)
if (st203.st_mode & 0o777) not in (0o644, 0o640, 0o600):
    sys.stderr.write(f"[ERROR] Legacy runtime artifact lab/.verify_dns.lock unsafe mode: {oct(st203.st_mode & 0o777)}\n")
    sys.exit(1)
chk_uid = os.environ.get("PS028_TEST_LEGACY_ARTIFACT_UID") if (is_test and not audit_root) else None
chk_gid = os.environ.get("PS028_TEST_LEGACY_ARTIFACT_GID") if (is_test and not audit_root) else None
if audit_root or (is_test and not audit_root and chk_uid is not None and chk_gid is not None):
    u = st203.st_uid if (audit_root or not is_test or chk_uid is None) else int(chk_uid)
    g = st203.st_gid if (audit_root or not is_test or chk_gid is None) else int(chk_gid)
    allowed = {(0, 0)}
    try:
        sv_pw = pwd.getpwnam("ps028-sv")
        allowed.add((sv_pw.pw_uid, sv_pw.pw_gid))
    except Exception:
        pass
    if (u, g) not in allowed:
        sys.stderr.write(f"[ERROR] Legacy runtime artifact lab/.verify_dns.lock unexpected ownership UID={u}, GID={g}\n")
        sys.exit(1)
' "${dns_lock_p}" "${AUDIT_ROOT_FLAG}" "${IS_TEST_FIXTURE}" "${sf_state}" "${sf_bak}" "${sf_staging}" "${TARGET_PARENT}"

    if ! flock -n 203; then
        echo "[ERROR] Legacy DNS lock lab/.verify_dns.lock is actively held by a running process. Refusing deployment." >&2
        exit 1
    fi
    VERIFY_DNS_LOCK_HELD=1
    echo "[INFO] Acquired exclusive hold on legacy DNS lock (FD 203) prior to recovery/deployment."
}

# Strict lock acquisition order across recovery & deployment: FD 200 -> FD 201 -> FD 202 -> FD 203
acquire_legacy_lock_before_recovery
acquire_external_lock_before_recovery
acquire_verify_dns_lock_before_recovery

# ------------------------------------------------------------------------------
# Incomplete Prior Transaction Detection & Recovery (Sections C & D)
# ------------------------------------------------------------------------------
recover_prior_transaction() {
    if [[ "${DRY_RUN}" -eq 1 ]]; then
        if [[ -f "${STATE_FILE}" && ! -L "${STATE_FILE}" ]]; then
            local prior_state
            prior_state="$(grep '^STATE=' "${STATE_FILE}" | cut -d= -f2 || true)"
            echo "[DRY-RUN] Notice: Pending uncommitted prior transaction detected in journal (state: ${prior_state}). Recovery would run during live deployment."
        fi
        return 0
    fi

    # Clean up stale unlinked temporary journal files from interrupted set_tx_state
    if [[ -d "${TARGET_PARENT}" ]]; then
        find "${TARGET_PARENT}" -maxdepth 1 -name ".ps028_tx_state_${TARGET_BASENAME}.tmp.*" -type f ! -type l -exec rm -f {} + 2>/dev/null || true
    fi

    if [[ -f "${STATE_FILE}" ]]; then
        if [[ -L "${STATE_FILE}" ]]; then
            echo "[ERROR] Transaction state file is a symlink: ${STATE_FILE}. Refusing recovery for security." >&2
            exit 1
        fi
        echo "[WARN] Incomplete prior transaction detected in ${STATE_FILE}. Initiating state-dependent recovery..." >&2

        python3 -B -c '
import sys, os, stat, json, hashlib, subprocess, shutil, importlib.util, marshal, fcntl
from pathlib import Path

state_file = Path(sys.argv[1])
target_dir = Path(sys.argv[2])
target_sudoers = Path(sys.argv[3])
target_parent = Path(sys.argv[4])
sudoers_parent = Path(sys.argv[5])
is_test = (sys.argv[6] == "1")

if state_file.is_symlink() or not state_file.is_file():
    sys.stderr.write(f"[ERROR] Transaction state file is invalid or a symlink: {state_file}\n")
    sys.exit(1)

known_keys = {
    "STATE", "INSTALL_TYPE", "SUDOERS_EXISTED", "TARGET_DIR", "BACKUP_DIR",
    "TARGET_SUDOERS", "BACKUP_SUDOERS", "STAGING_DIR", "STAGING_SUDOERS",
    "CREATED_RUNTIME_DIRS", "CREATED_TEMP_FILES", "CREATED_LOCK_FILE",
    "CREATED_LOCK_DEV", "CREATED_LOCK_INO",
    "ORIGINAL_SUDOERS_SHA256", "NEW_SUDOERS_SHA256", "TIMESTAMP"
}
journal = {}
with open(state_file, "r", encoding="utf-8") as f:
    for line in f:
        line = line.strip()
        if not line:
            continue
        if "=" not in line:
            sys.stderr.write(f"[ERROR] Invalid journal line (missing =): {line}\n")
            sys.exit(1)
        k, v = line.split("=", 1)
        if k in journal:
            sys.stderr.write(f"[ERROR] Duplicate key in journal: {k}\n")
            sys.exit(1)
        if k not in known_keys:
            sys.stderr.write(f"[ERROR] Unknown key in journal: {k}\n")
            sys.exit(1)
        journal[k] = v

for rk in ["INSTALL_TYPE", "SUDOERS_EXISTED", "STATE"]:
    if rk not in journal:
        sys.stderr.write(f"[ERROR] Transaction state journal has unknown/legacy schema (missing or invalid {rk}: ''). Refusing automatic recovery to prevent data loss. Manual recovery required. Journal and backups retained.\n")
        sys.exit(1)
ts_val = journal.get("TIMESTAMP", "")
if not ts_val or not ts_val.isdigit():
    sys.stderr.write(f"[ERROR] Transaction state journal has invalid or missing TIMESTAMP: {repr(ts_val)}. Manual recovery required. Journal and backups retained.\n".replace(repr(ts_val), f"'{ts_val}'"))
    sys.exit(1)
for rk in ["TARGET_DIR", "TARGET_SUDOERS"]:
    if rk not in journal:
        sys.stderr.write(f"[ERROR] Missing required key in journal: {rk}\n")
        sys.exit(1)

state = journal["STATE"]
install_type = journal["INSTALL_TYPE"]
sudoers_existed = journal["SUDOERS_EXISTED"]
j_target = Path(journal["TARGET_DIR"])
j_sudoers = Path(journal["TARGET_SUDOERS"])
j_backup = Path(journal["BACKUP_DIR"]) if journal.get("BACKUP_DIR") else None
j_sudoers_bak = Path(journal["BACKUP_SUDOERS"]) if journal.get("BACKUP_SUDOERS") else None
j_staging = Path(journal["STAGING_DIR"]) if journal.get("STAGING_DIR") else None
j_staging_sudoers = Path(journal["STAGING_SUDOERS"]) if journal.get("STAGING_SUDOERS") else None
created_rdirs = journal.get("CREATED_RUNTIME_DIRS", "").split()
created_temp_files = journal.get("CREATED_TEMP_FILES", "").split()
created_lock_file = Path(journal["CREATED_LOCK_FILE"]) if journal.get("CREATED_LOCK_FILE") else None
created_lock_dev = journal.get("CREATED_LOCK_DEV", "").strip()
created_lock_ino = journal.get("CREATED_LOCK_INO", "").strip()

if j_target.resolve() != target_dir.resolve():
    sys.stderr.write(f"[ERROR] Journal TARGET_DIR mismatch: {j_target} vs {target_dir}\n")
    sys.exit(1)
if j_sudoers.resolve() != target_sudoers.resolve():
    sys.stderr.write(f"[ERROR] Journal TARGET_SUDOERS mismatch: {j_sudoers} vs {target_sudoers}\n")
    sys.exit(1)

if j_target.resolve() != target_dir.resolve():
    sys.stderr.write(f"[ERROR] Transaction state journal TARGET_DIR mismatch or missing: journal has '{j_target}', current invocation is '{target_dir}'.\n")
    sys.exit(1)
if j_sudoers.resolve() != target_sudoers.resolve():
    sys.stderr.write(f"[ERROR] Transaction state journal TARGET_SUDOERS mismatch or missing: journal has '{j_sudoers}', current invocation is '{target_sudoers}'.\n")
    sys.exit(1)

for p, parent, prefix, name in [(j_backup, target_parent, ".ps028_backup_", "BACKUP_DIR"),
                                (j_staging, target_parent, ".ps028_staging_", "STAGING_DIR"),
                                (j_sudoers_bak, sudoers_parent, ".ps028_sudoers_backup_", "BACKUP_SUDOERS"),
                                (j_staging_sudoers, sudoers_parent, ".ps028_sudoers_stg_", "STAGING_SUDOERS")]:
    if p is not None:
        if ".." in p.parts or not str(p).startswith("/") or p.parent.resolve() != parent.resolve() or not p.name.startswith(prefix):
            sys.stderr.write(f"[ERROR] Transaction state contains invalid {name}: '{p}'. Must reside directly in {parent}.\n")
            sys.exit(1)
        if p.is_symlink():
            sys.stderr.write(f"[ERROR] {name} is a symlink: '{p}'. Refusing recovery.\n")
            sys.exit(1)

valid_states = {
    "TRANSACTION_INITIALIZED", "EXISTING_VERIFIED", "STAGING_COMPLETED",
    "TARGET_BACKUP_PREPARED", "TARGET_BACKED_UP", "TARGET_ACTIVATED",
    "SUDOERS_BACKED_UP", "SUDOERS_ACTIVATED", "POST_VERIFY_SUCCESS", "COMMITTED"
}
orig_sud_sha = journal.get("ORIGINAL_SUDOERS_SHA256", "").strip()
new_sud_sha = journal.get("NEW_SUDOERS_SHA256", "").strip()

if not install_type or install_type not in ("fresh", "upgrade"):
    sys.stderr.write(f"[ERROR] Transaction state journal has unknown/legacy schema (missing or invalid INSTALL_TYPE: '{install_type}'). Refusing automatic recovery to prevent data loss. Manual recovery required. Journal and backups retained.\n")
    sys.exit(1)
if not sudoers_existed or sudoers_existed not in ("0", "1"):
    sys.stderr.write(f"[ERROR] Transaction state journal has unknown/legacy schema (missing or invalid SUDOERS_EXISTED: '{sudoers_existed}'). Refusing automatic recovery to prevent data loss. Manual recovery required. Journal and backups retained.\n")
    sys.exit(1)
if not state or state not in valid_states:
    sys.stderr.write(f"[ERROR] Transaction state journal has unknown/invalid STATE: '{state}'. Refusing automatic recovery to prevent data loss. Manual recovery required. Journal and backups retained.\n")
    sys.exit(1)

if install_type == "fresh":
    if state in ("EXISTING_VERIFIED", "TARGET_BACKUP_PREPARED", "TARGET_BACKED_UP"):
        sq = chr(39)
        sys.stderr.write(f"[ERROR] Transaction state journal has invalid state {sq}{state}{sq} for INSTALL_TYPE=fresh. Manual recovery required. Journal and backups retained.\n")
        sys.exit(1)
    if state == "SUDOERS_BACKED_UP" and sudoers_existed != "1":
        sq = chr(39)
        sys.stderr.write(f"[ERROR] Transaction state journal has invalid state {sq}{state}{sq} for INSTALL_TYPE=fresh. Manual recovery required. Journal and backups retained.\n")
        sys.exit(1)

def norm_mode(m):
    if isinstance(m, int):
        return f"{m:04o}"
    s = str(m).strip()
    if s.startswith("0o"):
        s = s[2:]
    try:
        return f"{int(s, 8):04o}"
    except Exception:
        return str(m)

def verify_manifest(dir_path):
    mf = dir_path / "deployment_manifest.json"
    if mf.is_symlink() or not mf.is_file():
        return False, "Missing or symlink deployment_manifest.json"
    st_mf = mf.stat()
    if (st_mf.st_mode & 0o777) != 0o644:
        return False, f"Manifest mode is {oct(st_mf.st_mode)}, expected 0644"
    if not is_test and (st_mf.st_uid != 0 or st_mf.st_gid != 0):
        return False, "Manifest not owned by root:root"
    try:
        data = json.loads(mf.read_text(encoding="utf-8"))
    except Exception as exc:
        return False, f"Invalid JSON in manifest: {exc}"
    if not isinstance(data, dict):
        return False, "Manifest is not a dict"
    sha = data.get("release_sha", "")
    if len(sha) != 40 or not all(c in "0123456789abcdef" for c in sha):
        return False, f"Invalid release_sha: {sha}"
    raw_files = data.get("files", [])
    if not isinstance(raw_files, list) or len(raw_files) != 14:
        return False, "Invalid files list or file_count mismatch (expected 14 canonical files)"

    expected_files = {
        "privileged_helper.py": "0750",
        "lab/__init__.py": "0644",
        "lab/identity.py": "0644",
        "lab/concurrency.py": "0644",
        "lab/impair.py": "0644",
        "lab/run_trial.py": "0644",
        "lab/analyze.py": "0644",
        "lab/teardown.py": "0644",
        "lab/scenarios.yaml": "0644",
        "lab/dns_config.json": "0644",
        "lab/dns_server.py": "0750",
        "lab/cl_resolv.conf": "0644",
        "lab/nginx.conf": "0644",
        "lab/www/index.html": "0644",
    }
    seen = {}
    for item in raw_files:
        if not isinstance(item, dict) or "path" not in item or "sha256" not in item or "mode" not in item:
            return False, "Malformed file entry in manifest"
        p_str = item["path"]
        if p_str in seen:
            return False, f"Duplicate file entry in manifest: {p_str}"
        if p_str.startswith("/") or ".." in Path(p_str).parts or os.path.normpath(p_str) != p_str:
            return False, f"Illegal path in manifest: {p_str}"
        if p_str not in expected_files:
            return False, f"Unexpected file in manifest: {p_str}"
        # Require manifest mode fields to equal canonical expected modes
        if norm_mode(item["mode"]) != expected_files[p_str]:
            return False, f"Manifest mode field altered for {p_str}: {item['mode']} vs expected {expected_files[p_str]}"
        seen[p_str] = item

    if set(seen.keys()) != set(expected_files.keys()):
        return False, "File inventory mismatch in manifest"

    for rel_p, exp_mode in expected_files.items():
        fp = dir_path / rel_p
        if fp.is_symlink() or not fp.is_file():
            return False, f"Installed file missing or symlink: {rel_p}"
        st_f = fp.stat()
        if not is_test and (st_f.st_uid != 0 or st_f.st_gid != 0):
            return False, f"File {rel_p} not owned by root:root"
        act_mode = norm_mode(st_f.st_mode & 0o777)
        if act_mode != exp_mode:
            return False, f"File {rel_p} mode mismatch: {act_mode} vs {exp_mode}"
        act_h = hashlib.sha256(fp.read_bytes()).hexdigest()
        exp_h = seen[rel_p].get("sha256")
        if act_h != exp_h:
            return False, f"File {rel_p} hash mismatch: {act_h} vs {exp_h}"

    canonical_lab_py_modules = [
        "__init__.py",
        "identity.py",
        "concurrency.py",
        "impair.py",
        "run_trial.py",
        "analyze.py",
        "teardown.py",
        "dns_server.py",
    ]
    permitted_root_pyc_map = {
        Path(importlib.util.cache_from_source("privileged_helper.py")).name: "privileged_helper.py"
    }
    permitted_lab_pyc_map = {
        Path(importlib.util.cache_from_source(f"lab/{m}")).name: f"lab/{m}"
        for m in canonical_lab_py_modules
    }

    allowed_dirs = {".", "__pycache__", "lab", "lab/www", "lab/__pycache__"}
    for root, dirs, files in os.walk(dir_path, followlinks=False):
        rel_root = str(Path(root).relative_to(dir_path))
        if rel_root not in allowed_dirs:
            return False, f"Unexpected directory: {rel_root}"
        if rel_root in ("__pycache__", "lab/__pycache__") and len(dirs) > 0:
            return False, f"Nested directory inside bytecode cache: {dirs}"
        for d in dirs:
            dp = Path(root) / d
            if dp.is_symlink() or os.path.islink(str(dp)):
                return False, f"Symlink directory: {dp}"
            rel_dir = str(dp.relative_to(dir_path))
            if rel_dir not in allowed_dirs:
                return False, f"Unexpected directory: {rel_dir}"
            st_d = dp.stat()
            if not is_test and (st_d.st_uid != 0 or st_d.st_gid != 0):
                return False, f"Directory {dp} not owned by root:root"
            if st_d.st_mode & 0o022:
                return False, f"Directory {dp} is group- or world-writable: {oct(st_d.st_mode)}"
            if (st_d.st_mode & 0o777) not in (0o755, 0o750):
                return False, f"Directory {dp} unsafe mode: {oct(st_d.st_mode)}"
            if st_d.st_mode & 0o7000:
                return False, f"Directory {dp} has special bits: {oct(st_d.st_mode)}"
        for fn in files:
            fp = Path(root) / fn
            if fp.is_symlink() or os.path.islink(str(fp)):
                return False, f"Symlink file: {fp}"
            st_f = fp.stat()
            if not stat.S_ISREG(st_f.st_mode):
                return False, f"Special non-regular file: {fp}"
            rel_file = str(fp.relative_to(dir_path))
            if rel_root in ("__pycache__", "lab/__pycache__"):
                expected_pyc_map = permitted_root_pyc_map if rel_root == "__pycache__" else permitted_lab_pyc_map
                if not is_test and (st_f.st_uid != 0 or st_f.st_gid != 0):
                    return False, f"Bytecode cache file {rel_file} not owned by root:root"
                if st_f.st_mode & 0o022:
                    return False, f"Bytecode cache file {rel_file} is group- or world-writable"
                if (st_f.st_mode & 0o777) not in (0o644, 0o640):
                    return False, f"Bytecode cache file {rel_file} unsafe mode: {oct(st_f.st_mode)}"
                if st_f.st_mode & 0o7000:
                    return False, f"Bytecode cache file {rel_file} has special bits"
                if st_f.st_nlink != 1:
                    return False, f"Bytecode cache file {rel_file} has unexpected hard link count: {st_f.st_nlink}"
                if not fn.endswith(".pyc") or fn not in expected_pyc_map:
                    return False, f"Unexpected or unpermitted file in bytecode cache: {rel_file}"
                src_rel = expected_pyc_map[fn]
                src_p = dir_path / src_rel
                if src_rel not in seen or not src_p.is_file() or src_p.is_symlink():
                    return False, f"Bytecode cache file {rel_file} lacks valid manifested source {src_rel}"
                pyc_bytes = fp.read_bytes()
                if len(pyc_bytes) < 16 or pyc_bytes[:4] != importlib.util.MAGIC_NUMBER:
                    return False, f"Bytecode cache file {rel_file} invalid magic number or corrupted"
                pyc_flags = int.from_bytes(pyc_bytes[4:8], "little")
                if (pyc_flags & 0x01) == 0:
                    src_st = src_p.stat()
                    hdr_mtime = int.from_bytes(pyc_bytes[8:12], "little")
                    hdr_size = int.from_bytes(pyc_bytes[12:16], "little")
                    if hdr_size != (src_st.st_size & 0xFFFFFFFF) or hdr_mtime != (int(src_st.st_mtime) & 0xFFFFFFFF):
                        return False, f"Bytecode cache file {rel_file} header mismatch with source {src_rel}"
                else:
                    if pyc_bytes[8:16] != importlib.util.source_hash(src_p.read_bytes()):
                        return False, f"Bytecode cache file {rel_file} source hash mismatch with {src_rel}"
                try:
                    marshal.loads(pyc_bytes[16:])
                except Exception as exc:
                    return False, f"Bytecode cache file {rel_file} invalid code object: {exc}"
                continue
            if rel_file in ("lab/.lab.lock", "lab/.verify_dns.lock"):
                if not is_test:
                    allowed_lock_owners = {(0, 0)}
                    try:
                        import pwd as _pwd
                        _sv = _pwd.getpwnam("ps028-sv")
                        allowed_lock_owners.add((_sv.pw_uid, _sv.pw_gid))
                    except Exception:
                        pass
                    if (st_f.st_uid, st_f.st_gid) not in allowed_lock_owners:
                        return False, f"Legacy lock {rel_file} unexpected ownership UID={st_f.st_uid}, GID={st_f.st_gid}"
                if (st_f.st_mode & 0o022) or (st_f.st_mode & 0o7000) or (st_f.st_mode & 0o777) not in (0o644, 0o640, 0o600):
                    return False, f"Legacy lock {rel_file} unsafe mode: {oct(st_f.st_mode & 0o7777)}"
                continue
            if rel_file != "deployment_manifest.json" and rel_file not in expected_files:
                return False, f"Unmanifested extra file on disk: {rel_file}"
    return True, "OK"

def _safe_unlink_tracked_file(entry_str, check_flock=False, exp_dev_str="", exp_ino_str=""):
    parts = entry_str.split("|")
    p = Path(parts[0])
    if len(parts) == 3:
        exp_dev_str = parts[1]
        exp_ino_str = parts[2]
    if ".." in p.parts or not str(p).startswith("/"):
        return
    if os.path.islink(str(p)):
        return
    try:
        st_p = os.lstat(str(p))
    except FileNotFoundError:
        return
    except OSError:
        return
    if not stat.S_ISREG(st_p.st_mode):
        return
    if exp_dev_str and exp_ino_str:
        if (st_p.st_dev, st_p.st_ino) != (int(exp_dev_str), int(exp_ino_str)):
            sys.stderr.write(f"[WARN] Tracked file {p} inode mismatch ({st_p.st_dev}:{st_p.st_ino} vs {exp_dev_str}:{exp_ino_str}); refusing to unlink.\n")
            return
    if check_flock:
        try:
            fd_c = os.open(str(p), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            try:
                fcntl.flock(fd_c, fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(fd_c, fcntl.LOCK_UN)
            except (BlockingIOError, OSError):
                sys.stderr.write(f"[WARN] Tracked lock file {p} is currently held; refusing to unlink during recovery.\n")
                return
            finally:
                os.close(fd_c)
        except OSError:
            return
    try:
        p.unlink(missing_ok=True)
    except OSError:
        pass

if state == "COMMITTED":
    if not target_dir.is_dir() or target_dir.is_symlink():
        sys.stderr.write(f"[ERROR] COMMITTED recovery failed: active target {target_dir} is not a valid directory\n")
        sys.exit(1)
    ok, msg = verify_manifest(target_dir)
    if not ok:
        sys.stderr.write(f"[ERROR] COMMITTED recovery failed: active target verification failed: {msg}\n")
        sys.exit(1)
    if not target_sudoers.is_file() or target_sudoers.is_symlink():
        sys.stderr.write(f"[ERROR] COMMITTED recovery failed: active sudoers {target_sudoers} is missing\n")
        sys.exit(1)
    st_sud = target_sudoers.stat()
    if (st_sud.st_mode & 0o777) != 0o440:
        sys.stderr.write(f"[ERROR] COMMITTED recovery failed: active sudoers mode {oct(st_sud.st_mode)} != 0440\n")
        sys.exit(1)
    if not is_test and (st_sud.st_uid != 0 or st_sud.st_gid != 0):
        sys.stderr.write("[ERROR] COMMITTED recovery failed: active sudoers not owned by root:root\n")
        sys.exit(1)
    vis_ret = subprocess.run(["visudo", "-cf", str(target_sudoers)], capture_output=True)
    if vis_ret.returncode != 0:
        sys.stderr.write("[ERROR] COMMITTED recovery failed: active sudoers failed visudo check\n")
        sys.exit(1)
    if new_sud_sha:
        act_sud_sha = hashlib.sha256(target_sudoers.read_bytes()).hexdigest()
        if act_sud_sha != new_sud_sha:
            sys.stderr.write(f"[ERROR] COMMITTED recovery failed: active sudoers SHA256 {act_sud_sha} != expected {new_sud_sha}\n")
            sys.exit(1)

    if j_backup and j_backup.is_dir() and not j_backup.is_symlink():
        for lock_name in (".lab.lock", ".verify_dns.lock"):
            bak_lock = j_backup / "lab" / lock_name
            tgt_lock = target_dir / "lab" / lock_name
            if os.path.lexists(str(bak_lock)):
                if os.path.islink(str(bak_lock)):
                    sys.stderr.write(f"[ERROR] COMMITTED recovery failed: backup legacy lock is a symlink: {bak_lock}\n")
                    sys.exit(1)
                st_bak_l = os.lstat(str(bak_lock))
                if not stat.S_ISREG(st_bak_l.st_mode):
                    sys.stderr.write(f"[ERROR] COMMITTED recovery failed: backup legacy lock is not regular: {bak_lock}\n")
                    sys.exit(1)
                if (st_bak_l.st_mode & 0o022) or (st_bak_l.st_mode & 0o7000) or (st_bak_l.st_mode & 0o777) not in (0o644, 0o640, 0o600):
                    sys.stderr.write(f"[ERROR] COMMITTED recovery failed: backup legacy lock unsafe mode: {oct(st_bak_l.st_mode & 0o7777)}\n")
                    sys.exit(1)
                if not is_test:
                    import pwd as _pwd
                    allowed_owners = {(0, 0)}
                    try:
                        _sv = _pwd.getpwnam("ps028-sv")
                        allowed_owners.add((_sv.pw_uid, _sv.pw_gid))
                    except Exception:
                        pass
                    if (st_bak_l.st_uid, st_bak_l.st_gid) not in allowed_owners:
                        sys.stderr.write(f"[ERROR] COMMITTED recovery failed: backup legacy lock unexpected owner UID={st_bak_l.st_uid}, GID={st_bak_l.st_gid}\n")
                        sys.exit(1)
                if os.path.lexists(str(tgt_lock)):
                    if os.path.islink(str(tgt_lock)):
                        sys.stderr.write(f"[ERROR] COMMITTED recovery failed: active legacy lock is a symlink: {tgt_lock}\n")
                        sys.exit(1)
                    st_tgt_l = os.lstat(str(tgt_lock))
                    if not stat.S_ISREG(st_tgt_l.st_mode) or (st_tgt_l.st_dev, st_tgt_l.st_ino) != (st_bak_l.st_dev, st_bak_l.st_ino):
                        sys.stderr.write(
                            f"[ERROR] COMMITTED recovery failed: active legacy lock {tgt_lock} inode "
                            f"({st_tgt_l.st_dev}:{st_tgt_l.st_ino}) != backup lock {bak_lock} ({st_bak_l.st_dev}:{st_bak_l.st_ino})\n"
                        )
                        sys.exit(1)
                else:
                    st_tgt_dir = os.lstat(str(tgt_lock.parent))
                    if not stat.S_ISDIR(st_tgt_dir.st_mode) or st_bak_l.st_dev != st_tgt_dir.st_dev:
                        sys.stderr.write("[ERROR] COMMITTED recovery failed: cannot hard-link legacy lock across devices.\n")
                        sys.exit(1)
                    os.link(str(bak_lock), str(tgt_lock))
                    st_post_l = os.lstat(str(tgt_lock))
                    if (st_post_l.st_dev, st_post_l.st_ino) != (st_bak_l.st_dev, st_bak_l.st_ino):
                        sys.stderr.write("[ERROR] COMMITTED recovery failed: legacy lock hard-link inode mismatch.\n")
                        sys.exit(1)
        shutil.rmtree(j_backup, ignore_errors=True)
    if j_sudoers_bak and j_sudoers_bak.is_file() and not j_sudoers_bak.is_symlink():
        j_sudoers_bak.unlink()
    if j_staging and j_staging.is_dir() and not j_staging.is_symlink():
        shutil.rmtree(j_staging, ignore_errors=True)
    if j_staging_sudoers and j_staging_sudoers.is_file() and not j_staging_sudoers.is_symlink():
        j_staging_sudoers.unlink()
    for tf_str in created_temp_files:
        _safe_unlink_tracked_file(tf_str)
    state_file.unlink()
    print("[OK] COMMITTED transaction verified and finalized.")
    sys.exit(0)

# Rollback uncommitted transaction
if sudoers_existed == "1":
    if state in ("SUDOERS_ACTIVATED", "POST_VERIFY_SUCCESS"):
        if not j_sudoers_bak or not j_sudoers_bak.is_file() or j_sudoers_bak.is_symlink():
            sys.stderr.write("[ERROR] Recovery failed: required sudoers backup missing/invalid. Manual recovery required.\n")
            sys.exit(1)
        st_sb = j_sudoers_bak.stat()
        if (st_sb.st_mode & 0o777) != 0o440:
            sys.stderr.write(f"[ERROR] Recovery failed: sudoers backup mode unsafe: {oct(st_sb.st_mode)}\n")
            sys.exit(1)
        if orig_sud_sha:
            act_bak_sha = hashlib.sha256(j_sudoers_bak.read_bytes()).hexdigest()
            if act_bak_sha != orig_sud_sha:
                sys.stderr.write(f"[ERROR] Recovery failed: sudoers backup hash mismatch: {act_bak_sha} vs {orig_sud_sha}\n")
                sys.exit(1)
        if target_sudoers.is_symlink():
            target_sudoers.unlink()
        shutil.move(str(j_sudoers_bak), str(target_sudoers))
        target_sudoers.chmod(0o440)
        subprocess.run(["sync", str(target_sudoers)], check=True)
        subprocess.run(["sync", str(sudoers_parent)], check=True)
    elif state in ("TARGET_BACKED_UP", "TARGET_ACTIVATED", "SUDOERS_BACKED_UP"):
        if j_sudoers_bak and j_sudoers_bak.is_file() and not j_sudoers_bak.is_symlink():
            if orig_sud_sha:
                act_bak_sha = hashlib.sha256(j_sudoers_bak.read_bytes()).hexdigest()
                if act_bak_sha != orig_sud_sha:
                    sys.stderr.write(f"[ERROR] Recovery failed: sudoers backup hash mismatch: {act_bak_sha} vs {orig_sud_sha}\n")
                    sys.exit(1)
            if target_sudoers.is_symlink():
                target_sudoers.unlink()
            shutil.move(str(j_sudoers_bak), str(target_sudoers))
            target_sudoers.chmod(0o440)
            subprocess.run(["sync", str(target_sudoers)], check=True)
            subprocess.run(["sync", str(sudoers_parent)], check=True)
    else:
        if j_sudoers_bak and j_sudoers_bak.is_file() and not j_sudoers_bak.is_symlink():
            if orig_sud_sha:
                act_bak_sha = hashlib.sha256(j_sudoers_bak.read_bytes()).hexdigest()
                if act_bak_sha != orig_sud_sha:
                    sys.stderr.write(f"[ERROR] Recovery failed: sudoers backup hash mismatch: {act_bak_sha} vs {orig_sud_sha}\n")
                    sys.exit(1)
            if target_sudoers.is_symlink():
                target_sudoers.unlink()
            shutil.move(str(j_sudoers_bak), str(target_sudoers))
            target_sudoers.chmod(0o440)
            subprocess.run(["sync", str(target_sudoers)], check=True)
            subprocess.run(["sync", str(sudoers_parent)], check=True)
elif sudoers_existed == "0":
    if target_sudoers.is_file() and not target_sudoers.is_symlink():
        target_sudoers.unlink()
        subprocess.run(["sync", str(sudoers_parent)], check=True)

if install_type == "upgrade":
    if state in ("TRANSACTION_INITIALIZED", "EXISTING_VERIFIED", "SUDOERS_BACKED_UP", "STAGING_COMPLETED", "TARGET_BACKUP_PREPARED"):
        if not target_dir.is_dir():
            if j_backup and j_backup.is_dir() and not j_backup.is_symlink():
                shutil.move(str(j_backup), str(target_dir))
            else:
                sys.stderr.write(f"[ERROR] Recovery failed: target {target_dir} is missing in state {state}\n")
                sys.exit(1)
        elif j_backup and j_backup.is_dir() and not j_backup.is_symlink():
            shutil.rmtree(j_backup, ignore_errors=True)
    else:
        if not j_backup or not j_backup.is_dir() or j_backup.is_symlink():
            sys.stderr.write("[ERROR] Recovery failed: required target backup is missing or invalid. Manual recovery required.\n")
            sys.exit(1)
        helper_in_bak = j_backup / "privileged_helper.py"
        if not helper_in_bak.is_file() or helper_in_bak.is_symlink():
            sys.stderr.write("[ERROR] Recovery failed: backup lacks privileged_helper.py. Manual recovery required.\n")
            sys.exit(1)
        if target_dir.exists():
            if target_dir.is_symlink() or target_dir.is_file():
                target_dir.unlink()
            else:
                shutil.rmtree(target_dir, ignore_errors=True)
        shutil.move(str(j_backup), str(target_dir))
elif install_type == "fresh":
    if target_dir.exists():
        if target_dir.is_symlink() or target_dir.is_file():
            target_dir.unlink()
        else:
            shutil.rmtree(target_dir, ignore_errors=True)

if j_staging and j_staging.is_dir() and not j_staging.is_symlink():
    shutil.rmtree(j_staging, ignore_errors=True)
if j_staging_sudoers and j_staging_sudoers.is_file() and not j_staging_sudoers.is_symlink():
    j_staging_sudoers.unlink()

for tf_str in created_temp_files:
    _safe_unlink_tracked_file(tf_str)

# Preserve external lab.lock across recovery as a stable coordination inode (FD 202 remains held)
if created_lock_file is not None and os.path.lexists(str(created_lock_file)):
    print(f"[INFO] Preserving external lab lock coordination inode across recovery: {created_lock_file}")

for rdir_str in created_rdirs:
    rp = Path(rdir_str)
    if rp.is_dir() and not rp.is_symlink():
        try:
            rp.rmdir()
        except OSError:
            pass

if is_test and os.environ.get("PS028_TEST_PAUSE_AT") == "DURING_RECOVERY_MUTATION":
    rdy_f = os.environ.get("PS028_TEST_PAUSE_READY_FILE")
    rel_f = os.environ.get("PS028_TEST_PAUSE_RELEASE_FILE")
    if rdy_f and rel_f:
        import time as _time
        Path(rdy_f).write_text("paused\n", encoding="utf-8")
        while not os.path.exists(rel_f):
            _time.sleep(0.05)

if install_type == "upgrade" and (not target_dir.is_dir() or target_dir.is_symlink()):
    sys.stderr.write("[ERROR] Recovery failed: restored target directory is missing. Manual recovery required.\n")
    sys.exit(1)
if install_type == "fresh" and target_dir.exists():
    sys.stderr.write("[ERROR] Recovery failed: partial fresh target could not be removed. Manual recovery required.\n")
    sys.exit(1)
if sudoers_existed == "1":
    if not target_sudoers.is_file() or target_sudoers.is_symlink():
        sys.stderr.write("[ERROR] Recovery failed: restored sudoers drop-in is missing. Manual recovery required.\n")
        sys.exit(1)
    if orig_sud_sha:
        act_restored_sha = hashlib.sha256(target_sudoers.read_bytes()).hexdigest()
        if act_restored_sha != orig_sud_sha:
            sys.stderr.write(f"[ERROR] Recovery failed: restored sudoers SHA256 {act_restored_sha} != expected {orig_sud_sha}\n")
            sys.exit(1)
if sudoers_existed == "0" and target_sudoers.exists():
    sys.stderr.write("[ERROR] Recovery failed: temporary sudoers could not be removed. Manual recovery required.\n")
    sys.exit(1)

state_file.unlink()
print("[OK] Prior incomplete transaction rolled back and original state restored.")
sys.exit(0)
' "${STATE_FILE}" "${TARGET_DIR}" "${TARGET_SUDOERS}" "${TARGET_PARENT}" "${SUDOERS_PARENT}" "${IS_TEST_FIXTURE}"
    elif [[ ! -d "${TARGET_DIR}" && -d "${TARGET_PARENT}" ]]; then
        local orphaned_backup
        orphaned_backup="$(find "${TARGET_PARENT}" -maxdepth 1 -name ".ps028_backup_*" -type d 2>/dev/null | sort -r | head -n 1 || true)"
        if [[ -n "${orphaned_backup}" && -d "${orphaned_backup}" && ! -L "${orphaned_backup}" ]]; then
            if [[ "$(dirname "${orphaned_backup}")" == "${TARGET_PARENT}" && "$(basename "${orphaned_backup}")" =~ ^\.ps028_backup_ ]]; then
                echo "[WARN] Orphaned backup directory found (${orphaned_backup}) while target (${TARGET_DIR}) is missing. Recovering target from backup..." >&2
                mv "${orphaned_backup}" "${TARGET_DIR}"
                echo "[OK] Recovered target from orphaned backup." >&2
            fi
        fi
    fi
}

recover_prior_transaction

# If crash recovery removed a partial fresh installation directory, release its transient FDs
if [[ "${VERIFY_DNS_LOCK_HELD:-0}" -eq 1 && ! -e "${TARGET_DIR}" ]]; then
    flock -u 203 2>/dev/null || true
    exec 203>&- 2>/dev/null || true
    VERIFY_DNS_LOCK_HELD=0
fi
if [[ "${LEGACY_LOCK_HELD:-0}" -eq 1 && ! -e "${TARGET_DIR}" ]]; then
    flock -u 201 2>/dev/null || true
    exec 201>&- 2>/dev/null || true
    LEGACY_LOCK_HELD=0
fi

if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "[INFO] Running in --dry-run mode (no files will be written to host)."
fi
if [[ "${UNINSTALL}" -eq 1 ]]; then
    echo "[INFO] Running in --uninstall mode."
fi

echo "=============================================================================="
echo "PS-028 Privileged Helper Deployment Specification"
echo "Repository Root:  ${REPO_ROOT}"
echo "Target Directory: ${TARGET_DIR}"
echo "Target Sudoers:   ${TARGET_SUDOERS}"
echo "Operating User:   ${OPERATING_USER}"
echo "=============================================================================="

MODULES=(
    "identity.py"
    "concurrency.py"
    "impair.py"
    "run_trial.py"
    "analyze.py"
    "teardown.py"
    "scenarios.yaml"
    "dns_config.json"
    "dns_server.py"
    "cl_resolv.conf"
    "nginx.conf"
)

STATIC_FILES=(
    "www/index.html"
)

# ------------------------------------------------------------------------------
# Safe Uninstallation Mode
# ------------------------------------------------------------------------------
if [[ "${UNINSTALL}" -eq 1 ]]; then
    if [[ "${DRY_RUN}" -eq 0 && "${IS_TEST_FIXTURE}" -eq 0 && "$(id -u)" -ne 0 ]]; then
        echo "[ERROR] Uninstallation requires root privileges. Run with sudo: sudo ./lab/deploy_privileged_helper.sh --uninstall" >&2
        exit 1
    fi

    echo "[INFO] Evaluating safe uninstallation prerequisites..."

    for pid_path in "/run/ps028/dns.pid" "/run/ps028/nginx.pid"; do
        if [[ -f "${pid_path}" ]]; then
            pid_val=$(tr -d '[:space:]' < "${pid_path}" || true)
            if [[ -n "${pid_val}" && "${pid_val}" =~ ^[0-9]+$ ]] && kill -0 "${pid_val}" 2>/dev/null; then
                echo "[ERROR] Refusing uninstallation: active service detected (PID ${pid_val} from ${pid_path}). Stop all PS-028 services before uninstalling." >&2
                exit 1
            fi
        fi
    done

    for ns in ps028-cl ps028-rt ps028-sv; do
        if ip netns list 2>/dev/null | grep -qw "${ns}"; then
            echo "[ERROR] Refusing uninstallation: network namespace '${ns}' remains active. Run 'sudo ./lab/teardown.sh' before uninstalling." >&2
            exit 1
        fi
    done

    MANIFEST_PATH="${TARGET_DIR}/deployment_manifest.json"

    if [[ "${DRY_RUN}" -eq 1 ]]; then
        echo "[DRY-RUN] Safe uninstallation prerequisites passed: no active services or namespaces."
        if [[ -f "${TARGET_SUDOERS}" ]]; then
            echo "[DRY-RUN] Would remove sudoers rule: ${TARGET_SUDOERS}"
        fi
        if [[ -f "${MANIFEST_PATH}" ]]; then
            echo "[DRY-RUN] Would verify and remove installed files from manifest: ${MANIFEST_PATH}"
        fi
        echo "[DRY-RUN] Would remove empty directory: ${TARGET_DIR}/lab/www"
        echo "[DRY-RUN] Would remove empty directory: ${TARGET_DIR}/lab"
        echo "[DRY-RUN] Would remove empty directory: ${TARGET_DIR}"
        echo "[DRY-RUN] Would clean inactive PID/marker files from /run/ps028 and rmdir /run/ps028 if empty"
        echo "[DRY-RUN] Would preserve persistent state and logs in /var/log/ps028 and /var/lib/ps028"
        echo "[SUCCESS] Safe uninstallation dry-run check complete."
        exit 0
    fi

    if [[ -f "${TARGET_SUDOERS}" ]]; then
        if [[ -L "${TARGET_SUDOERS}" ]]; then
            echo "[ERROR] Sudoers rule ${TARGET_SUDOERS} is a symlink; refusing to unlink for security." >&2
            exit 1
        fi
        if grep -q "ps028-helper" "${TARGET_SUDOERS}" 2>/dev/null; then
            echo "[INFO] Removing verified sudoers rule: ${TARGET_SUDOERS}..."
            rm -f "${TARGET_SUDOERS}"
            visudo -c || true
        else
            echo "[WARN] ${TARGET_SUDOERS} does not match PS-028 signature; leaving file untouched."
        fi
    fi

    if [[ -f "${MANIFEST_PATH}" && ! -L "${MANIFEST_PATH}" ]]; then
        echo "[INFO] Verifying and removing deployed files recorded in ${MANIFEST_PATH}..."
        python3 -c '
import sys, json, hashlib, os
from pathlib import Path

target_dir = Path(sys.argv[1]).resolve()
is_test = (sys.argv[2] == "1")
manifest_path = target_dir / "deployment_manifest.json"

def norm_mode(m):
    if isinstance(m, int):
        return f"{m:04o}"
    s = str(m).strip()
    if s.startswith("0o"):
        s = s[2:]
    try:
        return f"{int(s, 8):04o}"
    except Exception:
        return str(m)

if not manifest_path.is_file() or manifest_path.is_symlink():
    sys.stderr.write(f"[ERROR] Cannot uninstall: manifest missing or symlink: {manifest_path}\n")
    sys.exit(1)

st_mf = manifest_path.stat()
if (st_mf.st_mode & 0o777) != 0o644:
    sys.stderr.write(f"[ERROR] Manifest mode is {oct(st_mf.st_mode)}, expected 0644\n")
    sys.exit(1)

if not is_test and (st_mf.st_uid != 0 or st_mf.st_gid != 0):
    sys.stderr.write("[ERROR] Manifest not owned by root:root\n")
    sys.exit(1)

try:
    with open(manifest_path, "r", encoding="utf-8") as f:
        manifest = json.load(f)
except Exception as exc:
    sys.stderr.write(f"[ERROR] Manifest is invalid JSON: {exc}\n")
    sys.exit(1)

if not isinstance(manifest, dict):
    sys.stderr.write("[ERROR] Manifest is not a dictionary\n")
    sys.exit(1)

raw_files = manifest.get("files")
if not isinstance(raw_files, list) or len(raw_files) != 14:
    sys.stderr.write("[ERROR] Manifest files inventory invalid (expected 14 canonical files)\n")
    sys.exit(1)

expected_files = {
    "privileged_helper.py": "0750",
    "lab/__init__.py": "0644",
    "lab/identity.py": "0644",
    "lab/concurrency.py": "0644",
    "lab/impair.py": "0644",
    "lab/run_trial.py": "0644",
    "lab/analyze.py": "0644",
    "lab/teardown.py": "0644",
    "lab/scenarios.yaml": "0644",
    "lab/dns_config.json": "0644",
    "lab/dns_server.py": "0750",
    "lab/cl_resolv.conf": "0644",
    "lab/nginx.conf": "0644",
    "lab/www/index.html": "0644",
}

files_to_unlink = []
seen = set()
for item in raw_files:
    if not isinstance(item, dict) or "path" not in item or "sha256" not in item or "mode" not in item:
        sys.stderr.write("[ERROR] Malformed entry in manifest\n")
        sys.exit(1)
    p_str = item["path"]
    if p_str in seen:
        sys.stderr.write(f"[ERROR] Duplicate entry in manifest: {p_str}\n")
        sys.exit(1)
    if p_str.startswith("/") or ".." in Path(p_str).parts or os.path.normpath(p_str) != p_str:
        sys.stderr.write(f"[ERROR] Illegal traversal/absolute path in manifest: {p_str}\n")
        sys.exit(1)
    if p_str not in expected_files:
        sys.stderr.write(f"[ERROR] Unrecognized file in manifest: {p_str}\n")
        sys.exit(1)
    if norm_mode(item["mode"]) != expected_files[p_str]:
        sys.stderr.write(f"[ERROR] Manifest altered mode for {p_str}: {item['mode']}\n")
        sys.exit(1)
    seen.add(p_str)

    fpath = (target_dir / p_str).resolve()
    try:
        fpath.relative_to(target_dir)
    except ValueError:
        sys.stderr.write(f"[ERROR] Deletion target escapes target_dir: {fpath}\n")
        sys.exit(1)

    files_to_unlink.append((fpath, p_str, item["sha256"]))

if seen != set(expected_files.keys()):
    sys.stderr.write("[ERROR] Manifest does not match canonical 14 files inventory\n")
    sys.exit(1)

# All validation passed! Unlink verified files:
for fpath, rel, exp_h in files_to_unlink:
    if fpath.is_symlink():
        sys.stderr.write(f"[WARN] Skipping symlink: {fpath}\n")
        continue
    if not fpath.is_file():
        continue
    act_h = hashlib.sha256(fpath.read_bytes()).hexdigest()
    if act_h != exp_h:
        sys.stderr.write(f"[WARN] Preserving altered file (hash mismatch): {fpath}\n")
        continue
    try:
        fpath.unlink()
        print(f"[OK] Removed verified deployed file: {rel}")
    except OSError as err:
        sys.stderr.write(f"[ERROR] Failed to unlink {fpath}: {err}\n")
' "${TARGET_DIR}" "${IS_TEST_FIXTURE}"
        rm -f "${MANIFEST_PATH}"
    fi

    rmdir "${TARGET_DIR}/lab/www" 2>/dev/null || true
    rmdir "${TARGET_DIR}/lab" 2>/dev/null || true
    rmdir "${TARGET_DIR}" 2>/dev/null || true

    rm -f /run/ps028/dns.pid /run/ps028/nginx.pid /run/ps028/.resolv_installed_by_ps028 /run/ps028/.verify_dns.lock 2>/dev/null || true
    rmdir /run/ps028 2>/dev/null || true

    echo "[INFO] Preserved diagnostic logs and persistent state in /var/log/ps028 and /var/lib/ps028."
    echo "[SUCCESS] Privileged helper safely uninstalled."
    exit 0
fi

# ------------------------------------------------------------------------------
# Privilege Check
# ------------------------------------------------------------------------------
if [[ "${DRY_RUN}" -eq 0 && "${IS_TEST_FIXTURE}" -eq 0 && "$(id -u)" -ne 0 ]]; then
    echo "[ERROR] Host deployment requires root privileges. Run with sudo or pass --dry-run:" >&2
    echo "  sudo ./lab/deploy_privileged_helper.sh" >&2
    echo "  ./lab/deploy_privileged_helper.sh --dry-run" >&2
    exit 1
fi

# ------------------------------------------------------------------------------
# Provenance Verification (Section F)
# ------------------------------------------------------------------------------
echo "[INFO] Verifying repository source provenance and cleanliness..."

if ! git -C "${REPO_ROOT}" rev-parse --git-dir >/dev/null 2>&1; then
    echo "[ERROR] Missing Git repository metadata in ${REPO_ROOT}. Cannot verify source provenance." >&2
    exit 1
fi

COMMIT_SHA="$(git -C "${REPO_ROOT}" rev-parse --verify HEAD 2>/dev/null || true)"
if [[ -z "${COMMIT_SHA}" || ! "${COMMIT_SHA}" =~ ^[0-9a-f]{40}$ ]]; then
    echo "[ERROR] Git cannot resolve a valid 40-character HEAD commit SHA. Refusing to deploy unversioned source." >&2
    exit 1
fi

if [[ "${IS_TEST_FIXTURE}" -eq 0 ]]; then
    if [[ -z "${EXPECTED_RELEASE_SHA}" ]]; then
        echo "[ERROR] Production deployment requires explicit --release-sha <SHA>. Refusing unpinned deployment." >&2
        exit 1
    fi
fi

if [[ -n "${EXPECTED_RELEASE_SHA}" ]]; then
    if [[ ! "${EXPECTED_RELEASE_SHA}" =~ ^[0-9a-f]{40}$ ]]; then
        echo "[ERROR] Release SHA must be a 40-character lowercase hexadecimal string: '${EXPECTED_RELEASE_SHA}'" >&2
        exit 1
    fi
    if [[ "${COMMIT_SHA}" != "${EXPECTED_RELEASE_SHA}" ]]; then
        echo "[ERROR] Release SHA mismatch: expected ${EXPECTED_RELEASE_SHA}, but repository HEAD is ${COMMIT_SHA}." >&2
        exit 1
    fi
fi

if [[ -n "$(git -C "${REPO_ROOT}" status --porcelain 2>/dev/null)" ]]; then
    echo "[ERROR] Working tree is dirty. Refusing to deploy from repository with uncommitted, staged, or untracked changes." >&2
    git -C "${REPO_ROOT}" status --short >&2
    exit 1
fi

echo "[OK] Source provenance verified: commit ${COMMIT_SHA} (working tree clean across entire repository)."

# ------------------------------------------------------------------------------
# Source File Integrity & Syntax Check (No Bytecode Pollution)
# ------------------------------------------------------------------------------
echo "[INFO] Verifying presence, permissions, and syntax of source modules..."
ALL_SRCS=("privileged_helper.py" "${MODULES[@]}" "${STATIC_FILES[@]}")
for mod in "${ALL_SRCS[@]}"; do
    src="${REPO_ROOT}/lab/${mod}"
    if [[ ! -f "${src}" ]]; then
        echo "[ERROR] Missing required deployment source: ${src}" >&2
        exit 1
    fi
    if [[ -L "${src}" ]]; then
        echo "[ERROR] Deployment source cannot be a symlink: ${src}" >&2
        exit 1
    fi
    src_mode="$(stat -c "%a" "${src}")"
    if [[ ${#src_mode} -gt 3 || "${src_mode}" =~ [2367]$ || "${src_mode}" =~ [2367].$ ]]; then
        echo "[ERROR] Deployment source has unsafe permissions (${src_mode}): ${src}" >&2
        exit 1
    fi
    if [[ "${mod}" == *.py ]]; then
        python3 -c "import ast, sys; ast.parse(open(sys.argv[1], 'rb').read(), filename=sys.argv[1])" "${src}"
    fi
done
echo "[OK] All source files present, strict permissions verified, Python syntax parsed."

# ------------------------------------------------------------------------------
# Service Identity Prerequisites
# ------------------------------------------------------------------------------
echo "[INFO] Auditing dedicated service identity 'ps028-sv'..."

SV_EXISTS=0
SV_UID=""
SV_GID=""
SV_GNAME=""
SV_GROUPS=""
SV_SHELL=""

if [[ "${IS_TEST_FIXTURE}" -eq 1 && -n "${PS028_MOCK_SV_EXISTS:-}" ]]; then
    if [[ "${PS028_MOCK_SV_EXISTS}" -eq 1 ]]; then
        SV_EXISTS=1
        SV_UID="${PS028_MOCK_SV_UID:-1028}"
        SV_GID="${PS028_MOCK_SV_GID:-1028}"
        SV_GNAME="${PS028_MOCK_SV_GNAME:-ps028-sv}"
        SV_GROUPS="${PS028_MOCK_SV_GROUPS:-1028}"
        SV_SHELL="${PS028_MOCK_SV_SHELL:-/usr/sbin/nologin}"
    else
        SV_EXISTS=0
    fi
else
    if id -u ps028-sv >/dev/null 2>&1; then
        SV_EXISTS=1
        SV_UID="$(id -u ps028-sv)"
        SV_GID="$(id -g ps028-sv)"
        SV_GNAME="$(id -gn ps028-sv)"
        SV_GROUPS="$(id -G ps028-sv)"
        SV_SHELL="$(getent passwd ps028-sv 2>/dev/null | cut -d: -f7 || true)"
    else
        SV_EXISTS=0
    fi
fi

if [[ "${SV_EXISTS}" -eq 0 ]]; then
    echo "[ERROR] Mandatory deployment prerequisite failed: Dedicated Nginx service user 'ps028-sv' does not exist on host." >&2
    echo "        For privilege isolation, Nginx worker cannot run under the operator account." >&2
    echo "        The service account must be pre-created by host administration: sudo useradd --system --no-create-home -s /usr/sbin/nologin ps028-sv" >&2
    exit 1
fi

PROHIBITED_GROUPS="^(root|sudo|docker|lxd|adm|wheel|shadow|disk|kmem|sys)$"

if [[ "${SV_UID}" -eq 0 || "${SV_GID}" -eq 0 ]]; then
    echo "[ERROR] Dedicated Nginx service user 'ps028-sv' cannot have root UID (${SV_UID}) or primary GID (${SV_GID})." >&2
    exit 1
fi
if [[ "${SV_GNAME}" =~ ${PROHIBITED_GROUPS} || "${SV_GID}" -eq 27 ]]; then
    echo "[ERROR] Dedicated Nginx service user 'ps028-sv' cannot belong to privileged primary group '${SV_GNAME}' (GID ${SV_GID})." >&2
    exit 1
fi
if [[ "${SV_GNAME}" != "ps028-sv" ]]; then
    echo "[ERROR] Dedicated Nginx service user 'ps028-sv' must have dedicated primary group 'ps028-sv', got '${SV_GNAME}' (GID ${SV_GID})." >&2
    exit 1
fi
if [[ $(echo "${SV_GROUPS}" | wc -w) -gt 1 ]]; then
    echo "[ERROR] Dedicated Nginx service user 'ps028-sv' has unexpected supplementary groups (${SV_GROUPS}). Must have zero supplementary groups." >&2
    exit 1
fi
if [[ "${SV_SHELL}" != "/usr/sbin/nologin" && "${SV_SHELL}" != "/bin/false" && "${SV_SHELL}" != "/sbin/nologin" && "${SV_SHELL}" != "/usr/bin/false" ]]; then
    echo "[ERROR] Dedicated Nginx service user 'ps028-sv' must have a non-interactive shell (/usr/sbin/nologin), got '${SV_SHELL}'." >&2
    exit 1
fi

echo "[OK] Dedicated service identity 'ps028-sv' verified (UID ${SV_UID}, primary group ${SV_GNAME}, zero supplementary groups, shell ${SV_SHELL})."

# ------------------------------------------------------------------------------
# Audit Existing Installation if Present (Section J)
# ------------------------------------------------------------------------------
IS_UPGRADE=0

if [[ -e "${TARGET_DIR}" ]]; then
    if [[ ! -d "${TARGET_DIR}" ]]; then
        echo "[ERROR] Target path exists and is not a directory: ${TARGET_DIR}" >&2
        exit 1
    fi
    if [[ -L "${TARGET_DIR}" ]]; then
        echo "[ERROR] Target path exists and is a symlink: ${TARGET_DIR}" >&2
        exit 1
    fi

    echo "[INFO] Existing target installation detected at ${TARGET_DIR}. Auditing existing installation integrity before upgrade..."

    # Acquire exclusive flock on legacy lab/.lab.lock if not already held from pre-recovery
    # (lock order: FD 200 -> FD 201 -> FD 202).
    LEGACY_LOCK_PATH="${TARGET_DIR}/lab/.lab.lock"
    if [[ "${DRY_RUN}" -eq 0 && "${LEGACY_LOCK_HELD:-0}" -eq 0 && -e "${LEGACY_LOCK_PATH}" ]]; then
        if [[ -L "${LEGACY_LOCK_PATH}" || ! -f "${LEGACY_LOCK_PATH}" ]]; then
            echo "[ERROR] Legacy runtime artifact is a symlink or non-regular file: lab/.lab.lock" >&2
            exit 1
        fi
        exec 201<"${LEGACY_LOCK_PATH}"
        python3 -B -c '
import os, sys, stat, fcntl, pwd
lock_p = sys.argv[1]
audit_root = (sys.argv[2] == "1")
is_test = (sys.argv[3] == "1")
st201 = os.fstat(201)
if not stat.S_ISREG(st201.st_mode):
    sys.stderr.write("[ERROR] Legacy runtime artifact lab/.lab.lock is not a regular file.\n")
    sys.exit(1)
try:
    fd_nf = os.open(lock_p, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    st_nf = os.fstat(fd_nf)
    os.close(fd_nf)
    if (st201.st_dev, st201.st_ino) != (st_nf.st_dev, st_nf.st_ino):
        sys.stderr.write("[ERROR] Legacy lock inode mismatch (symlink race detected).\n")
        sys.exit(1)
except OSError as exc:
    sys.stderr.write(f"[ERROR] Legacy lock O_NOFOLLOW verification failed: {exc}\n")
    sys.exit(1)
if st201.st_mode & 0o022:
    sys.stderr.write(f"[ERROR] Legacy runtime artifact lab/.lab.lock is group- or world-writable: {oct(st201.st_mode & 0o777)}\n")
    sys.exit(1)
if st201.st_mode & 0o7000:
    sys.stderr.write(f"[ERROR] Legacy runtime artifact lab/.lab.lock has special bits set: {oct(st201.st_mode)}\n")
    sys.exit(1)
if (st201.st_mode & 0o777) not in (0o644, 0o640, 0o600):
    sys.stderr.write(f"[ERROR] Legacy runtime artifact lab/.lab.lock unsafe mode: {oct(st201.st_mode & 0o777)}\n")
    sys.exit(1)
chk_uid = os.environ.get("PS028_TEST_LEGACY_ARTIFACT_UID") if (is_test and not audit_root) else None
chk_gid = os.environ.get("PS028_TEST_LEGACY_ARTIFACT_GID") if (is_test and not audit_root) else None
if audit_root or (is_test and not audit_root and chk_uid is not None and chk_gid is not None):
    u = st201.st_uid if (audit_root or not is_test or chk_uid is None) else int(chk_uid)
    g = st201.st_gid if (audit_root or not is_test or chk_gid is None) else int(chk_gid)
    allowed = {(0, 0)}
    try:
        sv_pw = pwd.getpwnam("ps028-sv")
        allowed.add((sv_pw.pw_uid, sv_pw.pw_gid))
    except Exception:
        pass
    if (u, g) not in allowed:
        sys.stderr.write(f"[ERROR] Legacy runtime artifact lab/.lab.lock unexpected ownership UID={u}, GID={g}\n")
        sys.exit(1)
' "${LEGACY_LOCK_PATH}" "${AUDIT_ROOT_FLAG}" "${IS_TEST_FIXTURE}"
        if ! flock -n 201; then
            echo "[ERROR] Legacy lab lock lab/.lab.lock is actively held by a running process. Refusing deployment." >&2
            exit 1
        fi
        LEGACY_LOCK_HELD=1
        echo "[INFO] Acquired exclusive hold on legacy lab lock (FD 201) for replacement transaction."
    fi

    VERIFY_DNS_LOCK_PATH="${TARGET_DIR}/lab/.verify_dns.lock"
    if [[ "${DRY_RUN}" -eq 0 && "${VERIFY_DNS_LOCK_HELD:-0}" -eq 0 && ( -e "${VERIFY_DNS_LOCK_PATH}" || -L "${VERIFY_DNS_LOCK_PATH}" ) ]]; then
        if [[ -L "${VERIFY_DNS_LOCK_PATH}" || ! -f "${VERIFY_DNS_LOCK_PATH}" ]]; then
            echo "[ERROR] Legacy runtime artifact is a symlink or non-regular file: lab/.verify_dns.lock" >&2
            exit 1
        fi
        exec 203<"${VERIFY_DNS_LOCK_PATH}"
        python3 -B -c '
import os, sys, stat, pwd
lock_p = sys.argv[1]
audit_root = (sys.argv[2] == "1")
is_test = (sys.argv[3] == "1")
st203 = os.fstat(203)
if not stat.S_ISREG(st203.st_mode):
    sys.stderr.write("[ERROR] Legacy runtime artifact lab/.verify_dns.lock is not a regular file.\n")
    sys.exit(1)
if st203.st_nlink != 1:
    sys.stderr.write(f"[ERROR] Legacy runtime artifact lab/.verify_dns.lock has invalid hardlink count (st_nlink={st203.st_nlink}).\n")
    sys.exit(1)
try:
    fd_nf = os.open(lock_p, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
    st_nf = os.fstat(fd_nf)
    os.close(fd_nf)
    if (st203.st_dev, st203.st_ino) != (st_nf.st_dev, st_nf.st_ino):
        sys.stderr.write("[ERROR] Legacy DNS lock inode mismatch (symlink race detected).\n")
        sys.exit(1)
except OSError as exc:
    sys.stderr.write(f"[ERROR] Legacy DNS lock O_NOFOLLOW verification failed: {exc}\n")
    sys.exit(1)
if st203.st_mode & 0o022:
    sys.stderr.write(f"[ERROR] Legacy runtime artifact lab/.verify_dns.lock is group- or world-writable: {oct(st203.st_mode & 0o777)}\n")
    sys.exit(1)
if st203.st_mode & 0o7000:
    sys.stderr.write(f"[ERROR] Legacy runtime artifact lab/.verify_dns.lock has special bits set: {oct(st203.st_mode)}\n")
    sys.exit(1)
if (st203.st_mode & 0o777) not in (0o644, 0o640, 0o600):
    sys.stderr.write(f"[ERROR] Legacy runtime artifact lab/.verify_dns.lock unsafe mode: {oct(st203.st_mode & 0o777)}\n")
    sys.exit(1)
chk_uid = os.environ.get("PS028_TEST_LEGACY_ARTIFACT_UID") if (is_test and not audit_root) else None
chk_gid = os.environ.get("PS028_TEST_LEGACY_ARTIFACT_GID") if (is_test and not audit_root) else None
if audit_root or (is_test and not audit_root and chk_uid is not None and chk_gid is not None):
    u = st203.st_uid if (audit_root or not is_test or chk_uid is None) else int(chk_uid)
    g = st203.st_gid if (audit_root or not is_test or chk_gid is None) else int(chk_gid)
    allowed = {(0, 0)}
    try:
        sv_pw = pwd.getpwnam("ps028-sv")
        allowed.add((sv_pw.pw_uid, sv_pw.pw_gid))
    except Exception:
        pass
    if (u, g) not in allowed:
        sys.stderr.write(f"[ERROR] Legacy runtime artifact lab/.verify_dns.lock unexpected ownership UID={u}, GID={g}\n")
        sys.exit(1)
' "${VERIFY_DNS_LOCK_PATH}" "${AUDIT_ROOT_FLAG}" "${IS_TEST_FIXTURE}"
        if ! flock -n 203; then
            echo "[ERROR] Legacy DNS lock lab/.verify_dns.lock is actively held by a running process. Refusing deployment." >&2
            exit 1
        fi
        VERIFY_DNS_LOCK_HELD=1
        echo "[INFO] Acquired exclusive hold on legacy DNS lock (FD 203) for replacement transaction."
    fi

    python3 -B -c '
import sys, json, hashlib, os, subprocess, importlib.util, marshal, stat, fcntl, pwd
from pathlib import Path

target_dir = Path(sys.argv[1])
audit_root = (sys.argv[2] == "1")
migrate_unmanifested = (sys.argv[3] == "1")
repo_root = Path(sys.argv[4])
legacy_baseline_commit = sys.argv[5].strip() if len(sys.argv) > 5 else ""
legacy_lock_held = (sys.argv[6] == "1") if len(sys.argv) > 6 else False
is_test = (sys.argv[7] == "1") if len(sys.argv) > 7 else False
verify_dns_lock_held = (sys.argv[8] == "1") if len(sys.argv) > 8 else False

proc_root = Path(os.environ["PS028_TEST_PROC_DIR"]) if (is_test and os.environ.get("PS028_TEST_PROC_DIR")) else Path("/proc")
netns_root = Path(os.environ["PS028_TEST_NETNS_DIR"]) if (is_test and os.environ.get("PS028_TEST_NETNS_DIR")) else None

def _std_is_alive_proc(pid):
    p_dir = proc_root / str(pid)
    if str(proc_root) != "/proc":
        return p_dir.is_dir()
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        pass
    stat_f = p_dir / "stat"
    if stat_f.is_file():
        try:
            content = stat_f.read_text(encoding="utf-8", errors="replace").strip()
            rparen = content.rfind(")")
            if rparen != -1 and len(content) > rparen + 2:
                if content[rparen + 2] == "Z":
                    return False
        except OSError:
            pass
    return True

def _std_get_proc_starttime(pid):
    stat_f = proc_root / str(pid) / "stat"
    if not stat_f.is_file():
        return None
    try:
        content = stat_f.read_text(encoding="utf-8", errors="replace").strip()
        rparen = content.rfind(")")
        if rparen == -1 or rparen + 2 >= len(content):
            return None
        rest = content[rparen + 2:].split()
        if len(rest) > 19:
            return int(rest[19])
    except (OSError, ValueError, IndexError):
        pass
    return None

def _std_verify_process_cmdline_and_netns(pid, expected_cmd="nginx", expected_netns="ps028-sv"):
    if not _std_is_alive_proc(pid):
        return False, f"Process {pid} is not alive"
    cmd_file = proc_root / str(pid) / "cmdline"
    try:
        cmdline = cmd_file.read_bytes().replace(b"\0", b" ").decode("utf-8", errors="replace")
        if expected_cmd not in cmdline:
            return False, f"Process cmdline mismatch (expected {expected_cmd!r}, got {cmdline.strip()!r})"
    except OSError as exc:
        return False, f"Failed to read {cmd_file}: {exc}"

    if expected_netns and (str(proc_root) == "/proc" or netns_root is not None):
        if netns_root is not None:
            netns_p = netns_root / expected_netns
        else:
            netns_p = Path(f"/run/netns/{expected_netns}")
            if not netns_p.exists():
                netns_p = Path(f"/var/run/netns/{expected_netns}")
        proc_ns = proc_root / str(pid) / "ns" / "net"
        if not netns_p.exists():
            return False, f"Expected network namespace {expected_netns!r} does not exist"
        if not proc_ns.exists():
            return False, f"Cannot inspect network namespace for PID {pid}"
        try:
            st_target = netns_p.stat()
            st_proc = proc_ns.stat()
            if (st_target.st_ino, st_target.st_dev) != (st_proc.st_ino, st_proc.st_dev):
                return False, f"Process netns mismatch (expected {expected_netns!r})"
        except OSError as exc:
            return False, f"Failed to verify netns inode: {exc}"
    return True, "OK"

LEGACY_RUNTIME_ARTIFACTS = {
    "lab/.lab.lock",
    "lab/.verify_dns.lock",
    "lab/access.log",
    "lab/error.log",
    "lab/nginx.pid",
}

def _check_artifact_security(rel_path, f_path, st_stat, allowed_modes=(0o644, 0o640, 0o600), allow_sv=True):
    if os.path.islink(str(f_path)) or stat.S_ISLNK(st_stat.st_mode):
        sys.stderr.write(f"[ERROR] Legacy runtime artifact is a symlink: {rel_path}\n")
        sys.exit(1)
    if not stat.S_ISREG(st_stat.st_mode):
        sys.stderr.write(f"[ERROR] Legacy runtime artifact is not a regular file: {rel_path}\n")
        sys.exit(1)
    if st_stat.st_mode & 0o022:
        sys.stderr.write(f"[ERROR] Legacy runtime artifact is group- or world-writable: {rel_path} (mode {oct(st_stat.st_mode & 0o777)})\n")
        sys.exit(1)
    if st_stat.st_mode & 0o7000:
        sys.stderr.write(f"[ERROR] Legacy runtime artifact has special bits set: {rel_path}\n")
        sys.exit(1)
    perm_mode = st_stat.st_mode & 0o777
    if perm_mode not in allowed_modes:
        sys.stderr.write(f"[ERROR] Legacy runtime artifact {rel_path} unsafe mode: {oct(perm_mode)}. Allowed: {[oct(m) for m in allowed_modes]}\n")
        sys.exit(1)

    chk_uid = os.environ.get("PS028_TEST_LEGACY_ARTIFACT_UID") if (is_test and not audit_root) else None
    chk_gid = os.environ.get("PS028_TEST_LEGACY_ARTIFACT_GID") if (is_test and not audit_root) else None
    if audit_root or (is_test and not audit_root and chk_uid is not None and chk_gid is not None):
        u = st_stat.st_uid if (audit_root or not is_test or chk_uid is None) else int(chk_uid)
        g = st_stat.st_gid if (audit_root or not is_test or chk_gid is None) else int(chk_gid)
        allowed_pairs = {(0, 0)}
        if allow_sv:
            try:
                sv_pw = pwd.getpwnam("ps028-sv")
                allowed_pairs.add((sv_pw.pw_uid, sv_pw.pw_gid))
            except Exception:
                pass
        if (u, g) not in allowed_pairs:
            sys.stderr.write(
                f"[ERROR] Legacy runtime artifact {rel_path} unexpected ownership UID={u}, GID={g} "
                "(expected root:root or ps028-sv:ps028-sv)\n"
            )
            sys.exit(1)

def verify_nginx_pid_file(f_path, label, st_stat):
    _check_artifact_security(label, f_path, st_stat, allowed_modes=(0o644, 0o640, 0o600), allow_sv=True)
    try:
        fd_p = os.open(str(f_path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            st_fd = os.fstat(fd_p)
            if (st_fd.st_dev, st_fd.st_ino) != (st_stat.st_dev, st_stat.st_ino):
                sys.stderr.write(f"[ERROR] PID file {label} inode changed during audit.\n")
                sys.exit(1)
            pid_raw = os.read(fd_p, 64).decode("utf-8", errors="strict").strip()
        finally:
            os.close(fd_p)
    except OSError as exc:
        sys.stderr.write(f"[ERROR] Cannot safely read PID file {label}: {exc}\n")
        sys.exit(1)

    if not pid_raw:
        print(f"[INFO] Audited PID artifact: {label} (status: EMPTY / STALE)")
        return
    try:
        legacy_pid = int(pid_raw)
        if legacy_pid <= 0 or legacy_pid > 4194304:
            raise ValueError("PID out of range")
    except Exception as exc:
        sys.stderr.write(f"[ERROR] PID file {label} contains malformed or unparseable PID '\''{pid_raw}'\'': {exc}. Manual operator review required.\n")
        sys.exit(1)

    if not _std_is_alive_proc(legacy_pid) and not (proc_root / str(legacy_pid)).exists():
        print(f"[INFO] Audited PID artifact: {label} (status: STALE, PID {legacy_pid} inactive)")
        return

    st1 = _std_get_proc_starttime(legacy_pid)
    is_valid, reason = _std_verify_process_cmdline_and_netns(legacy_pid, "nginx", "ps028-sv")
    st2 = _std_get_proc_starttime(legacy_pid)

    if st1 is not None and st2 is not None and st1 != st2:
        sys.stderr.write(f"[ERROR] Process PID reuse detected for PID {legacy_pid} during audit of {label}. Manual operator review required.\n")
        sys.exit(1)

    if not _std_is_alive_proc(legacy_pid):
        print(f"[INFO] Audited PID artifact: {label} (status: STALE, PID {legacy_pid} exited during audit)")
        return

    if is_valid:
        sys.stderr.write(
            f"[ERROR] Active Nginx process detected (PID {legacy_pid}) in ps028-sv from PID file {label}. "
            "Stop Nginx service before deploying upgrade.\n"
        )
        sys.exit(1)
    else:
        sys.stderr.write(
            f"[ERROR] PID file {label} references active PID {legacy_pid} whose Nginx/ps028-sv identity could not be verified ({reason}). "
            "Ambiguous non-empty PID file requires operator review.\n"
        )
        sys.exit(1)

def audit_legacy_artifact(rel_path, f_path, st_stat):
    _check_artifact_security(rel_path, f_path, st_stat, allowed_modes=(0o644, 0o640, 0o600), allow_sv=True)

    # 1. Lock file probe
    if rel_path in ("lab/.lab.lock", "lab/.verify_dns.lock"):
        if st_stat.st_nlink != 1:
            sys.stderr.write(f"[ERROR] Legacy runtime artifact {rel_path} has invalid hardlink count (st_nlink={st_stat.st_nlink}).\n")
            sys.exit(1)
        is_held = legacy_lock_held if rel_path == "lab/.lab.lock" else verify_dns_lock_held
        try:
            probe_fd = os.open(str(f_path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
        except OSError as exc:
            sys.stderr.write(f"[ERROR] Cannot probe legacy lock file {rel_path}: {exc}\n")
            sys.exit(1)

        try:
            st_probe = os.fstat(probe_fd)
            if not stat.S_ISREG(st_probe.st_mode) or (st_probe.st_dev, st_probe.st_ino) != (st_stat.st_dev, st_stat.st_ino):
                sys.stderr.write(f"[ERROR] Legacy lock file {rel_path} inode mismatch during audit.\n")
                sys.exit(1)
            if is_held:
                print(f"[INFO] Audited legacy runtime artifact: {rel_path} (lock probe: HELD BY DEPLOY TRANSACTION, mode: {oct(st_stat.st_mode & 0o777)})")
                return
            try:
                fcntl.flock(probe_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(probe_fd, fcntl.LOCK_UN)
            except (BlockingIOError, OSError):
                sys.stderr.write(f"[ERROR] Legacy lab lock {rel_path} is actively held by a running process. Refusing deployment.\n")
                sys.exit(1)
        finally:
            os.close(probe_fd)
        print(f"[INFO] Audited legacy runtime artifact: {rel_path} (lock probe: NOT HELD, mode: {oct(st_stat.st_mode & 0o777)})")
        return

    # 2. PID file check
    if rel_path == "lab/nginx.pid":
        verify_nginx_pid_file(f_path, rel_path, st_stat)
        return

    # 3. Log files
    if rel_path in ("lab/access.log", "lab/error.log"):
        log_sz = st_stat.st_size
        if log_sz == 0:
            print(f"[INFO] Audited legacy runtime artifact: {rel_path} (size: 0 bytes, empty)")
        else:
            fd_l = os.open(str(f_path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            try:
                log_bytes = b""
                while True:
                    chunk = os.read(fd_l, 65536)
                    if not chunk:
                        break
                    log_bytes += chunk
                log_sha = hashlib.sha256(log_bytes).hexdigest()
            finally:
                os.close(fd_l)
            print(f"[INFO] Audited legacy runtime artifact: {rel_path} (size: {log_sz} bytes, SHA-256: {log_sha[:12]}...)")
        return

def norm_mode(m):
    if isinstance(m, int):
        return f"{m:04o}"
    s = str(m).strip()
    if s.startswith("0o"):
        s = s[2:]
    try:
        return f"{int(s, 8):04o}"
    except Exception:
        return str(m)

manifest_file = target_dir / "deployment_manifest.json"
registered_files = {}

st_root = target_dir.stat()
if audit_root and (st_root.st_uid != 0 or st_root.st_gid != 0):
    sys.stderr.write(f"[ERROR] Target root unexpected ownership: UID={st_root.st_uid}, GID={st_root.st_gid}\n")
    sys.exit(1)
if st_root.st_mode & 0o022:
    sys.stderr.write(f"[ERROR] Target root is group- or world-writable: {oct(st_root.st_mode)}\n")
    sys.exit(1)
if (st_root.st_mode & 0o777) not in (0o755, 0o750):
    sys.stderr.write(f"[ERROR] Target root mode unsafe: {oct(st_root.st_mode)}. Allowed: 0755 or 0750\n")
    sys.exit(1)
if st_root.st_mode & 0o7000:
    sys.stderr.write(f"[ERROR] Target root has special bits set: {oct(st_root.st_mode)}\n")
    sys.exit(1)

if manifest_file.exists():
    if manifest_file.is_symlink():
        sys.stderr.write(f"[ERROR] Existing deployment_manifest.json is a symlink: {manifest_file}\n")
        sys.exit(1)
    st_mf = manifest_file.stat()
    if (st_mf.st_mode & 0o777) != 0o644:
        sys.stderr.write(f"[ERROR] Existing deployment_manifest.json mode is {oct(st_mf.st_mode)}, expected 0644\n")
        sys.exit(1)
    if audit_root and (st_mf.st_uid != 0 or st_mf.st_gid != 0):
        sys.stderr.write("[ERROR] Existing deployment_manifest.json not owned by root:root\n")
        sys.exit(1)

    try:
        with open(manifest_file, "r", encoding="utf-8") as f:
            manifest = json.load(f)
    except Exception as exc:
        sys.stderr.write(f"[ERROR] Existing deployment_manifest.json is invalid JSON: {exc}\n")
        sys.exit(1)

    if not isinstance(manifest, dict):
        sys.stderr.write("[ERROR] Existing manifest schema is invalid (not a dictionary).\n")
        sys.exit(1)

    expected_canonical_files = {
        "privileged_helper.py": "0750",
        "lab/__init__.py": "0644",
        "lab/identity.py": "0644",
        "lab/concurrency.py": "0644",
        "lab/impair.py": "0644",
        "lab/run_trial.py": "0644",
        "lab/analyze.py": "0644",
        "lab/teardown.py": "0644",
        "lab/scenarios.yaml": "0644",
        "lab/dns_config.json": "0644",
        "lab/dns_server.py": "0750",
        "lab/cl_resolv.conf": "0644",
        "lab/nginx.conf": "0644",
        "lab/www/index.html": "0644",
    }

    raw_files = manifest.get("files")
    if isinstance(raw_files, list):
        for idx, item in enumerate(raw_files):
            if isinstance(item, dict) and "path" in item and "sha256" in item:
                p_rel = item["path"]
                if p_rel.startswith("/") or ".." in Path(p_rel).parts or os.path.normpath(p_rel) != p_rel:
                    sys.stderr.write(f"[ERROR] Existing manifest contains illegal path: {p_rel}\n")
                    sys.exit(1)
                if p_rel in registered_files:
                    sys.stderr.write(f"[ERROR] Existing manifest contains duplicate file entry: {p_rel}\n")
                    sys.exit(1)
                if p_rel not in expected_canonical_files:
                    sys.stderr.write(f"[ERROR] Existing manifest contains unknown file: {p_rel}\n")
                    sys.exit(1)
                if "mode" in item and norm_mode(item["mode"]) != expected_canonical_files[p_rel]:
                    m_val = item.get("mode")
                    exp_m = expected_canonical_files[p_rel]
                    sys.stderr.write(f"[ERROR] Existing manifest altered mode field for {p_rel}: {m_val} vs expected {exp_m}\n")
                    sys.exit(1)
                registered_files[p_rel] = item["sha256"]
    elif isinstance(raw_files, dict):
        for p, val in raw_files.items():
            if p.startswith("/") or ".." in Path(p).parts or os.path.normpath(p) != p:
                sys.stderr.write(f"[ERROR] Existing manifest contains illegal path: {p}\n")
                sys.exit(1)
            if p not in expected_canonical_files:
                sys.stderr.write(f"[ERROR] Existing manifest contains unknown file: {p}\n")
                sys.exit(1)
            if isinstance(val, dict) and "sha256" in val:
                if "mode" in val and norm_mode(val["mode"]) != expected_canonical_files[p]:
                    m_val = val.get("mode")
                    exp_m = expected_canonical_files[p]
                    sys.stderr.write(f"[ERROR] Existing manifest altered mode field for {p}: {m_val} vs expected {exp_m}\n")
                    sys.exit(1)
                registered_files[p] = val["sha256"]
            elif isinstance(val, str):
                registered_files[p] = val
    else:
        sys.stderr.write("[ERROR] Existing manifest files section must be a list or dictionary.\n")
        sys.exit(1)

    if set(registered_files.keys()) != set(expected_canonical_files.keys()):
        sys.stderr.write("[ERROR] Existing manifest file inventory does not match canonical 14 files.\n")
        sys.exit(1)

    for rel_str, exp_h in registered_files.items():
        fpath = target_dir / rel_str
        if not fpath.exists():
            sys.stderr.write(f"[ERROR] Registered file missing from existing installation: {rel_str}\n")
            sys.exit(1)
        if fpath.is_symlink():
            sys.stderr.write(f"[ERROR] Registered file is a symlink: {rel_str}\n")
            sys.exit(1)
        if not fpath.is_file():
            sys.stderr.write(f"[ERROR] Registered path is not a regular file: {rel_str}\n")
            sys.exit(1)
        st = fpath.stat()
        if audit_root:
            if st.st_uid != 0 or st.st_gid != 0:
                sys.stderr.write(f"[ERROR] File {rel_str} unexpected ownership: UID={st.st_uid}, GID={st.st_gid}\n")
                sys.exit(1)
        if st.st_mode & 0o022:
            sys.stderr.write(f"[ERROR] File {rel_str} is group- or world-writable: {oct(st.st_mode)}\n")
            sys.exit(1)
        act_mode = norm_mode(st.st_mode & 0o777)
        if act_mode != expected_canonical_files[rel_str]:
            sys.stderr.write(f"[ERROR] Existing file mode mismatch: {rel_str} mode {act_mode} vs expected {expected_canonical_files[rel_str]}\n")
            sys.exit(1)
        act_h = hashlib.sha256(fpath.read_bytes()).hexdigest()
        if act_h != exp_h:
            sys.stderr.write(f"[ERROR] Existing file altered (hash mismatch): {rel_str} (expected {exp_h}, actual {act_h})\n")
            sys.exit(1)

    canonical_lab_py_modules = [
        "__init__.py",
        "identity.py",
        "concurrency.py",
        "impair.py",
        "run_trial.py",
        "analyze.py",
        "teardown.py",
        "dns_server.py",
    ]
    permitted_root_pyc_map = {
        Path(importlib.util.cache_from_source("privileged_helper.py")).name: "privileged_helper.py"
    }
    permitted_lab_pyc_map = {
        Path(importlib.util.cache_from_source(f"lab/{m}")).name: f"lab/{m}"
        for m in canonical_lab_py_modules
    }

    allowed_audit_dirs = {".", "__pycache__", "lab", "lab/www", "lab/__pycache__"}
    for root, dirs, files in os.walk(target_dir, followlinks=False):
        rel_root = str(Path(root).relative_to(target_dir))
        if rel_root not in allowed_audit_dirs:
            sys.stderr.write(f"[ERROR] Unexpected directory in existing installation: {rel_root}\n")
            sys.exit(1)
        if rel_root in ("__pycache__", "lab/__pycache__") and len(dirs) > 0:
            sys.stderr.write(f"[ERROR] Nested directory inside bytecode cache is forbidden: {dirs}\n")
            sys.exit(1)
        for d in dirs:
            dp = Path(root) / d
            if dp.is_symlink() or os.path.islink(str(dp)):
                sys.stderr.write(f"[ERROR] Symlink directory detected in existing installation: {dp}\n")
                sys.exit(1)
            rel_dir = str(dp.relative_to(target_dir))
            if rel_dir not in allowed_audit_dirs:
                sys.stderr.write(f"[ERROR] Unexpected directory in existing installation: {rel_dir}\n")
                sys.exit(1)
            st_d = dp.stat()
            if audit_root and (st_d.st_uid != 0 or st_d.st_gid != 0):
                sys.stderr.write(f"[ERROR] Directory {dp} unexpected ownership: UID={st_d.st_uid}, GID={st_d.st_gid}\n")
                sys.exit(1)
            if st_d.st_mode & 0o022:
                sys.stderr.write(f"[ERROR] Directory {dp} is group- or world-writable: {oct(st_d.st_mode)}\n")
                sys.exit(1)
            if (st_d.st_mode & 0o777) not in (0o755, 0o750):
                sys.stderr.write(f"[ERROR] Directory {dp} unsafe mode: {oct(st_d.st_mode)}\n")
                sys.exit(1)
            if st_d.st_mode & 0o7000:
                sys.stderr.write(f"[ERROR] Directory {dp} has special bits: {oct(st_d.st_mode)}\n")
                sys.exit(1)
        for fn in files:
            fp = Path(root) / fn
            rel = str(fp.relative_to(target_dir))
            if fp.is_symlink() or os.path.islink(str(fp)):
                sys.stderr.write(f"[ERROR] Symlink detected in existing installation: {fp}\n")
                sys.exit(1)
            st_f = fp.stat()
            if not stat.S_ISREG(st_f.st_mode):
                sys.stderr.write(f"[ERROR] Special non-regular file detected in existing installation: {fp}\n")
                sys.exit(1)

            if rel_root in ("__pycache__", "lab/__pycache__"):
                expected_pyc_map = permitted_root_pyc_map if rel_root == "__pycache__" else permitted_lab_pyc_map
                if audit_root and (st_f.st_uid != 0 or st_f.st_gid != 0):
                    sys.stderr.write(f"[ERROR] Bytecode cache file {rel} unexpected ownership: UID={st_f.st_uid}, GID={st_f.st_gid}\n")
                    sys.exit(1)
                if st_f.st_mode & 0o022:
                    sys.stderr.write(f"[ERROR] Bytecode cache file {rel} is group- or world-writable: {oct(st_f.st_mode)}\n")
                    sys.exit(1)
                if st_f.st_mode & 0o7000:
                    sys.stderr.write(f"[ERROR] Bytecode cache file {rel} has dangerous special bits: {oct(st_f.st_mode)}\n")
                    sys.exit(1)
                if (st_f.st_mode & 0o777) not in (0o644, 0o640):
                    sys.stderr.write(f"[ERROR] Bytecode cache file {rel} unsafe mode: {oct(st_f.st_mode)}. Allowed: 0644 or 0640\n")
                    sys.exit(1)
                if st_f.st_nlink != 1:
                    sys.stderr.write(f"[ERROR] Bytecode cache file {rel} has unexpected hard link count: {st_f.st_nlink}\n")
                    sys.exit(1)
                if not fn.endswith(".pyc") or fn not in expected_pyc_map:
                    sys.stderr.write(f"[ERROR] Unexpected or unpermitted file in bytecode cache: {rel}\n")
                    sys.exit(1)
                src_rel = expected_pyc_map[fn]
                src_p = target_dir / src_rel
                if src_rel not in registered_files or not src_p.is_file() or src_p.is_symlink():
                    sys.stderr.write(f"[ERROR] Bytecode cache file {rel} lacks valid manifested source {src_rel}\n")
                    sys.exit(1)
                pyc_bytes = fp.read_bytes()
                if len(pyc_bytes) < 16 or pyc_bytes[:4] != importlib.util.MAGIC_NUMBER:
                    sys.stderr.write(f"[ERROR] Bytecode cache file {rel} has invalid magic number or corrupted header\n")
                    sys.exit(1)
                pyc_flags = int.from_bytes(pyc_bytes[4:8], "little")
                if (pyc_flags & 0x01) == 0:
                    src_st = src_p.stat()
                    hdr_mtime = int.from_bytes(pyc_bytes[8:12], "little")
                    hdr_size = int.from_bytes(pyc_bytes[12:16], "little")
                    if hdr_size != (src_st.st_size & 0xFFFFFFFF) or hdr_mtime != (int(src_st.st_mtime) & 0xFFFFFFFF):
                        sys.stderr.write(f"[ERROR] Bytecode cache file {rel} header mismatch with source {src_rel}\n")
                        sys.exit(1)
                else:
                    if pyc_bytes[8:16] != importlib.util.source_hash(src_p.read_bytes()):
                        sys.stderr.write(f"[ERROR] Bytecode cache file {rel} source hash mismatch with {src_rel}\n")
                        sys.exit(1)
                try:
                    marshal.loads(pyc_bytes[16:])
                except Exception as exc:
                    sys.stderr.write(f"[ERROR] Bytecode cache file {rel} contains invalid marshalled code object: {exc}\n")
                    sys.exit(1)
                continue

            if fn == "deployment_manifest.json":
                continue
            if rel not in registered_files:
                if rel in LEGACY_RUNTIME_ARTIFACTS:
                    audit_legacy_artifact(rel, fp, st_f)
                    continue
                sys.stderr.write(f"[ERROR] Unmanifested file detected in existing installation: {rel}\n")
                sys.exit(1)

else:
    if not migrate_unmanifested:
        sys.stderr.write(
            f"[ERROR] Existing installation at {target_dir} lacks deployment_manifest.json.\n"
            "        To safely upgrade an unmanifested legacy deployment, run with --migrate-unmanifested\n"
            "        to verify legacy file hashes against Git commit history before upgrade.\n"
        )
        sys.exit(1)

    helper_path = target_dir / "privileged_helper.py"
    if not helper_path.is_file() or helper_path.is_symlink():
        sys.stderr.write(f"[ERROR] Legacy target lacks valid privileged_helper.py: {helper_path}\n")
        sys.exit(1)

    KNOWN_HISTORICAL_FILES = {
        "privileged_helper.py",
        "lab/__init__.py",
        "lab/identity.py",
        "lab/concurrency.py",
        "lab/impair.py",
        "lab/run_trial.py",
        "lab/analyze.py",
        "lab/teardown.py",
        "lab/scenarios.yaml",
        "lab/dns_config.json",
        "lab/dns_server.py",
        "lab/cl_resolv.conf",
        "lab/nginx.conf",
        "lab/www/index.html",
    }
    MINIMUM_REQUIRED_LEGACY_FILES = {
        "privileged_helper.py",
        "lab/__init__.py",
        "lab/identity.py",
        "lab/concurrency.py",
        "lab/impair.py",
        "lab/run_trial.py",
        "lab/analyze.py",
        "lab/teardown.py",
        "lab/scenarios.yaml",
        "lab/dns_config.json",
    }
    EXECUTABLE_LEGACY_FILES = {"privileged_helper.py", "lab/dns_server.py"}
    ALLOWED_LEGACY_DIRS = {".", "lab", "lab/www", "lab/__pycache__"}

    st_root = target_dir.stat()
    if audit_root and (st_root.st_uid != 0 or st_root.st_gid != 0):
        sys.stderr.write(f"[ERROR] Legacy target root unexpected ownership: UID={st_root.st_uid}, GID={st_root.st_gid}\n")
        sys.exit(1)
    if st_root.st_mode & 0o022:
        sys.stderr.write(f"[ERROR] Legacy target root is group- or world-writable: {oct(st_root.st_mode)}\n")
        sys.exit(1)
    if (st_root.st_mode & 0o777) not in (0o755, 0o750):
        sys.stderr.write(f"[ERROR] Legacy target root mode unsafe: {oct(st_root.st_mode)}. Allowed: 0755 or 0750\n")
        sys.exit(1)

    existing_disk = {}
    for root, dirs, files in os.walk(target_dir, followlinks=False):
        rel_root = str(Path(root).relative_to(target_dir))
        if rel_root not in ALLOWED_LEGACY_DIRS:
            sys.stderr.write(f"[ERROR] Unexpected directory in legacy installation: {rel_root}\n")
            sys.exit(1)
        for d in dirs:
            dp = Path(root) / d
            if dp.is_symlink():
                sys.stderr.write(f"[ERROR] Symlink directory detected in legacy installation: {dp}\n")
                sys.exit(1)
            rel_dir = str(dp.relative_to(target_dir))
            if rel_dir not in ALLOWED_LEGACY_DIRS:
                sys.stderr.write(f"[ERROR] Unexpected directory in legacy installation: {rel_dir}\n")
                sys.exit(1)
            st_dir = dp.stat()
            if audit_root and (st_dir.st_uid != 0 or st_dir.st_gid != 0):
                sys.stderr.write(f"[ERROR] Legacy directory {rel_dir} unexpected ownership: UID={st_dir.st_uid}, GID={st_dir.st_gid}\n")
                sys.exit(1)
            if st_dir.st_mode & 0o022:
                sys.stderr.write(f"[ERROR] Legacy directory {rel_dir} is group- or world-writable: {oct(st_dir.st_mode)}\n")
                sys.exit(1)
            if (st_dir.st_mode & 0o777) not in (0o755, 0o750):
                sys.stderr.write(f"[ERROR] Legacy directory {rel_dir} mode unsafe: {oct(st_dir.st_mode)}. Allowed: 0755 or 0750\n")
                sys.exit(1)

        for fn in files:
            fp = Path(root) / fn
            if fp.is_symlink():
                sys.stderr.write(f"[ERROR] Symlink detected in legacy installation: {fp}\n")
                sys.exit(1)
            if not fp.is_file():
                sys.stderr.write(f"[ERROR] Special non-regular file detected in legacy installation: {fp}\n")
                sys.exit(1)
            rel = str(fp.relative_to(target_dir))
            st = fp.stat()
            if audit_root and (st.st_uid != 0 or st.st_gid != 0):
                sys.stderr.write(f"[ERROR] Legacy file {rel} unexpected ownership: UID={st.st_uid}, GID={st.st_gid}\n")
                sys.exit(1)
            if st.st_mode & 0o022:
                sys.stderr.write(f"[ERROR] Legacy file {rel} is group- or world-writable: {oct(st.st_mode)}\n")
                sys.exit(1)
            if st.st_mode & 0o7000:
                sys.stderr.write(f"[ERROR] Legacy file {rel} has dangerous setuid/setgid/sticky bits: {oct(st.st_mode)}\n")
                sys.exit(1)
            fmode = st.st_mode & 0o777

            # Partner legacy: allow generated Python bytecode cache files under lab/__pycache__
            if rel.startswith("lab/__pycache__/"):
                if not fn.endswith(".pyc"):
                    sys.stderr.write(f"[ERROR] Unexpected non-pyc file in legacy bytecode cache: {rel}\n")
                    sys.exit(1)
                if fmode not in (0o640, 0o644):
                    sys.stderr.write(f"[ERROR] Legacy bytecode cache {rel} mode unsafe: {oct(st.st_mode)}\n")
                    sys.exit(1)
                continue # do not treat .pyc as tracked source module

            if rel not in KNOWN_HISTORICAL_FILES:
                if rel in LEGACY_RUNTIME_ARTIFACTS:
                    audit_legacy_artifact(rel, fp, st)
                    continue
                sys.stderr.write(f"[ERROR] Legacy installation contains unknown extra file: {rel}\n")
                sys.exit(1)

            if rel in EXECUTABLE_LEGACY_FILES:
                if fmode not in (0o750, 0o755):
                    sys.stderr.write(f"[ERROR] Legacy executable {rel} mode unsafe: {oct(st.st_mode)}. Allowed: 0750 or 0755\n")
                    sys.exit(1)
            else:
                if fmode not in (0o640, 0o644):
                    sys.stderr.write(f"[ERROR] Legacy module/config {rel} mode unsafe: {oct(st.st_mode)}. Allowed: 0640 or 0644\n")
                    sys.exit(1)
            existing_disk[rel] = hashlib.sha256(fp.read_bytes()).hexdigest()

    disk_files = set(existing_disk.keys())
    missing_req = MINIMUM_REQUIRED_LEGACY_FILES - disk_files
    if missing_req:
        sys.stderr.write(f"[ERROR] Legacy installation is incomplete. Missing required files: {sorted(missing_req)}\n")
        sys.exit(1)

    candidate_commits = []
    if legacy_baseline_commit:
        try:
            verified_c = subprocess.check_output(
                ["git", "-C", str(repo_root), "rev-parse", "--verify", f"{legacy_baseline_commit}^{{commit}}"],
                stderr=subprocess.DEVNULL, text=True
            ).strip()
            candidate_commits.append(verified_c)
        except Exception:
            sys.stderr.write(f"[ERROR] Specified --legacy-baseline-commit is not a valid commit: {legacy_baseline_commit}\n")
            sys.exit(1)
    else:
        try:
            rev_list = subprocess.check_output(
                ["git", "-C", str(repo_root), "rev-list", "-n", "30", "HEAD"], text=True
            ).strip().splitlines()
            candidate_commits.extend(rev_list)
        except Exception:
            pass

    matching_commits = []
    for c in candidate_commits:
        all_match = True
        for rel, act_h in existing_disk.items():
            if rel == "lab/__init__.py":
                if act_h != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855":
                    all_match = False
                    break
                continue
            git_path = f"lab/{rel}" if not rel.startswith("lab/") and (rel != "privileged_helper.py") else ("lab/privileged_helper.py" if rel == "privileged_helper.py" else rel)
            try:
                blob = subprocess.check_output(
                    ["git", "-C", str(repo_root), "show", f"{c}:{git_path}"], stderr=subprocess.DEVNULL
                )
                exp_h = hashlib.sha256(blob).hexdigest()
                if act_h != exp_h:
                    all_match = False
                    break
            except Exception:
                all_match = False
                break
        if all_match:
            matching_commits.append(c)

    if not matching_commits:
        sys.stderr.write("[ERROR] Unmanifested legacy installation does not match authentic repository commit history. Refusing to upgrade tampered unmanifested directory.\n")
        sys.exit(1)

    unique_lab_trees = set()
    for c in matching_commits:
        try:
            t_sha = subprocess.check_output(
                ["git", "-C", str(repo_root), "rev-parse", f"{c}:lab"], stderr=subprocess.DEVNULL, text=True
            ).strip()
            unique_lab_trees.add(t_sha)
        except Exception:
            pass

    if len(unique_lab_trees) > 1 and not legacy_baseline_commit:
        sys.stderr.write(
            f"[ERROR] Multiple historical commits match legacy installation with different tree states ({len(unique_lab_trees)} distinct trees). "
            "Ambiguous provenance. Specify explicit baseline with --legacy-baseline-commit <SHA>.\n"
        )
        sys.exit(1)

    matched_commit = matching_commits[0]
    print(f"[OK] Legacy unmanifested installation verified against authentic Git commit {matched_commit}.")
' "${TARGET_DIR}" "${AUDIT_ROOT_FLAG}" "${MIGRATE_UNMANIFESTED}" "${REPO_ROOT}" "${LEGACY_BASELINE_COMMIT}" "${LEGACY_LOCK_HELD}" "${IS_TEST_FIXTURE}" "${VERIFY_DNS_LOCK_HELD:-0}"

    if [[ -f "${TARGET_SUDOERS}" ]]; then
        if [[ -L "${TARGET_SUDOERS}" ]]; then
            echo "[ERROR] Existing sudoers rule is a symlink: ${TARGET_SUDOERS}." >&2
            exit 1
        fi
        if ! visudo -cf "${TARGET_SUDOERS}" >/dev/null 2>&1; then
            echo "[ERROR] Existing sudoers rule syntax validation failed with visudo." >&2
            exit 1
        fi
    fi

    echo "[OK] Existing target installation passed comprehensive integrity audit."
    IS_UPGRADE=1
fi

# ------------------------------------------------------------------------------
# Runtime & Predictive Migration Audit (Runs in Both Dry-Run & Live Modes)
# ------------------------------------------------------------------------------
MIGRATION_PLAN_B64=""

if [[ "${HAVE_RUNTIME_DIRS}" -eq 1 ]]; then
    RUNTIME_AUDIT_OUT="$(python3 -B -c '
import sys, os, stat, hashlib, pwd, fcntl, json, base64
from pathlib import Path

target_dir = Path(sys.argv[1])
is_test = (sys.argv[2] == "1")
audit_root = (sys.argv[3] == "1")
is_upgrade = (sys.argv[4] == "1")
dry_run = (sys.argv[5] == "1")
rdirs = [Path(p) for p in sys.argv[6:]]

proc_root = Path(os.environ["PS028_TEST_PROC_DIR"]) if (is_test and os.environ.get("PS028_TEST_PROC_DIR")) else Path("/proc")
netns_root = Path(os.environ["PS028_TEST_NETNS_DIR"]) if (is_test and os.environ.get("PS028_TEST_NETNS_DIR")) else None
nofollow_flag = getattr(os, "O_NOFOLLOW", 0)

def _std_is_alive_proc(pid):
    p_dir = proc_root / str(pid)
    if str(proc_root) != "/proc":
        return p_dir.is_dir()
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        pass
    stat_f = p_dir / "stat"
    if stat_f.is_file():
        try:
            content = stat_f.read_text(encoding="utf-8", errors="replace").strip()
            rparen = content.rfind(")")
            if rparen != -1 and len(content) > rparen + 2:
                if content[rparen + 2] == "Z":
                    return False
        except OSError:
            pass
    return True

def _std_get_proc_starttime(pid):
    stat_f = proc_root / str(pid) / "stat"
    if not stat_f.is_file():
        return None
    try:
        content = stat_f.read_text(encoding="utf-8", errors="replace").strip()
        rparen = content.rfind(")")
        if rparen == -1 or rparen + 2 >= len(content):
            return None
        rest = content[rparen + 2:].split()
        if len(rest) > 19:
            return int(rest[19])
    except (OSError, ValueError, IndexError):
        pass
    return None

def _std_verify_process_cmdline_and_netns(pid, expected_cmd="nginx", expected_netns="ps028-sv"):
    if not _std_is_alive_proc(pid):
        return False, f"Process {pid} is not alive"
    cmd_file = proc_root / str(pid) / "cmdline"
    try:
        cmdline = cmd_file.read_bytes().replace(b"\0", b" ").decode("utf-8", errors="replace")
        if expected_cmd not in cmdline:
            return False, f"Process cmdline mismatch (expected {expected_cmd!r}, got {cmdline.strip()!r})"
    except OSError as exc:
        return False, f"Failed to read {cmd_file}: {exc}"

    if expected_netns and (str(proc_root) == "/proc" or netns_root is not None):
        if netns_root is not None:
            netns_p = netns_root / expected_netns
        else:
            netns_p = Path(f"/run/netns/{expected_netns}")
            if not netns_p.exists():
                netns_p = Path(f"/var/run/netns/{expected_netns}")
        proc_ns = proc_root / str(pid) / "ns" / "net"
        if not netns_p.exists():
            return False, f"Expected network namespace {expected_netns!r} does not exist"
        if not proc_ns.exists():
            return False, f"Cannot inspect network namespace for PID {pid}"
        try:
            st_target = netns_p.stat()
            st_proc = proc_ns.stat()
            if (st_target.st_ino, st_target.st_dev) != (st_proc.st_ino, st_proc.st_dev):
                return False, f"Process netns mismatch (expected {expected_netns!r})"
        except OSError as exc:
            return False, f"Failed to verify netns inode: {exc}"
    return True, "OK"

def check_dir_lstat(dpath, label):
    try:
        st = os.lstat(str(dpath))
    except FileNotFoundError:
        print(f"[INFO] Runtime directory {label} ({dpath}): ABSENT (planned: CREATE mode 0755 root:root)")
        return None
    except OSError as exc:
        sys.stderr.write(f"[ERROR] Failed to stat runtime directory {dpath}: {exc}\n")
        sys.exit(1)

    if stat.S_ISLNK(st.st_mode) or os.path.islink(str(dpath)) or not stat.S_ISDIR(st.st_mode):
        sys.stderr.write(f"[ERROR] Pre-existing runtime path {dpath} is not a directory or is a symlink. Manual administrator action required.\n")
        sys.exit(1)
    if st.st_mode & 0o022:
        sys.stderr.write(f"[ERROR] Pre-existing runtime directory {dpath} has unsafe permissions ({oct(st.st_mode & 0o777)}). Manual administrator action required.\n")
        sys.exit(1)
    if st.st_mode & 0o7000:
        sys.stderr.write(f"[ERROR] Pre-existing runtime directory {dpath} has special bits ({oct(st.st_mode)}).\n")
        sys.exit(1)
    if (st.st_mode & 0o777) not in (0o755, 0o750):
        sys.stderr.write(f"[ERROR] Pre-existing runtime directory {dpath} mode unsafe ({oct(st.st_mode & 0o777)}). Expected 0755 or 0750. Manual administrator action required.\n")
        sys.exit(1)
    if audit_root and (st.st_uid != 0 or st.st_gid != 0):
        sys.stderr.write(f"[ERROR] Pre-existing runtime directory {dpath} has incorrect ownership (UID={st.st_uid}, GID={st.st_gid}). Expected root:root. Manual administrator action required.\n")
        sys.exit(1)
    print(f"[INFO] Runtime directory {label} ({dpath}): EXISTS (type=dir, uid={st.st_uid}, gid={st.st_gid}, mode={oct(st.st_mode & 0o777)})")
    return st

def check_reg_file_lstat_and_hash(fpath, label, allowed_modes, require_root_only=True, allow_stat_sim=False):
    if is_test and allow_stat_sim and os.environ.get("PS028_TEST_FAIL_LOG_STAT") == "1":
        sys.stderr.write(f"[ERROR] Stat failure while inspecting {label} ({fpath}): EIO simulated\n")
        sys.exit(1)
    try:
        st = os.lstat(str(fpath))
    except FileNotFoundError:
        return None, None
    except OSError as exc:
        sys.stderr.write(f"[ERROR] Stat failure while inspecting {label} ({fpath}): {exc}\n")
        sys.exit(1)

    if stat.S_ISLNK(st.st_mode) or os.path.islink(str(fpath)):
        sys.stderr.write(f"[ERROR] {label} is a symlink: {fpath}. Aborting.\n")
        sys.exit(1)
    if not stat.S_ISREG(st.st_mode):
        sys.stderr.write(f"[ERROR] {label} is not a regular file: {fpath}. Aborting.\n")
        sys.exit(1)
    if st.st_mode & 0o022:
        sys.stderr.write(f"[ERROR] {label} has group/world-writable permissions ({oct(st.st_mode & 0o777)}): {fpath}\n")
        sys.exit(1)
    if st.st_mode & 0o7000:
        sys.stderr.write(f"[ERROR] {label} has special bits set ({oct(st.st_mode)}): {fpath}\n")
        sys.exit(1)
    perm = st.st_mode & 0o777
    if perm not in allowed_modes:
        sys.stderr.write(f"[ERROR] {label} unsafe mode {oct(perm)} at {fpath} (allowed: {[oct(m) for m in allowed_modes]})\n")
        sys.exit(1)

    allowed_pairs = {(0, 0)}
    if not require_root_only:
        try:
            sv_pw = pwd.getpwnam("ps028-sv")
            allowed_pairs.add((sv_pw.pw_uid, sv_pw.pw_gid))
        except Exception:
            pass

    if is_test and not audit_root:
        chk_uid = os.environ.get("PS028_TEST_DEST_UID") if not require_root_only else os.environ.get("PS028_TEST_LOCK_FILE_UID")
        chk_gid = os.environ.get("PS028_TEST_DEST_GID") if not require_root_only else os.environ.get("PS028_TEST_LOCK_FILE_GID")
        if not require_root_only and os.environ.get("PS028_TEST_DEST_UID"):
            u = int(os.environ["PS028_TEST_DEST_UID"])
            g = int(os.environ.get("PS028_TEST_DEST_GID", str(st.st_gid)))
            if (u, g) not in allowed_pairs:
                sys.stderr.write(f"[ERROR] {label} unexpected ownership (uid={u}, gid={g}): {fpath}\n")
                sys.exit(1)
        if require_root_only and (chk_uid or chk_gid):
            u = int(chk_uid or st.st_uid)
            g = int(chk_gid or st.st_gid)
            if (u, g) not in allowed_pairs:
                sys.stderr.write(f"[ERROR] {label} unexpected ownership (uid={u}, gid={g}, expected root:root): {fpath}\n")
                sys.exit(1)
    if audit_root and (st.st_uid, st.st_gid) not in allowed_pairs:
        exp_desc = "root:root" if require_root_only else "root:root or ps028-sv:ps028-sv"
        sys.stderr.write(f"[ERROR] {label} unexpected ownership (uid={st.st_uid}, gid={st.st_gid}, expected {exp_desc}): {fpath}\n")
        sys.exit(1)

    try:
        fd = os.open(str(fpath), os.O_RDONLY | nofollow_flag)
        try:
            st_fd = os.fstat(fd)
            if (st_fd.st_dev, st_fd.st_ino) != (st.st_dev, st.st_ino):
                sys.stderr.write(f"[ERROR] {label} inode/device changed during audit: {fpath}\n")
                sys.exit(1)
            h = hashlib.sha256()
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                h.update(chunk)
            sha = h.hexdigest()
        finally:
            os.close(fd)
    except OSError as exc:
        sys.stderr.write(f"[ERROR] Failed O_NOFOLLOW verification on {label} ({fpath}): {exc}\n")
        sys.exit(1)
    return st, sha

# 1. Validate runtime directories
for idx, rdir in enumerate(rdirs):
    check_dir_lstat(rdir, f"runtime_dir[{idx}]")

run_dir = rdirs[0]
log_dir = rdirs[1]

# 2. Audit authoritative production Nginx PID (/run/ps028/nginx.pid or test equivalent)
auth_pid_path = run_dir / "nginx.pid"
st_auth_pid, _ = check_reg_file_lstat_and_hash(auth_pid_path, "authoritative runtime PID", (0o644, 0o640, 0o600), require_root_only=True)
if st_auth_pid is not None:
    try:
        fd_ap = os.open(str(auth_pid_path), os.O_RDONLY | nofollow_flag)
        try:
            pid_raw = os.read(fd_ap, 64).decode("utf-8", errors="strict").strip()
        finally:
            os.close(fd_ap)
    except OSError as exc:
        sys.stderr.write(f"[ERROR] Cannot read authoritative PID file {auth_pid_path}: {exc}\n")
        sys.exit(1)
    if not pid_raw:
        print(f"[INFO] Audited authoritative runtime PID {auth_pid_path}: EMPTY / STALE")
    else:
        try:
            apid = int(pid_raw)
            if apid <= 0 or apid > 4194304:
                raise ValueError("PID out of range")
        except Exception as exc:
            sys.stderr.write(f"[ERROR] Authoritative PID file {auth_pid_path} contains malformed or unparseable PID '\''{pid_raw}'\'': {exc}. Manual operator review required.\n")
            sys.exit(1)
        if not _std_is_alive_proc(apid) and not (proc_root / str(apid)).exists():
            print(f"[INFO] Audited authoritative runtime PID {auth_pid_path}: STALE (PID {apid} inactive)")
        else:
            st1 = _std_get_proc_starttime(apid)
            is_valid, reason = _std_verify_process_cmdline_and_netns(apid, "nginx", "ps028-sv")
            st2 = _std_get_proc_starttime(apid)
            if st1 is not None and st2 is not None and st1 != st2:
                sys.stderr.write(f"[ERROR] Process PID reuse detected for authoritative PID {apid} in {auth_pid_path}. Manual operator review required.\n")
                sys.exit(1)
            if not _std_is_alive_proc(apid):
                print(f"[INFO] Audited authoritative runtime PID {auth_pid_path}: STALE (PID {apid} exited during audit)")
            elif is_valid:
                sys.stderr.write(f"[ERROR] Active Nginx process detected (PID {apid}) in ps028-sv from {auth_pid_path}. Stop Nginx service before deploying upgrade.\n")
                sys.exit(1)
            else:
                sys.stderr.write(f"[ERROR] Authoritative PID file {auth_pid_path} references active PID {apid} whose Nginx/ps028-sv identity could not be verified ({reason}). Ambiguous non-empty PID file requires operator review.\n")
                sys.exit(1)

# 3. Validate pre-existing external lab lock file (must strictly be regular, 0644, root:root, not symlink)
ext_lock_path = run_dir / "lab.lock"
st_lock, _ = check_reg_file_lstat_and_hash(ext_lock_path, "external lab lock", (0o644,), require_root_only=True)
if st_lock is None:
    print(f"[INFO] External lab lock {ext_lock_path}: ABSENT (will be created and exclusively held prior to installation exposure)")
else:
    if dry_run:
        try:
            fd_p = os.open(str(ext_lock_path), os.O_RDONLY | nofollow_flag)
        except OSError as exc:
            sys.stderr.write(f"[ERROR] Cannot probe external lab lock {ext_lock_path}: {exc}\n")
            sys.exit(1)
        try:
            fcntl.flock(fd_p, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(fd_p, fcntl.LOCK_UN)
        except (BlockingIOError, OSError):
            sys.stderr.write(f"[ERROR] External lab lock {ext_lock_path} is actively held by a running process. Refusing deployment.\n")
            sys.exit(1)
        finally:
            os.close(fd_p)
    print(f"[INFO] External lab lock {ext_lock_path}: VALID (regular, mode={oct(st_lock.st_mode & 0o777)}, uid={st_lock.st_uid}, gid={st_lock.st_gid})")

# 4. Predictive Legacy Log Migration Audit & Initial Source/Destination State Capture
migration_plan = {"sources": {}, "destinations": {}}
if is_upgrade:
    for src_name, dest_name in (("access.log", "access.log"), ("error.log", "nginx_error.log")):
        src_path = target_dir / "lab" / src_name
        dest_path = log_dir / dest_name
        st_src, src_sha = check_reg_file_lstat_and_hash(
            src_path, f"legacy source log lab/{src_name}", (0o644, 0o640, 0o600), require_root_only=False, allow_stat_sim=True
        )
        if st_src is None:
            migration_plan["sources"][src_name] = {"exists": False}
            continue
        migration_plan["sources"][src_name] = {
            "exists": True,
            "type": "reg",
            "dev": st_src.st_dev,
            "ino": st_src.st_ino,
            "size": st_src.st_size,
            "uid": st_src.st_uid,
            "gid": st_src.st_gid,
            "mode": st_src.st_mode & 0o7777,
            "sha256": src_sha,
        }
        if st_src.st_size == 0:
            print(f"[DRY-RUN-PLAN] Legacy log lab/{src_name}: type=regular, uid={st_src.st_uid}, gid={st_src.st_gid}, mode={oct(st_src.st_mode & 0o777)}, size=0, action=SKIP_EMPTY_SOURCE")
            continue

        # Validate destination even when empty and record initial state for race prevention (Item 6)
        st_dest, dest_sha = check_reg_file_lstat_and_hash(
            dest_path, f"destination log {dest_path}", (0o644, 0o640, 0o600), require_root_only=False
        )
        if st_dest is None:
            migration_plan["destinations"][dest_name] = {"exists": False}
            action = "MIGRATE_NEW"
            arch_note = "archival_required=False"
            dest_desc = "exists=False"
        else:
            migration_plan["destinations"][dest_name] = {
                "exists": True,
                "type": "reg",
                "dev": st_dest.st_dev,
                "ino": st_dest.st_ino,
                "size": st_dest.st_size,
                "uid": st_dest.st_uid,
                "gid": st_dest.st_gid,
                "mode": st_dest.st_mode & 0o7777,
                "sha256": dest_sha,
            }
            if dest_sha == src_sha:
                action = "NOOP_IDEMPOTENT_MATCH"
                arch_note = "archival_required=False"
                dest_desc = f"exists=True, type=regular, mode={oct(st_dest.st_mode & 0o777)}, size={st_dest.st_size}, sha256={dest_sha[:12]}..."
            elif st_dest.st_size == 0:
                action = "MIGRATE_OVER_EMPTY_DEST"
                arch_note = "archival_required=False"
                dest_desc = f"exists=True, type=regular, mode={oct(st_dest.st_mode & 0o777)}, size=0, sha256={dest_sha[:12]}..."
            else:
                # Genuine read-only inspection of all 64 permitted deterministic archive candidates (Item 4)
                chosen_cand = None
                symlink_slots = []
                if not (is_test and os.environ.get("PS028_TEST_FAIL_ARCHIVE_COLLISION") == "1"):
                    for seq in range(1, 65):
                        cand = log_dir / f"{dest_name}.legacy_archive_{seq:04d}"
                        if os.path.islink(str(cand)):
                            symlink_slots.append(cand.name)
                            continue
                        try:
                            os.lstat(str(cand))
                            continue
                        except FileNotFoundError:
                            chosen_cand = cand
                            break
                        except OSError:
                            continue
                if chosen_cand is None:
                    sys.stderr.write(
                        f"[ERROR] Archive-name collision: no safe unique archive candidate available for {dest_path} "
                        f"(all 64 permitted slots occupied or unsafe; symlinks_seen={symlink_slots}). Aborting.\n"
                    )
                    sys.exit(1)
                action = "ARCHIVE_AND_MIGRATE"
                arch_note = f"archival_required=True, unique_archive_available=True, archive_candidate={chosen_cand.name} (live run will atomically revalidate)"
                dest_desc = f"exists=True, type=regular, mode={oct(st_dest.st_mode & 0o777)}, size={st_dest.st_size}, sha256={dest_sha[:12]}..."

        print(
            f"[DRY-RUN-PLAN] Legacy log lab/{src_name} -> {dest_path}: "
            f"src(type=regular, uid={st_src.st_uid}, gid={st_src.st_gid}, mode={oct(st_src.st_mode & 0o777)}, size={st_src.st_size}, sha256={src_sha[:12]}...), "
            f"dest({dest_desc}), {arch_note}, action={action}"
        )

if not dry_run:
    b64_plan = base64.b64encode(json.dumps(migration_plan).encode("utf-8")).decode("ascii")
    print(f"PS028_MIGRATION_PLAN_B64:{b64_plan}")
' "${TARGET_DIR}" "${IS_TEST_FIXTURE}" "${AUDIT_ROOT_FLAG}" "${IS_UPGRADE}" "${DRY_RUN}" "${RUNTIME_DIRS[@]}")"

    while IFS= read -r _audit_line; do
        if [[ "${_audit_line}" == PS028_MIGRATION_PLAN_B64:* ]]; then
            MIGRATION_PLAN_B64="${_audit_line#PS028_MIGRATION_PLAN_B64:}"
        else
            echo "${_audit_line}"
        fi
    done <<< "${RUNTIME_AUDIT_OUT}"
    check_test_kill_boundary "AFTER_MIGRATION_PLAN_CAPTURE"

    # Acquire exclusive flock on existing external lab.lock on FD 202 if not already held from pre-recovery
    EXISTING_EXT_LOCK="${RUNTIME_DIRS[0]}/lab.lock"
    if [[ "${DRY_RUN}" -eq 0 && "${EXTERNAL_LOCK_HELD:-0}" -eq 0 && -e "${EXISTING_EXT_LOCK}" ]]; then
        if [[ -L "${EXISTING_EXT_LOCK}" || ! -f "${EXISTING_EXT_LOCK}" ]]; then
            echo "[ERROR] External lab lock is a symlink or non-regular file: ${EXISTING_EXT_LOCK}" >&2
            exit 1
        fi
        exec 202<"${EXISTING_EXT_LOCK}"
        python3 -B -c '
import os, sys, stat
lp = sys.argv[1]
st202 = os.fstat(202)
if not stat.S_ISREG(st202.st_mode) or (st202.st_mode & 0o7777) != 0o644:
    sys.stderr.write(f"[ERROR] External lock descriptor 202 invalid mode/type: {lp}\n")
    sys.exit(1)
fd_nf = os.open(lp, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
try:
    st_nf = os.fstat(fd_nf)
    if (st202.st_dev, st202.st_ino) != (st_nf.st_dev, st_nf.st_ino):
        sys.stderr.write(f"[ERROR] External lock inode mismatch (race detected): {lp}\n")
        sys.exit(1)
finally:
    os.close(fd_nf)
' "${EXISTING_EXT_LOCK}"
        if ! flock -n 202; then
            echo "[ERROR] External lab lock ${EXISTING_EXT_LOCK} is actively held by a running process. Refusing deployment." >&2
            exit 1
        fi
        EXTERNAL_LOCK_HELD=1
        echo "[INFO] Acquired exclusive hold on existing external lab lock (FD 202) for replacement transaction."
    fi
fi

# ------------------------------------------------------------------------------
# Sudoers Specification Pre-validation (visudo -cf /dev/stdin)
# ------------------------------------------------------------------------------
echo "[INFO] Validating proposed sudoers specification with visudo..."
if ! visudo -cf /dev/stdin << EOF
# /etc/sudoers.d/ps028-helper (syntax validation)
User_Alias PS028_OPERATOR = ${OPERATING_USER}

PS028_OPERATOR ALL=(root) NOPASSWD: /usr/bin/python3 -I ${TARGET_DIR}/privileged_helper.py apply-scenario *
PS028_OPERATOR ALL=(root) NOPASSWD: /usr/bin/python3 -I ${TARGET_DIR}/privileged_helper.py apply-n3-impairment *
PS028_OPERATOR ALL=(root) NOPASSWD: /usr/bin/python3 -I ${TARGET_DIR}/privileged_helper.py restore-baseline *
PS028_OPERATOR ALL=(root) NOPASSWD: /usr/bin/python3 -I ${TARGET_DIR}/privileged_helper.py apply-dns *
PS028_OPERATOR ALL=(root) NOPASSWD: /usr/bin/python3 -I ${TARGET_DIR}/privileged_helper.py restore-dns *
PS028_OPERATOR ALL=(root) NOPASSWD: /usr/bin/python3 -I ${TARGET_DIR}/privileged_helper.py verify-baseline *
PS028_OPERATOR ALL=(root) NOPASSWD: /usr/bin/python3 -I ${TARGET_DIR}/privileged_helper.py start-capture *
PS028_OPERATOR ALL=(root) NOPASSWD: /usr/bin/python3 -I ${TARGET_DIR}/privileged_helper.py stop-capture *
PS028_OPERATOR ALL=(root) NOPASSWD: /usr/bin/python3 -I ${TARGET_DIR}/privileged_helper.py check-auth
PS028_OPERATOR ALL=(root) NOPASSWD: /usr/bin/python3 -I ${TARGET_DIR}/privileged_helper.py verify-installation
PS028_OPERATOR ALL=(root) NOPASSWD: /usr/bin/python3 -I ${TARGET_DIR}/privileged_helper.py setup-s5-counters *
PS028_OPERATOR ALL=(root) NOPASSWD: /usr/bin/python3 -I ${TARGET_DIR}/privileged_helper.py read-s5-counters *
PS028_OPERATOR ALL=(root) NOPASSWD: /usr/bin/python3 -I ${TARGET_DIR}/privileged_helper.py measure-s5 *
PS028_OPERATOR ALL=(root) NOPASSWD: /usr/bin/python3 -I ${TARGET_DIR}/privileged_helper.py probe-dns *
PS028_OPERATOR ALL=(root) NOPASSWD: /usr/bin/python3 -I ${TARGET_DIR}/privileged_helper.py probe-ping *
PS028_OPERATOR ALL=(root) NOPASSWD: /usr/bin/python3 -I ${TARGET_DIR}/privileged_helper.py probe-http *
PS028_OPERATOR ALL=(root) NOPASSWD: /usr/bin/python3 -I ${TARGET_DIR}/privileged_helper.py probe-tcp-connect *
PS028_OPERATOR ALL=(root) NOPASSWD: /usr/bin/python3 -I ${TARGET_DIR}/privileged_helper.py launch-snap-browser *
PS028_OPERATOR ALL=(root) NOPASSWD: /usr/bin/python3 -I ${TARGET_DIR}/privileged_helper.py start-nginx *
PS028_OPERATOR ALL=(root) NOPASSWD: /usr/bin/python3 -I ${TARGET_DIR}/privileged_helper.py stop-nginx *
PS028_OPERATOR ALL=(root) NOPASSWD: /usr/bin/python3 -I ${TARGET_DIR}/privileged_helper.py status-nginx *
PS028_OPERATOR ALL=(root) NOPASSWD: /usr/bin/python3 -I ${TARGET_DIR}/privileged_helper.py start-dns *
PS028_OPERATOR ALL=(root) NOPASSWD: /usr/bin/python3 -I ${TARGET_DIR}/privileged_helper.py stop-dns *
PS028_OPERATOR ALL=(root) NOPASSWD: /usr/bin/python3 -I ${TARGET_DIR}/privileged_helper.py status-dns *
PS028_OPERATOR ALL=(root) NOPASSWD: /usr/bin/python3 -I ${TARGET_DIR}/privileged_helper.py reload-dns *
EOF
then
    echo "[ERROR] Sudoers specification failed visudo validation." >&2
    exit 1
fi
echo "[OK] Proposed sudoers specification validated successfully by visudo."

# ------------------------------------------------------------------------------
# Dry-Run Completion Check (Zero Filesystem Writes)
# ------------------------------------------------------------------------------
if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "------------------------------------------------------------------------------"
    echo "[DRY-RUN] All deployment prerequisites, provenance, source files, service identity, and sudoers syntax verified."
    if [[ "${IS_UPGRADE}" -eq 1 ]]; then
        echo "[DRY-RUN] Target mode: TRANSACTIONAL UPGRADE of existing installation at ${TARGET_DIR}."
    else
        echo "[DRY-RUN] Target mode: FRESH TRANSACTIONAL INSTALLATION to ${TARGET_DIR}."
    fi
    echo "[SUCCESS] Dry-run specification check complete."
    exit 0
fi

# ------------------------------------------------------------------------------
# Live Transactional Staging & State Machine (Section B, C & D)
# ------------------------------------------------------------------------------
STAGING_DIR=""
STAGING_SUDOERS=""
BACKUP_DIR=""
BACKUP_SUDOERS=""
ACTIVATION_STARTED=0
TX_STATE="IDLE"
CREATED_RUNTIME_DIRS=""
CREATED_TEMP_FILES=""
CREATED_LOCK_FILE=""
CREATED_LOCK_DEV=""
CREATED_LOCK_INO=""
ORIGINAL_SUDOERS_SHA256=""
NEW_SUDOERS_SHA256=""

if [[ "${IS_UPGRADE}" -eq 1 ]]; then
    INSTALL_TYPE="upgrade"
else
    INSTALL_TYPE="fresh"
fi

if [[ -e "${TARGET_SUDOERS}" ]]; then
    if [[ ! -f "${TARGET_SUDOERS}" || -L "${TARGET_SUDOERS}" ]]; then
        echo "[ERROR] Pre-existing sudoers path is not a regular file or is a symlink: ${TARGET_SUDOERS}" >&2
        exit 1
    fi
    st_sud_mode="$(stat -c "%a" "${TARGET_SUDOERS}")"
    if [[ ${#st_sud_mode} -gt 3 || "${st_sud_mode}" =~ [2367]$ || "${st_sud_mode}" =~ [2367].$ ]]; then
        echo "[ERROR] Pre-existing sudoers file has unsafe mode (${st_sud_mode}): ${TARGET_SUDOERS}" >&2
        exit 1
    fi
    if [[ "${st_sud_mode}" != "440" ]]; then
        echo "[ERROR] Pre-existing sudoers file must have mode 0440, got ${st_sud_mode}: ${TARGET_SUDOERS}" >&2
        exit 1
    fi
    if [[ "${IS_TEST_FIXTURE}" -eq 0 && "$(id -u)" -eq 0 ]]; then
        st_sud_uid="$(stat -c "%u" "${TARGET_SUDOERS}")"
        st_sud_gid="$(stat -c "%g" "${TARGET_SUDOERS}")"
        if [[ "${st_sud_uid}" -ne 0 || "${st_sud_gid}" -ne 0 ]]; then
            echo "[ERROR] Pre-existing sudoers file must be owned by root:root: ${TARGET_SUDOERS}" >&2
            exit 1
        fi
    fi
    if ! visudo -cf "${TARGET_SUDOERS}" >/dev/null 2>&1; then
        echo "[ERROR] Pre-existing sudoers file failed visudo validation: ${TARGET_SUDOERS}" >&2
        exit 1
    fi
    SUDOERS_EXISTED="1"
    ORIGINAL_SUDOERS_SHA256="$(sha256sum "${TARGET_SUDOERS}" | awk '{print $1}')"
else
    SUDOERS_EXISTED="0"
    ORIGINAL_SUDOERS_SHA256=""
fi

set_tx_state() {
    local state="$1"
    if [[ -z "${INSTALL_TYPE}" || ("${INSTALL_TYPE}" != "fresh" && "${INSTALL_TYPE}" != "upgrade") ]]; then
        echo "[ASSERTION_FAILED] INSTALL_TYPE not set or invalid: '${INSTALL_TYPE}'" >&2
        exit 1
    fi
    if [[ -z "${SUDOERS_EXISTED}" || ("${SUDOERS_EXISTED}" != "0" && "${SUDOERS_EXISTED}" != "1") ]]; then
        echo "[ASSERTION_FAILED] SUDOERS_EXISTED not set or invalid: '${SUDOERS_EXISTED}'" >&2
        exit 1
    fi

    local tmp_state="${TARGET_PARENT}/.ps028_tx_state_${TARGET_BASENAME}.tmp.$$"

    if [[ "${IS_TEST_FIXTURE}" -eq 1 && "${PS028_TEST_FAIL_WRITE_STATE:-0}" -eq 1 ]]; then
        echo "[ERROR] Simulated write failure on transaction state journal: ${tmp_state}" >&2
        rm -f "${tmp_state}" 2>/dev/null || true
        exit 1
    fi

    if ! cat > "${tmp_state}" << EOF
STATE=${state}
INSTALL_TYPE=${INSTALL_TYPE}
SUDOERS_EXISTED=${SUDOERS_EXISTED}
TARGET_DIR=${TARGET_DIR}
BACKUP_DIR=${BACKUP_DIR:-}
TARGET_SUDOERS=${TARGET_SUDOERS}
BACKUP_SUDOERS=${BACKUP_SUDOERS:-}
STAGING_DIR=${STAGING_DIR:-}
STAGING_SUDOERS=${STAGING_SUDOERS:-}
CREATED_RUNTIME_DIRS=${CREATED_RUNTIME_DIRS:-}
CREATED_TEMP_FILES=${CREATED_TEMP_FILES:-}
CREATED_LOCK_FILE=${CREATED_LOCK_FILE:-}
CREATED_LOCK_DEV=${CREATED_LOCK_DEV:-}
CREATED_LOCK_INO=${CREATED_LOCK_INO:-}
ORIGINAL_SUDOERS_SHA256=${ORIGINAL_SUDOERS_SHA256:-}
NEW_SUDOERS_SHA256=${NEW_SUDOERS_SHA256:-}
TIMESTAMP=$(date +%s)
EOF
    then
        echo "[ERROR] Failed to write transaction state journal: ${tmp_state}" >&2
        rm -f "${tmp_state}" 2>/dev/null || true
        exit 1
    fi

    if [[ "${IS_TEST_FIXTURE}" -eq 1 && "${PS028_TEST_FAIL_CHMOD_STATE:-0}" -eq 1 ]]; then
        echo "[ERROR] Simulated chmod failure on transaction state journal: ${tmp_state}" >&2
        rm -f "${tmp_state}" 2>/dev/null || true
        exit 1
    fi

    if ! chmod 0600 "${tmp_state}"; then
        echo "[ERROR] Failed to set mode 0600 on transaction state journal: ${tmp_state}" >&2
        rm -f "${tmp_state}" 2>/dev/null || true
        exit 1
    fi

    if [[ "${IS_TEST_FIXTURE}" -eq 0 && "$(id -u)" -eq 0 ]]; then
        if ! chown root:root "${tmp_state}"; then
            echo "[ERROR] Failed to set root ownership on transaction state journal: ${tmp_state}" >&2
            rm -f "${tmp_state}" 2>/dev/null || true
            exit 1
        fi
    fi

    if [[ "${IS_TEST_FIXTURE}" -eq 1 && "${PS028_TEST_FAIL_SYNC_FILE:-0}" -eq 1 ]]; then
        echo "[ERROR] Simulated file fsync failure on transaction state journal: ${tmp_state}" >&2
        rm -f "${tmp_state}" 2>/dev/null || true
        exit 1
    fi

    if ! sync "${tmp_state}"; then
        echo "[ERROR] Checked file synchronization failed on transaction state journal: ${tmp_state}" >&2
        rm -f "${tmp_state}" 2>/dev/null || true
        exit 1
    fi

    if [[ "${IS_TEST_FIXTURE}" -eq 1 && "${PS028_TEST_FAIL_RENAME_STATE:-0}" -eq 1 ]]; then
        echo "[ERROR] Simulated atomic rename failure for transaction state journal: ${tmp_state} -> ${STATE_FILE}" >&2
        rm -f "${tmp_state}" 2>/dev/null || true
        exit 1
    fi

    if ! mv -f "${tmp_state}" "${STATE_FILE}"; then
        echo "[ERROR] Atomic rename of transaction state journal failed: ${tmp_state} -> ${STATE_FILE}" >&2
        rm -f "${tmp_state}" 2>/dev/null || true
        exit 1
    fi

    TX_STATE="${state}"

    if [[ "${IS_TEST_FIXTURE}" -eq 1 ]]; then
        if [[ "${PS028_TEST_FAIL_SYNC_DIR:-0}" -eq 1 || "${PS028_TEST_FAIL_SYNC_DIR_STATE:-}" == "${state}" ]]; then
            echo "[ERROR] Simulated parent directory synchronization failure on ${TARGET_PARENT} (state: ${state})" >&2
            exit 1
        fi
    fi

    if ! sync "${TARGET_PARENT}"; then
        echo "[ERROR] Checked parent directory synchronization failed on ${TARGET_PARENT}" >&2
        exit 1
    fi
}

cleanup_and_rollback() {
    local sig="${1:-ERR}"
    local exit_code="${2:-$?}"
    if [[ "${exit_code}" -eq 0 ]]; then
        exit_code=1
    fi
    trap - EXIT HUP INT TERM ERR

    echo "[ERROR] Deployment interrupted (${sig}) or failed with exit code ${exit_code} (state: ${TX_STATE})." >&2

    if [[ "${SUDOERS_EXISTED}" == "1" ]]; then
        if [[ -n "${BACKUP_SUDOERS:-}" && -f "${BACKUP_SUDOERS}" && ! -L "${BACKUP_SUDOERS}" ]]; then
            echo "[INFO] Restoring previous sudoers rule from ${BACKUP_SUDOERS} -> ${TARGET_SUDOERS}..." >&2
            mv -f "${BACKUP_SUDOERS}" "${TARGET_SUDOERS}"
            chmod 0440 "${TARGET_SUDOERS}"
            sync "${TARGET_SUDOERS}" 2>/dev/null || true
            sync "${SUDOERS_PARENT}" 2>/dev/null || true
        fi
    elif [[ "${SUDOERS_EXISTED}" == "0" ]]; then
        if [[ -f "${TARGET_SUDOERS}" && ! -L "${TARGET_SUDOERS}" ]]; then
            echo "[INFO] Removing newly created sudoers drop-in: ${TARGET_SUDOERS}..." >&2
            rm -f "${TARGET_SUDOERS}"
            sync "${SUDOERS_PARENT}" 2>/dev/null || true
        fi
    fi

    if [[ "${IS_UPGRADE:-0}" -eq 1 ]]; then
        if [[ -n "${BACKUP_DIR:-}" && -d "${BACKUP_DIR}" && ! -L "${BACKUP_DIR}" ]]; then
            echo "[INFO] Restoring previous installation from ${BACKUP_DIR} -> ${TARGET_DIR}..." >&2
            rm -rf "${TARGET_DIR}"
            mv "${BACKUP_DIR}" "${TARGET_DIR}"
            sync "${TARGET_DIR}" 2>/dev/null || true
            sync "${TARGET_PARENT}" 2>/dev/null || true
        fi
    else
        if [[ -d "${TARGET_DIR}" && ! -L "${TARGET_DIR}" ]]; then
            echo "[INFO] Cleaning up partial fresh target installation: ${TARGET_DIR}..." >&2
            rm -rf "${TARGET_DIR}"
            sync "${TARGET_PARENT}" 2>/dev/null || true
        fi
    fi

    if [[ -n "${STAGING_DIR:-}" && -d "${STAGING_DIR}" && ! -L "${STAGING_DIR}" ]]; then
        rm -rf "${STAGING_DIR}"
    fi
    if [[ -n "${STAGING_SUDOERS:-}" && -f "${STAGING_SUDOERS}" && ! -L "${STAGING_SUDOERS}" ]]; then
        rm -f "${STAGING_SUDOERS}"
    fi

    local tracked_temps="${CREATED_TEMP_FILES:-}"
    if [[ -n "${STATE_FILE:-}" && -f "${STATE_FILE}" && ! -L "${STATE_FILE}" ]]; then
        local sf_temps
        sf_temps="$(grep '^CREATED_TEMP_FILES=' "${STATE_FILE}" | cut -d= -f2 || true)"
        if [[ -n "${sf_temps}" ]]; then
            tracked_temps="${tracked_temps:+${tracked_temps} }${sf_temps}"
        fi
    fi
    if [[ -n "${tracked_temps}" ]]; then
        python3 -B -c '
import os, stat, sys
nofollow_flag = getattr(os, "O_NOFOLLOW", 0)
seen = set()
for item in sys.argv[1].split():
    if not item or item in seen:
        continue
    seen.add(item)
    parts = item.rsplit("|", 2)
    if len(parts) == 3 and parts[1].isdigit() and parts[2].isdigit():
        tpath, exp_dev, exp_ino = parts[0], int(parts[1]), int(parts[2])
    else:
        tpath, exp_dev, exp_ino = item, None, None
    try:
        st = os.lstat(tpath)
    except OSError:
        continue
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        continue
    if exp_dev is not None and (st.st_dev, st.st_ino) != (exp_dev, exp_ino):
        continue
    try:
        os.unlink(tpath)
    except OSError:
        pass
' "${tracked_temps}" 2>/dev/null || true
    fi

    # Release FD 203 (verify_dns lock) and FD 202 (external lock) only after TARGET_DIR/TARGET_SUDOERS restoration;
    # preserve the coordination inodes so concurrent helpers never observe a gap.
    if [[ "${VERIFY_DNS_LOCK_HELD:-0}" -eq 1 ]]; then
        flock -u 203 2>/dev/null || true
        exec 203>&- 2>/dev/null || true
        VERIFY_DNS_LOCK_HELD=0
    fi
    if [[ "${EXTERNAL_LOCK_HELD:-0}" -eq 1 ]]; then
        flock -u 202 2>/dev/null || true
        exec 202>&- 2>/dev/null || true
        EXTERNAL_LOCK_HELD=0
    fi

    if [[ -n "${CREATED_RUNTIME_DIRS:-}" ]]; then
        for rdir in ${CREATED_RUNTIME_DIRS}; do
            if [[ -d "${rdir}" && ! -L "${rdir}" ]]; then
                rmdir "${rdir}" 2>/dev/null || true
            fi
        done
    fi

    rm -f "${STATE_FILE:-}"
    sync "${TARGET_PARENT}" 2>/dev/null || true

    if [[ "${LEGACY_LOCK_HELD:-0}" -eq 1 ]]; then
        flock -u 201 2>/dev/null || true
        exec 201>&- 2>/dev/null || true
        LEGACY_LOCK_HELD=0
    fi
    flock -u 200 2>/dev/null || true
    exec 200>&- 2>/dev/null || true

    exit "${exit_code}"
}

on_exit_cleanup() {
    local exit_code="$?"
    if [[ "${TX_STATE}" != "IDLE" && "${TX_STATE}" != "COMMITTED" ]]; then
        if [[ "${exit_code}" -eq 0 ]]; then
            exit_code=1
        fi
        cleanup_and_rollback "EXIT" "${exit_code}"
    fi
    if [[ "${VERIFY_DNS_LOCK_HELD:-0}" -eq 1 ]]; then
        flock -u 203 2>/dev/null || true
        exec 203>&- 2>/dev/null || true
        VERIFY_DNS_LOCK_HELD=0
    fi
    if [[ "${EXTERNAL_LOCK_HELD:-0}" -eq 1 ]]; then
        flock -u 202 2>/dev/null || true
        exec 202>&- 2>/dev/null || true
        EXTERNAL_LOCK_HELD=0
    fi
    if [[ "${LEGACY_LOCK_HELD:-0}" -eq 1 ]]; then
        flock -u 201 2>/dev/null || true
        exec 201>&- 2>/dev/null || true
        LEGACY_LOCK_HELD=0
    fi
    flock -u 200 2>/dev/null || true
    exec 200>&- 2>/dev/null || true
}

trap on_exit_cleanup EXIT
trap 'cleanup_and_rollback HUP' HUP
trap 'cleanup_and_rollback INT' INT
trap 'cleanup_and_rollback TERM' TERM
trap 'cleanup_and_rollback ERR' ERR

# Initial journal state record (durable before ANY mutation!)
if [[ "${IS_UPGRADE}" -eq 1 ]]; then
    set_tx_state "EXISTING_VERIFIED"
else
    set_tx_state "TRANSACTION_INITIALIZED"
fi
check_test_kill_boundary "INITIAL_JOURNAL_CREATION"

# Sudoers backup (if pre-existing)
if [[ "${SUDOERS_EXISTED}" == "1" ]]; then
    BACKUP_SUDOERS="${SUDOERS_PARENT}/.ps028_sudoers_backup_$(date +%s)_$$"
    cp -p "${TARGET_SUDOERS}" "${BACKUP_SUDOERS}"
    chmod 0440 "${BACKUP_SUDOERS}"
    if [[ "${IS_TEST_FIXTURE}" -eq 0 && "$(id -u)" -eq 0 ]]; then
        chown root:root "${BACKUP_SUDOERS}"
    fi
    h_orig="${ORIGINAL_SUDOERS_SHA256}"
    h_bak="$(sha256sum "${BACKUP_SUDOERS}" | awk '{print $1}')"
    if [[ "${h_orig}" != "${h_bak}" ]]; then
        echo "[ERROR] Sudoers backup hash mismatch: original=${h_orig}, backup=${h_bak}" >&2
        rm -f "${BACKUP_SUDOERS}"
        exit 1
    fi
    if ! sync "${BACKUP_SUDOERS}"; then
        echo "[ERROR] Checked file synchronization failed on sudoers backup: ${BACKUP_SUDOERS}" >&2
        exit 1
    fi
    if ! sync "${SUDOERS_PARENT}"; then
        echo "[ERROR] Checked parent directory synchronization failed on sudoers parent: ${SUDOERS_PARENT}" >&2
        exit 1
    fi
    set_tx_state "SUDOERS_BACKED_UP"
    check_test_kill_boundary "AFTER_SUDOERS_BACKUP"
fi

# Audit, create, and verify runtime directories and migrate legacy logs (Section H & E)
if [[ "${HAVE_RUNTIME_DIRS}" -eq 1 ]]; then
    for rdir in "${RUNTIME_DIRS[@]}"; do
        if [[ -e "${rdir}" ]]; then
            if [[ ! -d "${rdir}" || -L "${rdir}" ]]; then
                echo "[ERROR] Pre-existing runtime path ${rdir} is not a directory or is a symlink. Manual administrator action required." >&2
                exit 1
            fi
            st_mode="$(stat -c "%a" "${rdir}")"
            if [[ ${#st_mode} -gt 3 || "${st_mode}" =~ [2367]$ || "${st_mode}" =~ [2367].$ ]]; then
                echo "[ERROR] Pre-existing runtime directory ${rdir} has unsafe permissions (${st_mode}). Manual administrator action required." >&2
                exit 1
            fi
            if [[ "${st_mode}" != "755" && "${st_mode}" != "750" ]]; then
                echo "[ERROR] Pre-existing runtime directory ${rdir} mode unsafe (${st_mode}). Expected 0755 or 0750. Manual administrator action required." >&2
                exit 1
            fi
            if [[ "${IS_TEST_FIXTURE}" -eq 0 && "$(id -u)" -eq 0 ]]; then
                st_uid="$(stat -c "%u" "${rdir}")"
                st_gid="$(stat -c "%g" "${rdir}")"
                if [[ "${st_uid}" -ne 0 || "${st_gid}" -ne 0 ]]; then
                    echo "[ERROR] Pre-existing runtime directory ${rdir} has incorrect ownership (UID=${st_uid}, GID=${st_gid}). Expected root:root. Manual administrator action required." >&2
                    exit 1
                fi
            fi
        else
            mkdir -p "${rdir}"
            chmod 0755 "${rdir}"
            if [[ "${IS_TEST_FIXTURE}" -eq 0 && "$(id -u)" -eq 0 ]]; then
                chown root:root "${rdir}"
            fi
            if ! sync "${rdir}"; then
                echo "[ERROR] Checked directory synchronization failed on ${rdir}" >&2
                exit 1
            fi
            CREATED_RUNTIME_DIRS="${CREATED_RUNTIME_DIRS:+${CREATED_RUNTIME_DIRS} }${rdir}"
            set_tx_state "${TX_STATE}"
            check_test_kill_boundary "AFTER_RUNTIME_MKDIR_$(basename "${rdir}")"
        fi
    done

    # Durable atomic legacy runtime log migration (Item 4A-L, Items 5 & 6)
    if [[ "${IS_UPGRADE}" -eq 1 ]]; then
        python3 -B -c '
import sys, os, stat, hashlib, time, secrets, errno, json, base64, pwd
from pathlib import Path

target_dir = Path(sys.argv[1])
dest_dir = Path(sys.argv[2])
state_file = Path(sys.argv[3])
audit_root = (sys.argv[4] == "1")
is_test = (sys.argv[5] == "1")
plan_b64 = sys.argv[6] if len(sys.argv) > 6 else ""
migration_plan = json.loads(base64.b64decode(plan_b64).decode("utf-8")) if plan_b64 else {}
initial_src_states = migration_plan.get("sources", {})
initial_dest_states = migration_plan.get("destinations", {})

nofollow_flag = getattr(os, "O_NOFOLLOW", 0)

def sync_dir_strict(dpath: Path):
    if is_test and os.environ.get("PS028_TEST_FAIL_LOG_DIR_SYNC") == "1":
        raise OSError(f"Simulated directory fsync failure on {dpath}")
    try:
        dfd = os.open(str(dpath), os.O_RDONLY | nofollow_flag)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError as exc:
        if exc.errno != errno.EINVAL:
            raise

def update_state_created_temps(tracked_specs):
    if not state_file.is_file() or state_file.is_symlink():
        return
    lines = state_file.read_text(encoding="utf-8").splitlines()
    val = " ".join(str(p) for p in tracked_specs)
    new_lines = []
    replaced = False
    for line in lines:
        if line.startswith("CREATED_TEMP_FILES="):
            new_lines.append(f"CREATED_TEMP_FILES={val}")
            replaced = True
        else:
            new_lines.append(line)
    if not replaced:
        new_lines.append(f"CREATED_TEMP_FILES={val}")
    tmp_s = state_file.with_name(f".{state_file.name}.tmp_py_{os.getpid()}")
    payload = ("\n".join(new_lines) + "\n").encode("utf-8")
    mv_payload = memoryview(payload)
    fd_s = os.open(str(tmp_s), os.O_CREAT | os.O_EXCL | os.O_WRONLY | nofollow_flag, 0o600)
    write_ok = False
    try:
        written_s = 0
        while written_s < len(mv_payload):
            n_s = os.write(fd_s, mv_payload[written_s:])
            if n_s <= 0:
                raise OSError(errno.EIO, f"Short/zero write updating transaction journal {tmp_s}")
            written_s += n_s
        os.fsync(fd_s)
        write_ok = True
    finally:
        os.close(fd_s)
        if not write_ok:
            try:
                if os.path.lexists(str(tmp_s)):
                    os.unlink(str(tmp_s))
            except OSError:
                pass
    os.replace(str(tmp_s), str(state_file))
    sync_dir_strict(state_file.parent)

def inspect_log_strict(fpath: Path, label: str):
    try:
        st = os.lstat(str(fpath))
    except FileNotFoundError:
        return None, None, None
    except OSError as exc:
        sys.stderr.write(f"[ERROR] Stat failure on {label} ({fpath}): {exc}\n")
        sys.exit(1)

    if stat.S_ISLNK(st.st_mode) or os.path.islink(str(fpath)):
        sys.stderr.write(f"[ERROR] {label} is a symlink: {fpath}\n")
        sys.exit(1)
    if not stat.S_ISREG(st.st_mode):
        sys.stderr.write(f"[ERROR] {label} is not a regular file: {fpath}\n")
        sys.exit(1)
    if st.st_mode & 0o022:
        sys.stderr.write(f"[ERROR] {label} is group- or world-writable ({oct(st.st_mode & 0o777)}): {fpath}\n")
        sys.exit(1)
    if st.st_mode & 0o7000:
        sys.stderr.write(f"[ERROR] {label} has unsafe special bits ({oct(st.st_mode)}): {fpath}\n")
        sys.exit(1)
    if (st.st_mode & 0o777) not in (0o644, 0o640, 0o600):
        sys.stderr.write(f"[ERROR] {label} unsafe mode {oct(st.st_mode & 0o777)}: {fpath}\n")
        sys.exit(1)
    if audit_root:
        allowed_owners = {(0, 0)}
        try:
            sv_pw = pwd.getpwnam("ps028-sv")
            allowed_owners.add((sv_pw.pw_uid, sv_pw.pw_gid))
        except Exception:
            pass
        if (st.st_uid, st.st_gid) not in allowed_owners:
            sys.stderr.write(f"[ERROR] {label} unexpected ownership uid={st.st_uid}, gid={st.st_gid} (expected root:root or ps028-sv:ps028-sv): {fpath}\n")
            sys.exit(1)

    fd = os.open(str(fpath), os.O_RDONLY | nofollow_flag)
    try:
        st_fd = os.fstat(fd)
        if (st_fd.st_dev, st_fd.st_ino) != (st.st_dev, st.st_ino):
            sys.stderr.write(f"[ERROR] {label} inode changed during read: {fpath}\n")
            sys.exit(1)
        buf = bytearray()
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            buf.extend(chunk)
        data = bytes(buf)
        return st, data, hashlib.sha256(data).hexdigest()
    finally:
        os.close(fd)

def verify_dest_matches_initial(dest_path: Path, expected_state: dict, phase: str):
    if expected_state is None:
        sys.stderr.write(f"[ERROR] Missing initial destination snapshot for {dest_path} during {phase}.\n")
        sys.exit(1)
    if not expected_state.get("exists", False):
        try:
            os.lstat(str(dest_path))
        except FileNotFoundError:
            return None, None, None
        except OSError as exc:
            sys.stderr.write(f"[ERROR] Stat failure verifying destination {dest_path} during {phase}: {exc}\n")
            sys.exit(1)
        sys.stderr.write(
            f"[ERROR] Destination log {dest_path} unexpectedly appeared during {phase} (was absent at planning)! "
            f"Aborting safely without modifying destination.\n"
        )
        sys.exit(1)

    st_cur, cur_bytes, cur_sha = inspect_log_strict(dest_path, f"destination log {dest_path}")
    if st_cur is None:
        sys.stderr.write(
            f"[ERROR] Destination log {dest_path} disappeared during {phase} (race detected)! Aborting safely.\n"
        )
        sys.exit(1)
    if (
        st_cur.st_dev != expected_state["dev"]
        or st_cur.st_ino != expected_state["ino"]
        or st_cur.st_size != expected_state["size"]
        or st_cur.st_uid != expected_state["uid"]
        or st_cur.st_gid != expected_state["gid"]
        or (st_cur.st_mode & 0o7777) != expected_state["mode"]
        or cur_sha != expected_state["sha256"]
    ):
        sys.stderr.write(
            f"[ERROR] Destination log {dest_path} changed during {phase} (metadata or content mismatch)! "
            f"Aborting safely without overwriting destination.\n"
        )
        sys.exit(1)
    return st_cur, cur_bytes, cur_sha

# Validate dest_dir first
try:
    st_dd = os.lstat(str(dest_dir))
    if stat.S_ISLNK(st_dd.st_mode) or not stat.S_ISDIR(st_dd.st_mode):
        sys.stderr.write(f"[ERROR] Destination directory invalid: {dest_dir}\n")
        sys.exit(1)
except OSError as exc:
    sys.stderr.write(f"[ERROR] Cannot stat destination directory {dest_dir}: {exc}\n")
    sys.exit(1)

def verify_source_matches_initial(src_path: Path, expected_src: dict, src_name: str):
    if expected_src is None:
        sys.stderr.write(f"[ERROR] Missing initial source snapshot for {src_path} during migration! Aborting safely.\n")
        sys.exit(1)
    st_cur, cur_bytes, cur_sha = inspect_log_strict(src_path, f"legacy source log lab/{src_name}")
    if not expected_src.get("exists", False):
        if st_cur is not None:
            sys.stderr.write(
                f"[ERROR] Legacy source log {src_path} unexpectedly appeared after preflight planning! Aborting safely.\n"
            )
            sys.exit(1)
        return None, None, None

    exp_sz = expected_src["size"]
    exp_sha_short = expected_src["sha256"][:12]
    if st_cur is None:
        sys.stderr.write(
            f"[ERROR] Legacy source log {src_path} disappeared between preflight planning and migration "
            f"(expected size={exp_sz})! Aborting safely.\n"
        )
        sys.exit(1)
    if (
        st_cur.st_dev != expected_src["dev"]
        or st_cur.st_ino != expected_src["ino"]
        or st_cur.st_size != exp_sz
        or st_cur.st_uid != expected_src["uid"]
        or st_cur.st_gid != expected_src["gid"]
        or (st_cur.st_mode & 0o7777) != expected_src["mode"]
        or cur_sha != expected_src["sha256"]
    ):
        sys.stderr.write(
            f"[ERROR] Legacy source log {src_path} truncated or changed between preflight planning and migration "
            f"(expected size={exp_sz}, sha256={exp_sha_short}..., "
            f"actual size={st_cur.st_size}, sha256={cur_sha[:12]}...)! Aborting safely.\n"
        )
        sys.exit(1)
    return st_cur, cur_bytes, cur_sha

for src_name, dest_name in (("access.log", "access.log"), ("error.log", "nginx_error.log")):
    src_path = target_dir / "lab" / src_name
    dest_path = dest_dir / dest_name

    if is_test and os.environ.get("PS028_TEST_FAIL_LOG_STAT") == "1":
        sys.stderr.write(f"[ERROR] Stat failure on legacy log {src_path}: EIO simulated\n")
        sys.exit(1)

    expected_src_state = initial_src_states.get(src_name) if initial_src_states else None
    st_src, src_bytes, src_sha = verify_source_matches_initial(src_path, expected_src_state, src_name)
    if st_src is None or len(src_bytes) == 0:
        continue

    if dest_name not in initial_dest_states:
        sys.stderr.write(
            f"[ERROR] Legacy source log {src_path} lacks destination plan snapshot! Aborting safely.\n"
        )
        sys.exit(1)
    expected_dest_state = initial_dest_states[dest_name]

    print(f"[INFO] Migrating non-empty legacy log {src_path} ({len(src_bytes)} bytes) to {dest_path}...")

    if is_test and os.environ.get("PS028_TEST_SIMULATE_DEST_CHANGE_PRE_ARCHIVE") == "1":
        if dest_path.exists():
            dest_path.write_bytes(dest_path.read_bytes() + b"RACE_MOD_PRE_ARCHIVE\n")
        else:
            dest_path.write_bytes(b"UNEXPECTED_DEST_PRE_ARCHIVE\n")

    st_dest, dest_bytes, dest_sha = verify_dest_matches_initial(dest_path, expected_dest_state, "pre-archival")
    if st_dest is not None and dest_sha == src_sha:
        print(f"[INFO] Log destination {dest_path} already contains identical data (idempotent).")
        continue

    # Crash-safe archive staging (Item 5) with atomic O_CREAT|O_EXCL temp file & no-clobber os.link publication
    if st_dest is not None and len(dest_bytes) > 0:
        tmp_arch = dest_dir / f".{dest_name}.ps028_arch_stg_{os.getpid()}_{secrets.token_hex(6)}.tmp"
        try:
            arch_fd = os.open(str(tmp_arch), os.O_CREAT | os.O_EXCL | os.O_WRONLY | nofollow_flag, 0o644)
        except OSError as exc:
            sys.stderr.write(f"[ERROR] Failed exclusive creation of archive staging file {tmp_arch}: {exc}\n")
            sys.exit(1)

        st_ta = os.fstat(arch_fd)
        arch_spec = f"{tmp_arch}|{st_ta.st_dev}|{st_ta.st_ino}"
        update_state_created_temps([arch_spec])

        if is_test and os.environ.get("PS028_TEST_KILL_AT") == "DURING_ARCHIVE_CREATE":
            os.close(arch_fd)
            sys.stderr.write(f"[TEST_SIGKILL] Delivering SIGKILL at DURING_ARCHIVE_CREATE (tmp={tmp_arch})\n")
            os.kill(os.getppid(), 9)
            os.kill(os.getpid(), 9)

        print(f"[INFO] Staging archive of existing destination log to {tmp_arch} before publication...")
        try:
            if is_test and os.environ.get("PS028_TEST_FAIL_ARCHIVE_COPY") == "1":
                raise OSError("Simulated archive copy write error")
            mv_data = memoryview(dest_bytes)
            if is_test and os.environ.get("PS028_TEST_KILL_AT") == "DURING_ARCHIVE_COPY":
                partial_len = max(1, len(dest_bytes) // 2)
                w_part = 0
                while w_part < partial_len:
                    w_part += os.write(arch_fd, mv_data[w_part:partial_len])
                os.fsync(arch_fd)
                os.close(arch_fd)
                sys.stderr.write(f"[TEST_SIGKILL] Delivering SIGKILL at DURING_ARCHIVE_COPY (tmp={tmp_arch})\n")
                os.kill(os.getppid(), 9)
                os.kill(os.getpid(), 9)

            written = 0
            while written < len(dest_bytes):
                written += os.write(arch_fd, mv_data[written:])
            os.fchmod(arch_fd, 0o644)
            if not is_test and os.geteuid() == 0:
                os.fchown(arch_fd, 0, 0)
            os.fsync(arch_fd)
        except OSError as exc:
            os.close(arch_fd)
            if tmp_arch.exists() and not tmp_arch.is_symlink():
                tmp_arch.unlink(missing_ok=True)
            update_state_created_temps([])
            sys.stderr.write(f"[ERROR] Failed copying archive {tmp_arch}: {exc}\n")
            sys.exit(1)
        os.close(arch_fd)

        # Verify staged archive byte-for-byte + SHA-256 before publication
        fd_av = os.open(str(tmp_arch), os.O_RDONLY | nofollow_flag)
        try:
            st_av = os.fstat(fd_av)
            if (st_av.st_dev, st_av.st_ino) != (st_ta.st_dev, st_ta.st_ino):
                sys.stderr.write(f"[ERROR] Archive staging inode changed during verification: {tmp_arch}\n")
                sys.exit(1)
            av_buf = bytearray()
            while True:
                c = os.read(fd_av, 65536)
                if not c:
                    break
                av_buf.extend(c)
            av_bytes = bytes(av_buf)
        finally:
            os.close(fd_av)
        if is_test and os.environ.get("PS028_TEST_CORRUPT_ARCHIVE_SHA") == "1":
            av_bytes = b"CORRUPTED_ARCHIVE_BYTES"
        if av_bytes != dest_bytes or hashlib.sha256(av_bytes).hexdigest() != dest_sha:
            sys.stderr.write(f"[ERROR] Archive byte-for-byte / SHA-256 verification failed for {tmp_arch}\n")
            sys.exit(1)

        if is_test and os.environ.get("PS028_TEST_KILL_AT") == "DURING_ARCHIVE_VERIFY":
            sys.stderr.write(f"[TEST_SIGKILL] Delivering SIGKILL at DURING_ARCHIVE_VERIFY (tmp={tmp_arch})\n")
            os.kill(os.getppid(), 9)
            os.kill(os.getpid(), 9)

        sync_dir_strict(dest_dir)

        if is_test and os.environ.get("PS028_TEST_KILL_AT") == "DURING_ARCHIVE_PUBLISH":
            sys.stderr.write(f"[TEST_SIGKILL] Delivering SIGKILL at DURING_ARCHIVE_PUBLISH (tmp={tmp_arch})\n")
            os.kill(os.getppid(), 9)
            os.kill(os.getpid(), 9)

        # Publish atomically no-clobber into the 64 bounded deterministic slots
        arch_path = None
        if not (is_test and os.environ.get("PS028_TEST_FAIL_ARCHIVE_COLLISION") == "1"):
            for seq in range(1, 65):
                cand = dest_dir / f"{dest_name}.legacy_archive_{seq:04d}"
                if os.path.islink(str(cand)):
                    continue
                try:
                    os.link(str(tmp_arch), str(cand))
                    arch_path = cand
                    break
                except FileExistsError:
                    continue
        if arch_path is None:
            sys.stderr.write(
                f"[ERROR] Archive-name collision: unable to allocate unique no-clobber archive path across 64 slots for {dest_path}\n"
            )
            sys.exit(1)

        try:
            os.unlink(str(tmp_arch))
        except FileNotFoundError:
            pass
        update_state_created_temps([])
        sync_dir_strict(dest_dir)
        print(f"[OK] Verified no-clobber archive: {arch_path}")

        if is_test and os.environ.get("PS028_TEST_KILL_AT") == "AFTER_ARCHIVE_PUBLISH":
            sys.stderr.write(f"[TEST_SIGKILL] Delivering SIGKILL at AFTER_ARCHIVE_PUBLISH (arch={arch_path})\n")
            os.kill(os.getppid(), 9)
            os.kill(os.getpid(), 9)

    # Test hook simulating source file changing concurrently before copy
    if is_test and os.environ.get("PS028_TEST_SIMULATE_SRC_LOG_CHANGE") == "1":
        src_path.write_bytes(src_bytes + b"MODIFIED_CONCURRENTLY\n")

    # Immediately re-validate source log before copying (Item 4B)
    st_src_recheck, src_bytes_recheck, src_sha_recheck = inspect_log_strict(src_path, f"legacy source log lab/{src_name}")
    if (
        st_src_recheck is None
        or (st_src_recheck.st_dev, st_src_recheck.st_ino) != (st_src.st_dev, st_src.st_ino)
        or src_sha_recheck != src_sha
        or src_bytes_recheck != src_bytes
    ):
        sys.stderr.write(f"[ERROR] Source log {src_path} changed during migration! Aborting safely without overwriting destination.\n")
        sys.exit(1)

    # Create unique temporary file exclusively and track exact path|dev|ino (Item 4C, 4K)
    tmp_path = dest_dir / f".{dest_name}.ps028_mig_{os.getpid()}_{secrets.token_hex(6)}.tmp"
    try:
        tmp_fd = os.open(str(tmp_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY | nofollow_flag, 0o644)
    except OSError as exc:
        sys.stderr.write(f"[ERROR] Failed exclusive creation of temporary log copy {tmp_path}: {exc}\n")
        sys.exit(1)
    st_tmp = os.fstat(tmp_fd)
    update_state_created_temps([f"{tmp_path}|{st_tmp.st_dev}|{st_tmp.st_ino}"])

    try:
        if is_test and os.environ.get("PS028_TEST_FAIL_TMP_COPY") == "1":
            raise OSError("Simulated temporary copy write failure")
        mv_src = memoryview(src_bytes)
        w = 0
        while w < len(src_bytes):
            w += os.write(tmp_fd, mv_src[w:])
        os.fchmod(tmp_fd, 0o644)
        if not is_test and os.geteuid() == 0:
            os.fchown(tmp_fd, 0, 0)
        os.fsync(tmp_fd)
    except OSError as exc:
        os.close(tmp_fd)
        sys.stderr.write(f"[ERROR] Temporary log copy write failed for {tmp_path}: {exc}\n")
        sys.exit(1)
    os.close(tmp_fd)

    # Verify temporary copy SHA-256 against source SHA-256 (Item 4D)
    fd_tv = os.open(str(tmp_path), os.O_RDONLY | nofollow_flag)
    try:
        tv_buf = bytearray()
        while True:
            c = os.read(fd_tv, 65536)
            if not c:
                break
            tv_buf.extend(c)
        tv_bytes = bytes(tv_buf)
    finally:
        os.close(fd_tv)
    tmp_sha = hashlib.sha256(tv_bytes).hexdigest()
    if tmp_sha != src_sha or tv_bytes != src_bytes:
        sys.stderr.write(f"[ERROR] Temporary copy SHA-256 mismatch for {tmp_path} (expected {src_sha}, got {tmp_sha})\n")
        sys.exit(1)

    # Interrupt / SIGKILL boundary inside migration before atomic replacement
    if is_test and os.environ.get("PS028_TEST_KILL_AT") == "DURING_LOG_MIGRATION":
        sys.stderr.write(f"[TEST_SIGKILL] Delivering SIGKILL at DURING_LOG_MIGRATION (tmp={tmp_path})\n")
        os.kill(os.getppid(), 9)
        os.kill(os.getpid(), 9)
    if is_test and os.environ.get("PS028_TEST_INTERRUPT_DURING_MIGRATION") == "1":
        sys.stderr.write(f"[ERROR] Simulated interrupted migration before atomic replace (tmp={tmp_path})\n")
        sys.exit(1)

    # Test hook simulating destination modification right before final replacement
    if is_test and os.environ.get("PS028_TEST_SIMULATE_DEST_CHANGE_PRE_REPLACE") == "1":
        if dest_path.exists():
            dest_path.write_bytes(dest_path.read_bytes() + b"RACE_MOD_PRE_REPLACE\n")
        else:
            dest_path.write_bytes(b"UNEXPECTED_DEST_PRE_REPLACE\n")

    # Final destination pre-replacement snapshot check & replacement (Item 6)
    verify_dest_matches_initial(dest_path, expected_dest_state, "pre-replacement")
    if not expected_dest_state.get("exists", False):
        try:
            os.link(str(tmp_path), str(dest_path))
        except FileExistsError:
            sys.stderr.write(
                f"[ERROR] Destination log {dest_path} unexpectedly appeared at atomic no-clobber replacement! Aborting safely.\n"
            )
            sys.exit(1)
        try:
            os.unlink(str(tmp_path))
        except FileNotFoundError:
            pass
    else:
        os.replace(str(tmp_path), str(dest_path))

    update_state_created_temps([])
    sync_dir_strict(dest_dir)
    print(f"[OK] Successfully migrated and verified log: {dest_path} (SHA-256: {tmp_sha})")
' "${TARGET_DIR}" "${RUNTIME_DIRS[1]}" "${STATE_FILE}" "${AUDIT_ROOT_FLAG}" "${IS_TEST_FIXTURE}" "${MIGRATION_PLAN_B64:-}"
    fi
fi

# 1. Create root-owned staging directory on the same filesystem
if [[ ! -d "${TARGET_PARENT}" ]]; then
    mkdir -p "${TARGET_PARENT}"
    chmod 0755 "${TARGET_PARENT}"
    if [[ "${IS_TEST_FIXTURE}" -eq 0 && "$(id -u)" -eq 0 ]]; then
        chown root:root "${TARGET_PARENT}"
    fi
fi

STAGING_DIR="$(mktemp -d "${TARGET_PARENT}/.ps028_staging_XXXXXX")"
chmod 0700 "${STAGING_DIR}"
if [[ "${IS_TEST_FIXTURE}" -eq 0 && "$(id -u)" -eq 0 ]]; then
    chown root:root "${STAGING_DIR}"
fi

echo "[INFO] Staging new helper build from immutable Git object tree in: ${STAGING_DIR}..."

# 2. Build directory layout inside staging
mkdir -p "${STAGING_DIR}/lab/www"

# 3. Extract executable helper and modules directly from immutable Git object tree (Section F)
extract_git_blob() {
    local git_rel="$1"
    local dest_path="$2"
    local mode="$3"

    local obj_type
    obj_type="$(git -C "${REPO_ROOT}" cat-file -t "${COMMIT_SHA}:${git_rel}" 2>/dev/null || true)"
    if [[ "${obj_type}" != "blob" ]]; then
        echo "[ERROR] Git object ${COMMIT_SHA}:${git_rel} is not a regular blob (type: '${obj_type}'). Refusing to deploy non-blob object." >&2
        exit 1
    fi

    git -C "${REPO_ROOT}" cat-file -p "${COMMIT_SHA}:${git_rel}" > "${dest_path}"
    chmod "${mode}" "${dest_path}"

    local extracted_h exp_h
    extracted_h="$(sha256sum "${dest_path}" | cut -d' ' -f1)"
    exp_h="$(git -C "${REPO_ROOT}" cat-file -p "${COMMIT_SHA}:${git_rel}" | sha256sum | cut -d' ' -f1)"
    if [[ "${extracted_h}" != "${exp_h}" ]]; then
        echo "[ERROR] Extracted payload hash mismatch for ${git_rel}: extracted=${extracted_h}, expected=${exp_h}" >&2
        exit 1
    fi
}

extract_git_blob "lab/privileged_helper.py" "${STAGING_DIR}/privileged_helper.py" 0750

touch "${STAGING_DIR}/lab/__init__.py"
chmod 0644 "${STAGING_DIR}/lab/__init__.py"

for mod in "${MODULES[@]}"; do
    target_mode="0644"
    if [[ "${mod}" == "dns_server.py" ]]; then
        target_mode="0750"
    fi
    extract_git_blob "lab/${mod}" "${STAGING_DIR}/lab/${mod}" "${target_mode}"
done

for sf in "${STATIC_FILES[@]}"; do
    extract_git_blob "lab/${sf}" "${STAGING_DIR}/lab/${sf}" 0644
done

if [[ "${IS_TEST_FIXTURE}" -eq 0 && "$(id -u)" -eq 0 ]]; then
    chown -R root:root "${STAGING_DIR}"
fi
chmod 0755 "${STAGING_DIR}"
chmod 0755 "${STAGING_DIR}/lab"
chmod 0755 "${STAGING_DIR}/lab/www"

# 4. Generate new deployment manifest using exact source commit SHA
echo "[INFO] Generating new deployment manifest with release SHA ${COMMIT_SHA}..."
MANIFEST_STAGING="${STAGING_DIR}/deployment_manifest.json"
python3 -c '
import sys, json, hashlib, os
from pathlib import Path

staging_dir = Path(sys.argv[1])
commit_sha = sys.argv[2]
target_dir_str = sys.argv[3]

files_record = []
for p in sorted(staging_dir.rglob("*")):
    if p.is_file() and p.name != "deployment_manifest.json":
        rel = str(p.relative_to(staging_dir))
        if rel.startswith("lab/__pycache__/") or rel == "lab/__pycache__" or rel.startswith("__pycache__/") or rel == "__pycache__":
            continue
        h = hashlib.sha256(p.read_bytes()).hexdigest()
        mode = f"{p.stat().st_mode & 0o777:04o}"
        files_record.append({"path": rel, "sha256": h, "mode": mode})

manifest = {
    "release_sha": commit_sha,
    "target_dir": target_dir_str,
    "file_count": len(files_record),
    "files": files_record
}

with open(staging_dir / "deployment_manifest.json", "w", encoding="utf-8") as f:
    json.dump(manifest, f, indent=2)
' "${STAGING_DIR}" "${COMMIT_SHA}" "${TARGET_DIR}"

chmod 0644 "${MANIFEST_STAGING}"
if [[ "${IS_TEST_FIXTURE}" -eq 0 && "$(id -u)" -eq 0 ]]; then
    chown root:root "${MANIFEST_STAGING}"
fi

# 5. Generate sudoers rule in temporary staging location and run visudo -cf
echo "[INFO] Staging sudoers drop-in and verifying syntax..."
STAGING_SUDOERS="$(mktemp "${SUDOERS_PARENT}/.ps028_sudoers_stg_XXXXXX")"

cat > "${STAGING_SUDOERS}" << EOF
# /etc/sudoers.d/ps028-helper
# PS-028 Hardened Non-Interactive Sudoers Rules
# Deployed: $(date -u +"%Y-%m-%dT%H:%M:%SZ")
# Release SHA: ${COMMIT_SHA}

User_Alias PS028_OPERATOR = ${OPERATING_USER}

PS028_OPERATOR ALL=(root) NOPASSWD: /usr/bin/python3 -I ${TARGET_DIR}/privileged_helper.py apply-scenario *
PS028_OPERATOR ALL=(root) NOPASSWD: /usr/bin/python3 -I ${TARGET_DIR}/privileged_helper.py apply-n3-impairment *
PS028_OPERATOR ALL=(root) NOPASSWD: /usr/bin/python3 -I ${TARGET_DIR}/privileged_helper.py restore-baseline *
PS028_OPERATOR ALL=(root) NOPASSWD: /usr/bin/python3 -I ${TARGET_DIR}/privileged_helper.py apply-dns *
PS028_OPERATOR ALL=(root) NOPASSWD: /usr/bin/python3 -I ${TARGET_DIR}/privileged_helper.py restore-dns *
PS028_OPERATOR ALL=(root) NOPASSWD: /usr/bin/python3 -I ${TARGET_DIR}/privileged_helper.py verify-baseline *
PS028_OPERATOR ALL=(root) NOPASSWD: /usr/bin/python3 -I ${TARGET_DIR}/privileged_helper.py start-capture *
PS028_OPERATOR ALL=(root) NOPASSWD: /usr/bin/python3 -I ${TARGET_DIR}/privileged_helper.py stop-capture *
PS028_OPERATOR ALL=(root) NOPASSWD: /usr/bin/python3 -I ${TARGET_DIR}/privileged_helper.py check-auth
PS028_OPERATOR ALL=(root) NOPASSWD: /usr/bin/python3 -I ${TARGET_DIR}/privileged_helper.py verify-installation
PS028_OPERATOR ALL=(root) NOPASSWD: /usr/bin/python3 -I ${TARGET_DIR}/privileged_helper.py setup-s5-counters *
PS028_OPERATOR ALL=(root) NOPASSWD: /usr/bin/python3 -I ${TARGET_DIR}/privileged_helper.py read-s5-counters *
PS028_OPERATOR ALL=(root) NOPASSWD: /usr/bin/python3 -I ${TARGET_DIR}/privileged_helper.py measure-s5 *
PS028_OPERATOR ALL=(root) NOPASSWD: /usr/bin/python3 -I ${TARGET_DIR}/privileged_helper.py probe-dns *
PS028_OPERATOR ALL=(root) NOPASSWD: /usr/bin/python3 -I ${TARGET_DIR}/privileged_helper.py probe-ping *
PS028_OPERATOR ALL=(root) NOPASSWD: /usr/bin/python3 -I ${TARGET_DIR}/privileged_helper.py probe-http *
PS028_OPERATOR ALL=(root) NOPASSWD: /usr/bin/python3 -I ${TARGET_DIR}/privileged_helper.py probe-tcp-connect *
PS028_OPERATOR ALL=(root) NOPASSWD: /usr/bin/python3 -I ${TARGET_DIR}/privileged_helper.py launch-snap-browser *
PS028_OPERATOR ALL=(root) NOPASSWD: /usr/bin/python3 -I ${TARGET_DIR}/privileged_helper.py start-nginx *
PS028_OPERATOR ALL=(root) NOPASSWD: /usr/bin/python3 -I ${TARGET_DIR}/privileged_helper.py stop-nginx *
PS028_OPERATOR ALL=(root) NOPASSWD: /usr/bin/python3 -I ${TARGET_DIR}/privileged_helper.py status-nginx *
PS028_OPERATOR ALL=(root) NOPASSWD: /usr/bin/python3 -I ${TARGET_DIR}/privileged_helper.py start-dns *
PS028_OPERATOR ALL=(root) NOPASSWD: /usr/bin/python3 -I ${TARGET_DIR}/privileged_helper.py stop-dns *
PS028_OPERATOR ALL=(root) NOPASSWD: /usr/bin/python3 -I ${TARGET_DIR}/privileged_helper.py status-dns *
PS028_OPERATOR ALL=(root) NOPASSWD: /usr/bin/python3 -I ${TARGET_DIR}/privileged_helper.py reload-dns *
EOF

if [[ "${IS_TEST_FIXTURE}" -eq 1 && "${PS028_TEST_CORRUPT_SUDOERS:-0}" -eq 1 ]]; then
    echo "CORRUPT SYNTAX" >> "${STAGING_SUDOERS}"
fi

chmod 0440 "${STAGING_SUDOERS}"
if [[ "${IS_TEST_FIXTURE}" -eq 0 && "$(id -u)" -eq 0 ]]; then
    chown root:root "${STAGING_SUDOERS}"
fi

if ! visudo -cf "${STAGING_SUDOERS}"; then
    echo "[ERROR] Staged sudoers failed visudo validation. Aborting before activation." >&2
    exit 1
fi

NEW_SUDOERS_SHA256="$(sha256sum "${STAGING_SUDOERS}" | awk '{print $1}')"
if ! sync "${STAGING_SUDOERS}"; then
    echo "[ERROR] Checked file synchronization failed on staging sudoers: ${STAGING_SUDOERS}" >&2
    exit 1
fi
if ! sync "${SUDOERS_PARENT}"; then
    echo "[ERROR] Checked parent directory synchronization failed on sudoers parent: ${SUDOERS_PARENT}" >&2
    exit 1
fi

set_tx_state "STAGING_COMPLETED"
check_test_kill_boundary "AFTER_STAGING_COMPLETED"

# ------------------------------------------------------------------------------
# Pre-Activation External Lab Lock Creation & Exclusive Hold (FD 202)
# ------------------------------------------------------------------------------
PROD_LOCK_ARG=""
if [[ "${HAVE_RUNTIME_DIRS}" -eq 1 && -n "${RUNTIME_DIRS[0]:-}" && -d "${RUNTIME_DIRS[0]}" ]]; then
    PROD_LOCK_FILE="${RUNTIME_DIRS[0]}/lab.lock"
    PROD_LOCK_ARG="${PROD_LOCK_FILE}"
    if [[ "${EXTERNAL_LOCK_HELD:-0}" -eq 0 ]]; then
        if [[ -L "${PROD_LOCK_FILE}" ]]; then
            echo "[ERROR] External lab lock is a symlink: ${PROD_LOCK_FILE}" >&2
            exit 1
        fi
        if [[ ! -e "${PROD_LOCK_FILE}" ]]; then
            lock_dev_ino="$(python3 -B -c '
import os, sys, errno
from pathlib import Path

lock_p = Path(sys.argv[1])
is_test = (sys.argv[2] == "1")
nofollow_flag = getattr(os, "O_NOFOLLOW", 0)

fd = os.open(str(lock_p), os.O_CREAT | os.O_EXCL | os.O_WRONLY | nofollow_flag, 0o644)
try:
    os.fchmod(fd, 0o644)
    if not is_test and os.geteuid() == 0:
        os.fchown(fd, 0, 0)
    os.fsync(fd)
    st = os.fstat(fd)
    print(f"{st.st_dev} {st.st_ino}")
finally:
    os.close(fd)

dfd = os.open(str(lock_p.parent), os.O_RDONLY | nofollow_flag)
try:
    os.fsync(dfd)
except OSError as exc:
    if exc.errno != errno.EINVAL:
        raise
finally:
    os.close(dfd)
' "${PROD_LOCK_FILE}" "${IS_TEST_FIXTURE}")" || {
                echo "[ERROR] Failed pre-activation external lab lock preparation at ${PROD_LOCK_FILE}. Rolling back..." >&2
                cleanup_and_rollback "LOCK_PREP_FAILED"
            }
            CREATED_LOCK_FILE="${PROD_LOCK_FILE}"
            read -r CREATED_LOCK_DEV CREATED_LOCK_INO <<< "${lock_dev_ino}"
            set_tx_state "${TX_STATE}"
        fi

        exec 202<"${PROD_LOCK_FILE}"
        python3 -B -c '
import os, sys, stat
lp = sys.argv[1]
exp_dev = sys.argv[2]
exp_ino = sys.argv[3]
st202 = os.fstat(202)
if not stat.S_ISREG(st202.st_mode) or (st202.st_mode & 0o7777) != 0o644:
    sys.stderr.write(f"[ERROR] External lock descriptor 202 invalid mode/type: {lp}\n")
    sys.exit(1)
if exp_dev.isdigit() and exp_ino.isdigit():
    if (st202.st_dev, st202.st_ino) != (int(exp_dev), int(exp_ino)):
        sys.stderr.write(f"[ERROR] External lock inode mismatch vs created lock: {lp}\n")
        sys.exit(1)
fd_nf = os.open(lp, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
try:
    st_nf = os.fstat(fd_nf)
    if (st202.st_dev, st202.st_ino) != (st_nf.st_dev, st_nf.st_ino):
        sys.stderr.write(f"[ERROR] External lock inode mismatch (race detected): {lp}\n")
        sys.exit(1)
finally:
    os.close(fd_nf)
' "${PROD_LOCK_FILE}" "${CREATED_LOCK_DEV:-}" "${CREATED_LOCK_INO:-}"
        if ! flock -n 202; then
            echo "[ERROR] External lab lock ${PROD_LOCK_FILE} became held before activation. Rolling back..." >&2
            cleanup_and_rollback "LOCK_PREP_FAILED"
        fi
        EXTERNAL_LOCK_HELD=1
        echo "[INFO] Acquired exclusive hold on external lab lock (FD 202) before exposing activated installation."
        check_test_kill_boundary "AFTER_EXTERNAL_LOCK_ACQUIRED"
    fi
fi

# ------------------------------------------------------------------------------
# Same-Inode Legacy Lock Handoff into Staging (Before TARGET_DIR -> BACKUP_DIR)
# ------------------------------------------------------------------------------
if [[ "${IS_UPGRADE}" -eq 1 && ( -e "${TARGET_DIR}/lab/.lab.lock" || -e "${TARGET_DIR}/lab/.verify_dns.lock" ) ]]; then
    python3 -B -c '
import errno, os, pwd, stat, sys
from pathlib import Path

target_dir = Path(sys.argv[1])
dst_lab = Path(sys.argv[2]) / "lab"
audit_root = (sys.argv[3] == "1")
legacy_held = (sys.argv[4] == "1")
verify_dns_held = (sys.argv[5] == "1")
nofollow = getattr(os, "O_NOFOLLOW", 0)

for lock_name, lock_fd, is_held in ((".lab.lock", 201, legacy_held), (".verify_dns.lock", 203, verify_dns_held)):
    src_lock = target_dir / "lab" / lock_name
    dst_lock = dst_lab / lock_name
    if not os.path.lexists(str(src_lock)):
        continue
    if os.path.islink(str(src_lock)):
        sys.stderr.write(f"[ERROR] Legacy lock handoff refused: source is symlink ({src_lock})\n")
        sys.exit(1)
    try:
        st_src = os.lstat(str(src_lock))
    except OSError as exc:
        sys.stderr.write(f"[ERROR] Legacy lock handoff stat failed on {src_lock}: {exc}\n")
        sys.exit(1)
    if stat.S_ISLNK(st_src.st_mode) or not stat.S_ISREG(st_src.st_mode):
        sys.stderr.write(f"[ERROR] Legacy lock handoff refused: source is not regular file ({src_lock})\n")
        sys.exit(1)
    if st_src.st_nlink != 1:
        sys.stderr.write(f"[ERROR] Legacy lock handoff refused: invalid hardlink count {st_src.st_nlink} on {src_lock}\n")
        sys.exit(1)
    if (st_src.st_mode & 0o022) or (st_src.st_mode & 0o7000) or (st_src.st_mode & 0o777) not in (0o644, 0o640, 0o600):
        sys.stderr.write(f"[ERROR] Legacy lock handoff refused: unsafe mode {oct(st_src.st_mode & 0o7777)} on {src_lock}\n")
        sys.exit(1)
    if audit_root:
        allowed = {(0, 0)}
        try:
            sv_pw = pwd.getpwnam("ps028-sv")
            allowed.add((sv_pw.pw_uid, sv_pw.pw_gid))
        except Exception:
            pass
        if (st_src.st_uid, st_src.st_gid) not in allowed:
            sys.stderr.write(f"[ERROR] Legacy lock handoff refused: unexpected owner UID={st_src.st_uid}, GID={st_src.st_gid}\n")
            sys.exit(1)
    if is_held:
        st_fd = os.fstat(lock_fd)
        if (st_fd.st_dev, st_fd.st_ino) != (st_src.st_dev, st_src.st_ino):
            sys.stderr.write(f"[ERROR] Legacy lock handoff refused: source lock inode differs from FD {lock_fd}.\n")
            sys.exit(1)

    if os.path.lexists(str(dst_lock)):
        sys.stderr.write(f"[ERROR] Unexpected pre-existing file at staging legacy lock path: {dst_lock}\n")
        sys.exit(1)
    st_dst_lab = os.lstat(str(dst_lab))
    if stat.S_ISLNK(st_dst_lab.st_mode) or not stat.S_ISDIR(st_dst_lab.st_mode):
        sys.stderr.write(f"[ERROR] Staging lab directory invalid for legacy lock handoff: {dst_lab}\n")
        sys.exit(1)
    if st_src.st_dev != st_dst_lab.st_dev:
        sys.stderr.write("[ERROR] Legacy lock handoff requires TARGET_DIR and STAGING_DIR on same filesystem.\n")
        sys.exit(1)

    os.link(str(src_lock), str(dst_lock))

    st_src_post = os.lstat(str(src_lock))
    st_dst_post = os.lstat(str(dst_lock))
    if (
        stat.S_ISLNK(st_dst_post.st_mode)
        or not stat.S_ISREG(st_dst_post.st_mode)
        or stat.S_ISLNK(st_src_post.st_mode)
        or not stat.S_ISREG(st_src_post.st_mode)
        or (st_dst_post.st_dev, st_dst_post.st_ino) != (st_src.st_dev, st_src.st_ino)
        or (st_src_post.st_dev, st_src_post.st_ino) != (st_src.st_dev, st_src.st_ino)
        or (st_dst_post.st_mode & 0o7777) != (st_src.st_mode & 0o7777)
        or st_dst_post.st_uid != st_src.st_uid
        or st_dst_post.st_gid != st_src.st_gid
    ):
        sys.stderr.write(f"[ERROR] Legacy lock handoff post-link validation failed for {lock_name}.\n")
        sys.exit(1)
    print(f"[INFO] Preserved legacy lock {lock_name} inode ({st_dst_post.st_dev}:{st_dst_post.st_ino}) into staging via no-clobber link.")

dfd = os.open(str(dst_lab), os.O_RDONLY | nofollow)
try:
    os.fsync(dfd)
except OSError as exc:
    if exc.errno != errno.EINVAL:
        raise
finally:
    os.close(dfd)
' "${TARGET_DIR}" "${STAGING_DIR}" "${AUDIT_ROOT_FLAG}" "${LEGACY_LOCK_HELD}" "${VERIFY_DNS_LOCK_HELD:-0}"
fi

# ------------------------------------------------------------------------------
# Transactional Activation (Explicit state transitions)
# ------------------------------------------------------------------------------
ACTIVATION_STARTED=1
echo "[INFO] Activating new installation transactionally..."

if [[ "${IS_UPGRADE}" -eq 1 ]]; then
    BACKUP_DIR="${TARGET_PARENT}/.ps028_backup_$(date +%s)_$$"
    set_tx_state "TARGET_BACKUP_PREPARED"
    check_test_kill_boundary "AFTER_BACKUP_PREPARATION"

    if [[ "${IS_TEST_FIXTURE}" -eq 1 && "${PS028_TEST_INTERRUPT_PRE_TARGET_MOVE:-0}" -eq 1 ]]; then
        cleanup_and_rollback "TEST_INT_PRE_TARGET_MOVE"
    fi

    mv "${TARGET_DIR}" "${BACKUP_DIR}"
    if ! sync "${BACKUP_DIR}"; then
        echo "[ERROR] Checked synchronization failed on target backup: ${BACKUP_DIR}" >&2
        exit 1
    fi
    if ! sync "${TARGET_PARENT}"; then
        echo "[ERROR] Checked synchronization failed on target parent directory: ${TARGET_PARENT}" >&2
        exit 1
    fi
    set_tx_state "TARGET_BACKED_UP"
    check_test_kill_boundary "AFTER_TARGET_RENAME"

    if [[ "${IS_TEST_FIXTURE}" -eq 1 && "${PS028_TEST_INTERRUPT_ACTIVATION:-0}" -eq 1 ]]; then
        cleanup_and_rollback "TEST_INT"
    fi

    if ! mv "${STAGING_DIR}" "${TARGET_DIR}"; then
        echo "[ERROR] Failed to move staging directory to target path. Initiating rollback..." >&2
        mv "${BACKUP_DIR}" "${TARGET_DIR}"
        exit 1
    fi
    check_test_kill_boundary "AFTER_STAGING_TO_TARGET_RENAME"
    if ! sync "${TARGET_DIR}"; then
        echo "[ERROR] Checked synchronization failed on target directory: ${TARGET_DIR}" >&2
        exit 1
    fi
    if ! sync "${TARGET_PARENT}"; then
        echo "[ERROR] Checked synchronization failed on target parent directory: ${TARGET_PARENT}" >&2
        exit 1
    fi
    set_tx_state "TARGET_ACTIVATED"
    check_test_kill_boundary "AFTER_TARGET_ACTIVATION"

    if [[ "${IS_TEST_FIXTURE}" -eq 1 && "${PS028_TEST_INTERRUPT_POST_TARGET_ACT:-0}" -eq 1 ]]; then
        cleanup_and_rollback "TEST_INT_POST_TARGET_ACT"
    fi
else
    if [[ "${IS_TEST_FIXTURE}" -eq 1 && "${PS028_TEST_INTERRUPT_PRE_TARGET_ACT:-0}" -eq 1 ]]; then
        cleanup_and_rollback "TEST_INT_PRE_TARGET_ACT"
    fi

    mv "${STAGING_DIR}" "${TARGET_DIR}"
    if ! sync "${TARGET_DIR}"; then
        echo "[ERROR] Checked synchronization failed on target directory: ${TARGET_DIR}" >&2
        exit 1
    fi
    if ! sync "${TARGET_PARENT}"; then
        echo "[ERROR] Checked synchronization failed on target parent directory: ${TARGET_PARENT}" >&2
        exit 1
    fi
    set_tx_state "TARGET_ACTIVATED"
    check_test_kill_boundary "AFTER_TARGET_ACTIVATION"

    if [[ "${IS_TEST_FIXTURE}" -eq 1 && "${PS028_TEST_CRASH_FRESH_POST_TARGET:-0}" -eq 1 ]]; then
        cleanup_and_rollback "TEST_CRASH_FRESH_POST_TARGET"
    fi
fi

if [[ "${IS_TEST_FIXTURE}" -eq 1 ]]; then
    if [[ "${PS028_TEST_INTERRUPT_PRE_SUDOERS_ACT:-0}" -eq 1 || "${PS028_TEST_CRASH_FRESH_PRE_SUDOERS:-0}" -eq 1 ]]; then
        cleanup_and_rollback "TEST_INT_PRE_SUDOERS_ACT"
    fi
fi

mv -f "${STAGING_SUDOERS}" "${TARGET_SUDOERS}"
chmod 0440 "${TARGET_SUDOERS}"
if [[ "${IS_TEST_FIXTURE}" -eq 0 && "$(id -u)" -eq 0 ]]; then
    chown root:root "${TARGET_SUDOERS}"
fi
if ! sync "${TARGET_SUDOERS}"; then
    echo "[ERROR] Checked synchronization failed on activated sudoers: ${TARGET_SUDOERS}" >&2
    exit 1
fi
if ! sync "${SUDOERS_PARENT}"; then
    echo "[ERROR] Checked synchronization failed on sudoers parent directory: ${SUDOERS_PARENT}" >&2
    exit 1
fi

if ! visudo -cf "${TARGET_SUDOERS}"; then
    echo "[ERROR] Activated sudoers failed visudo check. Initiating rollback..." >&2
    cleanup_and_rollback "VISUDO_FAILED"
fi
set_tx_state "SUDOERS_ACTIVATED"
check_test_kill_boundary "AFTER_SUDOERS_ACTIVATION"

if [[ "${IS_TEST_FIXTURE}" -eq 1 ]]; then
    if [[ "${PS028_TEST_CRASH_POST_SUDOERS_ACT:-0}" -eq 1 || "${PS028_TEST_CRASH_FRESH_POST_SUDOERS:-0}" -eq 1 ]]; then
        cleanup_and_rollback "TEST_CRASH_POST_SUDOERS"
    fi
fi

# ------------------------------------------------------------------------------
# Post-Installation Integrity Verification (Section G)
# ------------------------------------------------------------------------------
echo "[INFO] Running post-installation integrity verification..."
check_test_kill_boundary "DURING_POST_VERIFICATION"

VERIFY_ROOT_FLAG="1"
if [[ "${IS_TEST_FIXTURE}" -eq 1 ]]; then
    VERIFY_ROOT_FLAG="0"
elif [[ "$(id -u)" -ne 0 ]]; then
    VERIFY_ROOT_FLAG="0"
fi

POST_VERIFY_SUCCESS=1
if ! python3 -B -c '
import sys, json, hashlib, os, subprocess, importlib.util, marshal, stat
from pathlib import Path

target_dir = Path(sys.argv[1])
verify_root = (sys.argv[2] == "1")
target_sudoers = Path(sys.argv[3])
exp_sud_sha = sys.argv[4].strip()
prod_lock_str = sys.argv[5].strip() if len(sys.argv) > 5 else ""
is_test = (sys.argv[6] == "1") if len(sys.argv) > 6 else False
legacy_held = (sys.argv[7] == "1") if len(sys.argv) > 7 else False

def norm_mode(m):
    if isinstance(m, int):
        return f"{m:04o}"
    s = str(m).strip()
    if s.startswith("0o"):
        s = s[2:]
    try:
        return f"{int(s, 8):04o}"
    except Exception:
        return str(m)

manifest_file = target_dir / "deployment_manifest.json"
if not manifest_file.is_file() or manifest_file.is_symlink():
    sys.exit(1)

with open(manifest_file, "r", encoding="utf-8") as f:
    manifest = json.load(f)

expected_files = {
    "privileged_helper.py": "0750",
    "lab/__init__.py": "0644",
    "lab/identity.py": "0644",
    "lab/concurrency.py": "0644",
    "lab/impair.py": "0644",
    "lab/run_trial.py": "0644",
    "lab/analyze.py": "0644",
    "lab/teardown.py": "0644",
    "lab/scenarios.yaml": "0644",
    "lab/dns_config.json": "0644",
    "lab/dns_server.py": "0750",
    "lab/cl_resolv.conf": "0644",
    "lab/nginx.conf": "0644",
    "lab/www/index.html": "0644",
}

raw_files = manifest.get("files", [])
if not isinstance(raw_files, list) or len(raw_files) != 14:
    sys.exit(1)

seen = {}
for item in raw_files:
    p_str = item.get("path", "")
    if not p_str or p_str in seen or p_str not in expected_files:
        sys.exit(1)
    if norm_mode(item.get("mode")) != expected_files[p_str]:
        sys.exit(1)
    seen[p_str] = item

for rel_p, exp_mode in expected_files.items():
    fp = target_dir / rel_p
    if not fp.is_file() or fp.is_symlink():
        sys.exit(1)
    st = fp.stat()
    if verify_root and (st.st_uid != 0 or st.st_gid != 0):
        sys.exit(1)
    act_mode = norm_mode(st.st_mode & 0o777)
    if act_mode != exp_mode:
        sys.exit(1)
    act_h = hashlib.sha256(fp.read_bytes()).hexdigest()
    if act_h != seen[rel_p]["sha256"]:
        sys.exit(1)

# Check active sudoers file
if not target_sudoers.is_file() or target_sudoers.is_symlink():
    sys.exit(1)
st_sud = target_sudoers.stat()
if (st_sud.st_mode & 0o777) != 0o440:
    sys.exit(1)
if verify_root and (st_sud.st_uid != 0 or st_sud.st_gid != 0):
    sys.exit(1)
if exp_sud_sha:
    act_sud_sha = hashlib.sha256(target_sudoers.read_bytes()).hexdigest()
    if act_sud_sha != exp_sud_sha:
        sys.exit(1)
vis = subprocess.run(["visudo", "-cf", str(target_sudoers)], capture_output=True)
if vis.returncode != 0:
    sys.exit(1)

# Strict pre-COMMITTED verification of external lab lock file (Item 9)
if prod_lock_str:
    lp = Path(prod_lock_str)
    try:
        st_l = os.lstat(str(lp))
    except OSError:
        sys.stderr.write(f"[ERROR] External lab lock missing in post-verification: {lp}\n")
        sys.exit(1)
    if stat.S_ISLNK(st_l.st_mode) or os.path.islink(str(lp)) or not stat.S_ISREG(st_l.st_mode):
        sys.stderr.write(f"[ERROR] External lab lock is not a regular non-symlink file: {lp}\n")
        sys.exit(1)
    if (st_l.st_mode & 0o7777) != 0o644:
        sys.stderr.write(f"[ERROR] External lab lock unsafe mode {oct(st_l.st_mode & 0o7777)} (expected strictly 0o644): {lp}\n")
        sys.exit(1)
    chk_uid = os.environ.get("PS028_TEST_LOCK_FILE_UID") if (is_test and not verify_root) else None
    chk_gid = os.environ.get("PS028_TEST_LOCK_FILE_GID") if (is_test and not verify_root) else None
    if verify_root and (st_l.st_uid != 0 or st_l.st_gid != 0):
        sys.stderr.write(f"[ERROR] External lab lock not owned by root:root: {lp}\n")
        sys.exit(1)
    if chk_uid and int(chk_uid) != 0:
        sys.stderr.write(f"[ERROR] External lab lock wrong UID {chk_uid}: {lp}\n")
        sys.exit(1)
    if chk_gid and int(chk_gid) != 0:
        sys.stderr.write(f"[ERROR] External lab lock wrong GID {chk_gid}: {lp}\n")
        sys.exit(1)
    fd_l = os.open(str(lp), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        st_fd = os.fstat(fd_l)
        if (st_fd.st_dev, st_fd.st_ino) != (st_l.st_dev, st_l.st_ino):
            sys.stderr.write(f"[ERROR] External lab lock inode identity mismatch: {lp}\n")
            sys.exit(1)
        if lp.resolve() != (lp.parent.resolve() / lp.name):
            sys.stderr.write(f"[ERROR] External lab lock path identity mismatch: {lp}\n")
            sys.exit(1)
    finally:
        os.close(fd_l)

# Verify preserved legacy lock inodes inside activated target if present
verify_dns_held = (len(sys.argv) > 8 and sys.argv[8] == "1")
for lock_name, lock_fd, is_held in ((".lab.lock", 201, legacy_held), (".verify_dns.lock", 203, verify_dns_held)):
    tgt_legacy_lock = target_dir / "lab" / lock_name
    if os.path.lexists(str(tgt_legacy_lock)):
        if os.path.islink(str(tgt_legacy_lock)):
            sys.stderr.write(f"[ERROR] Legacy lock in activated target is a symlink: {tgt_legacy_lock}\n")
            sys.exit(1)
        st_tl = os.lstat(str(tgt_legacy_lock))
        if not stat.S_ISREG(st_tl.st_mode) or (st_tl.st_mode & 0o022) or (st_tl.st_mode & 0o7000) or (st_tl.st_mode & 0o777) not in (0o644, 0o640, 0o600):
            sys.stderr.write(f"[ERROR] Legacy lock in activated target has unsafe type/mode: {tgt_legacy_lock}\n")
            sys.exit(1)
        if is_held:
            st_fd_v = os.fstat(lock_fd)
            if (st_tl.st_dev, st_tl.st_ino) != (st_fd_v.st_dev, st_fd_v.st_ino):
                sys.stderr.write(f"[ERROR] Legacy lock in activated target inode mismatch vs FD {lock_fd}: {tgt_legacy_lock}\n")
                sys.exit(1)
' "${TARGET_DIR}" "${VERIFY_ROOT_FLAG}" "${TARGET_SUDOERS}" "${NEW_SUDOERS_SHA256}" "${PROD_LOCK_ARG}" "${IS_TEST_FIXTURE}" "${LEGACY_LOCK_HELD}" "${VERIFY_DNS_LOCK_HELD:-0}"; then
    POST_VERIFY_SUCCESS=0
fi

if [[ "${IS_TEST_FIXTURE}" -eq 1 && "${PS028_TEST_FAIL_POST_VERIFY:-0}" -eq 1 ]]; then
    POST_VERIFY_SUCCESS=0
fi

if [[ "${POST_VERIFY_SUCCESS}" -eq 0 ]]; then
    echo "[ERROR] Post-installation integrity verification failed! Rolling back..." >&2
    cleanup_and_rollback "POST_VERIFY_FAILED"
fi

set_tx_state "POST_VERIFY_SUCCESS"
check_test_kill_boundary "PRE_COMMITTED"

if [[ "${IS_TEST_FIXTURE}" -eq 1 && "${PS028_TEST_CRASH_PRE_COMMITTED:-0}" -eq 1 ]]; then
    cleanup_and_rollback "TEST_CRASH_PRE_COMMITTED"
fi

# ------------------------------------------------------------------------------
# Commit Ordering & Backup Cleanup (Section D)
# ------------------------------------------------------------------------------
set_tx_state "COMMITTED"
check_test_kill_boundary "POST_COMMITTED_PRE_CLEANUP"

if [[ "${IS_TEST_FIXTURE}" -eq 1 && "${PS028_TEST_CRASH_POST_COMMITTED:-0}" -eq 1 ]]; then
    exit 0
fi

if [[ "${IS_TEST_FIXTURE}" -eq 1 && "${PS028_TEST_FAIL_BACKUP_CLEANUP:-0}" -eq 1 ]]; then
    echo "[ERROR] Simulated backup cleanup failure" >&2
    exit 1
fi

check_test_kill_boundary "DURING_BACKUP_CLEANUP"

if [[ -n "${BACKUP_DIR}" && -d "${BACKUP_DIR}" ]]; then
    rm -rf "${BACKUP_DIR}"
    check_test_kill_boundary "DURING_CLEANUP_BACKUPS"
fi
if [[ -n "${BACKUP_SUDOERS}" && -f "${BACKUP_SUDOERS}" ]]; then
    rm -f "${BACKUP_SUDOERS}"
    check_test_kill_boundary "DURING_CLEANUP_SUDOERS"
fi
if [[ -n "${STAGING_SUDOERS}" && -f "${STAGING_SUDOERS}" ]]; then
    rm -f "${STAGING_SUDOERS}"
fi

rm -f "${STATE_FILE}"

# Release exclusive external and legacy lab lock holds ONLY after successful COMMITTED completion and cleanup
if [[ "${VERIFY_DNS_LOCK_HELD:-0}" -eq 1 ]]; then
    flock -u 203 2>/dev/null || true
    exec 203>&- 2>/dev/null || true
    VERIFY_DNS_LOCK_HELD=0
fi
if [[ "${EXTERNAL_LOCK_HELD:-0}" -eq 1 ]]; then
    flock -u 202 2>/dev/null || true
    exec 202>&- 2>/dev/null || true
    EXTERNAL_LOCK_HELD=0
fi
if [[ "${LEGACY_LOCK_HELD:-0}" -eq 1 ]]; then
    flock -u 201 2>/dev/null || true
    exec 201>&- 2>/dev/null || true
    LEGACY_LOCK_HELD=0
fi
flock -u 200 2>/dev/null || true
exec 200>&- 2>/dev/null || true

trap - HUP INT TERM ERR

if [[ "${IS_UPGRADE}" -eq 1 ]]; then
    echo "[SUCCESS] Hardened privileged helper upgraded successfully to ${TARGET_DIR}."
else
    echo "[SUCCESS] Hardened privileged helper deployed successfully to ${TARGET_DIR}."
fi
exit 0
