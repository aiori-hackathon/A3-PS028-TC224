#!/usr/bin/env python3
"""
PS-028 Lab Concurrency & Shared Lock Controller
Work Package A6: PS-028 Lab Hardening

Provides a shared lab-wide lock (.lab.lock) preventing concurrent scenario changes,
measurement trials, and teardown operations.
Guarantees strict safety:
- Exclusive non-blocking flock with configurable timeout
- No bypass of active locks under any circumstance
- Clean, unconditional lock release on normal exit or exception
- Process-isolated re-entrancy within the same thread
- POSIX-compliant file permissions and flock semantics
"""

import contextlib
import errno
import fcntl
import os
from pathlib import Path
import stat
import threading
import time
from typing import Optional

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
PRODUCTION_RUNTIME_DIR = Path("/run/ps028")
PRODUCTION_LAB_LOCK_FILE = PRODUCTION_RUNTIME_DIR / "lab.lock"
DEV_LAB_LOCK_FILE = SCRIPT_DIR / ".lab.lock"


def _is_production_environment() -> bool:
    """
    Returns True if running from the canonical production installation prefix
    (/usr/local/libexec/ps028) or under explicit production mode (PS028_PRODUCTION_MODE=1).
    """
    if os.environ.get("PS028_PRODUCTION_MODE") == "1":
        return True

    resolved_script_dir = SCRIPT_DIR.resolve()
    prod_prefix = Path("/usr/local/libexec/ps028").resolve()
    try:
        resolved_script_dir.relative_to(prod_prefix)
        return True
    except ValueError:
        return False


def get_default_lab_lock_file() -> Path:
    """
    Resolves the authoritative default lab lock path.
    1. Canonical production environment (/usr/local/libexec/ps028 or PS028_PRODUCTION_MODE=1):
       ALWAYS returns PRODUCTION_LAB_LOCK_FILE (/run/ps028/lab.lock).
       PS028_LOCK_FILE overrides are strictly ignored in production.
    2. Explicitly isolated test/development execution:
       PS028_LOCK_FILE environment variable overrides DEV_LAB_LOCK_FILE.
    3. DEV_LAB_LOCK_FILE (lab/.lab.lock) for local repo development.
       (Does NOT select /run/ps028 merely because that directory exists).
    """
    if _is_production_environment():
        return PRODUCTION_LAB_LOCK_FILE

    env_override = os.environ.get("PS028_LOCK_FILE")
    if env_override:
        return Path(env_override).resolve()

    return DEV_LAB_LOCK_FILE


DEFAULT_LAB_LOCK_FILE = get_default_lab_lock_file()


class LabLockError(Exception):
    """Raised when the lab-wide lock cannot be acquired within the specified timeout."""
    pass


# Thread-local storage to track re-entrancy safely per process and thread
_LOCAL_LOCK_TRACKER = threading.local()


def _get_thread_locks() -> dict:
    current_pid = os.getpid()
    held = getattr(_LOCAL_LOCK_TRACKER, "held", None)
    if held is None or held.get("pid") != current_pid:
        held = {"pid": current_pid, "locks": {}}
        _LOCAL_LOCK_TRACKER.held = held
    return held["locks"]


def is_lock_held_by_current_thread(lock_path: Optional[Path] = None) -> bool:
    """Returns True if the lock is held by the current thread in this process."""
    target_path = lock_path if lock_path is not None else get_default_lab_lock_file()
    target = Path(target_path).resolve()
    locks = _get_thread_locks()
    return target in locks and locks[target].get("count", 0) > 0


def is_lock_active(lock_path: Optional[Path] = None) -> bool:
    """
    Probes whether the lock is currently held by any process via non-blocking flock.
    Does not modify or keep the lock.
    """
    target_path = lock_path if lock_path is not None else get_default_lab_lock_file()
    target = Path(target_path)
    if target.is_symlink() or os.path.islink(str(target)):
        return True
    target = target.resolve()
    if not target.exists():
        return False
    nofollow_flag = getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(target), os.O_RDWR | nofollow_flag)
    except PermissionError:
        try:
            fd = os.open(str(target), os.O_RDONLY | nofollow_flag)
        except OSError:
            return False
    except OSError:
        return False

    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        # Lock was not held
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)
        return False
    except (BlockingIOError, OSError):
        os.close(fd)
        return True



@contextlib.contextmanager
def acquire_lab_lock(timeout: float = 5.0, lock_path: Optional[Path] = None):
    """
    Acquire an exclusive lab-wide lock preventing concurrent scenario changes,
    trials, and teardown.

    Parameters:
      timeout: Maximum duration (seconds) to wait before raising LabLockError.
      lock_path: Custom lock file path (defaults to get_default_lab_lock_file()).
    """
    target_path = lock_path if lock_path is not None else get_default_lab_lock_file()
    target = Path(target_path)

    # Reject symlinks explicitly before and during acquisition
    if target.is_symlink() or os.path.islink(str(target)):
        raise LabLockError(f"Refusing to acquire lab lock on symlink: {target}")

    target = target.resolve()
    locks = _get_thread_locks()

    # Re-entrancy check for the same thread in the same process
    if target in locks:
        locks[target]["count"] += 1
        try:
            yield
        finally:
            locks[target]["count"] -= 1
            if locks[target]["count"] <= 0:
                del locks[target]
        return

    # First acquisition in this thread
    nofollow_flag = getattr(os, "O_NOFOLLOW", 0)
    start_time = time.time()
    fd = -1
    acquired = False

    while True:
        if fd < 0:
            if not target.parent.exists():
                try:
                    target.parent.mkdir(parents=True, exist_ok=True)
                except OSError:
                    pass

            try:
                fd = os.open(str(target), os.O_CREAT | os.O_RDWR | nofollow_flag, 0o644)
            except PermissionError:
                try:
                    fd = os.open(str(target), os.O_RDONLY | nofollow_flag)
                except OSError as exc:
                    if getattr(exc, "errno", None) in (errno.ELOOP, errno.EMLINK) or target.is_symlink():
                        raise LabLockError(f"Refusing to acquire lab lock on symlink: {target}") from exc
                    if time.time() - start_time >= timeout:
                        raise LabLockError(f"Cannot open lab lock file {target}: {exc}") from exc
                    time.sleep(0.02)
                    continue
            except OSError as exc:
                if getattr(exc, "errno", None) in (errno.ELOOP, errno.EMLINK) or target.is_symlink():
                    raise LabLockError(f"Refusing to acquire lab lock on symlink: {target}") from exc
                if time.time() - start_time >= timeout:
                    raise LabLockError(f"Cannot open lab lock file {target}: {exc}") from exc
                time.sleep(0.02)
                continue

            try:
                os.fchmod(fd, 0o644)
            except (OSError, PermissionError):
                pass

        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except (BlockingIOError, OSError):
            if time.time() - start_time >= timeout:
                if fd >= 0:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                raise LabLockError(
                    f"Cannot acquire shared lab lock on {target}: held by another scenario change, "
                    "trial, or teardown process. Refusing to bypass active lock."
                )
            time.sleep(0.02)
            continue

        # Inode / device consistency check to prevent stale descriptor on unlinked or replaced file
        try:
            st_fd = os.fstat(fd)
            st_target = os.stat(str(target))
            if st_fd.st_ino != st_target.st_ino or st_fd.st_dev != st_target.st_dev:
                # Inode changed while acquiring lock; close and reopen
                fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)
                fd = -1
                if time.time() - start_time >= timeout:
                    raise LabLockError(f"Cannot acquire lab lock on {target}: inode changed and timed out")
                time.sleep(0.02)
                continue
        except OSError:
            # File unlinked while acquiring lock
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
            os.close(fd)
            fd = -1
            if time.time() - start_time >= timeout:
                raise LabLockError(f"Cannot acquire lab lock on {target}: file unlinked and timed out")
            time.sleep(0.02)
            continue

        acquired = True
        break

    locks[target] = {"fd": fd, "count": 1}
    try:
        yield
    finally:
        if acquired:
            if target in locks:
                locks[target]["count"] -= 1
                if locks[target]["count"] <= 0:
                    del locks[target]
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        try:
            os.close(fd)
        except OSError:
            pass
