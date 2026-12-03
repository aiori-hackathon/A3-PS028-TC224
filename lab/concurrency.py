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
PRODUCTION_S5_WORKER_LOCK_FILE = PRODUCTION_RUNTIME_DIR / "s5_worker.lock"
_RUNTIME_OWNER = (0, 0)
DEV_LAB_LOCK_FILE = SCRIPT_DIR / ".lab.lock"


def resolve_s5_worker_lock_file(lock_path: Optional[Path] = None) -> Path:
    """Resolve the companion S5 worker-exclusion lock path for a given lab lock."""
    if lock_path is None:
        return PRODUCTION_S5_WORKER_LOCK_FILE
    p = Path(lock_path)
    if str(p) in ("/run/ps028/lab.lock", "/var/run/ps028/lab.lock"):
        return PRODUCTION_S5_WORKER_LOCK_FILE
    return p.parent / f".{p.name}.s5_worker.lock"


def verify_no_active_s5_worker(
    lock_path: Optional[Path] = None,
    timeout: float = 0.0,
) -> None:
    """
    Verify via kernel flock(2) that no surviving S5 worker holds the companion worker lock.
    Blocks up to `timeout` seconds before raising LabLockError.
    """
    wlock = resolve_s5_worker_lock_file(lock_path)
    if wlock.is_symlink() or os.path.islink(str(wlock)):
        raise LabLockError(f"Refusing S5 worker lock symlink: {wlock}")
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    nonblock = getattr(os, "O_NONBLOCK", 0)
    cloexec = getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(str(wlock), os.O_RDONLY | nofollow | nonblock | cloexec)
    except FileNotFoundError:
        return
    except OSError as exc:
        if getattr(exc, "errno", None) in (errno.ELOOP, errno.EMLINK) or wlock.is_symlink():
            raise LabLockError(f"Refusing S5 worker lock symlink: {wlock}") from exc
        raise LabLockError(f"Cannot inspect S5 worker lock {wlock}: {exc}") from exc

    try:
        st_w = os.fstat(fd)
        if not stat.S_ISREG(st_w.st_mode):
            raise LabLockError(f"S5 worker lock is not a regular file: {wlock}")
        deadline = time.monotonic() + max(0.0, float(timeout))
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
                return
            except BlockingIOError as exc:
                if time.monotonic() >= deadline:
                    raise LabLockError(
                        f"Active S5 measurement worker holds kernel exclusion lock {wlock}. "
                        "Refusing conflicting operation until worker terminates."
                    ) from exc
                time.sleep(0.02)
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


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


def resolve_lab_lock_file(
    lock_file: Optional[Path] = None,
    *,
    is_live: bool = False,
) -> Path:
    """Live callers share the provisioned inode. Offline callers may inject a fixture."""
    if not is_live:
        return Path(lock_file) if lock_file is not None else get_default_lab_lock_file()
    path = Path(lock_file) if lock_file is not None else PRODUCTION_LAB_LOCK_FILE
    if path == Path("/var/run/ps028/lab.lock"):
        try:
            _trusted_directory(Path("/var").lstat(), Path("/var"))
            if not os.path.samefile("/var/run", "/run") or os.readlink("/var/run") not in ("../run", "/run"):
                raise LabLockError("Untrusted /var/run alias")
        except OSError as exc:
            raise LabLockError(f"Untrusted /var/run alias: {exc}") from exc
        path = PRODUCTION_LAB_LOCK_FILE
    if path != PRODUCTION_LAB_LOCK_FILE:
        raise LabLockError(f"Lock {path} outside approved directories or not the canonical production lab.lock")
    return path


def _trusted_directory(st, path):
    if not stat.S_ISDIR(st.st_mode) or (st.st_uid, st.st_gid) != _RUNTIME_OWNER or st.st_mode & 0o7022:
        raise LabLockError(f"Unsafe production runtime directory {path}: expected trusted root:root directory")


def _check_lock_stat(st, path):
    if not stat.S_ISREG(st.st_mode):
        raise LabLockError(f"{path} must be a regular non-symlink file")
    if st.st_nlink != 1:
        raise LabLockError(f"{path} has unexpected hardlink count {st.st_nlink}")
    if (st.st_uid, st.st_gid) != _RUNTIME_OWNER or stat.S_IMODE(st.st_mode) != 0o644:
        raise LabLockError(f"{path} has unsafe mode or ownership: expected root:root 0644")


def _check_identity(target, fd, directory_fd):
    directory = target.parent.lstat()
    _trusted_directory(directory, target.parent)
    if not os.path.samestat(directory, os.fstat(directory_fd)):
        raise LabLockError(f"Runtime directory changed identity: {target.parent}")
    current = os.stat(target.name, dir_fd=directory_fd, follow_symlinks=False)
    opened = os.fstat(fd)
    _check_lock_stat(opened, target)
    if not os.path.samestat(current, opened):
        raise LabLockError(f"Production lock changed identity: {target}")


def _validate_runtime_ancestors(target):
    for ancestor in reversed(target.parent.parents):
        _trusted_directory(ancestor.lstat(), ancestor)


@contextlib.contextmanager
def production_lock_descriptor(target):
    """Pin the directory and file. Only provisioning creates the production inode."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    with contextlib.ExitStack() as stack:
        try:
            _validate_runtime_ancestors(target)
            directory_fd = os.open(target.parent, flags | os.O_DIRECTORY)
            stack.callback(os.close, directory_fd)
            _trusted_directory(os.fstat(directory_fd), target.parent)
            before = os.stat(target.name, dir_fd=directory_fd, follow_symlinks=False)
            _check_lock_stat(before, target)
            fd = os.open(target.name, flags, dir_fd=directory_fd)
            stack.callback(os.close, fd)
            if not os.path.samestat(before, os.fstat(fd)):
                raise LabLockError(f"Production lock replaced during open: {target}")
            _check_identity(target, fd, directory_fd)
        except OSError as exc:
            raise LabLockError(f"Production lock missing or inaccessible: {target}: {exc}. "
                               "Run authorized helper deployment before topology setup.") from exc
        yield fd, directory_fd


def validate_production_lock_file(lock_path=None):
    target = resolve_lab_lock_file(lock_path, is_live=True)
    with production_lock_descriptor(target):
        return target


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
    if target not in locks:
        return False
    if target == PRODUCTION_LAB_LOCK_FILE:
        _check_identity(target, locks[target]["fd"], locks[target]["directory_fd"])
    return locks[target]["count"] > 0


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
    try:
        l_st = os.lstat(str(target))
    except OSError:
        return False
    if stat.S_ISLNK(l_st.st_mode) or not stat.S_ISREG(l_st.st_mode):
        return True

    nofollow_flag = getattr(os, "O_NOFOLLOW", 0)
    nonblock_flag = getattr(os, "O_NONBLOCK", 0)
    cloexec_flag = getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(str(target), os.O_RDWR | nofollow_flag | nonblock_flag | cloexec_flag)
    except PermissionError:
        try:
            fd = os.open(str(target), os.O_RDONLY | nofollow_flag | nonblock_flag | cloexec_flag)
        except OSError:
            return False
    except OSError:
        return False

    try:
        f_st = os.fstat(fd)
        if not stat.S_ISREG(f_st.st_mode):
            os.close(fd)
            return True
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

    if target in (PRODUCTION_LAB_LOCK_FILE, Path("/var/run/ps028/lab.lock")):
        target = resolve_lab_lock_file(target, is_live=True)
        locks = _get_thread_locks()
        if target in locks:
            entry = locks[target]
            _check_identity(target, entry["fd"], entry["directory_fd"])
            entry["count"] += 1
            try:
                yield
            finally:
                entry["count"] -= 1
            return
        with production_lock_descriptor(target) as (fd, directory_fd):
            deadline = time.monotonic() + timeout
            delegated = os.environ.get("PS028_SHELL_LOCK_OWNER") == "1"
            if delegated:
                verify_caller_holds_lock(target)
            while not delegated:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError as exc:
                    if time.monotonic() >= deadline:
                        raise LabLockError(f"Production lock held by another operation: {target}") from exc
                    time.sleep(0.02)
            _check_identity(target, fd, directory_fd)
            verify_no_active_s5_worker(target, timeout=max(0.0, deadline - time.monotonic()))
            locks[target] = {"fd": fd, "directory_fd": directory_fd, "count": 1}
            try:
                yield
            finally:
                del locks[target]
        return

    # Reject symlinks explicitly before and during acquisition
    if target.is_symlink() or os.path.islink(str(target)):
        raise LabLockError(f"Refusing to acquire lab lock on symlink: {target}")
    if target.parent.is_symlink() or os.path.islink(str(target.parent)):
        if target.parent == PRODUCTION_RUNTIME_DIR:
            raise LabLockError(f"Refusing to acquire lab lock inside symlink runtime directory: {target.parent}")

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

    # Fail closed immediately if targeting the production lock and it is missing/invalid/inaccessible
    if target == PRODUCTION_LAB_LOCK_FILE:
        raise LabLockError(f"Unapproved alias for production lock: {target_path}")

    # First acquisition in this thread
    nofollow_flag = getattr(os, "O_NOFOLLOW", 0)
    nonblock_flag = getattr(os, "O_NONBLOCK", 0)
    cloexec_flag = getattr(os, "O_CLOEXEC", 0)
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
                l_st = os.lstat(str(target))
                if stat.S_ISLNK(l_st.st_mode):
                    raise LabLockError(f"Refusing to acquire lab lock on symlink: {target}")
                if not stat.S_ISREG(l_st.st_mode):
                    raise LabLockError(f"Refusing to acquire lab lock on non-regular file: {target}")
            except FileNotFoundError:
                pass
            except OSError as exc:
                raise LabLockError(f"Cannot stat lab lock file {target}: {exc}") from exc

            try:
                fd = os.open(str(target), os.O_CREAT | os.O_RDWR | nofollow_flag | nonblock_flag | cloexec_flag, 0o644)
            except PermissionError:
                try:
                    fd = os.open(str(target), os.O_RDONLY | nofollow_flag | nonblock_flag | cloexec_flag)
                except OSError as exc:
                    if getattr(exc, "errno", None) in (errno.ELOOP, errno.EMLINK) or target.is_symlink():
                        raise LabLockError(f"Refusing to acquire lab lock on symlink: {target}") from exc
                    if getattr(exc, "errno", None) in (errno.ENOENT, errno.EACCES, errno.EPERM):
                        raise LabLockError(f"Cannot open lab lock file {target}: {exc}") from exc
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
            if not stat.S_ISREG(st_fd.st_mode):
                fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)
                raise LabLockError(f"Refusing to acquire lab lock on non-regular file: {target}")
            if st_fd.st_ino != st_target.st_ino or st_fd.st_dev != st_target.st_dev:
                # Inode changed while acquiring lock; close and reopen
                fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)
                fd = -1
                if time.time() - start_time >= timeout:
                    raise LabLockError(f"Cannot acquire lab lock on {target}: inode changed and timed out")
                time.sleep(0.02)
                continue
        except LabLockError:
            raise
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

    try:
        verify_no_active_s5_worker(target, timeout=max(0.0, timeout - (time.time() - start_time)))
    except Exception:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        try:
            os.close(fd)
        except OSError:
            pass
        raise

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


def get_process_ancestors(pid: Optional[int] = None) -> set[int]:
    """
    Returns the set of PIDs including the given process (default: current process)
    and all its ancestor processes up to PID 1.
    """
    curr = pid if pid is not None else os.getpid()
    ancestors = set()
    while curr > 0 and curr not in ancestors:
        ancestors.add(curr)
        if curr == 1:
            return ancestors
        try:
            lines = Path(f"/proc/{curr}/status").read_text().splitlines()
            curr = int(next(line for line in lines if line.startswith("PPid:")).split()[1])
        except (OSError, StopIteration, ValueError, IndexError) as exc:
            raise LabLockError("Cannot verify caller ancestry") from exc
    raise LabLockError("Incomplete or cyclic caller ancestry")


def find_lock_holder_pids(target_path, proc_locks_path=Path("/proc/locks"), *, descriptor_stat=None):
    st = descriptor_stat or target_path.stat()
    expected = os.major(st.st_dev), os.minor(st.st_dev), st.st_ino
    holders = set()
    try:
        with open(proc_locks_path, encoding="ascii") as records:
            for line in records:
                fields = line.split()
                if len(fields) < 6 or fields[1] == "->":
                    continue
                try:
                    major, minor, inode = fields[5].split(":")
                    identity = int(major, 16), int(minor, 16), int(inode)
                except ValueError:
                    continue
                if identity != expected or fields[1] != "FLOCK":
                    continue
                if (len(fields) != 8 or not fields[0].endswith(":") or not fields[0][:-1].isdigit()
                        or fields[2:4] != ["ADVISORY", "WRITE"] or fields[6:] != ["0", "EOF"]
                        or not fields[4].isdigit() or int(fields[4]) <= 0):
                    raise LabLockError("Unverifiable exclusive FLOCK record")
                holders.add(int(fields[4]))
    except (OSError, UnicodeError) as exc:
        raise LabLockError(f"Kernel lock ownership unverifiable: {exc}") from exc
    return holders


def verify_caller_holds_lock(lock_path: Path, proc_locks_path: Path = Path("/proc/locks")) -> None:
    target = Path(lock_path)
    with contextlib.ExitStack() as stack:
        if target == PRODUCTION_LAB_LOCK_FILE:
            fd, directory_fd = stack.enter_context(production_lock_descriptor(target))
        else:
            try:
                fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
            except OSError as exc:
                raise LabLockError(f"Lock verification failed: {exc}") from exc
            stack.callback(os.close, fd)
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode):
            raise LabLockError("Lock verification failed: expected regular file")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            pass
        else:
            raise LabLockError("Lock verification failed: lock was not held by any process. Refusing to silently bypass lock")
        holders = find_lock_holder_pids(target, proc_locks_path, descriptor_stat=opened)
        if len(holders) != 1 or not holders.intersection(get_process_ancestors()):
            raise LabLockError("Lock verification failed: unrelated or unverifiable kernel holder")
        if target == PRODUCTION_LAB_LOCK_FILE:
            _check_identity(target, fd, directory_fd)
        elif not os.path.samestat(target.lstat(), opened):
            raise LabLockError("Lock changed identity during verification")


if __name__ == "__main__":
    import sys

    try:
        if not sys.argv[1:]:
            sys.exit("Usage: concurrency.py verify | <program> [args...]")
        elif sys.argv[1:] == ["verify"]:
            verify_caller_holds_lock(PRODUCTION_LAB_LOCK_FILE)
        else:
            with acquire_lab_lock(lock_path=PRODUCTION_LAB_LOCK_FILE, timeout=0):
                env = dict(os.environ, PS028_SHELL_LOCK_OWNER="1")
                # Keep the same kernel holder PID through exec. Shell daemons
                # explicitly close this descriptor before detaching.
                fd = _get_thread_locks()[PRODUCTION_LAB_LOCK_FILE]["fd"]
                os.dup2(fd, 198, inheritable=True)
                os.execve(sys.argv[1], sys.argv[1:], env)
    except (LabLockError, OSError) as exc:
        sys.exit(str(exc))
