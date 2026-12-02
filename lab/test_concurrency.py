#!/usr/bin/env python3
"""
PS-028 Lab Concurrency & Shared Lock: Comprehensive Test Suite
Work Package A6: PS-028 Lab Hardening

Tests:
- Uncontended lock acquisition and clean release
- Lock re-entrancy within the same thread/process
- Guaranteed lock release on exception
- Inter-process contention detection and timeout handling
- Clean handover between distinct processes
- Mutual exclusion preventing concurrent scenario changes, trials, and teardown
- Bash teardown.sh integration and contention prevention
"""

import fcntl
import multiprocessing
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import unittest
from unittest.mock import MagicMock, patch

import lab.concurrency as concurrency
import lab.impair as impair

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
TEARDOWN_SH = SCRIPT_DIR / "teardown.sh"


def provision_fixture_lock(test, lock_file):
    """Relocate the production identity to this test's private, operator-owned directory."""
    path = Path(lock_file)
    if Path(tempfile.gettempdir()) not in path.resolve().parents:
        raise ValueError("Expected a temporary fixture")
    path.touch()
    path.chmod(0o644)
    test.enterContext(patch.object(concurrency, "PRODUCTION_LAB_LOCK_FILE", path))
    test.enterContext(patch.object(concurrency, "_RUNTIME_OWNER", (os.getuid(), os.getgid())))
    test.enterContext(patch.object(concurrency, "_validate_runtime_ancestors", return_value=None))


def _worker_acquire(lock_path: str, timeout: float, queue: multiprocessing.Queue):
    """Child process worker to test real cross-process lock contention."""
    try:
        with concurrency.acquire_lab_lock(timeout=timeout, lock_path=Path(lock_path)):
            queue.put("ACQUIRED")
            # Hold lock briefly to allow assertion
            time.sleep(0.3)
    except concurrency.LabLockError as e:
        queue.put(f"CONTENTION:{e}")
    except Exception as e:
        queue.put(f"ERROR:{e}")


def _worker_wait_and_acquire(lock_path: str, timeout: float, queue: multiprocessing.Queue):
    """Child process worker that waits for parent to release lock, then acquires."""
    try:
        with concurrency.acquire_lab_lock(timeout=timeout, lock_path=Path(lock_path)):
            queue.put("SUCCESS")
    except Exception as e:
        queue.put(f"FAIL:{e}")


class TestLabWideConcurrency(unittest.TestCase):
    """Test suite for shared lab lock behavior, contention, and safety."""

    def setUp(self):
        self.temp_dir = Path(tempfile.mkdtemp(prefix="ps028_lock_test_"))
        self.lock_file = self.temp_dir / ".lab.lock"

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_uncontended_acquisition_and_release(self):
        """Uncontended lock must be acquired and released cleanly."""
        self.assertFalse(self.lock_file.exists())
        with concurrency.acquire_lab_lock(lock_path=self.lock_file):
            self.assertTrue(self.lock_file.exists())
        # After block, file remains but is unlocked
        self.assertTrue(self.lock_file.exists())

    def test_reentrancy_in_same_thread(self):
        """Nested lock acquisition in the same thread must succeed without deadlocking."""
        with concurrency.acquire_lab_lock(lock_path=self.lock_file):
            with concurrency.acquire_lab_lock(lock_path=self.lock_file):
                with concurrency.acquire_lab_lock(lock_path=self.lock_file):
                    pass
        # Lock should be fully released now; another acquisition must succeed
        with concurrency.acquire_lab_lock(lock_path=self.lock_file):
            pass

    def test_guaranteed_release_on_exception(self):
        """Lock must be immediately released even if an unhandled exception occurs."""
        class TestException(Exception):
            pass

        with self.assertRaises(TestException):
            with concurrency.acquire_lab_lock(lock_path=self.lock_file):
                raise TestException("Simulated unexpected trial crash")

        # Must be immediately re-acquirable
        with concurrency.acquire_lab_lock(timeout=0.1, lock_path=self.lock_file):
            pass

    def test_cross_process_contention_failure(self):
        """When lock is held by parent, child process must timeout and raise LabLockError."""
        q = multiprocessing.Queue()
        with concurrency.acquire_lab_lock(lock_path=self.lock_file):
            p = multiprocessing.Process(
                target=_worker_acquire,
                args=(str(self.lock_file), 0.15, q)
            )
            p.start()
            p.join(timeout=2.0)

            result = q.get_nowait()
            self.assertTrue(
                result.startswith("CONTENTION:"),
                f"Expected CONTENTION result from worker, got: {result}"
            )

    def test_lock_release_and_handover_between_processes(self):
        """When parent releases lock, child process must acquire it successfully."""
        q = multiprocessing.Queue()
        with concurrency.acquire_lab_lock(lock_path=self.lock_file):
            # Launch child that waits up to 2.0s for the lock
            p = multiprocessing.Process(
                target=_worker_wait_and_acquire,
                args=(str(self.lock_file), 2.0, q)
            )
            p.start()
            # Release lock by exiting context manager
            time.sleep(0.1)

        # Parent exited context manager; child should now acquire lock
        p.join(timeout=2.0)
        result = q.get_nowait()
        self.assertEqual(result, "SUCCESS")

    def test_apply_scenario_contention_prevention(self):
        """Concurrent scenario apply must raise LabLockError if another process holds lab lock."""
        with concurrency.acquire_lab_lock(lock_path=self.lock_file):
            with patch.object(impair, "LAB_LOCK_FILE", self.lock_file):
                # Another process trying to apply scenario must fail
                q = multiprocessing.Queue()
                def run_apply(lp, queue):
                    try:
                        impair.apply_scenario("S0", dry_run=True, lock_file=Path(lp), lock_timeout=0.15)
                        queue.put("APPLIED")
                    except concurrency.LabLockError as e:
                        queue.put(f"CONTENTION:{e}")
                    except Exception as e:
                        queue.put(f"OTHER:{e}")

                p = multiprocessing.Process(target=run_apply, args=(str(self.lock_file), q))
                p.start()
                p.join(timeout=2.0)

                res = q.get_nowait()
                self.assertTrue(res.startswith("CONTENTION:"), f"Expected contention error, got: {res}")

    def test_clear_impairments_contention_prevention(self):
        """Concurrent clear_impairments must raise LabLockError if lock is held."""
        with concurrency.acquire_lab_lock(lock_path=self.lock_file):
            q = multiprocessing.Queue()
            def run_clear(lp, queue):
                try:
                    impair.clear_impairments(dry_run=True, lock_file=Path(lp), lock_timeout=0.15)
                    queue.put("CLEARED")
                except concurrency.LabLockError as e:
                    queue.put(f"CONTENTION:{e}")

            p = multiprocessing.Process(target=run_clear, args=(str(self.lock_file), q))
            p.start()
            p.join(timeout=2.0)

            res = q.get_nowait()
            self.assertTrue(res.startswith("CONTENTION:"), f"Expected contention error, got: {res}")

    def test_teardown_contention_prevention(self):
        """Concurrent teardown must raise LabLockError if another process holds lab lock."""
        with concurrency.acquire_lab_lock(lock_path=self.lock_file):
            q = multiprocessing.Queue()
            def run_teardown(lp, queue):
                try:
                    import lab.teardown as td
                    td.teardown_lab(dry_run=True, lock_file=Path(lp), lock_timeout=0.15)
                    queue.put("TORN_DOWN")
                except concurrency.LabLockError as e:
                    queue.put(f"CONTENTION:{e}")
                except Exception as e:
                    queue.put(f"OTHER:{e}")

            p = multiprocessing.Process(target=run_teardown, args=(str(self.lock_file), q))
            p.start()
            p.join(timeout=2.0)

            res = q.get_nowait()
            self.assertTrue(res.startswith("CONTENTION:"), f"Expected contention error, got: {res}")

    def test_default_lock_file_env_override(self):
        """Setting PS028_LOCK_FILE environment variable overrides default lock file in isolated dev/test mode."""
        custom_lock = self.temp_dir / "custom.lock"
        with patch.dict(os.environ, {"PS028_LOCK_FILE": str(custom_lock)}):
            resolved = concurrency.get_default_lab_lock_file()
            self.assertEqual(resolved, custom_lock.resolve())

    def test_production_mode_rejects_ps028_lock_file_override_including_as_root(self):
        """Production execution must NEVER allow PS028_LOCK_FILE to redirect /run/ps028/lab.lock, including when EUID is root."""
        hijacked_lock = self.temp_dir / "hijacked.lock"

        # 1. Running from canonical installed prefix /usr/local/libexec/ps028/lab as non-root and as EUID 0
        with patch.object(concurrency, "SCRIPT_DIR", Path("/usr/local/libexec/ps028/lab")):
            with patch.dict(os.environ, {"PS028_LOCK_FILE": str(hijacked_lock)}, clear=True):
                self.assertEqual(concurrency.get_default_lab_lock_file(), concurrency.PRODUCTION_LAB_LOCK_FILE)
            with patch("os.geteuid", return_value=0):
                with patch.dict(os.environ, {"PS028_LOCK_FILE": str(hijacked_lock)}, clear=True):
                    self.assertEqual(concurrency.get_default_lab_lock_file(), concurrency.PRODUCTION_LAB_LOCK_FILE)

        # 2. Explicit PS028_PRODUCTION_MODE=1 with PS028_LOCK_FILE set and EUID 0
        with patch("os.geteuid", return_value=0):
            with patch.dict(os.environ, {"PS028_PRODUCTION_MODE": "1", "PS028_LOCK_FILE": str(hijacked_lock)}, clear=True):
                self.assertEqual(concurrency.get_default_lab_lock_file(), concurrency.PRODUCTION_LAB_LOCK_FILE)

    def test_default_lock_file_production_vs_dev_selection(self):
        """Verifies production path selection when running from /usr/local/libexec/ps028 vs dev fallback."""
        with patch.dict(os.environ, {}, clear=True):
            # When running from an ordinary local checkout
            with patch.object(concurrency, "SCRIPT_DIR", Path("/some/repo/lab")):
                resolved = concurrency.get_default_lab_lock_file()
                self.assertEqual(resolved, concurrency.DEV_LAB_LOCK_FILE)

            # When running from canonical production prefix /usr/local/libexec/ps028
            with patch.object(concurrency, "SCRIPT_DIR", Path("/usr/local/libexec/ps028/lab")):
                resolved = concurrency.get_default_lab_lock_file()
                self.assertEqual(resolved, concurrency.PRODUCTION_LAB_LOCK_FILE)

            # When explicit production mode environment variable is set
            with patch.dict(os.environ, {"PS028_PRODUCTION_MODE": "1"}):
                with patch.object(concurrency, "SCRIPT_DIR", Path("/some/repo/lab")):
                    resolved = concurrency.get_default_lab_lock_file()
                    self.assertEqual(resolved, concurrency.PRODUCTION_LAB_LOCK_FILE)

    def test_default_lock_file_does_not_select_production_merely_on_directory_existence(self):
        """Regression test: ordinary local checkout must NOT select /run/ps028 merely because directory exists."""
        with patch.dict(os.environ, {}, clear=True):
            mock_runtime = MagicMock()
            mock_runtime.is_dir.return_value = True
            mock_runtime.__truediv__.return_value = Path("/run/ps028/lab.lock")

            with patch.object(concurrency, "PRODUCTION_RUNTIME_DIR", mock_runtime):
                with patch.object(concurrency, "SCRIPT_DIR", Path("/home/user/projects/A3-PS028-TC224/lab")):
                    resolved = concurrency.get_default_lab_lock_file()
                    # Must strictly remain DEV_LAB_LOCK_FILE, not /run/ps028/lab.lock
                    self.assertEqual(resolved, concurrency.DEV_LAB_LOCK_FILE)
                    self.assertNotEqual(resolved, concurrency.PRODUCTION_LAB_LOCK_FILE)

    def test_flock_on_read_only_descriptor_with_mode_0644(self):
        """
        Verifies that advisory exclusive flock succeeds on an O_RDONLY descriptor with mode 0644.
        This confirms unprivileged processes can coordinate exclusive locking without world-write permissions.
        """
        lock_p = self.temp_dir / "readonly_0644.lock"
        lock_p.write_text("", encoding="utf-8")
        lock_p.chmod(0o644)

        # Worker 1 acquires lock via O_RDONLY descriptor
        fd1 = os.open(str(lock_p), os.O_RDONLY)
        try:
            fcntl.flock(fd1, fcntl.LOCK_EX | fcntl.LOCK_NB)

            # Worker 2 attempting non-blocking lock on separate descriptor must fail (exclusion confirmed)
            fd2 = os.open(str(lock_p), os.O_RDONLY)
            try:
                with self.assertRaises((BlockingIOError, OSError)):
                    fcntl.flock(fd2, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                os.close(fd2)

            fcntl.flock(fd1, fcntl.LOCK_UN)
        finally:
            os.close(fd1)

    def test_symlink_lock_file_rejected(self):
        """Acquiring a lock via a symlink must be strictly rejected with LabLockError."""
        real_target = self.temp_dir / "actual_lock_target.lock"
        real_target.touch()
        symlink_lock = self.temp_dir / "symlink.lock"
        os.symlink(real_target, symlink_lock)

        with self.assertRaises(concurrency.LabLockError):
            with concurrency.acquire_lab_lock(lock_path=symlink_lock):
                pass

        # Probing a symlink also returns True (fail safe)
        self.assertTrue(concurrency.is_lock_active(symlink_lock))

    def test_lock_file_permissions_and_is_lock_active(self):
        """Lock file must be created with exact mode 0o644 and is_lock_active must report state truthfully."""
        self.assertFalse(concurrency.is_lock_active(self.lock_file))
        with concurrency.acquire_lab_lock(lock_path=self.lock_file):
            self.assertTrue(self.lock_file.exists())
            mode = oct(self.lock_file.stat().st_mode & 0o777)
            self.assertEqual(mode, "0o644")

            # Child process probing lock must detect it is active
            q = multiprocessing.Queue()
            def probe_worker(lp, queue):
                queue.put(concurrency.is_lock_active(Path(lp)))

            p = multiprocessing.Process(target=probe_worker, args=(str(self.lock_file), q))
            p.start()
            p.join(timeout=2.0)
            self.assertTrue(q.get_nowait())

        # When released, is_lock_active should be False
        self.assertFalse(concurrency.is_lock_active(self.lock_file))

    def test_cross_user_root_and_unprivileged_flock_exclusion(self):
        """Actual cross-user test (root holding 0o644 lock, unprivileged nobody attempting O_RDONLY flock) when running as root."""
        if os.geteuid() != 0:
            self.skipTest("Cross-user root + unprivileged flock test requires root privileges (euid == 0) to switch UID")

        import pwd
        nobody = pwd.getpwnam("nobody")
        cross_dir = Path(tempfile.mkdtemp(prefix="ps028_cross_uid_"))
        try:
            cross_dir.chmod(0o755)
            lock_p = cross_dir / "lab.lock"
            with concurrency.acquire_lab_lock(lock_path=lock_p):
                self.assertEqual(lock_p.stat().st_mode & 0o777, 0o644)
                q = multiprocessing.Queue()

                def unpriv_worker(lp, uid, gid, queue):
                    try:
                        os.setgid(gid)
                        os.setuid(uid)
                        with concurrency.acquire_lab_lock(timeout=0.3, lock_path=Path(lp)):
                            queue.put("ACQUIRED")
                    except concurrency.LabLockError as exc:
                        queue.put(f"BLOCKED:{exc}")

                p = multiprocessing.Process(target=unpriv_worker, args=(str(lock_p), nobody.pw_uid, nobody.pw_gid, q))
                p.start()
                p.join(timeout=3.0)
                self.assertTrue(q.get_nowait().startswith("BLOCKED:"))

            # After root releases, unprivileged user acquires successfully via O_RDONLY
            q2 = multiprocessing.Queue()
            def unpriv_acquire(lp, uid, gid, queue):
                try:
                    os.setgid(gid)
                    os.setuid(uid)
                    with concurrency.acquire_lab_lock(timeout=0.5, lock_path=Path(lp)):
                        queue.put("ACQUIRED")
                except Exception as exc:
                    queue.put(f"ERR:{exc}")

            p2 = multiprocessing.Process(target=unpriv_acquire, args=(str(lock_p), nobody.pw_uid, nobody.pw_gid, q2))
            p2.start()
            p2.join(timeout=3.0)
            self.assertEqual(q2.get_nowait(), "ACQUIRED")
        finally:
            shutil.rmtree(cross_dir, ignore_errors=True)

    def test_resolve_lab_lock_file_live_vs_offline_and_explicit_fixture(self):
        """
        Production live execution without explicit lock_file must resolve /run/ps028/lab.lock
        regardless of PS028_PRODUCTION_MODE or PS028_LOCK_FILE, whereas offline simulation
        and explicit fixture lock_file remain isolated.
        """
        hijacked = self.temp_dir / "hijacked.lock"
        fixture_lock = self.temp_dir / "fixture.lock"

        with patch.dict(os.environ, {"PS028_LOCK_FILE": str(hijacked)}, clear=True):
            with patch.object(concurrency, "SCRIPT_DIR", Path("/home/indrani/projects/A3-PS028-TC224/lab")):
                # Live mode without explicit lock_file -> /run/ps028/lab.lock (ignores PS028_LOCK_FILE)
                self.assertEqual(
                    concurrency.resolve_lab_lock_file(None, is_live=True),
                    concurrency.PRODUCTION_LAB_LOCK_FILE,
                )
                # Offline/simulation mode -> honours PS028_LOCK_FILE (or DEV_LAB_LOCK_FILE)
                self.assertEqual(
                    concurrency.resolve_lab_lock_file(None, is_live=False),
                    hijacked.resolve(),
                )
                for invalid in (fixture_lock, Path("/run/ps028/alt.lock")):
                    with self.assertRaises(concurrency.LabLockError):
                        concurrency.resolve_lab_lock_file(invalid, is_live=True)
                self.assertEqual(concurrency.resolve_lab_lock_file(fixture_lock), fixture_lock)

    def test_validate_production_lock_file_accepts_valid_and_rejects_unsafe_states(self):
        """
        validate_production_lock_file accepts a regular 0o644 non-symlink st_nlink==1 lock
        (including via O_RDONLY fallback) and fails closed on missing, symlink, dir, hardlink,
        or unsafe modes.
        """
        prod_dir = self.temp_dir / "run_ps028"
        prod_dir.mkdir(mode=0o755)
        prod_lock = prod_dir / "lab.lock"

        provision_fixture_lock(self, prod_lock)
        prod_lock.unlink()
        # 1. Missing lock file fails closed
        with self.assertRaises(concurrency.LabLockError) as ctx_missing:
            concurrency.validate_production_lock_file(prod_lock)
        self.assertIn("missing", str(ctx_missing.exception).lower())

        prod_dir.rmdir()
        with self.assertRaisesRegex(concurrency.LabLockError, "missing"):
            with concurrency.acquire_lab_lock(lock_path=prod_lock):
                self.fail("Missing directory accepted")
        prod_dir.mkdir()

        # 3. Valid 0o644 regular file passes
        prod_lock.write_text("", encoding="utf-8")
        prod_lock.chmod(0o644)
        self.assertEqual(concurrency.validate_production_lock_file(prod_lock), prod_lock.resolve())

        # 4. Unsafe group/world-writable or special mode rejected
        prod_lock.chmod(0o664)
        with self.assertRaises(concurrency.LabLockError) as ctx_mode:
            concurrency.validate_production_lock_file(prod_lock)
        self.assertIn("unsafe mode", str(ctx_mode.exception).lower())
        prod_lock.chmod(0o644)

        # 5. Hard link (st_nlink > 1) rejected
        hard_alias = prod_dir / "lab.lock.hard"
        os.link(prod_lock, hard_alias)
        try:
            with self.assertRaises(concurrency.LabLockError) as ctx_link:
                concurrency.validate_production_lock_file(prod_lock)
            self.assertIn("hardlink", str(ctx_link.exception).lower())
        finally:
            hard_alias.unlink()

        for mode in (0o777, 0o2755):
            prod_dir.chmod(mode)
            with self.assertRaises(concurrency.LabLockError):
                concurrency.validate_production_lock_file(prod_lock)
        prod_dir.chmod(0o755)
        for owner in ((99, os.getgid()), (os.getuid(), 99)):
            with patch.object(concurrency, "_RUNTIME_OWNER", owner):
                with self.assertRaises(concurrency.LabLockError):
                    concurrency.validate_production_lock_file(prod_lock)
        prod_lock.unlink()
        for make in (lambda: prod_lock.symlink_to(__file__), prod_lock.mkdir, lambda: os.mkfifo(prod_lock)):
            make()
            with self.assertRaises(concurrency.LabLockError):
                concurrency.validate_production_lock_file(prod_lock)
            if prod_lock.is_dir():
                prod_lock.rmdir()
            else:
                prod_lock.unlink()
        prod_lock.touch()

        # 9. Inaccessible (O_RDONLY PermissionError) rejected immediately
        with patch("os.open", side_effect=PermissionError(13, "Permission denied")):
            with self.assertRaises(concurrency.LabLockError) as ctx_perm:
                concurrency.validate_production_lock_file(prod_lock)
        self.assertIn("inaccessible", str(ctx_perm.exception).lower())

    def test_ordinary_operator_readonly_fallback_flock_and_cross_process_contention(self):
        """
        When O_RDWR raises PermissionError (simulating root:root 0o644 /run/ps028/lab.lock),
        acquire_lab_lock opens via O_RDONLY, holds real kernel flock, sets thread tracker,
        and blocks a cooperating child process trying to flock the same inode.
        """
        prod_dir = self.temp_dir / "run_ps028"
        prod_dir.mkdir(mode=0o755)
        prod_lock = prod_dir / "lab.lock"
        prod_lock.write_text("", encoding="utf-8")
        prod_lock.chmod(0o644)

        provision_fixture_lock(self, prod_lock)
        real_open = os.open

        def ro_only_open(path, flags, *args, **kwargs):
            if os.path.abspath(str(path)) == str(prod_lock.resolve()) and (flags & os.O_RDWR):
                raise PermissionError(13, "Permission denied (root:root 0644)")
            return real_open(path, flags, *args, **kwargs)

        q = multiprocessing.Queue()
        with patch("os.open", side_effect=ro_only_open):
            with concurrency.acquire_lab_lock(lock_path=prod_lock):
                self.assertTrue(concurrency.is_lock_held_by_current_thread(prod_lock))
                self.assertTrue(concurrency.is_lock_active(prod_lock))
                p = multiprocessing.Process(
                    target=_worker_acquire,
                    args=(str(prod_lock), 0.15, q),
                )
                p.start()
                p.join(timeout=3.0)
                self.assertTrue(q.get_nowait().startswith("CONTENTION:"))

        self.assertFalse(concurrency.is_lock_held_by_current_thread(prod_lock))
        self.assertFalse(concurrency.is_lock_active(prod_lock))

    def test_exact_descriptor_and_racing_replacement(self):
        provision_fixture_lock(self, self.lock_file)
        real_open = os.open
        for operation in ("remove", "replace"):
            self.lock_file.touch()
            self.lock_file.chmod(0o644)
            def substitute(path, flags, *args, **kwargs):
                if path == self.lock_file.name and "dir_fd" in kwargs:
                    self.assertFalse(flags & os.O_CREAT)
                    self.assertEqual(flags & os.O_ACCMODE, os.O_RDONLY)
                    self.lock_file.rename(self.temp_dir / "previous")
                    if operation == "replace":
                        self.lock_file.touch()
                return real_open(path, flags, *args, **kwargs)
            with patch("os.open", side_effect=substitute), self.assertRaises(concurrency.LabLockError):
                with concurrency.acquire_lab_lock(lock_path=self.lock_file):
                    self.fail("Substituted lock acquired")
        with concurrency.acquire_lab_lock(lock_path=self.lock_file):
            fd = concurrency._get_thread_locks()[self.lock_file]["fd"]
            self.assertEqual(fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE, os.O_RDONLY)
            self.lock_file.rename(self.temp_dir / "previous")
            self.lock_file.touch()
            with self.assertRaises(concurrency.LabLockError):
                concurrency.is_lock_held_by_current_thread(self.lock_file)
        with self.assertRaises(OSError):
            os.fstat(fd)

    def test_proc_locks_negative_evidence(self):
        self.lock_file.touch()
        proc = self.temp_dir / "locks"
        st = self.lock_file.stat()
        device = f"{os.major(st.st_dev):x}:{os.minor(st.st_dev):x}:{st.st_ino}"
        valid = f"3: FLOCK ADVISORY WRITE {os.getpid()} {device} 0 EOF"
        with concurrency.acquire_lab_lock(lock_path=self.lock_file):
            for entry in ("", valid.replace("FLOCK", "POSIX"), valid.replace("WRITE", "READ"),
                          valid.replace("3: ", "3: -> "), valid.replace(device, "ff:ff:1"),
                          valid.replace(device, device + "0"), valid.replace(" EOF", ""),
                          valid.replace(f" {os.getpid()} ", " -1 "), valid.replace("3:", "invalid")):
                proc.write_text(entry)
                with self.subTest(entry=entry), self.assertRaises(concurrency.LabLockError):
                    concurrency.verify_caller_holds_lock(self.lock_file, proc)
            proc.write_text("1: OFDLCK ADVISORY READ -1 ff:ff:1 22 55\n" + valid)
            concurrency.verify_caller_holds_lock(self.lock_file, proc)
            with patch.object(concurrency, "get_process_ancestors", return_value=set()), self.assertRaises(concurrency.LabLockError):
                concurrency.verify_caller_holds_lock(self.lock_file, proc)
            proc.unlink()
            with self.assertRaisesRegex(concurrency.LabLockError, "unverifiable"):
                concurrency.verify_caller_holds_lock(self.lock_file, proc)
            with patch("builtins.open", side_effect=PermissionError), self.assertRaises(concurrency.LabLockError):
                concurrency.verify_caller_holds_lock(self.lock_file, proc)

    @unittest.skipUnless(os.geteuid() == 0, "Cross-UID caller ancestry requires root to switch effective UID")
    def test_cross_uid_operator_ancestor_verified_by_root_child(self):
        import pwd
        nobody = pwd.getpwnam("nobody")
        self.temp_dir.chmod(0o755)
        self.lock_file.touch(mode=0o644)
        def operator():
            os.setgroups([])
            os.setegid(nobody.pw_gid)
            os.seteuid(nobody.pw_uid)
            with self.lock_file.open("rb") as held:
                fcntl.flock(held, fcntl.LOCK_EX)
                def helper():
                    os.seteuid(0)
                    os.setegid(0)
                    os.close(held.fileno())
                    concurrency.verify_caller_holds_lock(self.lock_file)
                child = multiprocessing.Process(target=helper)
                child.start()
                child.join(5)
                self.assertEqual(child.exitcode, 0)
        process = multiprocessing.Process(target=operator)
        process.start()
        process.join(10)
        self.assertEqual(process.exitcode, 0)
        self.assertFalse(concurrency.is_lock_active(self.lock_file))

    def test_acquire_production_lock_fails_closed_immediately_when_missing(self):
        """acquire_lab_lock on missing PRODUCTION_LAB_LOCK_FILE fails immediately without polling or fallback."""
        absent_prod = self.temp_dir / "absent_run" / "lab.lock"
        with patch.object(concurrency, "PRODUCTION_RUNTIME_DIR", absent_prod.parent), \
             patch.object(concurrency, "PRODUCTION_LAB_LOCK_FILE", absent_prod):
            t0 = time.monotonic()
            with self.assertRaises(concurrency.LabLockError):
                with concurrency.acquire_lab_lock(timeout=5.0, lock_path=absent_prod):
                    pass
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 1.0)


if __name__ == "__main__":
    unittest.main()
