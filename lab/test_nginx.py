#!/usr/bin/env python3
"""
PS-028 HTTP Isolation and Nginx Configuration Tests
Work Package A6: PS-028 Lab Hardening

Tests:
- Verification of keepalive_timeout 0 in lab/nginx.conf
- Live HTTP 200 verification over IPv4 and IPv6
- Fresh connection verification (Connection: close, socket EOF after each request)
"""

import os
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import time
import unittest

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
NGINX_CONF = SCRIPT_DIR / "nginx.conf"
WWW_INDEX = SCRIPT_DIR / "www" / "index.html"


class TestNginxConfiguration(unittest.TestCase):
    """Static analysis and syntax verification of lab/nginx.conf."""

    def test_keepalive_timeout_is_zero(self):
        """Verify keepalive_timeout 0 is configured for HTTP isolation."""
        self.assertTrue(NGINX_CONF.is_file(), f"Missing {NGINX_CONF}")
        content = NGINX_CONF.read_text(encoding="utf-8")

        # Match 'keepalive_timeout 0;' directive
        match = re.search(r"\bkeepalive_timeout\s+0\s*;", content)
        self.assertIsNotNone(
            match,
            "lab/nginx.conf must contain 'keepalive_timeout 0;' to enforce connection isolation"
        )

        # Ensure no other keepalive_timeout directive overrides it
        all_matches = re.findall(r"\bkeepalive_timeout\s+([^;]+);", content)
        self.assertEqual(
            all_matches, ["0"],
            f"Expected only 'keepalive_timeout 0;', found: {all_matches}"
        )

    def test_pid_directive_omitted_from_nginx_conf(self):
        """Verify lab/nginx.conf omits static pid directive to prevent collision with launcher -g."""
        self.assertTrue(NGINX_CONF.is_file(), f"Missing {NGINX_CONF}")
        content = NGINX_CONF.read_text(encoding="utf-8")
        active_pid_matches = [
            line.strip() for line in content.splitlines()
            if line.strip().startswith("pid ")
        ]
        self.assertEqual(
            active_pid_matches, [],
            f"lab/nginx.conf must not declare a static 'pid' directive: found {active_pid_matches}"
        )

    def test_real_nginx_binary_syntax_validation_with_runtime_g_directives(self):
        """Verify real Nginx binary syntax check succeeds with launcher -g structure without duplicate pid collision."""
        with tempfile.TemporaryDirectory(prefix="ps028_nginx_syntax_") as tmp_dir:
            tmp_path = Path(tmp_dir)
            pid_file = tmp_path / "nginx.pid"
            err_log = tmp_path / "nginx_error.log"
            g_opt = f"pid {pid_file}; error_log {err_log} info;"

            res = subprocess.run(
                ["nginx", "-t", "-p", f"{REPO_ROOT}/", "-c", str(NGINX_CONF), "-g", g_opt],
                capture_output=True,
                text=True
            )
            # The syntax parser confirms syntax is ok and must never report duplicate pid
            self.assertIn("syntax is ok", res.stderr)
            self.assertNotIn('"pid" directive is duplicate', res.stderr)

    def test_real_nginx_binary_complete_validation_with_loopback(self):
        """Verify real Nginx binary full validation (syntax + test) succeeds on host using -p, -c, and -g."""
        with tempfile.TemporaryDirectory(prefix="ps028_nginx_test_") as tmp_dir:
            tmp_path = Path(tmp_dir)
            pid_file = tmp_path / "nginx.pid"
            err_log = tmp_path / "nginx_error.log"
            g_opt = f"pid {pid_file}; error_log {err_log} info;"

            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(("127.0.0.1", 0))
                port = s.getsockname()[1]

            conf_content = NGINX_CONF.read_text(encoding="utf-8")
            conf_content = conf_content.replace("listen 10.0.2.10:80;", f"listen 127.0.0.1:{port};")
            conf_content = conf_content.replace("listen [2001:db8:2::10]:80;", f"listen [::1]:{port};")
            conf_file = tmp_path / "nginx.conf"
            conf_file.write_text(conf_content, encoding="utf-8")

            res = subprocess.run(
                ["nginx", "-t", "-p", f"{REPO_ROOT}/", "-c", str(conf_file), "-g", g_opt],
                capture_output=True,
                text=True
            )
            self.assertEqual(res.returncode, 0, f"nginx -t failed: {res.stderr}")
            self.assertIn("syntax is ok", res.stderr)
            self.assertIn("test is successful", res.stderr)

    def test_regression_reproduced_duplicate_pid_failure(self):
        """Verify regression reproduction: static pid in nginx.conf triggers duplicate directive failure under launcher -g."""
        with tempfile.TemporaryDirectory(prefix="ps028_nginx_repro_") as tmp_dir:
            tmp_path = Path(tmp_dir)
            static_pid = tmp_path / "static_nginx.pid"
            runtime_pid = tmp_path / "runtime_nginx.pid"
            err_log = tmp_path / "nginx_error.log"

            conf_content = f"pid {static_pid};\n" + NGINX_CONF.read_text(encoding="utf-8")
            conf_file = tmp_path / "nginx_duplicate.conf"
            conf_file.write_text(conf_content, encoding="utf-8")

            g_opt = f"pid {runtime_pid}; error_log {err_log} info;"
            res = subprocess.run(
                ["nginx", "-t", "-p", f"{REPO_ROOT}/", "-c", str(conf_file), "-g", g_opt],
                capture_output=True,
                text=True
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn('"pid" directive is duplicate', res.stderr)

    def test_generate_runtime_nginx_conf_redirects_logs_and_syntax_passes(self):
        """Verify generate_runtime_nginx_conf redirects access_log and error_log outside prefix, and nginx -t passes."""
        import lab.privileged_helper as priv_helper

        with tempfile.TemporaryDirectory(prefix="ps028_nginx_runtime_") as tmp_dir:
            tmp_path = Path(tmp_dir)
            target_conf = tmp_path / "runtime.conf"
            access_log = tmp_path / "access.log"
            error_log = tmp_path / "nginx_error.log"
            pid_file = tmp_path / "nginx.pid"

            # Generate runtime conf from canonical nginx.conf
            priv_helper.generate_runtime_nginx_conf(
                base_conf_path=NGINX_CONF,
                target_conf_path=target_conf,
                access_log_path=access_log,
                error_log_path=error_log
            )

            self.assertTrue(target_conf.is_file())
            content = target_conf.read_text(encoding="utf-8")
            self.assertIn(f"access_log {access_log} ps028_measurement;", content)
            self.assertIn(f"error_log {error_log} info;", content)
            self.assertNotIn("access_log lab/access.log", content)

            # Test real nginx -t on loopback port
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(("127.0.0.1", 0))
                port = s.getsockname()[1]

            loopback_conf = tmp_path / "loopback_runtime.conf"
            loopback_content = content.replace("listen 10.0.2.10:80;", f"listen 127.0.0.1:{port};")
            loopback_content = loopback_content.replace("listen [2001:db8:2::10]:80;", f"listen [::1]:{port};")
            loopback_conf.write_text(loopback_content, encoding="utf-8")

            g_opt = f"pid {pid_file};"
            res = subprocess.run(
                ["nginx", "-t", "-p", f"{REPO_ROOT}/", "-c", str(loopback_conf), "-g", g_opt],
                capture_output=True,
                text=True
            )
            self.assertEqual(res.returncode, 0, f"nginx -t failed: {res.stderr}")
            self.assertIn("syntax is ok", res.stderr)
            self.assertIn("test is successful", res.stderr)

    def test_privileged_helper_allowed_roots_includes_runtime_nginx_conf(self):
        """Verify FileOperationType.CONFIG_FILE permits /run/ps028 and /var/run/ps028 in helper."""
        import lab.privileged_helper as priv_helper
        allowed = priv_helper.PRIVILEGED_OPERATION_ALLOWED_ROOTS[priv_helper.FileOperationType.CONFIG_FILE]
        self.assertIn(Path("/run/ps028"), allowed)
        self.assertIn(Path("/var/run/ps028"), allowed)

    def test_isolated_runtime_nginx_no_duplicate_errors_and_no_install_contamination(self):
        """
        Authentic Nginx runtime integration test using isolated loopback endpoint:
        - Generates runtime config redirecting access_log and error_log to external dirs
        - Launches Nginx without duplicate error_log in -g
        - Verifies HTTP 200 and external access-log entry
        - Triggers single error event and verifies it appears strictly once in external error_log
        - Confirms zero log/PID/config contamination inside read-only immutable installation prefix
        - Verifies clean service stop and PID removal
        """
        import shutil
        import lab.privileged_helper as priv_helper

        with tempfile.TemporaryDirectory(prefix="ps028_nginx_e2e_") as tmp_dir:
            tmp_path = Path(tmp_dir)
            install_dir = tmp_path / "immutable_install"
            install_lab = install_dir / "lab"
            install_www = install_lab / "www"
            install_www.mkdir(parents=True)
            shutil.copy2(WWW_INDEX, install_www / "index.html")

            runtime_dir = tmp_path / "run_ps028"
            log_dir = tmp_path / "var_log_ps028"
            runtime_dir.mkdir(mode=0o755)
            log_dir.mkdir(mode=0o755)

            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(("127.0.0.1", 0))
                port = s.getsockname()[1]

            base_conf = install_lab / "nginx.conf"
            base_text = NGINX_CONF.read_text(encoding="utf-8")
            base_text = base_text.replace("listen 10.0.2.10:80;", f"listen 127.0.0.1:{port};")
            base_text = base_text.replace("listen [2001:db8:2::10]:80;", f"listen [::1]:{port};")
            base_conf.write_text(base_text, encoding="utf-8")

            ext_pid = runtime_dir / "nginx.pid"
            ext_access = log_dir / "access.log"
            ext_error = log_dir / "nginx_error.log"
            runtime_conf = runtime_dir / "nginx.conf"

            priv_helper.generate_runtime_nginx_conf(
                base_conf_path=base_conf,
                target_conf_path=runtime_conf,
                access_log_path=ext_access,
                error_log_path=ext_error
            )

            # Freeze install_dir/lab read-only to guarantee immutability
            install_snapshot_before = sorted(str(p.relative_to(install_dir)) for p in install_dir.rglob("*"))
            os.chmod(install_www, 0o555)
            os.chmod(install_lab, 0o555)
            os.chmod(install_dir, 0o555)

            g_opt = f"pid {ext_pid};"
            proc = None
            try:
                t_res = subprocess.run(
                    ["nginx", "-t", "-p", f"{install_dir}/", "-c", str(runtime_conf), "-g", g_opt],
                    capture_output=True,
                    text=True
                )
                self.assertEqual(t_res.returncode, 0, f"nginx -t failed: {t_res.stderr}")

                proc = subprocess.Popen(
                    ["nginx", "-p", f"{install_dir}/", "-c", str(runtime_conf), "-g", g_opt],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL
                )

                # Wait until loopback endpoint accepts connections
                deadline = time.time() + 3.0
                ready = False
                while time.time() < deadline:
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                            ready = True
                            break
                    except OSError:
                        time.sleep(0.05)
                self.assertTrue(ready, "Nginx loopback runtime failed to become ready")

                # 1. Valid HTTP GET / -> HTTP 200 OK
                with socket.create_connection(("127.0.0.1", port), timeout=2.0) as conn:
                    conn.sendall(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                    resp = b""
                    while True:
                        chunk = conn.recv(4096)
                        if not chunk:
                            break
                        resp += chunk
                resp_str = resp.decode("utf-8", errors="replace")
                self.assertIn("HTTP/1.1 200 OK", resp_str)
                self.assertIn("PS-028 Happy Eyeballs", resp_str)

                # 2. Trigger one controlled client invalid method error event
                with socket.create_connection(("127.0.0.1", port), timeout=2.0) as conn:
                    conn.sendall(b"GARBAGE_SINGLE_EVENT\r\n\r\n")
                    _ = conn.recv(4096)

                # 3. Clean stop
                stop_res = subprocess.run(
                    ["nginx", "-p", f"{install_dir}/", "-c", str(runtime_conf), "-g", g_opt, "-s", "quit"],
                    capture_output=True,
                    text=True
                )
                self.assertEqual(stop_res.returncode, 0, stop_res.stderr)
                proc.wait(timeout=3.0)
                proc = None

                # Verify clean PID removal after nginx -s quit
                wait_pid_gone = time.time() + 2.0
                while ext_pid.exists() and time.time() < wait_pid_gone:
                    time.sleep(0.05)
                self.assertFalse(ext_pid.exists(), "PID file must be removed cleanly on nginx quit")

                # Verify external access log contains PS-028 measurement format HTTP 200 entry
                self.assertTrue(ext_access.is_file())
                access_lines = ext_access.read_text(encoding="utf-8").splitlines()
                self.assertTrue(
                    any('127.0.0.1 127.0.0.1 "GET / HTTP/1.1" 200' in line for line in access_lines),
                    f"Expected ps028_measurement access log entry, got: {access_lines}"
                )

                # Verify external error log recorded the triggered event strictly ONCE (no duplication)
                self.assertTrue(ext_error.is_file())
                err_lines = ext_error.read_text(encoding="utf-8").splitlines()
                matching_err = [l for l in err_lines if "GARBAGE_SINGLE_EVENT" in l]
                self.assertEqual(
                    len(matching_err), 1,
                    f"Expected error event to be logged strictly once, found {len(matching_err)}: {matching_err}"
                )

                # Verify zero contamination inside immutable install_dir
                install_snapshot_after = sorted(str(p.relative_to(install_dir)) for p in install_dir.rglob("*"))
                self.assertEqual(install_snapshot_before, install_snapshot_after)
            finally:
                if proc is not None:
                    subprocess.run(
                        ["nginx", "-p", f"{install_dir}/", "-c", str(runtime_conf), "-g", g_opt, "-s", "stop"],
                        check=False
                    )
                    try:
                        proc.wait(timeout=2.0)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()
                for d in (install_dir, install_lab, install_www):
                    try:
                        os.chmod(d, 0o755)
                    except OSError:
                        pass

    def test_generate_runtime_nginx_conf_base_identity_race_and_ono_follow(self):
        """Verify generate_runtime_nginx_conf opens base_conf via O_NOFOLLOW and aborts if fstat differs from lstat."""
        from unittest.mock import patch
        import lab.privileged_helper as priv_helper

        with tempfile.TemporaryDirectory(prefix="ps028_nginx_race_") as tmp_dir:
            tmp_path = Path(tmp_dir)
            base_conf = tmp_path / "base_nginx.conf"
            alt_conf = tmp_path / "alt_nginx.conf"
            runtime_dir = tmp_path / "run_ps028"
            log_dir = tmp_path / "var_log_ps028"
            runtime_dir.mkdir(mode=0o755)
            log_dir.mkdir(mode=0o755)

            valid_text = NGINX_CONF.read_text(encoding="utf-8")
            base_conf.write_text(valid_text, encoding="utf-8")
            alt_conf.write_text(valid_text + "\n# replaced concurrently\n", encoding="utf-8")
            runtime_conf = runtime_dir / "nginx.conf"

            # 1. Symlink swap between lstat and open must fail via O_NOFOLLOW
            real_lstat = os.lstat
            open_flags_seen = []
            real_open = os.open

            def swap_to_symlink_lstat(path, *args, **kwargs):
                res = real_lstat(path, *args, **kwargs)
                if str(path) == str(base_conf):
                    base_conf.unlink()
                    os.symlink(str(alt_conf), str(base_conf))
                return res

            with patch("lab.privileged_helper.os.lstat", side_effect=swap_to_symlink_lstat):
                with self.assertRaises(priv_helper.PrivilegedHelperError) as cm:
                    priv_helper.generate_runtime_nginx_conf(
                        base_conf_path=base_conf,
                        target_conf_path=runtime_conf,
                        access_log_path=log_dir / "access.log",
                        error_log_path=log_dir / "nginx_error.log",
                    )
            self.assertIn("O_NOFOLLOW", str(cm.exception))
            self.assertFalse(runtime_conf.exists())

            # Restore regular base_conf for inode replacement race
            base_conf.unlink()
            base_conf.write_text(valid_text, encoding="utf-8")

            # 2. Regular file replacement (inode change) between lstat and open must fail closed
            def swap_inode_lstat(path, *args, **kwargs):
                res = real_lstat(path, *args, **kwargs)
                if str(path) == str(base_conf):
                    os.replace(str(alt_conf), str(base_conf))
                return res

            def spying_open(path, flags, *args, **kwargs):
                if str(path) == str(base_conf):
                    open_flags_seen.append(flags)
                return real_open(path, flags, *args, **kwargs)

            with patch("lab.privileged_helper.os.lstat", side_effect=swap_inode_lstat), \
                 patch("lab.privileged_helper.os.open", side_effect=spying_open):
                with self.assertRaises(priv_helper.PrivilegedHelperError) as cm2:
                    priv_helper.generate_runtime_nginx_conf(
                        base_conf_path=base_conf,
                        target_conf_path=runtime_conf,
                        access_log_path=log_dir / "access.log",
                        error_log_path=log_dir / "nginx_error.log",
                    )
            self.assertIn("identity changed between lstat and open", str(cm2.exception))
            nofollow = getattr(os, "O_NOFOLLOW", 0)
            self.assertTrue(open_flags_seen and (open_flags_seen[0] & nofollow) == nofollow)
            self.assertFalse(runtime_conf.exists())

    def test_generate_runtime_nginx_conf_handles_partial_and_failed_writes(self):
        """Verify partial writes loop to completion and write errors/zero-writes clean temp files without clobbering."""
        from unittest.mock import patch
        import lab.privileged_helper as priv_helper

        with tempfile.TemporaryDirectory(prefix="ps028_nginx_pwrite_") as tmp_dir:
            tmp_path = Path(tmp_dir)
            base_conf = tmp_path / "base_nginx.conf"
            runtime_dir = tmp_path / "run_ps028"
            log_dir = tmp_path / "var_log_ps028"
            runtime_dir.mkdir(mode=0o755)
            log_dir.mkdir(mode=0o755)

            base_conf.write_text(NGINX_CONF.read_text(encoding="utf-8"), encoding="utf-8")
            runtime_conf = runtime_dir / "nginx.conf"

            # Expected full output (normal unchunked write)
            priv_helper.generate_runtime_nginx_conf(
                base_conf_path=base_conf,
                target_conf_path=runtime_conf,
                access_log_path=log_dir / "access.log",
                error_log_path=log_dir / "nginx_error.log",
            )
            expected_bytes = runtime_conf.read_bytes()
            runtime_conf.unlink()

            # 1. Partial writes (max 17 bytes per os.write call) must still produce exact config
            real_write = os.write
            write_calls = []

            def partial_write(fd, data):
                chunk = bytes(data[:17])
                write_calls.append(len(chunk))
                return real_write(fd, chunk)

            with patch("lab.privileged_helper.os.write", side_effect=partial_write):
                priv_helper.generate_runtime_nginx_conf(
                    base_conf_path=base_conf,
                    target_conf_path=runtime_conf,
                    access_log_path=log_dir / "access.log",
                    error_log_path=log_dir / "nginx_error.log",
                )
            self.assertGreater(len(write_calls), 5, "Expected multiple partial write iterations")
            self.assertEqual(runtime_conf.read_bytes(), expected_bytes)
            self.assertEqual(list(runtime_dir.glob(".nginx.conf.tmp_*")), [])

            # 2. Zero-byte write / OSError mid-write must preserve prior target_conf_path & clean temp files
            runtime_conf.write_bytes(b"PRIOR_VALID_CONF\n")
            zero_calls = {"n": 0}

            def failing_zero_write(fd, data):
                zero_calls["n"] += 1
                if zero_calls["n"] == 2:
                    return 0
                return real_write(fd, bytes(data[:17]))

            with patch("lab.privileged_helper.os.write", side_effect=failing_zero_write):
                with self.assertRaises(priv_helper.PrivilegedHelperError) as cm_fail:
                    priv_helper.generate_runtime_nginx_conf(
                        base_conf_path=base_conf,
                        target_conf_path=runtime_conf,
                        access_log_path=log_dir / "access.log",
                        error_log_path=log_dir / "nginx_error.log",
                    )
            self.assertIn("Short/zero write", str(cm_fail.exception))
            self.assertEqual(runtime_conf.read_bytes(), b"PRIOR_VALID_CONF\n")
            self.assertEqual(list(runtime_dir.glob(".nginx.conf.tmp_*")), [])


class TestLiveHTTPIsolation(unittest.TestCase):
    """Live verification of HTTP 200 over IPv4/IPv6 and connection closing."""

    @classmethod
    def setUpClass(cls):
        cls.temp_dir = Path(tempfile.mkdtemp(prefix="ps028_nginx_test_"))
        cls.pid_file = cls.temp_dir / "nginx.pid"
        cls.access_log = cls.temp_dir / "access.log"
        cls.error_log = cls.temp_dir / "error.log"

        # Find an open port
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            cls.port = s.getsockname()[1]

        # Generate isolated unprivileged Nginx test configuration
        cls.test_conf = cls.temp_dir / "nginx_test.conf"
        cls.test_conf.write_text(f"""
worker_processes 1;
pid {cls.pid_file};
error_log {cls.error_log} info;

events {{
    worker_connections 64;
}}

http {{
    access_log {cls.access_log};
    sendfile on;
    keepalive_timeout 0;

    server {{
        listen 127.0.0.1:{cls.port};
        listen [::1]:{cls.port};
        server_name _;

        root {SCRIPT_DIR / "www"};
        index index.html;

        location / {{
            try_files $uri $uri/ =404;
        }}
    }}
}}
""", encoding="utf-8")

        # Start Nginx
        cls.proc = subprocess.Popen([
            "nginx",
            "-c", str(cls.test_conf),
            "-p", str(REPO_ROOT),
        ])

        # Wait until port is open
        t0 = time.time()
        ready = False
        while time.time() - t0 < 3.0:
            try:
                with socket.create_connection(("127.0.0.1", cls.port), timeout=0.1):
                    ready = True
                    break
            except OSError:
                time.sleep(0.05)
        if not ready:
            cls.tearDownClass()
            raise RuntimeError(f"Nginx test instance failed to bind port {cls.port}")

    @classmethod
    def tearDownClass(cls):
        subprocess.run(["nginx", "-c", str(cls.test_conf), "-s", "stop"], check=False)
        if hasattr(cls, "proc") and cls.proc:
            try:
                cls.proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                cls.proc.kill()
                cls.proc.wait()
        time.sleep(0.1)
        if cls.temp_dir.exists():
            import shutil
            shutil.rmtree(cls.temp_dir, ignore_errors=True)

    def test_ipv4_http_200_and_connection_close(self):
        """Verify IPv4 returns 200 OK and closes the TCP connection immediately."""
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(2.0)
        s.connect(("127.0.0.1", self.port))
        try:
            req = b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
            s.sendall(req)

            resp_bytes = b""
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
                resp_bytes += chunk

            resp_text = resp_bytes.decode("utf-8", errors="replace")
            self.assertIn("HTTP/1.1 200 OK", resp_text)
            self.assertIn("Connection: close", resp_text)
            self.assertIn("PS-028 Happy Eyeballs", resp_text)

            # Confirm socket is closed by server (recv returns b"")
            extra = s.recv(1024)
            self.assertEqual(extra, b"")
        finally:
            s.close()

    def test_ipv6_http_200_and_connection_close(self):
        """Verify IPv6 returns 200 OK and closes the TCP connection immediately."""
        s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        s.settimeout(2.0)
        s.connect(("::1", self.port))
        try:
            req = b"GET / HTTP/1.1\r\nHost: [::1]\r\n\r\n"
            s.sendall(req)

            resp_bytes = b""
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
                resp_bytes += chunk

            resp_text = resp_bytes.decode("utf-8", errors="replace")
            self.assertIn("HTTP/1.1 200 OK", resp_text)
            self.assertIn("Connection: close", resp_text)
            self.assertIn("PS-028 Happy Eyeballs", resp_text)

            # Confirm socket is closed by server
            extra = s.recv(1024)
            self.assertEqual(extra, b"")
        finally:
            s.close()

    def test_fresh_connection_between_consecutive_requests(self):
        """Verify consecutive requests require establishing fresh connections."""
        for attempt in range(3):
            with self.subTest(attempt=attempt):
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(2.0)
                s.connect(("127.0.0.1", self.port))
                try:
                    s.sendall(b"GET /index.html HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                    data = s.recv(4096).decode("utf-8", errors="replace")
                    self.assertIn("HTTP/1.1 200 OK", data)
                    self.assertIn("Connection: close", data)
                finally:
                    s.close()


if __name__ == "__main__":
    unittest.main()
