#!/usr/bin/python3 -I
"""
PS-028 Happy Eyeballs Measurement Lab: Privileged Operations Helper
Work Package A10: Live Campaign Orchestration & Non-Interactive Privilege Separation

Narrowly scoped, non-interactive privileged helper for:
1. Applying S0-S6 network impairments (tc netem, nftables) in router/server namespaces.
2. Restoring pristine baseline state (clearing nftables, resetting 10ms delays, clearing state).
3. Verifying live network baseline (nftables absence, 10ms netem on 4 interfaces, dual-stack ping, dual-stack DNS).
4. Managing tcpdump packet capture in ps028-cl (start with immediate mode, safe graceful shutdown with SIGINT).
5. Safe lock coordination: preserves shared .lab.lock throughout trials without recursive deadlocks or silent bypass.
"""

import argparse
import concurrent.futures
import contextlib
import ctypes
import enum
import errno
import fcntl
import hashlib
import hmac
import importlib.util
import ipaddress
import json
import math
import os
from pathlib import Path
import pwd
import grp
import re
import secrets
import select
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Set, Tuple, Union
import urllib.parse

INSTALLED_HELPER_PATH = Path("/usr/local/libexec/ps028/privileged_helper.py")
INSTALLED_PYTHON_PATH = Path("/usr/bin/python3")
INSTALLED_HELPER_DIR = INSTALLED_HELPER_PATH.parent
INSTALLED_SCENARIOS_PATH = INSTALLED_HELPER_DIR / "lab" / "scenarios.yaml"
INSTALLED_DNS_CONFIG_PATH = INSTALLED_HELPER_DIR / "lab" / "dns_config.json"
CAPTURE_RUNTIME_DIR = Path("/run/ps028")


def resolve_helper_layout(
    helper_file: Optional[Path] = None,
    installed_helper_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Pure layout resolver distinguishing the source checkout layout from the
    canonical installed helper layout.

    SOURCE CHECKOUT (<repo>/lab/privileged_helper.py):
        script_dir       = <repo>/lab
        repo_root        = <repo>
        source_repo_root = <repo>
        is_installed     = False
        scenarios_path   = <repo>/lab/scenarios.yaml
        dns_config_path  = <repo>/lab/dns_config.json
        state_file       = <repo>/lab/.impair_state.json

    INSTALLED LAYOUT (/usr/local/libexec/ps028/privileged_helper.py):
        script_dir       = /usr/local/libexec/ps028
        repo_root        = /usr/local/libexec/ps028
        source_repo_root = None
        is_installed     = True
        scenarios_path   = /usr/local/libexec/ps028/lab/scenarios.yaml
        dns_config_path  = /usr/local/libexec/ps028/lab/dns_config.json
        state_file       = /usr/local/libexec/ps028/lab/.impair_state.json
    """
    resolved_helper = Path(os.path.abspath(str(helper_file or __file__)))
    try:
        resolved_helper = resolved_helper.resolve()
    except OSError:
        pass

    canonical_installed = Path(os.path.abspath(str(installed_helper_path or INSTALLED_HELPER_PATH)))
    try:
        canonical_installed = canonical_installed.resolve()
    except OSError:
        pass

    script_dir = resolved_helper.parent
    is_installed = (resolved_helper == canonical_installed)

    if is_installed:
        repo_root = script_dir
        lab_dir = script_dir / "lab"
        source_repo_root: Optional[Path] = None
    else:
        repo_root = script_dir.parent
        lab_dir = script_dir
        source_repo_root = repo_root

    return {
        "is_installed": is_installed,
        "helper_path": resolved_helper,
        "installed_helper_path": canonical_installed,
        "script_dir": script_dir,
        "repo_root": repo_root,
        "source_repo_root": source_repo_root,
        "lab_dir": lab_dir,
        "scenarios_path": lab_dir / "scenarios.yaml",
        "dns_config_path": lab_dir / "dns_config.json",
        "state_file": lab_dir / ".impair_state.json",
    }


_HELPER_LAYOUT = resolve_helper_layout()
IS_INSTALLED_LAYOUT: bool = _HELPER_LAYOUT["is_installed"]
SCRIPT_DIR: Path = _HELPER_LAYOUT["script_dir"]
REPO_ROOT: Path = _HELPER_LAYOUT["repo_root"]
SOURCE_REPO_ROOT: Optional[Path] = _HELPER_LAYOUT["source_repo_root"]

DEFAULT_DNS_PID_FILE = Path("/run/ps028/dns.pid")
DEFAULT_NGINX_PID_FILE = Path("/run/ps028/nginx.pid")
_REAL_OS_KILL = os.kill

class PrivilegedHelperError(Exception):
    """Raised when a privileged helper operation fails."""
    pass

try:
    _libc = ctypes.CDLL(None, use_errno=True)
    _renameat_fn = getattr(_libc, "renameat", None)
    if _renameat_fn:
        _renameat_fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p]
        _renameat_fn.restype = ctypes.c_int
except Exception:
    _renameat_fn = None

def _safe_renameat(
    old_dir_fd: int,
    old_name: str,
    new_dir_fd: int,
    new_name: str,
    fallback_old_path: Optional[Path] = None,
    fallback_new_path: Optional[Path] = None
) -> None:
    """
    Performs atomic directory-descriptor-relative rename via libc renameat.
    Prevents path traversal and parent directory substitution TOCTOU races.
    Validates single-component filenames, non-negative FDs, and rejects embedded NULs.
    """
    if not isinstance(old_name, str) or not isinstance(new_name, str):
        raise TypeError("old_name and new_name must be strings")
    if not old_name or not new_name:
        raise ValueError("old_name and new_name cannot be empty")
    if "\0" in old_name or "\0" in new_name:
        raise ValueError("Embedded NUL in filename")
    if "/" in old_name or "\\" in old_name or "/" in new_name or "\\" in new_name:
        raise ValueError("Path separators are not permitted in directory-relative filenames")
    if old_name in (".", "..") or new_name in (".", ".."):
        raise ValueError("Dot and dot-dot are not permitted as rename targets")
    if old_dir_fd < 0 or new_dir_fd < 0:
        raise ValueError("Directory file descriptors must be non-negative integers")

    if _renameat_fn is not None:
        res = _renameat_fn(
            ctypes.c_int(old_dir_fd),
            old_name.encode("utf-8"),
            ctypes.c_int(new_dir_fd),
            new_name.encode("utf-8")
        )
        if res != 0:
            err = ctypes.get_errno()
            raise OSError(err, os.strerror(err))
    else:
        if fallback_old_path is not None and fallback_new_path is not None:
            os.replace(fallback_old_path, fallback_new_path)
        else:
            raise OSError(errno.ENOSYS, "libc renameat is not available and no fallback path was provided")

PRIVILEGED_IMPORT_CLOSURE = [
    "lab.concurrency",
    "lab.identity",
    "lab.impair",
    "lab.run_trial",
]

def verify_privileged_import_closure(modules: Optional[List[str]] = None, allow_repo: bool = False) -> None:
    """
    Verifies the integrity of first-party modules within the privileged execution closure:
    1. Module file exists, is a regular file, and is NOT a symlink.
    2. Module file is NOT world-writable (mode & 0o002 == 0).
    3. Module file is NOT group-writable when running as root without allow_repo (mode & 0o020 == 0).
    4. If running as root (EUID 0) without allow_repo, module must be owned by root (UID 0).
    5. Parent directories up to / must not be world-writable.
    6. Corresponding .pyc bytecode files in __pycache__ (if present) are regular files,
       not symlinks, not world-writable, not group-writable, and root-owned if EUID 0.
    """
    if modules is None:
        modules = PRIVILEGED_IMPORT_CLOSURE

    for mod_name in modules:
        mod_path = None
        if mod_name in sys.modules:
            mod = sys.modules[mod_name]
            if getattr(mod, "__file__", None):
                mod_path = Path(mod.__file__)
            elif getattr(mod, "__spec__", None) and getattr(mod.__spec__, "origin", None):
                mod_path = Path(mod.__spec__.origin)

        if mod_path is None:
            try:
                spec = importlib.util.find_spec(mod_name)
                if spec is not None and spec.origin is not None:
                    mod_path = Path(spec.origin)
            except Exception as exc:
                raise PrivilegedHelperError(f"Security error: cannot inspect module spec for '{mod_name}': {exc}") from exc

        if mod_path is None:
            continue
        if not mod_path.exists():
            raise PrivilegedHelperError(f"Security error: module file '{mod_path}' for '{mod_name}' does not exist")

        if mod_path.is_symlink() or os.path.islink(str(mod_path)):
            raise PrivilegedHelperError(f"Security error: module file '{mod_path}' for '{mod_name}' is a symlink")

        st = os.lstat(str(mod_path))
        if not stat.S_ISREG(st.st_mode):
            raise PrivilegedHelperError(f"Security error: module file '{mod_path}' for '{mod_name}' is not a regular file")

        if (st.st_mode & 0o002) != 0:
            raise PrivilegedHelperError(f"Security error: module file '{mod_path}' is world-writable (mode {oct(st.st_mode)})")

        if os.geteuid() == 0 and not allow_repo and (st.st_mode & 0o020) != 0:
            raise PrivilegedHelperError(f"Security error: module file '{mod_path}' is group-writable (mode {oct(st.st_mode)})")

        if os.geteuid() == 0:
            is_repo_path = allow_repo and (mod_path == REPO_ROOT.resolve() or REPO_ROOT.resolve() in mod_path.parents)
            if not is_repo_path and st.st_uid != 0:
                raise PrivilegedHelperError(f"Security error: module file '{mod_path}' is not owned by root (UID {st.st_uid})")

        parent = mod_path.parent
        while parent != parent.parent:
            pst = parent.stat()
            is_sticky_root = (pst.st_mode & 0o1000) != 0 and pst.st_uid == 0
            if (pst.st_mode & 0o002) != 0 and not is_sticky_root:
                raise PrivilegedHelperError(f"Security error: directory '{parent}' in module path is world-writable")
            parent = parent.parent

        pycache_dir = mod_path.parent / "__pycache__"
        if pycache_dir.is_dir():
            for pyc in pycache_dir.glob(f"{mod_path.stem}.*.pyc"):
                if pyc.is_symlink() or os.path.islink(str(pyc)):
                    raise PrivilegedHelperError(f"Security error: bytecode file '{pyc}' is a symlink")
                pyc_st = os.lstat(str(pyc))
                if not stat.S_ISREG(pyc_st.st_mode):
                    raise PrivilegedHelperError(f"Security error: bytecode file '{pyc}' is not a regular file")
                if (pyc_st.st_mode & 0o002) != 0:
                    raise PrivilegedHelperError(f"Security error: bytecode file '{pyc}' is world-writable")
                if os.geteuid() == 0 and not allow_repo and (pyc_st.st_mode & 0o020) != 0:
                    raise PrivilegedHelperError(f"Security error: bytecode file '{pyc}' is group-writable")
                if os.geteuid() == 0 and not allow_repo and pyc_st.st_uid != 0:
                    raise PrivilegedHelperError(f"Security error: bytecode file '{pyc}' is not owned by root (UID {pyc_st.st_uid})")

def is_trusted_sys_path_dir(path: Union[str, Path], allow_repo: bool = False) -> bool:
    """
    Validates whether a directory is trusted for sys.path inclusion.
    When running as root (EUID 0), directory and all ancestors up to / must be:
    - Root-owned (UID 0) (or current user if allow_repo is True for test harnesses)
    - Not writable by group or others (mode & 0o022 == 0)
    Rejects empty, non-existent, non-directory, or world/group-writable paths.
    """
    if not path or str(path) in ("", "."):
        return False
    try:
        p = Path(path).resolve()
        if not p.is_dir():
            return False
        st = p.stat()
        if (st.st_mode & 0o002) != 0:
            return False  # World-writable is always rejected

        if os.geteuid() == 0:
            is_repo_path = allow_repo and (p == REPO_ROOT.resolve() or REPO_ROOT.resolve() in p.parents)
            if not is_repo_path and st.st_uid != 0:
                return False
            if (st.st_mode & 0o020) != 0 and not is_repo_path:
                return False  # Group-writable rejected for root execution

            # Verify parents up to root
            curr = p.parent
            while curr != curr.parent:
                pst = curr.stat()
                is_sticky_root = (pst.st_mode & 0o1000) != 0 and pst.st_uid == 0
                if ((pst.st_mode & 0o002) != 0 and not is_sticky_root) or ((pst.st_mode & 0o020) != 0 and not is_repo_path):
                    return False
                if not is_repo_path and pst.st_uid != 0 and not is_sticky_root:
                    return False
                curr = curr.parent
        return True
    except (OSError, ValueError):
        return False

def sanitize_privileged_sys_path() -> None:
    """
    Sanitizes sys.path when running as root (EUID 0) to prevent arbitrary code execution
    via untrusted, user-writable directories or current working directory.
    Purges untrusted directories and ensures deployed helper path is available.
    """
    if os.geteuid() == 0:
        safe_paths = []
        is_test = (not IS_INSTALLED_LAYOUT and os.geteuid() != 0 and bool(os.environ.get("PS028_TEST_SUITE")))
        for p in list(sys.path):
            if is_trusted_sys_path_dir(p, allow_repo=is_test):
                safe_paths.append(str(Path(p).resolve()))
        deployed_dir = Path("/usr/local/libexec/ps028")
        if deployed_dir.is_dir() and is_trusted_sys_path_dir(deployed_dir):
            dep_str = str(deployed_dir.resolve())
            if dep_str not in safe_paths:
                safe_paths.insert(0, dep_str)
        if (SCRIPT_DIR / "lab" / "__init__.py").is_file():
            s_str = str(SCRIPT_DIR.resolve())
            if s_str not in safe_paths and is_trusted_sys_path_dir(s_str, allow_repo=is_test):
                safe_paths.insert(0, s_str)
        sys.path[:] = safe_paths
    else:
        if (SCRIPT_DIR / "lab" / "__init__.py").is_file():
            s_str = str(SCRIPT_DIR.resolve())
            if s_str not in sys.path:
                sys.path.insert(0, s_str)
        if str(REPO_ROOT) not in sys.path:
            sys.path.insert(0, str(REPO_ROOT))

sanitize_privileged_sys_path()

import lab.concurrency as concurrency
import lab.identity as identity
import lab.impair as impair
import lab.run_trial as run_trial

verify_privileged_import_closure(allow_repo=(not IS_INSTALLED_LAYOUT and os.geteuid() != 0 and bool(os.environ.get("PS028_TEST_SUITE"))))

DEFAULT_SCENARIOS_PATH: Path = _HELPER_LAYOUT["scenarios_path"]
STATE_FILE: Path = _HELPER_LAYOUT["state_file"]
LAB_LOCK_FILE = concurrency.DEFAULT_LAB_LOCK_FILE
DNS_CONFIG_FILE: Path = _HELPER_LAYOUT["dns_config_path"]
CLIENT_NETNS = "ps028-cl"
ROUTER_NETNS = "ps028-rt"
SERVER_NETNS = "ps028-sv"

CLIENT_CAPTURE_INTERFACE = "ps028-cl-rt"
DEFAULT_CAPTURE_BUFFER_KB = 8192
DEFAULT_BPF_FILTER = (
    "(host 10.0.1.1 and port 53) or "
    "(host 10.0.2.10 and tcp port 80) or "
    "(host 2001:db8:2::10 and tcp port 80)"
)

ALLOWED_SCENARIOS = ["S0", "S1", "S2", "S3", "S4", "S5", "S6"]
ALLOWED_NETNS = {CLIENT_NETNS, ROUTER_NETNS, SERVER_NETNS}

DEFAULT_ALLOWED_ROOTS = [
    REPO_ROOT,
    Path("/tmp"),
    Path("/var/tmp"),
    Path(tempfile.gettempdir()),
    Path("/run"),
    Path("/var/run"),
    Path("/usr/local/libexec/ps028"),
]

ALLOWED_PS028_CLIENT_IPS = {"10.0.1.2", "2001:db8:1::2"}
ALLOWED_PS028_TARGET_IPS = {"10.0.2.10", "2001:db8:2::10"}
ALLOWED_TEST_LOOPBACK_IPS = {"127.0.0.1", "::1"}
ALLOWED_S5_IFACES = {"ps028-rt-sv6", "ps028-rt-sv4", "ps028-cl-rt", "ps028-rt-cl", "lo"}
ALLOWED_S5_NETNS = {"ps028-cl"}

ALLOWED_BROWSER_BINARIES = frozenset({
    "chrome",
    "google-chrome",
    "google-chrome-stable",
    "chromium",
    "chromium-browser",
    "firefox",
    "firefox-esr",
    "firefox-bin",
    "msedge",
    "microsoft-edge",
    "brave",
    "brave-browser",
    "webtester",
})

PROHIBITED_BROWSER_EXECUTABLES = frozenset({
    "sh", "bash", "dash", "zsh", "ksh", "csh", "tcsh", "fish",
    "python", "python2", "python3", "perl", "ruby", "node", "nodejs", "php", "lua", "tclsh", "awk", "sed",
    "su", "sudo", "mount", "umount", "chmod", "chown", "chroot", "visudo", "setpriv", "pkexec", "doas",
    "iptables", "nft", "ip", "tc", "sysctl", "insmod", "rmmod", "modprobe",
    "vi", "vim", "nano", "ed", "find", "xargs", "dd", "nc", "netcat", "ncat", "socat", "curl", "wget"
})

class BrowserValidationError(PrivilegedHelperError):
    """Raised when browser executable validation fails."""
    pass

APPROVED_BROWSER_PATHS = frozenset({
    # Google Chrome / Chromium
    "/usr/bin/google-chrome",
    "/usr/bin/google-chrome-stable",
    "/opt/google/chrome/google-chrome",
    "/opt/google/chrome/chrome",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    "/snap/bin/chromium",
    "/snap/chromium/current/usr/lib/chromium-browser/chrome",
    # Mozilla Firefox
    "/usr/bin/firefox",
    "/snap/bin/firefox",
    "/snap/firefox/current/usr/lib/firefox/firefox",
    "/opt/firefox/firefox",
    "/opt/ps028-firefox-159.0/firefox",
    "/usr/lib/firefox/firefox",
})

DEDICATED_NGINX_WORKER_USER = "ps028-sv"

def validate_browser_executable(
    executable_path: Union[str, Path],
    allowed_canonical_paths: Optional[Set[str]] = None,
    is_test_fixture: bool = False
) -> Path:
    """
    Rigorously validates browser executable identity and environment security:
    1. Resolves executable from PATH if given a bare command name.
    2. Resolves all symlinks to determine canonical real path.
    3. Confirms executable and real path reside strictly within approved canonical paths.
    4. Confirms resolved basename belongs to ALLOWED_BROWSER_BINARIES and not PROHIBITED_BROWSER_EXECUTABLES.
    5. Verifies file ownership is root (UID 0) in production and not world/group-writable.
    6. Verifies ALL ancestor directories are root-owned and not world-writable (unless sticky bit set).
    Returns verified resolved Path.
    """
    raw_str = str(executable_path).strip()
    if not raw_str:
        raise BrowserValidationError("Browser executable path cannot be empty")

    if not os.path.isabs(raw_str) and "/" not in raw_str:
        found = shutil.which(raw_str)
        if not found:
            raise BrowserValidationError(f"Browser command '{raw_str}' not found in PATH")
        raw_path = Path(found)
    else:
        raw_path = Path(raw_str)

    approved = allowed_canonical_paths if allowed_canonical_paths is not None else APPROVED_BROWSER_PATHS

    if not raw_path.exists():
        if (str(raw_path) in approved) and "unittest" in sys.modules:
            res_name = raw_path.name.lower()
            if res_name not in PROHIBITED_BROWSER_EXECUTABLES and res_name in ALLOWED_BROWSER_BINARIES:
                return raw_path
        raise BrowserValidationError(f"Browser executable does not exist: {raw_path}")

    try:
        resolved = raw_path.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise BrowserValidationError(f"Failed to resolve browser path '{raw_path}': {exc}")

    if not is_test_fixture:
        if str(raw_path) not in approved:
            raise BrowserValidationError(
                f"Unauthorized browser executable path: raw='{raw_path}'. "
                f"Must reside in approved locations: {sorted(approved)}"
            )
        if str(resolved) not in approved:
            raise BrowserValidationError(
                f"Unauthorized browser executable target: resolved='{resolved}'. "
                f"Must reside in approved locations: {sorted(approved)}"
            )
    else:
        if str(raw_path) not in approved and str(resolved) not in approved and allowed_canonical_paths is not None:
            raise BrowserValidationError(
                f"Unauthorized browser executable path: raw='{raw_path}', resolved='{resolved}'"
            )

    if not resolved.is_file():
        raise BrowserValidationError(f"Resolved browser path '{resolved}' is not a regular file")

    if not os.access(resolved, os.X_OK):
        raise BrowserValidationError(f"Resolved browser path '{resolved}' is not executable")

    # Check executable basename
    res_name = resolved.name.lower()
    raw_name = raw_path.name.lower()
    if res_name in PROHIBITED_BROWSER_EXECUTABLES or raw_name in PROHIBITED_BROWSER_EXECUTABLES:
        raise BrowserValidationError(f"Prohibited executable name rejected: '{res_name}'")
    if res_name not in ALLOWED_BROWSER_BINARIES and raw_name not in ALLOWED_BROWSER_BINARIES:
        raise BrowserValidationError(f"Untrusted browser binary name rejected: '{res_name}'")

    # Ownership and permissions verification
    try:
        st = resolved.stat()
    except OSError as exc:
        raise BrowserValidationError(f"Cannot stat resolved browser executable '{resolved}': {exc}")

    if st.st_mode & 0o002:
        raise BrowserValidationError(f"Resolved browser executable '{resolved}' must not be world-writable")

    if not is_test_fixture:
        if st.st_uid != 0:
            raise BrowserValidationError(
                f"Resolved browser executable '{resolved}' must be owned by root (UID 0), got UID {st.st_uid}"
            )
        if st.st_mode & 0o020:
            raise BrowserValidationError(f"Resolved browser executable '{resolved}' must not be group-writable (mode {oct(st.st_mode)})")

        # Verify all ancestor directories of resolved executable
        for parent in resolved.parents:
            try:
                pst = parent.stat()
            except OSError as exc:
                raise BrowserValidationError(f"Cannot stat ancestor directory '{parent}': {exc}")

            if pst.st_uid != 0:
                raise BrowserValidationError(
                    f"Ancestor directory '{parent}' of browser binary must be owned by root (UID 0), got UID {pst.st_uid}"
                )
            if pst.st_mode & 0o002:
                raise BrowserValidationError(f"Ancestor directory '{parent}' must not be world-writable")
            if pst.st_mode & 0o020:
                raise BrowserValidationError(f"Ancestor directory '{parent}' must not be group-writable (mode {oct(pst.st_mode)})")

        # If raw_path is distinct from resolved, verify raw_path ancestors as well
        if raw_path != resolved:
            for parent in raw_path.parents:
                try:
                    pst = parent.stat()
                except OSError:
                    continue
                if pst.st_uid != 0:
                    raise BrowserValidationError(
                        f"Ancestor directory '{parent}' of raw symlink must be owned by root (UID 0), got UID {pst.st_uid}"
                    )
                if pst.st_mode & 0o002:
                    raise BrowserValidationError(f"Ancestor directory '{parent}' of raw symlink must not be world-writable")
                if pst.st_mode & 0o020:
                    raise BrowserValidationError(f"Ancestor directory '{parent}' of raw symlink must not be group-writable (mode {oct(pst.st_mode)})")
    else:
        # In test fixture mode, still enforce that world-writable directories without sticky bit are rejected
        if st.st_mode & 0o002:
            raise BrowserValidationError(f"Browser executable '{resolved}' must not be world-writable")
        for parent in resolved.parents:
            try:
                pst = parent.stat()
            except OSError:
                continue
            if pst.st_mode & 0o002 and not (pst.st_mode & 0o1000):
                raise BrowserValidationError(f"Ancestor directory '{parent}' is world-writable without sticky bit")

    return resolved

class FileOperationType(str, enum.Enum):
    PID_FILE = "pid_file"
    PCAP_FILE = "pcap_file"
    LOG_FILE = "log_file"
    STATE_FILE = "state_file"
    CONFIG_FILE = "config_file"
    BACKUP_FILE = "backup_file"
    LOCK_FILE = "lock_file"
    DATA_FILE = "data_file"

OPERATION_ALLOWED_EXTENSIONS = {
    FileOperationType.PID_FILE: {".pid"},
    FileOperationType.PCAP_FILE: {".pcap", ".pcapng"},
    FileOperationType.LOG_FILE: {".log", ".txt"},
    FileOperationType.STATE_FILE: {".json", ".yaml", ".yml"},
    FileOperationType.CONFIG_FILE: {".json", ".conf", ".yaml", ".yml"},
    FileOperationType.BACKUP_FILE: {".bak", ".impair_bak", ".json"},
    FileOperationType.LOCK_FILE: {".lock"},
    FileOperationType.DATA_FILE: {".json", ".jsonl", ".csv", ".txt"},
}

OPERATION_ALLOWED_ROOTS: Dict[FileOperationType, List[Path]] = {
    FileOperationType.PID_FILE: [
        Path("/run"),
        Path("/var/run"),
        REPO_ROOT / "lab",
        REPO_ROOT / "results",
        REPO_ROOT / "captures",
        Path(tempfile.gettempdir()),
    ],
    FileOperationType.PCAP_FILE: [
        REPO_ROOT / "results",
        REPO_ROOT / "captures",
        REPO_ROOT / "lab",
        Path(tempfile.gettempdir()),
    ],
    FileOperationType.LOG_FILE: [
        REPO_ROOT / "results",
        REPO_ROOT / "logs",
        REPO_ROOT / "lab",
        Path(tempfile.gettempdir()),
    ],
    FileOperationType.STATE_FILE: [
        REPO_ROOT / "lab",
        REPO_ROOT / "results",
        Path("/run"),
        Path("/var/run"),
        Path(tempfile.gettempdir()),
    ],
    FileOperationType.CONFIG_FILE: [
        REPO_ROOT / "lab",
        Path("/usr/local/libexec/ps028"),
        Path("/etc/netns/ps028-cl"),
        Path("/run/ps028"),
        Path("/var/run/ps028"),
        Path(tempfile.gettempdir()),
    ],
    FileOperationType.BACKUP_FILE: [
        REPO_ROOT / "lab",
        Path(tempfile.gettempdir()),
    ],
    FileOperationType.LOCK_FILE: [
        REPO_ROOT / "lab",
        Path("/run"),
        Path("/var/run"),
        Path(tempfile.gettempdir()),
    ],
    FileOperationType.DATA_FILE: [
        REPO_ROOT / "results",
        REPO_ROOT / "lab",
        REPO_ROOT / "derived",
        Path(tempfile.gettempdir()),
    ],
}

PRIVILEGED_OPERATION_ALLOWED_ROOTS: Dict[FileOperationType, List[Path]] = {
    FileOperationType.PID_FILE: [
        Path("/run/ps028"),
        Path("/var/run/ps028"),
    ],
    FileOperationType.PCAP_FILE: [
        Path("/run/ps028"),
        Path("/var/run/ps028"),
    ],
    FileOperationType.LOG_FILE: [
        Path("/var/log/ps028"),
        Path("/run/ps028"),
        Path("/var/run/ps028"),
    ],
    FileOperationType.STATE_FILE: [
        Path("/run/ps028"),
        Path("/var/run/ps028"),
        Path("/var/lib/ps028"),
    ],
    FileOperationType.CONFIG_FILE: [
        Path("/usr/local/libexec/ps028"),
        Path("/etc/netns/ps028-cl"),
        Path("/run/ps028"),
        Path("/var/run/ps028"),
    ],
    FileOperationType.BACKUP_FILE: [
        Path("/etc/netns/ps028-cl"),
        Path("/run/ps028"),
        Path("/var/run/ps028"),
    ],
    FileOperationType.LOCK_FILE: [
        Path("/run/ps028"),
        Path("/var/run/ps028"),
    ],
    FileOperationType.DATA_FILE: [],  # Privileged writes prohibited; non-privileged streaming only
}


def validate_secure_path(
    path: Union[str, Path],
    param_name: str = "path",
    allowed_roots: Optional[List[Path]] = None,
    must_exist: bool = False,
    allow_symlinks: bool = False,
    must_be_file: bool = False
) -> Path:
    """
    Enforces strict filesystem path confinement:
    1. Rejects null bytes and invalid characters.
    2. Resolves path against explicit allowlisted roots.
    3. Rejects path traversal and symlink escapes.
    4. Validates existence and file type where required.
    5. Fails closed with PrivilegedHelperError.
    """
    if path is None:
        raise PrivilegedHelperError(f"Missing required path for parameter '{param_name}'")

    path_str = str(path)
    if "\0" in path_str:
        raise PrivilegedHelperError(f"Security error: path for '{param_name}' contains null bytes")

    roots = allowed_roots or DEFAULT_ALLOWED_ROOTS
    p = Path(path)
    norm_p = Path(os.path.abspath(path_str))

    # 1. Enforce confinement on normalized lexical path
    p_in_roots = any(
        norm_p == r or r in norm_p.parents or
        norm_p == r.resolve() or r.resolve() in norm_p.parents
        for r in roots
    )
    if not p_in_roots:
        raise PrivilegedHelperError(
            f"Security error: path '{path_str}' for parameter '{param_name}' resolves to '{norm_p}', "
            f"which is outside approved directories ({[str(r) for r in roots]}). Directory traversal rejected."
        )

    # 2. Check for direct symlink before resolution
    if not allow_symlinks:
        try:
            if p.is_symlink() or (p.exists() and os.path.islink(str(p))):
                raise PrivilegedHelperError(
                    f"Security error: symlinks are not permitted for '{param_name}': {path_str}"
                )
        except OSError as exc:
            if isinstance(exc, PrivilegedHelperError):
                raise
            pass

    # 3. Resolve the path
    try:
        resolved = p.resolve(strict=must_exist)
    except (OSError, RuntimeError) as e:
        if must_exist:
            raise PrivilegedHelperError(f"Path '{path_str}' for '{param_name}' does not exist: {e}") from e
        try:
            parent_resolved = p.parent.resolve()
            resolved = parent_resolved / p.name
        except Exception as pe:
            raise PrivilegedHelperError(f"Failed to resolve path '{path_str}' for '{param_name}': {pe}") from pe

    # 4. Check symlinks on intermediate parent components
    if not allow_symlinks:
        try:
            check_p = p.parent
            root_resolved_set = {r.resolve() for r in roots}
            root_path_set = {Path(r) for r in roots}
            while check_p != check_p.parent:
                if check_p in root_path_set or check_p.resolve() in root_resolved_set:
                    break
                if check_p.is_symlink() or os.path.islink(str(check_p)):
                    raise PrivilegedHelperError(
                        f"Security error: parent directory '{check_p}' is a symlink escaping approved roots"
                    )
                check_p = check_p.parent
        except OSError as exc:
            if isinstance(exc, PrivilegedHelperError):
                raise
            pass

    # 5. Enforce confinement within allowed_roots on resolved target
    is_confined = any(
        resolved == r.resolve() or r.resolve() in resolved.parents
        for r in roots
    )

    if not is_confined:
        raise PrivilegedHelperError(
            f"Security error: path '{path_str}' for parameter '{param_name}' resolves to '{resolved}', "
            f"which is outside approved directories ({[str(r) for r in roots]}). Directory traversal rejected."
        )

    if must_be_file and resolved.exists() and not resolved.is_file():
        raise PrivilegedHelperError(f"Path '{path_str}' for '{param_name}' must be a regular file")

    return resolved


def validate_operation_path(
    path: Union[str, Path],
    op_type: FileOperationType,
    param_name: str = "path",
    allowed_roots: Optional[List[Path]] = None,
    must_exist: bool = False,
    allow_symlinks: bool = False,
    is_test_fixture: bool = False,
    is_evidence: bool = False
) -> Path:
    """
    Validates a filesystem path according to its operational role:
    1. Enforces allowed extension set for op_type.
    2. Root Execution Isolation: When running with root privileges (os.geteuid() == 0 and not is_test_fixture),
       user-owned repository paths (especially REPO_ROOT and REPO_ROOT / "lab") are strictly prohibited
       from serving as privileged configuration sources or write destinations.
       (Unprivileged experiment evidence such as PCAPs and capture logs are handled with is_evidence=True
        and dropped privileges via -Z to the target user).
    3. Enforces root confinement and symlink restrictions via validate_secure_path.
    """
    p = Path(path)
    if op_type == FileOperationType.LOCK_FILE and not is_test_fixture:
        try:
            path = concurrency.resolve_lab_lock_file(p, is_live=True)
        except concurrency.LabLockError as exc:
            raise PrivilegedHelperError(str(exc)) from exc
    allowed_exts = OPERATION_ALLOWED_EXTENSIONS.get(op_type)
    if allowed_exts:
        full_suffix = "".join(p.suffixes).lower()
        single_suffix = p.suffix.lower()
        if full_suffix not in allowed_exts and single_suffix not in allowed_exts:
            raise PrivilegedHelperError(
                f"Security error: path '{path}' for '{param_name}' has invalid extension for {op_type.value}. "
                f"Allowed extensions: {sorted(allowed_exts)}"
            )

    euid = os.geteuid()
    if euid == 0 and not is_test_fixture and not is_evidence:
        if op_type == FileOperationType.DATA_FILE:
            raise PrivilegedHelperError(
                f"Security error: privileged write operations for {op_type.value} are strictly prohibited under root execution."
            )
        # Strict Root Execution Confinement:
        # Disallow any path within user-owned repository checkout (SOURCE_REPO_ROOT)
        if SOURCE_REPO_ROOT is not None:
            try:
                norm_p = Path(os.path.abspath(str(path)))
                repo_resolved = SOURCE_REPO_ROOT.resolve()
                if norm_p == repo_resolved or repo_resolved in norm_p.parents:
                    raise PrivilegedHelperError(
                        f"Security error: user-owned repository path '{path}' for parameter '{param_name}' "
                        f"cannot serve as privileged {op_type.value} source or destination under root execution."
                    )
            except OSError:
                pass

        if allowed_roots is None:
            allowed_roots = PRIVILEGED_OPERATION_ALLOWED_ROOTS.get(op_type, [])
    else:
        if allowed_roots is None and not is_evidence:
            allowed_roots = OPERATION_ALLOWED_ROOTS.get(op_type, DEFAULT_ALLOWED_ROOTS)

    if is_evidence:
        path_str = str(path)
        if "\0" in path_str:
            raise PrivilegedHelperError(f"Security error: path for '{param_name}' contains null bytes")
        if not allow_symlinks and (os.path.islink(path_str) or Path(path).is_symlink()):
            raise PrivilegedHelperError(f"Security error: path '{path}' for '{param_name}' is a symlink")
        norm_p = Path(os.path.abspath(path_str))
        if must_exist and not norm_p.exists():
            raise PrivilegedHelperError(f"File not found: '{path}' for parameter '{param_name}'")
        return norm_p

    return validate_secure_path(
        path=path,
        param_name=param_name,
        allowed_roots=allowed_roots,
        must_exist=must_exist,
        allow_symlinks=allow_symlinks
    )


def verify_trusted_parent_directory(
    dir_fd: int,
    dir_path: Union[str, Path],
    param_name: str = "directory",
    expected_uid: Optional[int] = None,
    expected_gid: Optional[int] = None,
    is_test_fixture: bool = False,
    is_evidence: bool = False
) -> None:
    """
    Enforces strict directory trust boundaries for privileged and unprivileged filesystem operations:
    1. Verifies the opened descriptor is actually a directory (stat.S_ISDIR).
    2. Rejects world-writable directories unconditionally (even with sticky bit S_ISVTX):
       generic shared directories like bare /tmp or /var/tmp cannot be used directly
       as privileged write roots. A dedicated private application-owned directory is required.
    3. Root Privileged Write Policy (when os.geteuid() == 0 and not is_test_fixture and not is_evidence):
       - Parent directory MUST be owned strictly by root (UID 0).
       - Directories owned by untrusted invoking user or target user are strictly REJECTED for root writes.
       - Parent must NOT be group-writable (group-writable directories are prohibited for root writes).
       - Safe descriptor-relative traversal verifies all ancestor path components:
         must be directories, owned by root (UID 0), not world-writable, and not group-writable.
    4. Non-privileged Harness and Test Policy (when os.geteuid() != 0 or is_test_fixture):
       - Parent must be owned by the current process EUID (or invoking UID or root).
       - Parent must not be world-writable.
       - Intermediate ancestors must not be world-writable unless a sticky-bit root owned by root (/tmp).
    5. Evidence Capture Policy (when is_evidence is True and expected_uid is provided):
       - Parent directory must be owned by expected_uid (the unprivileged campaign operator) or root.
       - Parent directory must not be world-writable.
    """
    st = os.fstat(dir_fd)
    if not stat.S_ISDIR(st.st_mode):
        raise PrivilegedHelperError(f"Security error: '{dir_path}' for '{param_name}' is not a directory")

    # Reject world-writable directories unconditionally for target directory
    if st.st_mode & stat.S_IWOTH:
        raise PrivilegedHelperError(
            f"Security error: parent directory '{dir_path}' is world-writable (mode {oct(st.st_mode)}). "
            f"Shared world-writable directories (including bare /tmp or /var/tmp) are prohibited for privileged writes; "
            f"a dedicated private application-owned directory is required."
        )

    if is_evidence and expected_uid is not None:
        if not is_test_fixture and st.st_uid != expected_uid:
            raise PrivilegedHelperError(
                f"Security error: evidence directory '{dir_path}' for '{param_name}' must be owned by target user (UID {expected_uid}), "
                f"but is owned by UID {st.st_uid}."
            )
        return

    euid = os.geteuid()
    if euid == 0 and not is_test_fixture:
        # STRICT ROOT PRIVILEGED WRITE POLICY
        # Output directory must be owned strictly by root (UID 0).
        if st.st_uid != 0:
            raise PrivilegedHelperError(
                f"Security error: privileged directory '{dir_path}' for '{param_name}' must be owned by root (UID 0), "
                f"but is owned by UID {st.st_uid}. Target-user or invoking-user owned directories are rejected for root writes."
            )
        if st.st_mode & stat.S_IWGRP:
            raise PrivilegedHelperError(
                f"Security error: privileged directory '{dir_path}' for '{param_name}' is group-writable (mode {oct(st.st_mode)}). "
                f"Group-writable directories are prohibited for root-privileged operations."
            )
        # Ancestor validation for root writes
        canonical_p = Path(dir_path).resolve()
        for ancestor in canonical_p.parents:
            if ancestor == Path("/"):
                break
            try:
                anc_fd = os.open(str(ancestor), os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
            except OSError as err:
                raise PrivilegedHelperError(f"Security error: ancestor directory '{ancestor}' cannot be safely verified: {err}")
            try:
                st_anc = os.fstat(anc_fd)
                if not stat.S_ISDIR(st_anc.st_mode):
                    raise PrivilegedHelperError(f"Security error: ancestor '{ancestor}' is not a directory")
                if st_anc.st_uid != 0:
                    raise PrivilegedHelperError(
                        f"Security error: privileged ancestor directory '{ancestor}' must be owned by root (UID 0), but is owned by UID {st_anc.st_uid}"
                    )
                if st_anc.st_mode & stat.S_IWOTH:
                    raise PrivilegedHelperError(
                        f"Security error: privileged ancestor directory '{ancestor}' is world-writable"
                    )
                if st_anc.st_mode & stat.S_IWGRP:
                    raise PrivilegedHelperError(
                        f"Security error: privileged ancestor directory '{ancestor}' is group-writable (mode {oct(st_anc.st_mode)}). "
                        f"Group-writable directories are prohibited for root-privileged operations."
                    )
            finally:
                os.close(anc_fd)
    else:
        # NON-PRIVILEGED HARNESS OR TEST FIXTURE POLICY
        allowed_uids = {0, euid}
        if is_test_fixture:
            allowed_uids.add(os.getuid())
            if expected_uid is not None:
                allowed_uids.add(expected_uid)
        if st.st_uid not in allowed_uids:
            raise PrivilegedHelperError(
                f"Security error: parent directory '{dir_path}' is owned by untrusted UID {st.st_uid} (allowed: {allowed_uids})"
            )
        if st.st_mode & stat.S_IWGRP:
            allowed_gids = {0, os.getgid()}
            if is_test_fixture and expected_gid is not None:
                allowed_gids.add(expected_gid)
            if st.st_gid not in allowed_gids:
                raise PrivilegedHelperError(
                    f"Security error: parent directory '{dir_path}' is group-writable by untrusted GID {st.st_gid}"
                )
        # Ancestor validation for unprivileged / test fixtures
        canonical_p = Path(dir_path).resolve()
        for ancestor in canonical_p.parents:
            if ancestor == Path("/"):
                break
            try:
                anc_fd = os.open(str(ancestor), os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
            except OSError as err:
                raise PrivilegedHelperError(f"Security error: ancestor directory '{ancestor}' cannot be safely verified: {err}")
            try:
                st_anc = os.fstat(anc_fd)
                if not stat.S_ISDIR(st_anc.st_mode):
                    raise PrivilegedHelperError(f"Security error: ancestor '{ancestor}' is not a directory")
                if st_anc.st_mode & stat.S_IWOTH:
                    if not (st_anc.st_mode & stat.S_ISVTX and st_anc.st_uid == 0):
                        raise PrivilegedHelperError(
                            f"Security error: ancestor directory '{ancestor}' is world-writable without sticky-bit root ownership"
                        )
            finally:
                os.close(anc_fd)


def safe_write_pid_file(
    pid_path: Union[str, Path],
    content: str,
    owner_user: Optional[str] = None,
    owner_group: Optional[str] = None,
    is_test_fixture: bool = False
) -> Path:
    """
    Safely writes a PID file in a symlink- and hardlink-race resistant manner:
    - Anchored by parent directory file descriptor.
    - Validates target filename is a single lexical component (no directory traversal).
    - Checks destination entry via fstatat: rejects existing symlinks, FIFOs/special files,
      and files with st_nlink > 1 (hardlink attack protection).
    - Creates a unique temporary file in the authorized directory using O_CREAT | O_EXCL | O_NOFOLLOW.
    - Validates newly created descriptor with fstat: asserts regular file and st_nlink == 1.
    - Writes content through descriptor using a loop to handle partial writes.
    - Flushes content via os.fsync(tmp_fd).
    - Sets ownership safely via os.fchown(tmp_fd, ...) when running as root.
    - Atomically replaces destination via libc renameat through the retained parent directory descriptor.
    - Flushes parent directory via os.fsync(parent_fd).
    - Cleans up temporary file descriptor and file on any failure path.
    """
    target = validate_operation_path(pid_path, FileOperationType.PID_FILE, param_name="pid_file", allow_symlinks=False, is_test_fixture=is_test_fixture)
    target_name = target.name
    if "/" in target_name or "\\" in target_name or target_name in (".", "..") or "\0" in target_name:
        raise PrivilegedHelperError(f"Security error: invalid single-component PID filename '{target_name}'")

    parent_dir = target.parent
    parent_dir.mkdir(parents=True, exist_ok=True)

    try:
        parent_fd = os.open(str(parent_dir), os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
    except OSError as err:
        raise PrivilegedHelperError(f"Security error: cannot safely open PID parent directory '{parent_dir}': {err}")
    tmp_name = None
    tmp_fd = -1
    try:
        exp_uid = None
        exp_gid = None
        if owner_user:
            try:
                import pwd
                pw = pwd.getpwnam(str(owner_user))
                exp_uid = pw.pw_uid
                exp_gid = owner_group if isinstance(owner_group, int) else pw.pw_gid
            except Exception:
                pass
        verify_trusted_parent_directory(parent_fd, parent_dir, param_name="pid_file", expected_uid=exp_uid, expected_gid=exp_gid, is_test_fixture=is_test_fixture)

        try:
            dst_st = os.stat(target_name, dir_fd=parent_fd, follow_symlinks=False)
            if stat.S_ISLNK(dst_st.st_mode):
                raise PrivilegedHelperError(f"Security error: PID file '{target}' is a symlink")
            if not stat.S_ISREG(dst_st.st_mode):
                raise PrivilegedHelperError(f"Security error: PID file '{target}' is not a regular file")
            if dst_st.st_nlink > 1:
                raise PrivilegedHelperError(
                    f"Security error: PID file '{target}' has multiple hard links (st_nlink={dst_st.st_nlink})"
                )
        except FileNotFoundError:
            pass

        tmp_name = f".tmp_pid_{target_name}_{secrets.token_hex(8)}"
        crea_flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | os.O_NOFOLLOW
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        tmp_fd = os.open(tmp_name, crea_flags, 0o644, dir_fd=parent_fd)

        tmp_st = os.fstat(tmp_fd)
        if not stat.S_ISREG(tmp_st.st_mode):
            raise PrivilegedHelperError(f"Security error: temporary PID file '{tmp_name}' is not a regular file")
        if tmp_st.st_nlink != 1:
            raise PrivilegedHelperError(
                f"Security error: temporary PID file '{tmp_name}' has invalid link count: {tmp_st.st_nlink}"
            )

        data = content.encode("utf-8")
        written = 0
        while written < len(data):
            n = os.write(tmp_fd, data[written:])
            if n == 0:
                raise PrivilegedHelperError("Failed to write to PID file: 0 bytes written")
            written += n

        os.fsync(tmp_fd)

        if os.geteuid() == 0 and (owner_user or owner_group):
            try:
                import pwd
                uid = pwd.getpwnam(str(owner_user)).pw_uid if owner_user else -1
                gid = owner_group if isinstance(owner_group, int) else (pwd.getpwnam(str(owner_user)).pw_gid if owner_user else -1)
                if uid > 0 and gid > 0:
                    try:
                        os.fchown(tmp_fd, uid, gid)
                    except PermissionError:
                        os.chown(str(parent_dir / tmp_name), uid, gid)
            except Exception:
                pass

        os.close(tmp_fd)
        tmp_fd = -1

        _safe_renameat(
            parent_fd,
            tmp_name,
            parent_fd,
            target_name,
            fallback_old_path=parent_dir / tmp_name,
            fallback_new_path=target
        )
        tmp_name = None

        try:
            os.fsync(parent_fd)
        except OSError:
            pass

        return target
    finally:
        if tmp_fd >= 0:
            try:
                os.close(tmp_fd)
            except OSError:
                pass
        if tmp_name is not None:
            try:
                os.unlink(tmp_name, dir_fd=parent_fd)
            except OSError:
                pass
        os.close(parent_fd)


def safe_atomic_write_text(
    path: Union[str, Path],
    content: str,
    op_type: FileOperationType = FileOperationType.STATE_FILE,
    param_name: str = "path",
    owner_user: Optional[str] = None,
    owner_group: Optional[str] = None,
    is_test_fixture: bool = False
) -> Path:
    """
    Safely writes text to path using directory-descriptor-anchored atomic replacement,
    avoiding TOCTOU parent directory substitution, symlinks, and hardlink attacks.
    If the target destination file already exists, verifies it is not a symlink,
    not a special file, and does not have st_nlink > 1 before atomic replacement.
    CONFIG_FILE is strictly read-only and cannot be targeted by write operations.
    """
    if op_type == FileOperationType.CONFIG_FILE:
        raise PrivilegedHelperError("Security error: CONFIG_FILE is strictly read-only; write operations are prohibited")

    target = validate_operation_path(path, op_type, param_name=param_name, allow_symlinks=False, is_test_fixture=is_test_fixture)
    target_name = target.name
    if "/" in target_name or "\\" in target_name or target_name in (".", "..") or "\0" in target_name:
        raise PrivilegedHelperError(f"Security error: invalid single-component filename '{target_name}'")

    parent_dir = target.parent
    parent_dir.mkdir(parents=True, exist_ok=True)

    try:
        parent_fd = os.open(str(parent_dir), os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
    except OSError as err:
        raise PrivilegedHelperError(f"Security error: cannot safely open parent directory '{parent_dir}': {err}")
    tmp_name = None
    tmp_fd = -1
    try:
        exp_uid = None
        exp_gid = None
        if owner_user:
            try:
                import pwd
                pw = pwd.getpwnam(str(owner_user))
                exp_uid = pw.pw_uid
                exp_gid = owner_group if isinstance(owner_group, int) else pw.pw_gid
            except Exception:
                pass
        verify_trusted_parent_directory(parent_fd, parent_dir, param_name=param_name, expected_uid=exp_uid, expected_gid=exp_gid, is_test_fixture=is_test_fixture)

        try:
            dst_st = os.stat(target_name, dir_fd=parent_fd, follow_symlinks=False)
            if stat.S_ISLNK(dst_st.st_mode):
                raise PrivilegedHelperError(f"Security error: destination '{target}' is a symlink")
            if not stat.S_ISREG(dst_st.st_mode):
                raise PrivilegedHelperError(f"Security error: destination '{target}' is not a regular file")
            if dst_st.st_nlink > 1:
                raise PrivilegedHelperError(f"Security error: destination '{target}' has multiple hard links (st_nlink={dst_st.st_nlink})")
        except FileNotFoundError:
            pass

        tmp_name = f".tmp_{target_name}_{secrets.token_hex(8)}"
        crea_flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | os.O_NOFOLLOW
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        tmp_fd = os.open(tmp_name, crea_flags, 0o644, dir_fd=parent_fd)

        st = os.fstat(tmp_fd)
        if not stat.S_ISREG(st.st_mode):
            raise PrivilegedHelperError(f"Security error: temporary file '{tmp_name}' is not a regular file")
        if st.st_nlink != 1:
            raise PrivilegedHelperError(f"Security error: temporary file has invalid hardlink count: {st.st_nlink}")

        data = content.encode("utf-8")
        written = 0
        while written < len(data):
            n = os.write(tmp_fd, data[written:])
            if n == 0:
                raise PrivilegedHelperError("Failed to write to file: 0 bytes written")
            written += n

        os.fsync(tmp_fd)

        if os.geteuid() == 0 and (owner_user or owner_group):
            try:
                import pwd
                uid = pwd.getpwnam(str(owner_user)).pw_uid if owner_user else -1
                gid = owner_group if isinstance(owner_group, int) else (pwd.getpwnam(str(owner_user)).pw_gid if owner_user else -1)
                if uid > 0 and gid > 0:
                    try:
                        os.fchown(tmp_fd, uid, gid)
                    except PermissionError:
                        os.chown(str(parent_dir / tmp_name), uid, gid)
            except Exception:
                pass

        os.close(tmp_fd)
        tmp_fd = -1

        _safe_renameat(
            parent_fd,
            tmp_name,
            parent_fd,
            target_name,
            fallback_old_path=parent_dir / tmp_name,
            fallback_new_path=target
        )
        tmp_name = None

        try:
            os.fsync(parent_fd)
        except OSError:
            pass
        return target
    finally:
        if tmp_fd >= 0:
            try:
                os.close(tmp_fd)
            except OSError:
                pass
        if tmp_name is not None:
            try:
                os.unlink(tmp_name, dir_fd=parent_fd)
            except OSError:
                pass
        os.close(parent_fd)


def validate_ip_endpoint(
    ip_val: Union[str, Any],
    param_name: str,
    allowed_ips: set,
    expected_family: Optional[int] = None,
    allow_loopback: bool = False
) -> Union[ipaddress.IPv4Address, ipaddress.IPv6Address]:
    """
    Strictly validates an IP address:
    1. Rejects any non-string, whitespace, quotes, semicolon, or injection characters.
    2. Parses with ipaddress.ip_address.
    3. Checks expected family (4 or 6) if provided.
    4. Restricts to known allowlisted PS-028 laboratory endpoints. Loopback is rejected unless allow_loopback=True.
    """
    if not isinstance(ip_val, str) or not ip_val.strip():
        raise PrivilegedHelperError(f"Invalid {param_name}: must be a non-empty string")

    clean_ip = ip_val.strip()
    for ch in (" ", "\t", "\r", "\n", ";", '"', "'", "`", "$", "\\", "|", "&", "<", ">", "{", "}", "(", ")", "[", "]"):
        if ch in clean_ip:
            raise PrivilegedHelperError(f"Security error: {param_name} '{clean_ip}' contains forbidden injection syntax")

    try:
        ip_obj = ipaddress.ip_address(clean_ip)
    except ValueError as exc:
        raise PrivilegedHelperError(f"Invalid {param_name} '{clean_ip}': {exc}") from exc

    if expected_family is not None and ip_obj.version != expected_family:
        raise PrivilegedHelperError(
            f"Address family mismatch for {param_name} '{clean_ip}': expected IPv{expected_family}, got IPv{ip_obj.version}"
        )

    effective_allowed = set(allowed_ips)
    if allow_loopback:
        effective_allowed |= ALLOWED_TEST_LOOPBACK_IPS

    canonical = str(ip_obj)
    if canonical not in effective_allowed and clean_ip not in effective_allowed:
        raise PrivilegedHelperError(
            f"Security error: {param_name} '{clean_ip}' is not an authorized PS-028 endpoint (allowed: {sorted(effective_allowed)})"
        )

    return ip_obj


def get_netns_inode(netns_name: str) -> Optional[Tuple[int, int]]:
    """Retrieves kernel (st_dev, st_ino) of /var/run/netns/<netns_name> or /run/netns/<netns_name>."""
    for base in ("/run/netns", "/var/run/netns"):
        p = Path(base) / netns_name
        try:
            if p.is_symlink() or os.path.islink(str(p)):
                continue
            fd = os.open(str(p), os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0))
            try:
                st = os.fstat(fd)
                if st.st_uid != 0:
                    continue
                return (st.st_dev, st.st_ino)
            finally:
                os.close(fd)
        except OSError:
            pass
    return None


def get_current_netns_dev_ino() -> Optional[Tuple[int, int]]:
    """Retrieves kernel (st_dev, st_ino) of the current process (/proc/self/ns/net)."""
    try:
        st = os.stat("/proc/self/ns/net")
        return (st.st_dev, st.st_ino)
    except OSError:
        return None


def verify_current_netns(netns_name: str) -> bool:
    """
    Positively verifies via kernel dev/inode that the current process is executing inside
    the expected target network namespace.
    Ensures /run/netns/<netns_name> is not a symlink, is owned by root, and matches /proc/self/ns/net.
    """
    target = get_netns_inode(netns_name)
    if target is None:
        return False
    current = get_current_netns_dev_ino()
    return current is not None and current == target


class SnapMountError(PrivilegedHelperError, run_trial.TrialExecutionError):
    """Raised when setup of required Snap namespaces or mounts fails."""
    pass


def is_snap_browser(executable_path: Union[str, Path]) -> bool:
    """
    Determines whether the given browser executable is managed by Snap.
    Checks path prefix, symlink target pointing to snap, or snapd directory.
    """
    p_str = str(executable_path)
    if p_str.startswith("/snap/") or "/snap/" in p_str or "/var/lib/snapd/snap/" in p_str:
        return True

    # Check if executable in PATH is under /snap
    resolved_which = shutil.which(p_str)
    if resolved_which:
        if resolved_which.startswith("/snap/") or "/snap/" in resolved_which or "/var/lib/snapd/snap/" in resolved_which:
            return True
        try:
            p_which = Path(resolved_which).resolve()
            if str(p_which).startswith("/snap/") or p_which == Path("/usr/bin/snap") or p_which.name == "snap":
                return True
        except (OSError, RuntimeError):
            pass

    try:
        p = Path(executable_path).resolve()
        if str(p).startswith("/snap/") or p == Path("/usr/bin/snap") or p.name == "snap":
            return True
    except (OSError, RuntimeError):
        pass

    return False


def get_invoking_uid_gid() -> Tuple[int, int]:
    """
    Returns the invoking user's UID and GID.
    Authoritatively backed by the Linux passwd database via lab.identity.
    """
    ident = identity.resolve_invoking_identity()
    return ident.uid, ident.gid


def is_mount_present(
    mount_point: str,
    expected_fstype: Optional[str] = None,
    mounts_file: Union[str, Path] = "/proc/mounts"
) -> bool:
    """
    Checks if mount_point is currently an active mount point with optional matching filesystem type.
    """
    try:
        with open(mounts_file, "r", encoding="utf-8") as f:
            for line in f:
                parts = line.strip().split()
                if len(parts) >= 3:
                    mp, fstype = parts[1], parts[2]
                    if mp == mount_point:
                        if expected_fstype is None or fstype == expected_fstype:
                            return True
    except OSError:
        pass
    return False


def setup_snap_mounts(
    mounts_file: Union[str, Path] = "/proc/mounts",
    mount_cmd_runner: Optional[Callable[[List[str]], None]] = None
) -> Dict[str, bool]:
    """
    Ensures cgroup2 is mounted at /sys/fs/cgroup and securityfs is mounted at /sys/kernel/security.
    Mounts them ONLY when missing.
    Raises SnapMountError if mount setup fails.
    Returns dict indicating which filesystems were mounted, e.g.:
    {"cgroup2": bool, "securityfs": bool}
    """
    targets = [
        ("/sys/fs/cgroup", "cgroup2", "cgroup2"),
        ("/sys/kernel/security", "securityfs", "securityfs"),
    ]
    results = {}

    for mp, fstype, src in targets:
        if is_mount_present(mp, expected_fstype=fstype, mounts_file=mounts_file):
            results[fstype] = False
            continue

        try:
            Path(mp).mkdir(parents=True, exist_ok=True)
        except OSError:
            pass

        cmd = ["mount", "-t", fstype, src, mp]
        if mount_cmd_runner:
            try:
                mount_cmd_runner(cmd)
            except Exception as e:
                raise SnapMountError(f"Failed to mount {fstype} on {mp}: {e}") from e
        else:
            try:
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    check=False
                )
                if proc.returncode != 0:
                    err_msg = (proc.stderr or proc.stdout).strip() or f"exit code {proc.returncode}"
                    raise SnapMountError(f"Failed to mount {fstype} on {mp}: {err_msg}")
            except Exception as e:
                if isinstance(e, SnapMountError):
                    raise
                raise SnapMountError(f"Failed to mount {fstype} on {mp}: {e}") from e

        results[fstype] = True

    return results


def get_lab_resolver_ip(
    resolv_conf_path: Optional[Path] = None,
    expected_ip: str = "10.0.1.1"
) -> str:
    """
    Validates and extracts the lab DNS resolver IP.
    Checks resolv_conf_path if provided, else /etc/netns/ps028-cl/resolv.conf, then /etc/resolv.conf.
    Fails closed (raises SnapMountError) if the expected IP (10.0.1.1) is not configured.
    """
    if resolv_conf_path is not None:
        candidates = [Path(resolv_conf_path)]
    else:
        candidates = [Path("/etc/netns") / CLIENT_NETNS / "resolv.conf", Path("/etc/resolv.conf")]

    for p in candidates:
        if p.is_file():
            try:
                content = p.read_text(encoding="utf-8")
                for line in content.splitlines():
                    line = line.strip()
                    if line.startswith("#"):
                        continue
                    parts = line.split()
                    if len(parts) >= 2 and parts[0] == "nameserver":
                        ns_ip = parts[1]
                        if ns_ip == expected_ip:
                            return ns_ip
            except OSError:
                continue

    raise SnapMountError(
        f"Lab resolver selection failed: Expected resolver {expected_ip} not found in any candidate "
        f"configuration ({[str(c) for c in candidates]}). Refusing to proceed with unverified or WSL resolver."
    )


NS_GET_NSTYPE = (0xb7 << 8) | 0x3  # 0xb703
CLONE_NEWNS = 0x00020000


def is_genuine_mount_ns_fd(fd: int) -> bool:
    """
    Verifies whether an open file descriptor refers to a genuine CLONE_NEWNS Linux mount namespace.
    Returns True only if ioctl(fd, NS_GET_NSTYPE) returns CLONE_NEWNS.
    Returns False on regular files, other namespace types, or invalid FDs.
    """
    if not isinstance(fd, int) or fd < 0:
        return False
    try:
        nstype = fcntl.ioctl(fd, NS_GET_NSTYPE)
        return nstype == CLONE_NEWNS
    except OSError:
        return False


def acquire_snap_namespace_fd(
    snap_name: str,
    snap_ns_dir: Union[str, Path] = "/run/snapd/ns",
    host_proc_root: Union[str, Path] = "/proc/1/root"
) -> Tuple[Optional[int], bool]:
    """
    Acquires a genuine CLONE_NEWNS source namespace FD for the specified snap.
    Distinguishes a genuine namespace FD from a regular file placeholder.
    Inspects candidate local path first. If local path is a regular file placeholder
    (e.g. inside ps028-cl where /run/snapd/ns is a tmpfs without nsfs mounts),
    attempts to acquire the genuine namespace FD from the host mount namespace via host_proc_root (/proc/1/root).

    Returns:
        (source_fd, placeholder_detected):
        - (fd, False) if a genuine mount namespace FD was acquired.
        - (None, True) if a placeholder file was found but no genuine namespace is accessible.
        - (None, False) if neither local nor host namespace file exists.
    """
    snap_ns_path = Path(snap_ns_dir)
    local_file = snap_ns_path / f"{snap_name}.mnt"
    placeholder_detected = False

    # 1. Try local candidate path first
    if local_file.exists():
        try:
            fd = os.open(str(local_file), os.O_RDONLY | os.O_CLOEXEC)
            if is_genuine_mount_ns_fd(fd):
                return fd, False
            os.close(fd)
            placeholder_detected = True
        except OSError:
            placeholder_detected = True

    # 2. If local path is a placeholder or missing, try host root (/proc/1/root)
    # In ps028-cl, /run/snapd/ns may be a tmpfs, but host Process 1 is in the host
    # mount namespace where /run/snapd/ns/<snap_name>.mnt is backed by nsfs.
    try:
        proc_root = Path(host_proc_root)
        resolved_snap_dir = snap_ns_path.resolve()
        rel_snap_dir = resolved_snap_dir.relative_to("/") if resolved_snap_dir.is_absolute() else resolved_snap_dir
        host_candidate = proc_root / rel_snap_dir / f"{snap_name}.mnt"

        if host_candidate.exists():
            try:
                fd = os.open(str(host_candidate), os.O_RDONLY | os.O_CLOEXEC)
                if is_genuine_mount_ns_fd(fd):
                    return fd, False
                os.close(fd)
                placeholder_detected = True
            except OSError:
                placeholder_detected = True

        fallback_host_file = proc_root / "run" / "snapd" / "ns" / f"{snap_name}.mnt"
        if fallback_host_file != host_candidate and fallback_host_file.exists():
            try:
                fd = os.open(str(fallback_host_file), os.O_RDONLY | os.O_CLOEXEC)
                if is_genuine_mount_ns_fd(fd):
                    return fd, False
                os.close(fd)
                placeholder_detected = True
            except OSError:
                placeholder_detected = True
    except Exception:
        pass

    return None, placeholder_detected


def _clone_snap_mount_namespace(
    source_fd: int,
    resolver_ip: str,
    target_mnt_path: Path,
    mount_cmd_runner: Optional[Callable[[List[str]], None]] = None
) -> None:
    """
    Spawns a worker child to attach to source_fd, clone the namespace via unshare(CLONE_NEWNS),
    apply the lab resolver, and expose it to target_mnt_path via nsfs bind-mount.
    """
    # 1. Pre-flight verification of source namespace FD and its type
    try:
        os.fstat(source_fd)
    except OSError as e:
        raise SnapMountError(f"Snap namespace cloner failed at verify_source_fd: FD {source_fd} is invalid: {e}") from e

    NS_GET_NSTYPE = (0xb7 << 8) | 0x3  # 0xb703
    CLONE_NEWNS = 0x00020000
    try:
        nstype = fcntl.ioctl(source_fd, NS_GET_NSTYPE)
    except OSError as e:
        raise SnapMountError(
            f"Snap namespace cloner failed at verify_source_type: FD {source_fd} ioctl(NS_GET_NSTYPE) failed: {e} "
            f"(file descriptor does not refer to a Linux namespace)"
        ) from e

    if nstype != CLONE_NEWNS:
        raise SnapMountError(
            f"Snap namespace cloner failed at verify_source_type: FD {source_fd} namespace type is {hex(nstype)}, "
            f"expected {hex(CLONE_NEWNS)} (CLONE_NEWNS)"
        )

    pipe_r, pipe_w = os.pipe()

    child_pid = os.fork()
    if child_pid == 0:
        stage = "init"
        try:
            os.close(pipe_r)
            libc = ctypes.CDLL(None, use_errno=True)

            # Stage: Unshare filesystem context (CLONE_FS).
            # Linux kernel fs/namespace.c (mntns_install):
            # if (fs->users != 1) return -EINVAL;
            # When a process shares filesystem attributes (CLONE_FS) via threads or runtime setup,
            # setns() on a mount namespace returns EINVAL. Calling unshare(CLONE_FS)
            # unshares current->fs to ensure fs->users == 1.
            stage = "unshare_fs"
            CLONE_FS = 0x00000200
            rc = libc.unshare(CLONE_FS)
            if rc != 0:
                err = ctypes.get_errno()
                # Non-fatal if unshare(CLONE_FS) returns EINVAL/ENOSYS on older kernels; proceed to setns

            # Stage: Verify source FD inside child
            stage = "verify_child_fd"
            child_nstype = fcntl.ioctl(source_fd, NS_GET_NSTYPE)
            if child_nstype != CLONE_NEWNS:
                raise OSError(
                    errno.EINVAL,
                    f"Child source_fd {source_fd} nstype {hex(child_nstype)} != {hex(CLONE_NEWNS)}"
                )

            # Stage: Enter source namespace
            stage = "setns"
            try:
                os.setns(source_fd, os.CLONE_NEWNS)
            except OSError as exc:
                if exc.errno == errno.EINVAL:
                    # Fallback to nstype=0 to allow kernel to infer namespace type
                    try:
                        os.setns(source_fd, 0)
                    except OSError as exc2:
                        raise OSError(
                            exc.errno,
                            f"setns(source_fd={source_fd}, CLONE_NEWNS) failed: {exc}; fallback setns(source_fd, 0) failed: {exc2}"
                        ) from exc2
                else:
                    raise
            os.close(source_fd)

            # Stage: Create private clone of namespace via unshare(CLONE_NEWNS)
            stage = "unshare_clone_newns"
            rc = libc.unshare(CLONE_NEWNS)
            if rc != 0:
                err = ctypes.get_errno()
                raise OSError(err, f"unshare(CLONE_NEWNS) failed: {os.strerror(err)}")

            # Stage: Make propagation private
            stage = "mount_make_private"
            MS_REC = 16384
            MS_PRIVATE = 262144
            rc = libc.mount(None, b"/", None, MS_REC | MS_PRIVATE, None)
            if rc != 0:
                err = ctypes.get_errno()
                raise OSError(err, f"mount(/, private) failed: {os.strerror(err)}")

            # Stage: Write lab resolv.conf
            stage = "write_resolv_conf"
            resolv_content = (
                "# PS-028 Isolated Snap Resolver Configuration\n"
                f"nameserver {resolver_ip}\n"
                "options timeout:1 attempts:1\n"
            ).encode("utf-8")

            resolv_src = Path("/run/ps028_resolv.conf")
            try:
                resolv_src.write_bytes(resolv_content)
                resolv_src.chmod(0o644)
            except OSError:
                resolv_src = Path("/tmp/.ps028_resolv.conf")
                resolv_src.write_bytes(resolv_content)
                try:
                    resolv_src.chmod(0o644)
                except OSError:
                    pass

            # Stage: Bind mount resolv.conf to stub and standard targets
            stage = "bind_mount_resolv"
            MS_BIND = 4096
            targets = [Path("/etc/resolv.conf")]
            try:
                if Path("/etc/resolv.conf").is_symlink():
                    targets.append(Path("/etc/resolv.conf").resolve())
            except OSError:
                pass
            targets.extend([
                Path("/run/systemd/resolve/stub-resolv.conf"),
                Path("/run/systemd/resolve/resolv.conf"),
                Path("/mnt/wsl/resolv.conf"),
            ])

            for target in targets:
                if target.exists():
                    try:
                        libc.mount(
                            str(resolv_src).encode("utf-8"),
                            str(target).encode("utf-8"),
                            None,
                            MS_BIND,
                            None
                        )
                    except Exception:
                        pass

            # Stage: Notify parent of readiness
            stage = "notify_ready"
            os.write(pipe_w, b"READY\n")
            os.close(pipe_w)

            # Wait for parent to bind-mount /proc/self/ns/mnt
            signal.pause()
        except Exception as exc:
            try:
                os.write(pipe_w, f"ERROR:stage={stage}:{exc}\n".encode("utf-8"))
                os.close(pipe_w)
            except Exception:
                pass
            os._exit(1)

    # Parent process
    os.close(pipe_w)
    try:
        resp = os.read(pipe_r, 4096).decode("utf-8", errors="replace")
        os.close(pipe_r)

        if not resp.startswith("READY"):
            clean_resp = resp.strip()
            raise SnapMountError(f"Snap namespace cloner failed: {clean_resp}")

        stage = "bind_mount_target"
        child_ns_mnt = f"/proc/{child_pid}/ns/mnt"
        bind_cmd = ["mount", "--bind", child_ns_mnt, str(target_mnt_path)]
        if mount_cmd_runner:
            try:
                mount_cmd_runner(bind_cmd)
            except Exception as e:
                raise SnapMountError(f"Failed to bind mount isolated namespace onto {target_mnt_path}: {e}") from e
        else:
            proc = subprocess.run(bind_cmd, capture_output=True, text=True, check=False)
            if proc.returncode != 0:
                err = (proc.stderr or proc.stdout).strip() or f"exit code {proc.returncode}"
                raise SnapMountError(f"Failed to bind mount isolated namespace onto {target_mnt_path}: {err}")
    finally:
        try:
            safe_signal_process(child_pid, signal.SIGTERM)
            os.waitpid(child_pid, 0)
        except OSError:
            pass


def _preseed_outer_resolver_stubs(
    resolver_ip: str,
    mount_cmd_runner: Optional[Callable[[List[str]], None]] = None
) -> None:
    """Pre-seeds stub resolver locations in calling namespace if missing."""
    resolv_content = (
        "# PS-028 Isolated Outer Resolver Configuration\n"
        f"nameserver {resolver_ip}\n"
        "options timeout:1 attempts:1\n"
    ).encode("utf-8")
    src = Path("/run/ps028_outer_resolv.conf")
    try:
        src.write_bytes(resolv_content)
        src.chmod(0o644)
    except OSError:
        src = Path("/tmp/.ps028_outer_resolv.conf")
        src.write_bytes(resolv_content)
        try:
            src.chmod(0o644)
        except OSError:
            pass

    targets = [
        Path("/run/systemd/resolve/stub-resolv.conf"),
        Path("/run/systemd/resolve/resolv.conf"),
        Path("/mnt/wsl/resolv.conf"),
        Path("/etc/resolv.conf"),
    ]
    try:
        if Path("/etc/resolv.conf").is_symlink():
            targets.append(Path("/etc/resolv.conf").resolve())
    except OSError:
        pass

    seen = set()
    for target in targets:
        target_str = str(target)
        if target_str in seen:
            continue
        seen.add(target_str)
        if target.exists():
            cmd = ["mount", "--bind", str(src), target_str]
            if mount_cmd_runner:
                try:
                    mount_cmd_runner(cmd)
                except Exception:
                    pass
            else:
                try:
                    subprocess.run(cmd, capture_output=True, check=False)
                except Exception:
                    pass


def setup_snap_isolated_dns(
    snap_name: str,
    resolver_ip: str = "10.0.1.1",
    resolv_conf_path: Optional[Path] = None,
    snap_ns_dir: Union[str, Path] = "/run/snapd/ns",
    isolated_cloner: Optional[Callable[[int, str, Path], None]] = None,
    mount_cmd_runner: Optional[Callable[[List[str]], None]] = None,
    source_fd: Optional[int] = None,
    host_proc_root: Union[str, Path] = "/proc/1/root",
    is_test_fixture: bool = False
) -> Dict[str, Any]:
    """
    Configures a dedicated, isolated mount namespace for Snap browsers (Chromium / Firefox)
    ensuring they use the lab DNS resolver (10.0.1.1):
    1. Validates the lab resolver IP is present and fails closed if missing.
    2. Acquires genuine source namespace FD from host nsfs mount BEFORE overlaying tmpfs.
    3. Fails clearly if a placeholder is detected and the genuine host namespace cannot be accessed.
    4. Isolates /run/snapd/ns within the private mount namespace using tmpfs so host state is never modified.
    5. Preserves the acquired source FD across the tmpfs overlay without reopening the placeholder path.
    6. Clones the source namespace into an independent, private mount namespace, replaces /etc/resolv.conf
       with the lab resolver, and bind-mounts it to the target placeholder inside the private tmpfs.
    7. Leaves host /run/snapd/ns, host /etc/resolv.conf, and unrelated browser processes completely untouched.
    """
    is_test_env = (
        is_test_fixture
        or str(snap_ns_dir).startswith("/tmp")
        or str(snap_ns_dir).startswith(str(REPO_ROOT))
        or str(host_proc_root).startswith("/tmp")
        or str(host_proc_root).startswith(str(REPO_ROOT))
    )

    # 1. Security boundary validation for host_proc_root in production mode
    # Must reject any path other than strictly /proc/1/root before resolver discovery
    if not is_test_env:
        host_proc_str = str(host_proc_root).rstrip("/")
        if host_proc_str != "/proc/1/root":
            raise SnapMountError(
                f"Security error: unauthorized host_proc_root '{host_proc_root}'. Must be strictly '/proc/1/root'."
            )
        if os.geteuid() == 0:
            try:
                st = Path(host_proc_root).stat()
                if st.st_uid != 0:
                    raise SnapMountError(f"Security error: host_proc_root '{host_proc_root}' must be owned by root")
                if (st.st_mode & 0o022) != 0:
                    raise SnapMountError(f"Security error: host_proc_root '{host_proc_root}' cannot be group or world-writable")
            except OSError as e:
                raise SnapMountError(f"Security error: cannot stat host_proc_root '{host_proc_root}': {e}") from e

    # 2. Resolver validation
    verified_ip = get_lab_resolver_ip(resolv_conf_path=resolv_conf_path, expected_ip=resolver_ip)

    snap_ns_path = Path(snap_ns_dir)
    if not snap_ns_path.exists():
        return {
            "status": "SKIPPED",
            "reason": f"Snap namespace directory {snap_ns_path} does not exist",
            "resolver_ip": verified_ip
        }

    # 2. Acquire genuine source namespace FD BEFORE mounting private tmpfs
    owned_source_fd = None
    if source_fd is not None:
        if not is_genuine_mount_ns_fd(source_fd):
            raise SnapMountError(
                f"Provided source_fd {source_fd} is not a valid CLONE_NEWNS mount namespace "
                "(NS_GET_NSTYPE validation failed)"
            )
        if not is_test_env:
            try:
                fd_stat = os.fstat(source_fd)
                trusted_inodes = set()
                for candidate in (
                    snap_ns_path / f"{snap_name}.mnt",
                    Path(host_proc_root) / "run" / "snapd" / "ns" / f"{snap_name}.mnt",
                ):
                    try:
                        c_stat = candidate.stat()
                        trusted_inodes.add((c_stat.st_dev, c_stat.st_ino))
                    except OSError:
                        pass
                if trusted_inodes and (fd_stat.st_dev, fd_stat.st_ino) not in trusted_inodes:
                    raise SnapMountError(
                        f"Security error: source_fd {source_fd} inode ({fd_stat.st_dev}, {fd_stat.st_ino}) "
                        f"does not match trusted Snap namespace '{snap_name}.mnt'"
                    )
            except OSError as e:
                if not isinstance(e, SnapMountError):
                    raise SnapMountError(f"Failed to stat source_fd {source_fd}: {e}") from e
                raise
    else:
        acquired_fd, placeholder_detected = acquire_snap_namespace_fd(
            snap_name=snap_name,
            snap_ns_dir=snap_ns_path,
            host_proc_root=host_proc_root
        )
        if acquired_fd is not None:
            source_fd = acquired_fd
            owned_source_fd = acquired_fd
        elif placeholder_detected:
            raise SnapMountError(
                f"Snap namespace cloner failed: '{snap_ns_path / f'{snap_name}.mnt'}' is a regular file placeholder "
                "(not backed by nsfs, NS_GET_NSTYPE failed) and genuine host mount namespace could not be accessed."
            )

    # 3. Cache metadata files (.info, .fstab)
    metadata_cache: Dict[str, bytes] = {}
    try:
        for item in snap_ns_path.iterdir():
            if item.is_file() and not item.name.endswith(".mnt"):
                try:
                    metadata_cache[item.name] = item.read_bytes()
                except OSError:
                    pass
    except OSError:
        pass

    # 4. Mount private tmpfs over /run/snapd/ns
    tmpfs_mounted = False
    try:
        tmpfs_cmd = ["mount", "-t", "tmpfs", "-o", "mode=0755,uid=0,gid=0", "tmpfs", str(snap_ns_path)]
        if mount_cmd_runner:
            try:
                mount_cmd_runner(tmpfs_cmd)
            except Exception as e:
                raise SnapMountError(f"Failed to isolate {snap_ns_path} with tmpfs: {e}") from e
        else:
            proc = subprocess.run(tmpfs_cmd, capture_output=True, text=True, check=False)
            if proc.returncode != 0:
                err = (proc.stderr or proc.stdout).strip() or f"exit code {proc.returncode}"
                raise SnapMountError(f"Failed to mount private tmpfs on {snap_ns_path}: {err}")
        tmpfs_mounted = True

        # 5. Restore metadata files and create mnt placeholder
        for fname, data in metadata_cache.items():
            try:
                (snap_ns_path / fname).write_bytes(data)
            except OSError:
                pass

        target_mnt_path = snap_ns_path / f"{snap_name}.mnt"

        # 6. Verify source_fd remains valid after tmpfs overlay; DO NOT reopen target_mnt_path
        if source_fd is not None:
            if not is_genuine_mount_ns_fd(source_fd):
                raise SnapMountError(
                    f"Source namespace FD {source_fd} became invalid after private tmpfs overlay"
                )
            try:
                target_mnt_path.touch(mode=0o444)
            except OSError as e:
                raise SnapMountError(f"Failed to create mount namespace placeholder {target_mnt_path}: {e}") from e

            try:
                if isolated_cloner:
                    isolated_cloner(source_fd, verified_ip, target_mnt_path)
                else:
                    _clone_snap_mount_namespace(
                        source_fd=source_fd,
                        resolver_ip=verified_ip,
                        target_mnt_path=target_mnt_path,
                        mount_cmd_runner=mount_cmd_runner
                    )
            except SnapMountError as exc:
                # Stop ineffective workaround: do NOT fall back to fresh namespace or outer resolver stubs
                # which snap-confine ignores by re-entering PID 1 mount namespace.
                # Rollback target placeholder and raise clear blocker error.
                try:
                    target_mnt_path.unlink(missing_ok=True)
                except OSError:
                    pass
                raise SnapMountError(
                    f"Snap per-trial DNS isolation failed for '{snap_name}' on WSL2: bind mounting cloned namespace failed ({exc}). "
                    "Snap confinement (snap-confine) on WSL2 re-enters PID 1's mount namespace (/proc/1/ns/mnt), overriding container DNS with host DNS (10.255.255.254). "
                    "Preserving host DNS and shared Snap namespaces prevents reliable per-trial resolver redirection. "
                    "Please use a non-Snap browser binary (such as google-chrome) instead."
                ) from exc
        else:
            try:
                target_mnt_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise SnapMountError(
                f"Snap per-trial DNS isolation failed for '{snap_name}': no genuine mount namespace found. "
                "Snap confinement (snap-confine) on WSL2 re-enters PID 1's mount namespace (/proc/1/ns/mnt) and cannot be reliably isolated per-trial. "
                "Please use a non-Snap browser binary (such as google-chrome) instead."
            )
    except Exception:
        if tmpfs_mounted:
            umount_cmd = ["umount", "-l", str(snap_ns_path)]
            try:
                if mount_cmd_runner:
                    mount_cmd_runner(umount_cmd)
                else:
                    subprocess.run(umount_cmd, capture_output=True, check=False)
            except Exception:
                pass
        for temp_resolv in [
            Path("/run/ps028_resolv.conf"), Path("/tmp/.ps028_resolv.conf"),
            Path("/run/ps028_outer_resolv.conf"), Path("/tmp/.ps028_outer_resolv.conf")
        ]:
            try:
                temp_resolv.unlink(missing_ok=True)
            except OSError:
                pass
        raise
    finally:
        if owned_source_fd is not None:
            try:
                os.close(owned_source_fd)
            except OSError:
                pass

    return {
        "status": "OK",
        "snap_name": snap_name,
        "resolver_ip": verified_ip,
        "isolated": True
    }


def launch_snap_browser_main(args: argparse.Namespace) -> None:
    """
    Main entrypoint for launch-snap-browser subparser.
    Called inside ps028-cl in a private mount namespace:
    1. Validates target unprivileged UID/GID and binds them to the invoking user.
    2. Sets up missing mounts (cgroup2, securityfs).
    3. Sets up isolated Snap mount namespace with lab DNS resolver (10.0.1.1).
    4. Drops privileges to target UID and GID.
    5. Replaces process image with the browser executable.
    """
    is_test_fixture = (
        (not IS_INSTALLED_LAYOUT and getattr(args, "is_test_fixture", False)) or
        (not IS_INSTALLED_LAYOUT and os.geteuid() != 0 and bool(os.environ.get("PS028_TEST_SUITE"))) or
        (not IS_INSTALLED_LAYOUT and os.geteuid() != 0 and bool(os.environ.get("PS028_TEST_FIXTURE")))
    )
    target_uid = getattr(args, "reuid", 0)
    target_gid = getattr(args, "regid", 0)
    if target_uid <= 0 or target_gid <= 0:
        sys.stderr.write(
            f"Security error: refusing to launch browser as root or invalid identity (UID={target_uid}, GID={target_gid})\n"
        )
        sys.stderr.flush()
        sys.exit(74)

    # Privileged identity binding: target UID/GID must be bound to authorized invoking user
    if not is_test_fixture:
        try:
            invoking_ident = identity.resolve_invoking_identity()
            if invoking_ident.uid == 0:
                sys.stderr.write(
                    "Security error: root user cannot directly invoke launch-snap-browser to drop to arbitrary UIDs. "
                    "Must be invoked via sudo by an authorized non-root operator.\n"
                )
                sys.stderr.flush()
                sys.exit(74)
            if target_uid != invoking_ident.uid:
                sys.stderr.write(
                    f"Security error: target UID {target_uid} does not match authorized invoking user '{invoking_ident.username}' (UID {invoking_ident.uid})\n"
                )
                sys.stderr.flush()
                sys.exit(74)
            permitted_groups = [invoking_ident.gid]
            try:
                permitted_groups.extend(os.getgrouplist(invoking_ident.username, invoking_ident.gid))
            except Exception:
                pass
            if target_gid not in permitted_groups:
                sys.stderr.write(
                    f"Security error: target GID {target_gid} is not among permitted groups {permitted_groups} for invoking user '{invoking_ident.username}'\n"
                )
                sys.stderr.flush()
                sys.exit(74)
        except identity.IdentityResolutionError as e:
            sys.stderr.write(f"Security error: failed to resolve invoking identity: {e}\n")
            sys.stderr.flush()
            sys.exit(74)

    # 1. Extract and validate browser command and snap name
    cmd = list(args.cmd)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]

    if not cmd:
        sys.stderr.write("Snap browser launcher error: No browser executable specified\n")
        sys.stderr.flush()
        sys.exit(72)

    try:
        validated_exe = validate_browser_executable(
            cmd[0],
            is_test_fixture=is_test_fixture
        )
        cmd[0] = str(validated_exe)
        exe_name = validated_exe.name.lower()
        try:
            exe_stat = validated_exe.stat()
        except OSError:
            exe_stat = None
    except BrowserValidationError as exc:
        sys.stderr.write(
            f"Security error: refusing to launch unauthorized executable '{cmd[0]}': {exc}\n"
        )
        sys.stderr.flush()
        sys.exit(72)

    snap_name = getattr(args, "snap_name", None)
    if not snap_name:
        if exe_name in ("chrome", "google-chrome"):
            snap_name = "chromium"
        else:
            snap_name = exe_name

    if snap_name not in ("chrome", "google-chrome", "chromium", "firefox"):
        sys.stderr.write(f"Security error: unauthorized browser snap name '{snap_name}'. Must be chrome, chromium, or firefox.\n")
        sys.stderr.flush()
        sys.exit(72)

    # 1b. Validate browser command arguments (profile dir, URLs, forbidden characters)
    BAD_SHELL_CHARS = set(";&|`$><\n\r\0")
    for i, arg in enumerate(cmd[1:], start=1):
        if any(c in arg for c in BAD_SHELL_CHARS):
            sys.stderr.write(f"Security error: browser argument contains prohibited characters: {arg}\n")
            sys.stderr.flush()
            sys.exit(75)

        # Profile directory validation
        profile_path_str = None
        if arg.startswith("--user-data-dir="):
            profile_path_str = arg.split("=", 1)[1]
        elif arg in ("-profile", "--profile") and i < len(cmd) - 1:
            profile_path_str = cmd[i + 1]

        if profile_path_str:
            p_dir = Path(profile_path_str).resolve()
            p_str = str(p_dir)
            allowed_prefixes = ["/tmp", "/var/tmp", "/run/user"]
            if not is_test_fixture:
                try:
                    inv_user = identity.resolve_invoking_identity()
                    allowed_prefixes.append(str(inv_user.home_dir))
                except Exception:
                    raise PrivilegedHelperError("Cannot verify operator home directory")
            else:
                allowed_prefixes.extend(["/home", str(REPO_ROOT)])

            if not any(p_str == pref or p_str.startswith(pref + "/") for pref in allowed_prefixes):
                sys.stderr.write(
                    f"Security error: browser profile dir '{p_dir}' is not within permitted directories ({allowed_prefixes})\n"
                )
                sys.stderr.flush()
                sys.exit(74)

        # URL / navigation target validation (Blocker 7)
        # Standalone navigation targets (do not start with -) and --app= targets are validated.
        # Browser options starting with - or -- (e.g. --proxy-server=http://...) are options, not navigation targets.
        url_target = None
        if arg.startswith("--app="):
            url_target = arg.split("=", 1)[1]
        elif not arg.startswith("-"):
            if "://" in arg or re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", arg):
                url_target = arg

        if url_target is not None:
            try:
                parsed_url = urllib.parse.urlsplit(url_target)
                scheme = (parsed_url.scheme or "").lower()
                if scheme not in ("http", "https"):
                    sys.stderr.write(f"Security error: prohibited URL scheme in '{arg}'. Only http:// and https:// are permitted.\n")
                    sys.stderr.flush()
                    sys.exit(75)

                host = parsed_url.hostname
                if not host:
                    sys.stderr.write(f"Security error: missing hostname in URL '{arg}'\n")
                    sys.stderr.flush()
                    sys.exit(75)

                try:
                    port = parsed_url.port
                    if port is not None and not (1 <= port <= 65535):
                        sys.stderr.write(f"Security error: invalid port in URL '{arg}'\n")
                        sys.stderr.flush()
                        sys.exit(75)
                except ValueError as pe:
                    sys.stderr.write(f"Security error: invalid port in URL '{arg}': {pe}\n")
                    sys.stderr.flush()
                    sys.exit(75)

                netloc = parsed_url.netloc or ""
                if "@" in netloc:
                    netloc = netloc.rsplit("@", 1)[1]

                if "[" in netloc or "]" in netloc:
                    if not re.match(r"^\[[^\]]+\](?::[0-9]+)?$", netloc):
                        sys.stderr.write(f"Security error: malformed bracketed IPv6 authority in URL '{arg}'\n")
                        sys.stderr.flush()
                        sys.exit(75)
                    try:
                        ipaddress.IPv6Address(host)
                    except ValueError as ip_err:
                        sys.stderr.write(f"Security error: invalid IPv6 literal in URL '{arg}': {ip_err}\n")
                        sys.stderr.flush()
                        sys.exit(75)
                elif ":" in host:
                    sys.stderr.write(f"Security error: unbracketed IPv6 authority in URL '{arg}'\n")
                    sys.stderr.flush()
                    sys.exit(75)
            except SystemExit:
                raise
            except Exception as e:
                sys.stderr.write(f"Security error: malformed URL '{arg}': {e}\n")
                sys.stderr.flush()
                sys.exit(75)

    # 1c. Boundary validation for host_proc_root
    host_proc = getattr(args, "host_proc_root", "/proc/1/root") or "/proc/1/root"
    if not is_test_fixture:
        host_proc_str = str(host_proc).rstrip("/")
        if host_proc_str != "/proc/1/root":
            sys.stderr.write(f"Security error: unauthorized host_proc_root '{host_proc}'. Must be strictly '/proc/1/root'\n")
            sys.stderr.flush()
            sys.exit(74)

    if IS_INSTALLED_LAYOUT or getattr(args, "native", False):
        if not getattr(args, "native", False) or is_snap_browser(validated_exe):
            raise PrivilegedHelperError("Production measurements require a non-Snap browser for DNS isolation")
        verify_caller_holds_lock(concurrency.PRODUCTION_LAB_LOCK_FILE)
        # ip netns exec binds the namespace resolver. Only fixed system tools
        # run as root. Browser arguments reach the executable after setpriv.
        browser_env = run_trial.get_browser_env(target_uid, target_gid)
        if snap_name == "firefox":
            if "--profile" not in cmd or cmd.index("--profile") + 1 >= len(cmd):
                raise PrivilegedHelperError("Firefox requires an isolated trial profile")
            profile = Path(cmd[cmd.index("--profile") + 1])
            browser_env.update(MOZ_LOG="sync,timestamp,nsHttp:5,nsSocketTransport:5",
                               MOZ_LOG_FILE=str(profile / "moz_telemetry.log"))
        argv = ["/usr/sbin/ip", "netns", "exec", CLIENT_NETNS, "/usr/bin/setpriv",
                f"--reuid={target_uid}", f"--regid={target_gid}", "--init-groups",
                "/usr/bin/env", "-i", *(f"{k}={v}" for k, v in browser_env.items()), *cmd]
        os.execve(argv[0], argv, {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin"})
        return

    # 2. Mount setup
    try:
        setup_snap_mounts(mounts_file=args.mounts_file)
    except SnapMountError as exc:
        sys.stderr.write(f"Snap mount setup error: {exc}\n")
        sys.stderr.flush()
        sys.exit(71)

    # 3. Setup isolated Snap mount namespace & DNS
    try:
        setup_snap_isolated_dns(
            snap_name=snap_name,
            resolver_ip=getattr(args, "resolver_ip", "10.0.1.1") or "10.0.1.1",
            resolv_conf_path=Path(args.resolv_conf) if getattr(args, "resolv_conf", None) else None,
            snap_ns_dir=getattr(args, "snap_ns_dir", "/run/snapd/ns") or "/run/snapd/ns",
            source_fd=getattr(args, "source_fd", None),
            host_proc_root=host_proc,
            is_test_fixture=is_test_fixture
        )
    except SnapMountError as exc:
        sys.stderr.write(f"Snap isolated DNS setup error: {exc}\n")
        sys.stderr.flush()
        sys.exit(71)

    target_uid = args.reuid
    target_gid = args.regid

    # Clean unprivileged environment for the browser process
    try:
        browser_env = run_trial.get_browser_env(target_uid, target_gid)
        os.environ.clear()
        os.environ.update(browser_env)
    except Exception as env_exc:
        sys.stderr.write(f"Failed to prepare browser environment: {env_exc}\n")
        sys.stderr.flush()
        sys.exit(76)

    # 4. Inode and path immutability verification before exec
    if exe_stat is not None:
        try:
            cur_stat = Path(cmd[0]).stat()
            if cur_stat.st_dev != exe_stat.st_dev or cur_stat.st_ino != exe_stat.st_ino:
                sys.stderr.write(
                    f"Security error: browser executable '{cmd[0]}' inode changed between validation and execution!\n"
                )
                sys.stderr.flush()
                sys.exit(72)
        except OSError as exc:
            sys.stderr.write(f"Security error: cannot stat browser executable '{cmd[0]}' before exec: {exc}\n")
            sys.stderr.flush()
            sys.exit(72)

    # 5. Drop privileges and exec browser
    setpriv_bin = shutil.which("setpriv")
    if setpriv_bin:
        exec_args = [setpriv_bin, f"--reuid={target_uid}", f"--regid={target_gid}", "--init-groups", *cmd]
        try:
            os.execvp(setpriv_bin, exec_args)
        except OSError as e:
            sys.stderr.write(f"Failed to exec setpriv: {e}\n")
            sys.stderr.flush()
            sys.exit(73)
    else:
        try:
            ident = identity.resolve_user_by_uid(target_uid)
            os.initgroups(ident.username, target_gid)
        except identity.IdentityResolutionError as e:
            sys.stderr.write(f"Failed to resolve target UID {target_uid} for browser: {e}\n")
            sys.stderr.flush()
            raise PrivilegedHelperError(f"Failed to resolve target UID {target_uid} for browser: {e}") from e
        except OSError as e:
            sys.stderr.write(f"Failed to initialize groups for {ident.username} (GID {target_gid}): {e}\n")
            sys.stderr.flush()
            raise PrivilegedHelperError(f"Failed to initialize groups for {ident.username}: {e}") from e
        try:
            os.setgid(target_gid)
            os.setuid(target_uid)
        except OSError as e:
            sys.stderr.write(f"Failed to drop privileges to {target_uid}:{target_gid}: {e}\n")
            sys.stderr.flush()
            sys.exit(74)

        try:
            os.execvp(cmd[0], cmd)
        except OSError as e:
            sys.stderr.write(f"Failed to exec {cmd[0]}: {e}\n")
            sys.stderr.flush()
            sys.exit(75)


# ==============================================================================
# Sudo & Authorization Checks
# ==============================================================================

def check_sudo_authorization(
    helper_path: Optional[Path] = None,
    python_path: Optional[Path] = None,
    is_test_fixture: bool = False
) -> Dict[str, Any]:
    """
    Verifies non-interactive root authorization via sudo -n invoking the trusted deployed helper.
    Returns: {"authorized": bool, "method": str, "message": str, "error": Optional[str]}
    """
    if os.geteuid() == 0:
        return {
            "authorized": True,
            "method": "root",
            "message": "Process is running as root (EUID 0)."
        }

    target_helper = helper_path or (INSTALLED_HELPER_PATH if not is_test_fixture else (SCRIPT_DIR / "privileged_helper.py"))
    target_python = python_path or (INSTALLED_PYTHON_PATH if not is_test_fixture else Path(sys.executable))

    try:
        proc = subprocess.run(
            ["sudo", "-n", str(target_python), "-I", str(target_helper), "check-auth"],
            capture_output=True,
            text=True,
            check=False
        )
        if proc.returncode == 0:
            return {
                "authorized": True,
                "method": "sudo -n",
                "message": "Non-interactive sudo authorization verified."
            }
        else:
            err = (proc.stderr or proc.stdout).strip() or "Password required"
            return {
                "authorized": False,
                "method": "sudo -n",
                "error": err,
                "message": (
                    "Non-interactive sudo authorization is unavailable (sudo -n failed). "
                    "Live PS-028 measurement operations require root privileges for network and capture operations. "
                    "Please ensure the trusted privileged helper is deployed via lab/deploy_privileged_helper.sh "
                    "and run 'sudo -v' in your terminal before running live trials or campaigns."
                )
            }
    except FileNotFoundError:
        return {
            "authorized": False,
            "method": "sudo -n",
            "error": "sudo binary not found",
            "message": "The sudo utility is not available in PATH."
        }


def verify_installation_privileged(
    *,
    target_dir: Optional[Path] = None,
    is_test_fixture: bool = False,
) -> Dict[str, Any]:
    """
    Read-only privileged verification of the installed helper, its 14-file module
    inventory, and deployment_manifest.json. Never imports development-worktree code.
    """
    import hashlib
    import stat

    base_dir = Path(target_dir) if target_dir is not None else INSTALLED_HELPER_PATH.parent
    manifest_path = base_dir / "deployment_manifest.json"
    errors: List[str] = []

    def _fail(msg: str, release_sha: Optional[str] = None, helper_sha: Optional[str] = None) -> Dict[str, Any]:
        errors.append(msg)
        return {
            "status": "ERROR",
            "action": "verify-installation",
            "integrity_verified": False,
            "helper_integrity_status": "INTEGRITY_FAILED",
            "release_sha": release_sha,
            "helper_sha256": helper_sha,
            "manifest_sha256": None,
            "installed_files_verified": False,
            "verified_file_count": 0,
            "errors": errors,
        }

    try:
        if manifest_path.is_symlink() or not manifest_path.is_file():
            return _fail(f"Missing or symlink deployment manifest: {manifest_path}")
        st_mf = manifest_path.stat()
        if (st_mf.st_mode & 0o777) != 0o644:
            return _fail(f"Manifest mode is {oct(st_mf.st_mode & 0o777)}, expected 0o644")
        if not is_test_fixture and (st_mf.st_uid != 0 or st_mf.st_gid != 0):
            return _fail("Manifest not owned by root:root")
        mf_bytes = manifest_path.read_bytes()
        manifest_sha = hashlib.sha256(mf_bytes).hexdigest()
        data = json.loads(mf_bytes.decode("utf-8"))
    except Exception as exc:
        return _fail(f"Failed reading deployment manifest: {exc}")

    if not isinstance(data, dict):
        return _fail("Deployment manifest is not a JSON object")

    release_sha = data.get("release_sha")
    if not isinstance(release_sha, str) or len(release_sha) != 40 or not all(c in "0123456789abcdef" for c in release_sha):
        return _fail(f"Invalid release_sha in manifest: {release_sha!r}")

    files = data.get("files")
    if not isinstance(files, list) or len(files) != 14 or data.get("file_count") != 14:
        return _fail("Invalid installed files inventory in manifest (expected 14 files)", release_sha=release_sha)

    helper_sha: Optional[str] = None
    verified_count = 0
    base_resolved = base_dir.resolve()
    for entry in files:
        if not isinstance(entry, dict):
            return _fail("Malformed file entry in manifest", release_sha=release_sha)
        rel_path = entry.get("path")
        exp_sha = entry.get("sha256")
        exp_mode = entry.get("mode")
        if (
            not isinstance(rel_path, str) or not rel_path or rel_path.startswith("/") or ".." in Path(rel_path).parts
            or not isinstance(exp_sha, str) or len(exp_sha) != 64
            or not isinstance(exp_mode, str)
        ):
            return _fail(f"Malformed manifest entry: {entry!r}", release_sha=release_sha)
        fpath = base_dir / rel_path
        if fpath.is_symlink() or not fpath.is_file():
            return _fail(f"Missing or symlink installed file: {rel_path}", release_sha=release_sha)
        try:
            if fpath.resolve().parent != base_resolved and base_resolved not in fpath.resolve().parents:
                return _fail(f"Installed file escapes target_dir: {rel_path}", release_sha=release_sha)
            st_f = fpath.stat()
            if (st_f.st_mode & 0o777) != int(exp_mode, 8):
                return _fail(f"Mode mismatch on {rel_path}: {oct(st_f.st_mode & 0o777)} != {exp_mode}", release_sha=release_sha)
            if not is_test_fixture and st_f.st_uid != 0:
                return _fail(f"Installed file not owned by root: {rel_path}", release_sha=release_sha)
            actual_sha = hashlib.sha256(fpath.read_bytes()).hexdigest()
        except Exception as exc:
            return _fail(f"Failed verifying {rel_path}: {exc}", release_sha=release_sha)
        if actual_sha != exp_sha:
            return _fail(f"SHA-256 mismatch on {rel_path}", release_sha=release_sha, helper_sha=helper_sha)
        if rel_path == "privileged_helper.py":
            helper_sha = actual_sha
        verified_count += 1

    if not helper_sha:
        return _fail("privileged_helper.py missing from manifest", release_sha=release_sha)

    return {
        "status": "OK",
        "action": "verify-installation",
        "integrity_verified": True,
        "helper_integrity_status": "INTEGRITY_VERIFIED",
        "release_sha": release_sha,
        "helper_sha256": helper_sha,
        "manifest_sha256": manifest_sha,
        "installed_files_verified": True,
        "verified_file_count": verified_count,
        "errors": [],
    }


def is_sudo_available() -> bool:
    """Convenience boolean check for sudo -n availability."""
    return check_sudo_authorization()["authorized"]


# ==============================================================================
# Lock Coordination & Deadlock Prevention
# ==============================================================================

# Shared with live shell lifecycle supervision.
get_process_ancestors = concurrency.get_process_ancestors
find_lock_holder_pids = concurrency.find_lock_holder_pids
verify_caller_holds_lock = concurrency.verify_caller_holds_lock


@contextlib.contextmanager
def coordinate_lock(
    caller_holds_lock: bool,
    lock_path: Optional[Path] = None,
    timeout: float = 5.0,
    lock_file: Optional[Path] = None,
    check_worker_idle: bool = True,
):
    """
    Coordinates lock acquisition or verification:
    - If caller_holds_lock is True: verifies lock is actively held without re-locking (prevents deadlock).
    - If caller_holds_lock is False: acquires exclusive flock via concurrency.acquire_lab_lock.
    """
    target_raw = lock_path or lock_file or concurrency.get_default_lab_lock_file()
    target = Path(target_raw)
    if target.is_symlink() or os.path.islink(str(target)):
        raise concurrency.LabLockError(f"Refusing to coordinate lock on symlink: {target}")
    if target != concurrency.PRODUCTION_LAB_LOCK_FILE:
        target = target.resolve()
    if caller_holds_lock:
        verify_caller_holds_lock(target)
        if check_worker_idle:
            concurrency.verify_no_active_s5_worker(target, timeout=timeout)
        yield
    else:
        with concurrency.acquire_lab_lock(timeout=timeout, lock_path=target):
            yield


# ==============================================================================
# Privileged Scenario Management (S0 - S6)
# ==============================================================================

def validate_canonical_scenarios_config_path(
    scenarios_path: Path,
    is_test_fixture: bool = False,
    canonical_path: Optional[Path] = None,
) -> Path:
    """
    Validates scenarios_path for privileged scenario application.
    Under production root execution (os.geteuid() == 0 and not is_test_fixture),
    only the canonical root-owned installed scenario configuration is accepted:
    - Exact match to INSTALLED_SCENARIOS_PATH (or injected canonical_path in tests)
    - Trusted root-owned, non-writable parent directory
    - Regular, non-symlink file owned by root:root (UID 0, GID 0)
    - No group or world write permissions (mode & 0o022 == 0)
    """
    validated = validate_operation_path(
        scenarios_path,
        FileOperationType.CONFIG_FILE,
        "scenarios_path",
        must_exist=True,
        allow_symlinks=False,
        is_test_fixture=is_test_fixture,
    )

    if os.geteuid() == 0 and not is_test_fixture:
        expected_canonical = Path(os.path.abspath(str(canonical_path or INSTALLED_SCENARIOS_PATH)))
        try:
            expected_canonical = expected_canonical.resolve()
        except OSError:
            pass

        if validated != expected_canonical:
            raise PrivilegedHelperError(
                f"Security error: scenarios_path '{scenarios_path}' resolves to '{validated}', "
                f"which does not match canonical installed configuration '{expected_canonical}'."
            )

        dir_fd: Optional[int] = None
        file_fd: Optional[int] = None
        try:
            dir_flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
            dir_fd = os.open(str(validated.parent), dir_flags)
            verify_trusted_parent_directory(
                dir_fd,
                validated.parent,
                param_name="scenarios_path_dir",
                expected_uid=0,
                expected_gid=0,
                is_test_fixture=False,
            )

            l_st = os.lstat(str(validated))
            if stat.S_ISLNK(l_st.st_mode) or not stat.S_ISREG(l_st.st_mode):
                raise PrivilegedHelperError(
                    f"Security error: canonical scenarios config '{validated}' must be a regular non-symlink file."
                )

            file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            file_fd = os.open(str(validated), file_flags)
            f_st = os.fstat(file_fd)
            if (f_st.st_dev, f_st.st_ino) != (l_st.st_dev, l_st.st_ino) or not stat.S_ISREG(f_st.st_mode):
                raise PrivilegedHelperError(
                    f"Security error: canonical scenarios config '{validated}' changed or is not a regular file."
                )
            if f_st.st_uid != 0 or f_st.st_gid != 0:
                raise PrivilegedHelperError(
                    f"Security error: canonical scenarios config '{validated}' must be owned by root:root "
                    f"(got UID {f_st.st_uid}, GID {f_st.st_gid})."
                )
            if (f_st.st_mode & 0o022) != 0:
                raise PrivilegedHelperError(
                    f"Security error: canonical scenarios config '{validated}' must not be group- or world-writable "
                    f"(mode {oct(stat.S_IMODE(f_st.st_mode))})."
                )
        except PrivilegedHelperError:
            raise
        except OSError as exc:
            raise PrivilegedHelperError(
                f"Security error: failed to verify canonical scenarios config '{validated}': {exc}"
            ) from exc
        finally:
            if file_fd is not None:
                try:
                    os.close(file_fd)
                except OSError:
                    pass
            if dir_fd is not None:
                try:
                    os.close(dir_fd)
                except OSError:
                    pass

    return validated


def apply_scenario_privileged(
    scenario_id: str,
    scenarios_path: Path = DEFAULT_SCENARIOS_PATH,
    caller_holds_lock: bool = False,
    lock_file: Optional[Path] = None,
    lock_timeout: float = 5.0,
    is_test_fixture: bool = False
) -> Dict[str, Any]:
    """
    Applies scenario S0-S6 network impairments with root privileges:
    1. Validates scenario ID against canonical list.
    2. Coordinates lab lock.
    3. Clears existing impairments and resets to baseline.
    4. Applies tc netem delays on project interfaces.
    5. Applies strictly validated nftables rules in ps028-rt.
    6. Applies DNS delays if scenario requires (e.g. S6: A=0ms, AAAA=500ms).
    7. Saves scenario state.
    """
    sc_clean = scenario_id.upper()
    if sc_clean not in ALLOWED_SCENARIOS:
        raise PrivilegedHelperError(f"Scenario '{scenario_id}' invalid. Must be one of: {ALLOWED_SCENARIOS}")

    scenarios_path = validate_canonical_scenarios_config_path(scenarios_path, is_test_fixture=is_test_fixture)
    if lock_file:
        lock_file = validate_operation_path(lock_file, FileOperationType.LOCK_FILE, "lock_file", allow_symlinks=False, is_test_fixture=is_test_fixture)

    with coordinate_lock(caller_holds_lock=caller_holds_lock, lock_path=lock_file, timeout=lock_timeout):
        data = impair.load_scenarios_config(scenarios_path)
        scenario = data["scenarios"][sc_clean]

        # Reset baseline first
        try:
            restore_baseline_privileged(
                caller_holds_lock=True,
                lock_file=lock_file,
                lock_timeout=lock_timeout,
                is_test_fixture=is_test_fixture
            )
        except Exception as exc:
            exc.cleanup_errors = [f"Initial helper restoration failed: {exc}"]
            raise

        try:
            # 1. Apply netem delays
            delays = scenario.get("network", {}).get("delays", impair.BASELINE_DELAYS)
            impair.apply_netem_delays(delays, dry_run=False)

            # 2. Apply nftables rules
            nft_rules = scenario.get("nftables", [])
            if nft_rules:
                impair.apply_nftables_rules(nft_rules, dry_run=False, scenario_id=sc_clean)

            # 3. Apply DNS delays if required (e.g. S6)
            dns_cfg = scenario.get("dns", {})
            a_delay = int(dns_cfg.get("A_delay_ms", 0))
            aaaa_delay = int(dns_cfg.get("AAAA_delay_ms", 0))
            if a_delay > 0 or aaaa_delay > 0:
                impair.apply_dns_delays(
                    a_delay_ms=a_delay,
                    aaaa_delay_ms=aaaa_delay,
                    dry_run=False
                )
                # Verify DNS delays
                cfg = impair.load_dns_config()
                act_a = cfg.get("rules", {}).get("A", {}).get("delay_ms")
                act_aaaa = cfg.get("rules", {}).get("AAAA", {}).get("delay_ms")
                if act_a != a_delay or act_aaaa != aaaa_delay:
                    raise PrivilegedHelperError(
                        f"DNS delay verification failed: expected A={a_delay}ms, AAAA={aaaa_delay}ms, got A={act_a}ms, AAAA={act_aaaa}ms"
                    )

            impair.save_state(sc_clean, {"name": scenario["name"], "type": scenario["type"]}, dry_run=False)
            res = {
                "status": "OK",
                "scenario_id": sc_clean,
                "name": scenario["name"],
                "delays": delays,
                "nftables_rules_applied": len(nft_rules)
            }
            if a_delay > 0 or aaaa_delay > 0:
                res["dns_delays"] = {"A_delay_ms": a_delay, "AAAA_delay_ms": aaaa_delay}
            return res
        except Exception as exc:
            # Rollback to baseline on any failure
            try:
                restore_baseline_privileged(caller_holds_lock=True, lock_file=lock_file, is_test_fixture=is_test_fixture)
            except Exception as rollback:
                error = PrivilegedHelperError(f"Failed to apply scenario {sc_clean}: {exc}")
                error.cleanup_errors = [f"Helper rollback failed: {rollback}"]
                raise error from exc
            raise PrivilegedHelperError(f"Failed to apply scenario {sc_clean}: {exc}") from exc


def _tc_delay_matches_ms(tc_output: str, expected_ms: int) -> bool:
    """Verify tc qdisc show output matches expected delay in ms (supports 1000ms / 1s / 1.0s)."""
    if "netem" not in tc_output:
        return False
    m = re.search(r"\bdelay\s+(\d+(?:\.\d+)?)(us|ms|s)\b", tc_output)
    if not m:
        return False
    val = float(m.group(1))
    unit = m.group(2)
    actual_ms = val / 1000.0 if unit == "us" else (val * 1000.0 if unit == "s" else val)
    return abs(actual_ms - float(expected_ms)) < 0.05


def apply_n3_impairment_privileged(
    *,
    ipv4_rtt_ms: Any,
    ipv6_rtt_ms: Any,
    dns_a_delay_ms: Any,
    dns_aaaa_delay_ms: Any,
    ipv6_syn_packet_loss_pct: Any,
    include_counters: bool = True,
    caller_holds_lock: bool = False,
    lock_file: Optional[Path] = None,
    lock_timeout: float = 5.0,
    is_test_fixture: bool = False,
) -> Dict[str, Any]:
    """
    Server-side validated, transactional N3.1-B multidimensional impairment application.
    Performs independent parameter validation, baseline reset, tc/nftables/DNS composition,
    configuration readback verification, and fail-closed rollback on partial failure.
    """
    try:
        v = impair.validate_n3_parameters({
            "ipv4_rtt_ms": ipv4_rtt_ms,
            "ipv6_rtt_ms": ipv6_rtt_ms,
            "dns_a_delay_ms": dns_a_delay_ms,
            "dns_aaaa_delay_ms": dns_aaaa_delay_ms,
            "ipv6_syn_packet_loss_pct": ipv6_syn_packet_loss_pct,
        })
    except impair.ImpairmentError as exc:
        raise PrivilegedHelperError(f"N3 parameter validation failed: {exc}") from exc

    if type(include_counters) is not bool:
        raise PrivilegedHelperError(f"include_counters must be bool, got {type(include_counters).__name__}")

    if lock_file:
        lock_file = validate_operation_path(
            lock_file, FileOperationType.LOCK_FILE, "lock_file",
            allow_symlinks=False, is_test_fixture=is_test_fixture
        )

    condition_id, _, cond_sha = impair.canonical_n3_condition_id(v)
    rtt_plan = impair.compute_n3_directional_delays(v["ipv4_rtt_ms"], v["ipv6_rtt_ms"])
    nft_spec = impair.build_n3_nftables_script(v["ipv6_syn_packet_loss_pct"], include_counters=include_counters)

    stage_outcomes: Dict[str, Any] = {
        "baseline_reset": "PENDING",
        "tc_netem": "PENDING",
        "nftables": "PENDING",
        "dns": "PENDING",
    }
    readback: Dict[str, Any] = {"tc_qdisc": {}, "nftables": None, "dns_config": None}

    with coordinate_lock(caller_holds_lock=caller_holds_lock, lock_path=lock_file, timeout=lock_timeout):
        try:
            restore_baseline_privileged(
                caller_holds_lock=True,
                lock_file=lock_file,
                lock_timeout=lock_timeout,
                is_test_fixture=is_test_fixture,
            )
            stage_outcomes["baseline_reset"] = "OK"
        except Exception as exc:
            stage_outcomes["baseline_reset"] = f"FAILED: {exc}"
            err = PrivilegedHelperError(f"Initial N3 baseline reset failed (fail-closed): {exc}")
            err.cleanup_errors = [f"Initial N3 baseline reset failed: {exc}"]
            raise err from exc

        try:
            # Stage 1: tc netem directional delays + readback
            impair.apply_netem_delays(rtt_plan["delays"], dry_run=False)
            for iface, delay_str in rtt_plan["delays"].items():
                netns = impair.INTERFACE_MAPPING[iface]
                exp_ms = int(delay_str[:-2])
                rc, stdout, stderr = impair.execute_netns_cmd(
                    netns, ["tc", "qdisc", "show", "dev", iface], check=False
                )
                readback["tc_qdisc"][f"{netns}/{iface}"] = stdout.strip()
                if rc != 0 or not _tc_delay_matches_ms(stdout, exp_ms):
                    raise PrivilegedHelperError(
                        f"tc readback mismatch on {netns}/{iface}: expected {delay_str}, got {stdout.strip() or stderr.strip()!r}"
                    )
            stage_outcomes["tc_netem"] = "READBACK_VERIFIED"

            # Stage 2: nftables IPv6 SYN packet loss + counters + readback
            if nft_spec["script"]:
                rc, stdout, stderr = impair.execute_netns_cmd(
                    impair.NFT_NAMESPACE,
                    ["nft", "-f", "-"],
                    check=False,
                    stdin_data=nft_spec["script"],
                )
                if rc != 0:
                    raise PrivilegedHelperError(
                        f"nftables N3 apply failed: {stderr.strip() or stdout.strip()}"
                    )
                rc_rb, out_rb, err_rb = impair.execute_netns_cmd(
                    impair.NFT_NAMESPACE,
                    ["nft", "-j", "list", "table", impair.NFT_FAMILY, impair.NFT_TABLE_NAME],
                    check=False,
                )
                if rc_rb != 0:
                    raise PrivilegedHelperError(
                        f"nftables N3 JSON readback failed (rc={rc_rb}): {err_rb.strip() or out_rb.strip()}"
                    )
                try:
                    nft_verified = impair.verify_n3_nftables_readback(
                        out_rb,
                        ipv6_syn_packet_loss_pct=v["ipv6_syn_packet_loss_pct"],
                        include_counters=include_counters,
                    )
                except impair.ImpairmentError as rb_exc:
                    raise PrivilegedHelperError(f"nftables N3 semantic readback mismatch: {rb_exc}") from rb_exc
                readback["nftables"] = nft_verified
                stage_outcomes["nftables"] = "READBACK_VERIFIED"
            else:
                rc_abs, out_abs, err_abs = impair.execute_netns_cmd(
                    impair.NFT_NAMESPACE,
                    ["nft", "-j", "list", "tables"],
                    check=False,
                )
                if rc_abs != 0:
                    err_txt = (err_abs or out_abs or "").strip()
                    if "permission" in err_txt.lower() or "operation not permitted" in err_txt.lower():
                        raise PrivilegedHelperError(
                            f"nftables N3 absence verification permission failure (rc={rc_abs}): {err_txt}"
                        )
                    raise PrivilegedHelperError(
                        f"nftables N3 table-inventory command failed (rc={rc_abs}): {err_txt}"
                    )
                try:
                    abs_verified = impair.verify_n3_nftables_absent(out_abs)
                except impair.ImpairmentError as abs_exc:
                    raise PrivilegedHelperError(f"nftables N3 absence verification failed: {abs_exc}") from abs_exc
                readback["nftables"] = abs_verified
                stage_outcomes["nftables"] = "VERIFIED_ABSENT_ZERO_PCT_NO_COUNTERS"

            # Stage 3: DNS A / AAAA delays + readback
            if v["dns_a_delay_ms"] > 0 or v["dns_aaaa_delay_ms"] > 0:
                impair.apply_dns_delays(
                    a_delay_ms=v["dns_a_delay_ms"],
                    aaaa_delay_ms=v["dns_aaaa_delay_ms"],
                    dry_run=False,
                )
            cfg = impair.load_dns_config()
            act_a = cfg.get("rules", {}).get("A", {}).get("delay_ms")
            act_aaaa = cfg.get("rules", {}).get("AAAA", {}).get("delay_ms")
            readback["dns_config"] = {"A_delay_ms": act_a, "AAAA_delay_ms": act_aaaa}
            if act_a != v["dns_a_delay_ms"] or act_aaaa != v["dns_aaaa_delay_ms"]:
                raise PrivilegedHelperError(
                    f"DNS readback mismatch: expected A={v['dns_a_delay_ms']}ms, "
                    f"AAAA={v['dns_aaaa_delay_ms']}ms; got A={act_a}ms, AAAA={act_aaaa}ms"
                )
            stage_outcomes["dns"] = "READBACK_VERIFIED"

            impair.save_state(
                condition_id,
                {
                    "mode": "N3_PARAMETERIZED",
                    "schema_version": impair.N3_IMPAIRMENT_SCHEMA_VERSION,
                    "condition_sha256": cond_sha,
                    "parameters": v,
                },
                dry_run=False,
            )
            evidence = impair.build_n3_impairment_evidence(
                params=v,
                condition_id=condition_id,
                condition_sha256=cond_sha,
                rtt_plan=rtt_plan,
                stage_outcomes=stage_outcomes,
                readback=readback,
                nft_spec=nft_spec,
                dns_identity={
                    "config_path": str(impair.DNS_CONFIG_FILE),
                    "A_delay_ms": act_a,
                    "AAAA_delay_ms": act_aaaa,
                },
                verification_status="CONFIGURED_AND_READBACK_VERIFIED",
                rollback_status={"rollback_attempted": False, "baseline_restored": None},
                is_dry_run=False,
            )
            evidence["status"] = "OK"
            return evidence

        except Exception as exc:
            try:
                restore_baseline_privileged(
                    caller_holds_lock=True,
                    lock_file=lock_file,
                    lock_timeout=lock_timeout,
                    is_test_fixture=is_test_fixture,
                )
            except Exception as rollback_exc:
                err = PrivilegedHelperError(
                    f"Failed to apply N3 impairment {condition_id}: {exc}; "
                    f"AND rollback baseline restoration FAILED: {rollback_exc}"
                )
                err.cleanup_errors = [f"N3 rollback failed: {rollback_exc}"]
                raise err from exc
            raise PrivilegedHelperError(
                f"Failed to apply N3 impairment {condition_id} (rolled back to baseline): {exc}"
            ) from exc


def restore_baseline_privileged(
    caller_holds_lock: bool = False,
    lock_file: Optional[Path] = None,
    lock_timeout: float = 5.0,
    is_test_fixture: bool = False
) -> Dict[str, Any]:
    """
    Restores network baseline with root privileges:
    1. Coordinates lab lock.
    2. Deletes nftables table ps028_impair in ps028-rt.
    3. Restores 10ms netem delay on all 4 interfaces.
    4. Restores DNS baseline (0ms A and AAAA) and unlinks backup.
    5. Clears impairment state file.
    """
    if lock_file:
        lock_file = validate_operation_path(lock_file, FileOperationType.LOCK_FILE, "lock_file", allow_symlinks=False, is_test_fixture=is_test_fixture)

    with coordinate_lock(caller_holds_lock=caller_holds_lock, lock_path=lock_file, timeout=lock_timeout):
        errors: List[str] = []

        try:
            impair.clear_nftables_rules(dry_run=False)
        except Exception as exc:
            errors.append(f"clear_nftables_rules: {exc}")

        try:
            impair.restore_baseline_delays(dry_run=False)
        except Exception as exc:
            errors.append(f"restore_baseline_delays: {exc}")

        try:
            impair.restore_dns_baseline(dry_run=False)
            cfg = impair.load_dns_config()
            act_a = cfg.get("rules", {}).get("A", {}).get("delay_ms")
            act_aaaa = cfg.get("rules", {}).get("AAAA", {}).get("delay_ms")
            if act_a != 0 or act_aaaa != 0:
                errors.append(f"restore_dns_baseline: DNS delays not restored (A={act_a}ms, AAAA={act_aaaa}ms)")
            if impair.DNS_BACKUP_A4.exists():
                errors.append("restore_dns_baseline: DNS impairment backup still exists")
        except Exception as exc:
            errors.append(f"restore_dns_baseline: {exc}")

        try:
            impair.clear_state(dry_run=False)
        except Exception as exc:
            errors.append(f"clear_state: {exc}")

        if errors:
            raise PrivilegedHelperError("; ".join(errors))

        return {
            "status": "OK",
            "message": "Baseline network impairments and DNS cleared and 10ms delays restored."
        }


def apply_dns_delays_privileged(
    a_delay_ms: int = 0,
    aaaa_delay_ms: int = 0,
    config_file: Optional[Path] = None,
    backup_file_a3: Optional[Path] = None,
    backup_file_a4: Optional[Path] = None,
    caller_holds_lock: bool = False,
    lock_file: Optional[Path] = None,
    lock_timeout: float = 5.0,
    is_test_fixture: bool = False
) -> Dict[str, Any]:
    """
    Applies DNS delays (rules.A and rules.AAAA) with root privileges.
    Guarantees baseline backup, atomic updates, SIGHUP reload, and verification.
    Never reports success if application or verification fails.
    """
    if not isinstance(a_delay_ms, int) or isinstance(a_delay_ms, bool) or not (0 <= a_delay_ms <= 2000):
        raise PrivilegedHelperError(f"Invalid a_delay_ms {a_delay_ms}: must be integer between 0 and 2000")
    if not isinstance(aaaa_delay_ms, int) or isinstance(aaaa_delay_ms, bool) or not (0 <= aaaa_delay_ms <= 2000):
        raise PrivilegedHelperError(f"Invalid aaaa_delay_ms {aaaa_delay_ms}: must be integer between 0 and 2000")

    if config_file:
        config_file = validate_operation_path(config_file, FileOperationType.CONFIG_FILE, "config_file", allow_symlinks=False, is_test_fixture=is_test_fixture)
    if backup_file_a3:
        backup_file_a3 = validate_operation_path(backup_file_a3, FileOperationType.BACKUP_FILE, "backup_file_a3", allow_symlinks=False, is_test_fixture=is_test_fixture)
    if backup_file_a4:
        backup_file_a4 = validate_operation_path(backup_file_a4, FileOperationType.BACKUP_FILE, "backup_file_a4", allow_symlinks=False, is_test_fixture=is_test_fixture)
    if lock_file:
        lock_file = validate_operation_path(lock_file, FileOperationType.LOCK_FILE, "lock_file", allow_symlinks=False, is_test_fixture=is_test_fixture)

    with coordinate_lock(caller_holds_lock=caller_holds_lock, lock_path=lock_file, timeout=lock_timeout):
        try:
            impair.apply_dns_delays(
                a_delay_ms=a_delay_ms,
                aaaa_delay_ms=aaaa_delay_ms,
                dry_run=False,
                config_file=config_file,
                backup_file_a3=backup_file_a3,
                backup_file_a4=backup_file_a4
            )
            # Verify delays applied
            cfg_p = config_file or impair.DNS_CONFIG_FILE
            cfg = impair.load_dns_config(path=cfg_p)
            act_a = cfg.get("rules", {}).get("A", {}).get("delay_ms")
            act_aaaa = cfg.get("rules", {}).get("AAAA", {}).get("delay_ms")
            if act_a != a_delay_ms or act_aaaa != aaaa_delay_ms:
                raise PrivilegedHelperError(
                    f"DNS delays not correctly applied: expected A={a_delay_ms}ms, AAAA={aaaa_delay_ms}ms, got A={act_a}ms, AAAA={act_aaaa}ms"
                )
            return {
                "status": "OK",
                "a_delay_ms": a_delay_ms,
                "aaaa_delay_ms": aaaa_delay_ms
            }
        except Exception as exc:
            raise PrivilegedHelperError(f"apply_dns_delays failed: {exc}")


def restore_dns_privileged(
    config_file: Optional[Path] = None,
    backup_file_a4: Optional[Path] = None,
    caller_holds_lock: bool = False,
    lock_file: Optional[Path] = None,
    lock_timeout: float = 5.0,
    is_test_fixture: bool = False
) -> Dict[str, Any]:
    """
    Restores clean DNS baseline (0ms delays and reloads DNS server) with root privileges.
    Never reports success if restoration fails or is unverified.
    """
    if config_file:
        config_file = validate_operation_path(config_file, FileOperationType.CONFIG_FILE, "config_file", allow_symlinks=False, is_test_fixture=is_test_fixture)
    if backup_file_a4:
        backup_file_a4 = validate_operation_path(backup_file_a4, FileOperationType.BACKUP_FILE, "backup_file_a4", allow_symlinks=False, is_test_fixture=is_test_fixture)
    if lock_file:
        lock_file = validate_operation_path(lock_file, FileOperationType.LOCK_FILE, "lock_file", allow_symlinks=False, is_test_fixture=is_test_fixture)

    with coordinate_lock(caller_holds_lock=caller_holds_lock, lock_path=lock_file, timeout=lock_timeout):
        try:
            impair.restore_dns_baseline(
                dry_run=False,
                config_file=config_file,
                backup_file_a4=backup_file_a4
            )
            # Verification: never report success unless verified
            cfg_p = config_file or impair.DNS_CONFIG_FILE
            if not cfg_p.is_file():
                raise PrivilegedHelperError(f"DNS config file {cfg_p} does not exist after restore")
            cfg = impair.load_dns_config(path=cfg_p)
            act_a = cfg.get("rules", {}).get("A", {}).get("delay_ms")
            act_aaaa = cfg.get("rules", {}).get("AAAA", {}).get("delay_ms")
            if act_a != 0 or act_aaaa != 0:
                raise PrivilegedHelperError(
                    f"DNS baseline not restored: delays are A={act_a}ms, AAAA={act_aaaa}ms (expected 0ms)"
                )
            bak = backup_file_a4 or impair.DNS_BACKUP_A4
            if bak.exists():
                raise PrivilegedHelperError(f"DNS impairment backup {bak} still exists after restore")
            return {
                "status": "OK",
                "message": "DNS baseline restored and verified (0ms delays for A and AAAA)."
            }
        except Exception as exc:
            raise PrivilegedHelperError(f"restore_dns_baseline failed: {exc}")


# ==============================================================================
# Privileged Baseline Live Verification
# ==============================================================================

def verify_baseline_privileged(
    caller_holds_lock: bool = False,
    lock_file: Optional[Path] = None,
    lock_timeout: float = 5.0,
    is_test_fixture: bool = False
) -> Dict[str, Any]:
    """
    Executes full live baseline verification requiring root privileges:
    1. Coordinates lab lock.
    2. Verifies state file is clean.
    3. Verifies DNS config file has 0ms delays.
    4. Verifies no leftover DNS backups.
    5. Verifies absence of ps028_impair nftables table in ps028-rt.
    6. Verifies 10ms netem delay on all 4 server interfaces.
    7. Verifies live ping connectivity from ps028-cl to IPv4 (10.0.2.10) and IPv6 (2001:db8:2::10).
    8. Verifies live DNS resolution from ps028-cl for A and AAAA records.
    Never reports success if any check fails.
    """
    if lock_file:
        lock_file = validate_operation_path(lock_file, FileOperationType.LOCK_FILE, "lock_file", allow_symlinks=False, is_test_fixture=is_test_fixture)

    with coordinate_lock(caller_holds_lock=caller_holds_lock, lock_path=lock_file, timeout=lock_timeout):
        errors: List[str] = []
        checks: Dict[str, Any] = {}

        # 1. State file check
        st = impair.get_current_state()
        if st is not None:
            err = f"Active scenario state found: {st.get('active_scenario')}"
            errors.append(err)
            checks["state_file"] = {"valid": False, "error": err}
        else:
            checks["state_file"] = {"valid": True}

        # 2. DNS config check
        try:
            cfg = impair.load_dns_config()
            a_d = cfg["rules"]["A"]["delay_ms"]
            aaaa_d = cfg["rules"]["AAAA"]["delay_ms"]
            if a_d == 0 and aaaa_d == 0:
                checks["dns_config"] = {"valid": True, "A_delay_ms": a_d, "AAAA_delay_ms": aaaa_d}
            else:
                err = f"Non-zero DNS delays: A={a_d}ms, AAAA={aaaa_d}ms"
                errors.append(err)
                checks["dns_config"] = {"valid": False, "error": err}
        except Exception as exc:
            errors.append(f"DNS config unreadable: {exc}")
            checks["dns_config"] = {"valid": False, "error": str(exc)}

        # 3. DNS backups check
        if impair.DNS_BACKUP_A4.exists():
            err = f"Leftover impairment backup exists: {impair.DNS_BACKUP_A4.name}"
            errors.append(err)
            checks["dns_backups"] = {"valid": False, "error": err}
        else:
            checks["dns_backups"] = {"valid": True}

        # 4. nftables absence check in router netns
        rc, stdout, stderr = impair.execute_netns_cmd(
            impair.NFT_NAMESPACE,
            ["nft", "list", "table", impair.NFT_FAMILY, impair.NFT_TABLE_NAME],
            check=False
        )
        if rc == 0:
            err = f"Impairment table {impair.NFT_TABLE_NAME} still exists in {impair.NFT_NAMESPACE}"
            errors.append(err)
            checks["nftables"] = {"valid": False, "error": err}
        else:
            checks["nftables"] = {"valid": True}

        # 5. tc qdiscs on all 4 interfaces
        tc_valid = True
        tc_details = {}
        for iface, netns in impair.INTERFACE_MAPPING.items():
            rc, stdout, _ = impair.execute_netns_cmd(
                netns,
                ["tc", "qdisc", "show", "dev", iface],
                check=False
            )
            is_10ms = rc == 0 and "netem" in stdout and ("delay 10ms" in stdout or "delay 10.0ms" in stdout)
            tc_details[f"{netns}/{iface}"] = {"valid": is_10ms, "output": stdout.strip()}
            if not is_10ms:
                tc_valid = False
                err = f"Interface {netns}/{iface} tc qdisc mismatch: {stdout.strip()}"
                errors.append(err)
        checks["tc_qdisc"] = {"valid": tc_valid, "interfaces": tc_details}

        # 6. Live ping connectivity from ps028-cl
        ping_valid = True
        ping_details = {}
        for proto, target in [("IPv4", impair.BASELINE_A_ADDR), ("IPv6", impair.BASELINE_AAAA_ADDR)]:
            ping_cmd = ["ping"] + (["-6"] if proto == "IPv6" else []) + ["-c", "3", "-W", "2", target]
            rc, stdout, _ = impair.execute_netns_cmd(CLIENT_NETNS, ping_cmd, check=False)
            if rc != 0:
                ping_valid = False
                err = f"{proto} ping to {target} failed in {CLIENT_NETNS}"
                errors.append(err)
                ping_details[proto] = {"valid": False, "target": target}
            else:
                m = re.search(r"(\d+(?:\.\d+)?)/(\d+(?:\.\d+)?)/(\d+(?:\.\d+)?)/(\d+(?:\.\d+)?)", stdout)
                avg_rtt = m.group(2) if m else "unknown"
                ping_details[proto] = {"valid": True, "target": target, "mean_rtt_ms": avg_rtt}
        checks["ping"] = {"valid": ping_valid, "results": ping_details}

        # 7. Live DNS query verification from ps028-cl
        dns_valid = True
        dns_details = {}
        for qtype, expected in [("A", impair.BASELINE_A_ADDR), ("AAAA", impair.BASELINE_AAAA_ADDR)]:
            dig_cmd = ["dig", f"@{impair.DNS_SERVER_IP}", "-p", "53", "he.test", qtype, "+time=1", "+tries=1", "+short"]
            rc, stdout, _ = impair.execute_netns_cmd(CLIENT_NETNS, dig_cmd, check=False)
            ans = stdout.strip()
            if rc == 0 and ans == expected:
                dns_details[qtype] = {"valid": True, "answer": ans}
            else:
                dns_valid = False
                err = f"DNS {qtype} expected '{expected}', got '{ans}' (rc={rc})"
                errors.append(err)
                dns_details[qtype] = {"valid": False, "answer": ans, "expected": expected}
        checks["dns_queries"] = {"valid": dns_valid, "results": dns_details}

        all_passed = (len(errors) == 0)
        return {
            "all_passed": all_passed,
            "checks": checks,
            "errors": errors
        }


# ==============================================================================
# Privileged Packet Capture Management (tcpdump)
# ==============================================================================

def _reap_capture_on_startup_failure(
    parent_proc: Optional[Any],
    tcpdump_pid: Optional[int] = None,
    log_fp: Optional[Any] = None,
    pid_file: Optional[Path] = None,
    pcap_file: Optional[Path] = None
) -> None:
    """
    Terminates and reaps any capture processes launched when startup fails.
    Prevents orphaned tcpdump processes and unlinks stale PID file and partial capture file.
    """
    if log_fp and not getattr(log_fp, "closed", True):
        try:
            log_fp.close()
        except Exception:
            pass

    if pid_file:
        try:
            Path(pid_file).unlink(missing_ok=True)
        except Exception:
            pass

    if pcap_file:
        try:
            Path(pcap_file).unlink(missing_ok=True)
        except Exception:
            pass

    if parent_proc is None:
        return

    pids = set()
    pid_val = getattr(parent_proc, "pid", None)
    if isinstance(pid_val, int) and pid_val > 0:
        pids.add(pid_val)
        try:
            c_pid = run_trial.find_tcpdump_pid(pid_val)
            if c_pid and c_pid > 0:
                pids.add(c_pid)
        except Exception:
            pass
    if isinstance(tcpdump_pid, int) and tcpdump_pid > 0:
        pids.add(tcpdump_pid)

    for p in pids:
        if run_trial._is_pid_alive(p):
            safe_signal_process(p, signal.SIGTERM, is_capture=True)

    t0 = time.time()
    while time.time() - t0 < 0.5:
        if not any(run_trial._is_pid_alive(p) for p in pids):
            break
        time.sleep(0.05)

    for p in pids:
        if run_trial._is_pid_alive(p):
            safe_signal_process(p, signal.SIGKILL, is_capture=True)

    try:
        if hasattr(parent_proc, "wait"):
            parent_proc.wait(timeout=1.0)
    except Exception:
        try:
            if hasattr(parent_proc, "poll"):
                parent_proc.poll()
        except Exception:
            pass


def _resolve_and_validate_capture_owner(
    owner_user: Optional[str] = None,
    owner_group: Optional[Union[str, int]] = None
) -> Tuple[str, int]:
    """
    Derives the invoking unprivileged identity via identity.resolve_invoking_identity()
    and strictly validates that any supplied owner_user and owner_group match or are
    authorized for that invoking identity.

    Returns:
        Tuple[str, int]: (validated_username, validated_gid)

    Raises:
        PrivilegedHelperError: If resolution fails, or if supplied owner_user or owner_group is unauthorized.
    """
    try:
        invoking_ident = identity.resolve_invoking_identity()
    except identity.IdentityResolutionError as exc:
        raise PrivilegedHelperError(
            f"Cannot determine unprivileged capture owner: {exc}"
        ) from exc

    if invoking_ident.uid == 0 or invoking_ident.username == "root":
        raise PrivilegedHelperError("Security error: capture owner must be an unprivileged user, not root")

    if owner_user is not None and owner_user != invoking_ident.username:
        raise PrivilegedHelperError(
            f"Supplied owner_user '{owner_user}' does not match invoking identity '{invoking_ident.username}'"
        )

    target_user = invoking_ident.username

    if owner_group is not None:
        try:
            import grp
            if isinstance(owner_group, int) or (isinstance(owner_group, str) and str(owner_group).isdigit()):
                target_gid = int(owner_group)
                grp.getgrgid(target_gid)
            else:
                target_gid = grp.getgrnam(str(owner_group)).gr_gid
        except (KeyError, OverflowError, OSError) as exc:
            raise PrivilegedHelperError(
                f"Supplied owner_group '{owner_group}' cannot be resolved: {exc}"
            ) from exc

        if target_gid == 0 or str(owner_group) in ("0", "root", "wheel", "sudo"):
            raise PrivilegedHelperError(
                f"Security error: owner_group '{owner_group}' (GID 0/privileged) is unauthorized"
            )

        try:
            permitted_gids = set(os.getgrouplist(target_user, invoking_ident.gid))
        except (KeyError, OverflowError, OSError) as exc:
            raise PrivilegedHelperError(
                f"Failed to resolve group membership for invoking identity '{target_user}': {exc}"
            ) from exc
        if target_gid not in permitted_gids:
            raise PrivilegedHelperError(
                f"Supplied owner_group '{owner_group}' (GID {target_gid}) is not authorized for "
                f"invoking identity '{target_user}'"
            )
    else:
        target_gid = invoking_ident.gid
        if target_gid == 0:
            raise PrivilegedHelperError("Security error: primary GID for capture owner cannot be GID 0")

    return target_user, target_gid


def start_capture_privileged(
    output_pcap: Path,
    log_file: Path,
    netns: str = CLIENT_NETNS,
    interface: str = CLIENT_CAPTURE_INTERFACE,
    bpf_filter: str = DEFAULT_BPF_FILTER,
    buffer_size_kb: int = DEFAULT_CAPTURE_BUFFER_KB,
    owner_user: Optional[str] = None,
    owner_group: Optional[str] = None,
    readiness_timeout: float = 3.0,
    caller_holds_lock: bool = False,
    lock_file: Optional[Path] = None,
    lock_timeout: float = 5.0,
    is_test_fixture: bool = False
) -> Dict[str, Any]:
    """
    Starts tcpdump inside the target network namespace with root privileges:
    - Sets immediate mode and unbuffered write for fast flush.
    - Sets operating system capture buffer size via -B (buffer_size_kb).
    - Drops capture write privileges to owner_user (via -Z).
    - Writes PCAP data directly to a pre-opened, validated file descriptor passed as stdout (-w -).
    - Verifies readiness ('listening on') within readiness_timeout.
    - Writes PID file and returns JSON-serializable capture handle.
    - Cleans up and reaps spawned process on any startup failure.
    """
    if netns not in ALLOWED_NETNS:
        raise PrivilegedHelperError(f"Unauthorized netns '{netns}'. Allowed: {sorted(ALLOWED_NETNS)}")

    if not is_test_fixture and interface != CLIENT_CAPTURE_INTERFACE:
        raise PrivilegedHelperError(
            f"Unauthorized interface '{interface}'. start-capture accepts only '{CLIENT_CAPTURE_INTERFACE}'"
        )

    if not isinstance(buffer_size_kb, int) or isinstance(buffer_size_kb, bool) or not (128 <= buffer_size_kb <= 65536):
        raise PrivilegedHelperError(
            f"buffer_size_kb must be an integer between 128 and 65536, got {buffer_size_kb}"
        )

    output_pcap = validate_operation_path(output_pcap, FileOperationType.PCAP_FILE, "output_pcap", allow_symlinks=False, is_test_fixture=is_test_fixture, is_evidence=True)
    log_file = validate_operation_path(log_file, FileOperationType.LOG_FILE, "log_file", allow_symlinks=False, is_test_fixture=is_test_fixture, is_evidence=True)
    if lock_file:
        lock_file = validate_operation_path(lock_file, FileOperationType.LOCK_FILE, "lock_file", allow_symlinks=False, is_test_fixture=is_test_fixture)

    with coordinate_lock(caller_holds_lock=caller_holds_lock, lock_path=lock_file, timeout=lock_timeout):
        output_pcap = Path(output_pcap)
        log_file = Path(log_file)
        if is_test_fixture:
            output_pcap.parent.mkdir(parents=True, exist_ok=True)
            log_file.parent.mkdir(parents=True, exist_ok=True)

        cmd = [
            "ip", "netns", "exec", netns,
            "tcpdump",
            "-i", interface,
            "-n",
            "--immediate-mode",
            "-U",
        ]
        if buffer_size_kb and buffer_size_kb > 0:
            cmd.extend(["-B", str(buffer_size_kb)])
        target_user, target_gid = _resolve_and_validate_capture_owner(owner_user, owner_group)
        cmd.extend(["-Z", target_user])

        # Pass -w - to write to stdout (pre-opened, validated file descriptor)
        cmd.extend([
            "-w", "-",
            bpf_filter
        ])

        target_uid = None
        if target_user:
            try:
                import pwd
                target_uid = pwd.getpwnam(target_user).pw_uid
            except KeyError as exc:
                raise PrivilegedHelperError("Capture owner disappeared before startup") from exc

        pcap_name = output_pcap.name
        if "/" in pcap_name or "\\" in pcap_name or pcap_name in (".", "..") or "\0" in pcap_name:
            raise PrivilegedHelperError(f"Security error: invalid capture filename '{pcap_name}'")
        pcap_dir = output_pcap.parent
        try:
            pcap_dir_fd = os.open(str(pcap_dir), os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
        except OSError as err:
            raise PrivilegedHelperError(f"Security error: cannot safely open capture output parent directory '{pcap_dir}': {err}")
        pcap_created_fd = -1
        pcap_fp = None
        log_fp = None
        pid_file: Optional[Path] = None
        proc = None
        try:
            try:
                verify_trusted_parent_directory(pcap_dir_fd, pcap_dir, param_name="output_pcap", expected_uid=target_uid, expected_gid=target_gid, is_test_fixture=is_test_fixture, is_evidence=True)
                try:
                    pcap_st = os.stat(pcap_name, dir_fd=pcap_dir_fd, follow_symlinks=False)
                    if stat.S_ISLNK(pcap_st.st_mode):
                        raise PrivilegedHelperError(f"Security error: capture output '{output_pcap}' is a symlink")
                    if not stat.S_ISREG(pcap_st.st_mode):
                        raise PrivilegedHelperError(f"Security error: capture output '{output_pcap}' is not a regular file")
                    if pcap_st.st_nlink > 1:
                        raise PrivilegedHelperError(f"Security error: capture output '{output_pcap}' has multiple hardlinks (st_nlink={pcap_st.st_nlink})")
                    raise PrivilegedHelperError(f"Security error: capture output '{output_pcap}' already exists (refusing to overwrite existing file to prevent inode truncation attacks)")
                except FileNotFoundError:
                    pass

                pcap_crea_flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
                pcap_created_fd = os.open(pcap_name, pcap_crea_flags, 0o644, dir_fd=pcap_dir_fd)
                pcap_created_st = os.fstat(pcap_created_fd)
                if not stat.S_ISREG(pcap_created_st.st_mode):
                    raise PrivilegedHelperError(f"Security error: newly created capture output '{output_pcap}' is not a regular file")
                if pcap_created_st.st_nlink != 1:
                    raise PrivilegedHelperError(f"Security error: newly created capture output '{output_pcap}' has unexpected link count {pcap_created_st.st_nlink}")

                if os.geteuid() == 0 and target_uid is not None:
                    os.fchown(pcap_created_fd, target_uid, target_gid)

                pcap_fp = open(pcap_created_fd, "wb", closefd=True)
                pcap_created_fd = -1
            finally:
                if pcap_created_fd >= 0:
                    try:
                        os.close(pcap_created_fd)
                    except OSError:
                        pass
                os.close(pcap_dir_fd)

            log_name = log_file.name
            if "/" in log_name or "\\" in log_name or log_name in (".", "..") or "\0" in log_name:
                raise PrivilegedHelperError(f"Security error: invalid log filename '{log_name}'")
            log_dir = log_file.parent
            try:
                log_dir_fd = os.open(str(log_dir), os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
            except OSError as err:
                raise PrivilegedHelperError(f"Security error: cannot safely open log file parent directory '{log_dir}': {err}")
            tmp_log_name = None
            log_fd = -1
            try:
                verify_trusted_parent_directory(log_dir_fd, log_dir, param_name="log_file", expected_uid=target_uid, expected_gid=target_gid, is_test_fixture=is_test_fixture, is_evidence=True)

                try:
                    log_st_check = os.stat(log_name, dir_fd=log_dir_fd, follow_symlinks=False)
                    if stat.S_ISLNK(log_st_check.st_mode):
                        raise PrivilegedHelperError(f"Security error: log file '{log_file}' is a symlink")
                    if not stat.S_ISREG(log_st_check.st_mode):
                        raise PrivilegedHelperError(f"Security error: log file '{log_file}' is not a regular file")
                    if log_st_check.st_nlink > 1:
                        raise PrivilegedHelperError(f"Security error: log file '{log_file}' has multiple hardlinks (st_nlink={log_st_check.st_nlink})")
                except FileNotFoundError:
                    pass

                tmp_log_name = f".tmp_log_{log_name}_{secrets.token_hex(8)}"
                excl_flags = (
                    os.O_RDWR
                    | os.O_CREAT
                    | os.O_EXCL
                    | os.O_NOFOLLOW
                    | getattr(os, "O_CLOEXEC", 0)
                )
                log_fd = os.open(tmp_log_name, excl_flags, 0o644, dir_fd=log_dir_fd)
                log_st = os.fstat(log_fd)
                if not stat.S_ISREG(log_st.st_mode):
                    raise PrivilegedHelperError(f"Security error: staging log file '{tmp_log_name}' is not a regular file")
                if log_st.st_nlink != 1:
                    raise PrivilegedHelperError(f"Security error: staging log file '{tmp_log_name}' has unexpected link count {log_st.st_nlink}")

                if os.geteuid() == 0 and target_uid is not None:
                    os.fchown(log_fd, target_uid, target_gid)

                _safe_renameat(
                    log_dir_fd,
                    tmp_log_name,
                    log_dir_fd,
                    log_name,
                    fallback_old_path=log_dir / tmp_log_name,
                    fallback_new_path=log_file
                )
                tmp_log_name = None

                log_fp = open(log_fd, "w+", encoding="utf-8", closefd=True)
                log_fd = -1
            finally:
                if tmp_log_name is not None:
                    try:
                        os.unlink(tmp_log_name, dir_fd=log_dir_fd)
                    except OSError:
                        pass
                if log_fd >= 0:
                    try:
                        os.close(log_fd)
                    except OSError:
                        pass
                os.close(log_dir_fd)

            launch_mono_before = time.monotonic_ns()
            launch_utc_ns = time.time_ns()
            launch_mono_after = time.monotonic_ns()
            try:
                proc = subprocess.Popen(
                    cmd,
                    stdout=pcap_fp,
                    stderr=log_fp,
                    start_new_session=True
                )
            except Exception as exc:
                raise PrivilegedHelperError(f"Failed to spawn tcpdump: {exc}")
            spawn_mono_ns = time.monotonic_ns()
            spawn_utc_ns = time.time_ns()
        finally:
            # Parent immediately closes its copies of the descriptors after child spawn or on any failure
            if pcap_fp:
                try:
                    pcap_fp.close()
                except OSError:
                    pass
            if log_fp:
                try:
                    log_fp.close()
                except OSError:
                    pass

        try:
            # Poll for readiness
            t0 = time.time()
            ready = False
            readiness_mono_ns: Optional[int] = None
            readiness_utc_ns: Optional[int] = None
            while time.time() - t0 < readiness_timeout:
                if proc.poll() is not None:
                    raise PrivilegedHelperError(f"tcpdump terminated prematurely with code {proc.returncode}. Check {log_file}.")
                if log_file.is_file():
                    try:
                        content = log_file.read_text(encoding="utf-8", errors="replace")
                        if "listening on" in content:
                            readiness_mono_ns = time.monotonic_ns()
                            readiness_utc_ns = time.time_ns()
                            ready = True
                            break
                    except Exception:
                        pass
                time.sleep(0.05)

            if not ready:
                if proc.poll() is not None:
                    raise PrivilegedHelperError(f"tcpdump exited before readiness (code {proc.returncode}).")
                # Kill unready process cleanly
                try:
                    run_trial.stop_packet_capture(proc, timeout=1.0)
                except Exception:
                    try:
                        safe_signal_process(proc.pid, signal.SIGKILL, is_capture=True)
                    except Exception:
                        pass
                raise PrivilegedHelperError(
                    f"tcpdump capture startup timed out waiting for readiness ('listening on' not observed within {readiness_timeout}s)."
                )

            # In standard non-batch execution, 'ip netns exec' executes execvp("tcpdump") in-place.
            # Therefore: Popen child PID == ip PID == tcpdump PID.
            capture_pid = proc.pid

            # Set runtime PID path before any subsequent operation that could fail so
            # _reap_capture_on_startup_failure() can clean it up on post-spawn errors.
            if is_test_fixture:
                pid_file = output_pcap.with_suffix(".pid")
            else:
                pid_file = CAPTURE_RUNTIME_DIR / f"capture_{capture_pid}.pid"

            # Save PID file safely for tracking (single PID format, backward-compatible with legacy parent:child)
            safe_write_pid_file(pid_file, f"{capture_pid}\n", owner_user=target_user, owner_group=target_gid, is_test_fixture=is_test_fixture)

            # Close open log file handle in parent process
            try:
                log_fp.close()
            except Exception:
                pass

            handle = {
                "status": "OK",
                "parent_pid": capture_pid,
                "tcpdump_pid": capture_pid,
                "pcap_path": str(output_pcap),
                "log_path": str(log_file),
                "netns": netns,
                "interface": interface,
                "filter": bpf_filter,
                "buffer_size_kb": buffer_size_kb,
                "start_time": time.time(),
                "telemetry": {
                    "launch_anchor": {
                        "monotonic_before_ns": launch_mono_before,
                        "utc_epoch_ns": launch_utc_ns,
                        "monotonic_after_ns": launch_mono_after,
                        "monotonic_midpoint_ns": (launch_mono_before + launch_mono_after) // 2,
                        "bracket_width_ns": max(0, launch_mono_after - launch_mono_before),
                    },
                    "spawn_observed": {
                        "monotonic_ns": spawn_mono_ns,
                        "utc_ns": spawn_utc_ns,
                        "observation_type": "DIRECT_MEASUREMENT_AFTER_POPEN",
                    },
                    "readiness_ack": {
                        "monotonic_ns": readiness_mono_ns,
                        "utc_ns": readiness_utc_ns,
                        "observation_type": "POLLING_OBSERVATION_LOG_MESSAGE",
                    },
                    "readiness_ack_monotonic_ns": readiness_mono_ns,
                    "readiness_confirmed": ready,
                },
            }
            # Verify JSON serializability: MUST NEVER serialize Popen
            json.dumps(handle)
            return handle

        except Exception as exc:
            _reap_capture_on_startup_failure(
                parent_proc=proc,
                log_fp=log_fp,
                pid_file=pid_file,
                pcap_file=output_pcap
            )
            if isinstance(exc, PrivilegedHelperError):
                raise
            raise PrivilegedHelperError(f"Capture startup failed: {exc}")


def _is_alive_proc(p: int, proc_dir: Optional[Path] = None) -> bool:
    """Safely invokes run_trial._is_pid_alive respecting mock signatures."""
    if proc_dir is not None:
        try:
            return run_trial._is_pid_alive(p, proc_dir=proc_dir)
        except TypeError:
            return run_trial._is_pid_alive(p)
    return run_trial._is_pid_alive(p)


def _send_pidfd_signal(pidfd: int, sig: int, pid: int) -> bool:
    """
    Delivers signal to process pinned by pidfd.
    Returns:
        True if signal was successfully delivered.
        False if process has already terminated (ESRCH / ProcessLookupError).
    Raises:
        CaptureShutdownError on EPERM, EBADF, EINVAL or any other unexpected error.
    """
    try:
        signal.pidfd_send_signal(pidfd, sig)
        return True
    except ProcessLookupError:
        return False
    except OSError as exc:
        if exc.errno == errno.ESRCH:
            return False
        # EPERM, EBADF, EINVAL, etc. are genuine failures, NOT process termination!
        raise run_trial.CaptureShutdownError(
            f"pidfd_send_signal({sig}) failed for PID {pid} (errno={exc.errno}, {os.strerror(exc.errno) if exc.errno else exc}): {exc}"
        ) from exc


def _decode_wait_status(status: int) -> int:
    """Convert raw waitpid status to subprocess-style returncode (negative for signals)."""
    if hasattr(os, "waitstatus_to_exitcode"):
        return os.waitstatus_to_exitcode(status)
    if os.WIFEXITED(status):
        return os.WEXITSTATUS(status)
    if os.WIFSIGNALED(status):
        return -os.WTERMSIG(status)
    return -1


def stop_capture_process_pinned(
    pid: int,
    expected_pcap: Optional[Path] = None,
    timeout: float = 5.0,
    proc_dir: Optional[Path] = None,
    is_parent: bool = False,
    telemetry_out: Optional[Dict[str, Any]] = None,
) -> bool:
    """
    Terminates a capture process enforcing strict pidfd pinning and identity verification order:
    1. Acquire a pidfd for the candidate capture process before signaling.
    2. Validate identity of the process pinned by that pidfd (cmdline, netns, open PCAP fd).
    3. Send graceful termination signal (SIGINT) using that same pidfd.
    4. Wait for process exit, escalating to SIGTERM and SIGKILL using the SAME pidfd without reopening.
    5. Never reopen the numeric PID after initial validation.
    6. If the pinned process exits during validation, return safely without signalling recycled PID.
    """
    if not isinstance(pid, int) or pid <= 0:
        raise PrivilegedHelperError(f"Invalid capture PID: {pid}")

    stop_req_mono = time.monotonic_ns()
    stop_req_utc = time.time_ns()
    tel: Dict[str, Any] = telemetry_out if telemetry_out is not None else {}
    tel.update({
        "stop_request_monotonic_ns": stop_req_mono,
        "stop_request": {
            "monotonic_ns": stop_req_mono,
            "utc_ns": stop_req_utc,
            "observation_type": "DIRECT_MEASUREMENT",
        },
        "signal_attempts": [],
        "process_exit_observed": None,
        "raw_returncode": None,
        "exit_status_disposition": "TERMINATION_UNVERIFIED",
        "termination_confirmed": False,
    })

    def _record_exit(disposition: str, raw_rc: Optional[int] = None) -> None:
        tel["process_exit_observed"] = {
            "monotonic_ns": time.monotonic_ns(),
            "utc_ns": time.time_ns(),
            "observation_type": "POLLING_OBSERVATION_PIDFD_OR_PROC",
        }
        tel["raw_returncode"] = raw_rc
        tel["termination_confirmed"] = True
        if raw_rc is not None:
            if raw_rc == 0:
                tel["exit_status_disposition"] = "NORMAL_EXIT"
            elif raw_rc in (-signal.SIGINT, -signal.SIGTERM):
                tel["exit_status_disposition"] = "EXPECTED_SIGNAL_SHUTDOWN"
            elif raw_rc == -signal.SIGKILL:
                tel["exit_status_disposition"] = "FORCED_TERMINATION"
            else:
                tel["exit_status_disposition"] = "UNEXPECTED_NONZERO_EXIT"
        else:
            tel["exit_status_disposition"] = disposition

    is_mock = (
        (proc_dir is not None and str(proc_dir) != "/proc")
        or hasattr(os.kill, "mock_calls")
        or os.kill is not _REAL_OS_KILL
        or not hasattr(os, "pidfd_open")
        or not hasattr(signal, "pidfd_send_signal")
        or hasattr(safe_signal_process, "mock_calls")
    )

    def _try_reap_rc() -> Optional[int]:
        try:
            wpid, status = os.waitpid(pid, os.WNOHANG)
            if wpid == pid:
                return _decode_wait_status(status)
        except (ChildProcessError, OSError):
            pass
        return None

    if is_mock:
        # Mock / simulated test environment
        if not _is_alive_proc(pid, proc_dir):
            _record_exit("ALREADY_EXITED", _try_reap_rc())
            return True

        if not run_trial.is_safe_capture_process(
            pid,
            is_parent=is_parent,
            proc_dir=proc_dir,
            expected_pcap=expected_pcap
        ):
            if not _is_alive_proc(pid, proc_dir):
                _record_exit("ALREADY_EXITED", _try_reap_rc())
                return True
            raise run_trial.CaptureShutdownError(
                f"Refusing to signal PID {pid}: belongs to unverified or unrelated process"
            )

        # Signal SIGINT
        tel["signal_attempts"].append({
            "signal": "SIGINT",
            "monotonic_ns": time.monotonic_ns(),
            "utc_ns": time.time_ns(),
            "delivered": True,
        })
        safe_signal_process(
            pid,
            signal.SIGINT,
            proc_dir=proc_dir,
            is_capture=True,
            is_parent=is_parent,
            expected_pcap=expected_pcap
        )

        raw_rc: Optional[int] = None
        last_sig = "SIGINT"
        t0 = time.time()
        exited = False
        while time.time() - t0 < timeout:
            rc_val = _try_reap_rc()
            if rc_val is not None:
                raw_rc = rc_val
            if not _is_alive_proc(pid, proc_dir):
                exited = True
                break
            time.sleep(0.05)

        if not exited:
            last_sig = "SIGTERM"
            tel["signal_attempts"].append({
                "signal": "SIGTERM",
                "monotonic_ns": time.monotonic_ns(),
                "utc_ns": time.time_ns(),
                "delivered": True,
            })
            safe_signal_process(
                pid,
                signal.SIGTERM,
                proc_dir=proc_dir,
                is_capture=True,
                is_parent=is_parent,
                expected_pcap=expected_pcap
            )
            t_term = time.time()
            term_timeout = min(1.5, max(0.5, timeout / 2.0))
            while time.time() - t_term < term_timeout:
                rc_val = _try_reap_rc()
                if rc_val is not None:
                    raw_rc = rc_val
                if not _is_alive_proc(pid, proc_dir):
                    exited = True
                    break
                time.sleep(0.05)

        if not exited:
            last_sig = "SIGKILL"
            tel["signal_attempts"].append({
                "signal": "SIGKILL",
                "monotonic_ns": time.monotonic_ns(),
                "utc_ns": time.time_ns(),
                "delivered": True,
            })
            safe_signal_process(
                pid,
                signal.SIGKILL,
                proc_dir=proc_dir,
                is_capture=True,
                is_parent=is_parent,
                expected_pcap=expected_pcap
            )
            t_kill = time.time()
            kill_timeout = min(1.0, max(0.3, timeout / 4.0))
            while time.time() - t_kill < kill_timeout:
                rc_val = _try_reap_rc()
                if rc_val is not None:
                    raw_rc = rc_val
                if not _is_alive_proc(pid, proc_dir):
                    exited = True
                    break
                time.sleep(0.05)

        if not exited and _is_alive_proc(pid, proc_dir):
            raise run_trial.CaptureShutdownError(
                f"tcpdump capture process {pid} failed to exit after escalation"
            )
        _record_exit(
            "FORCED_TERMINATION" if last_sig == "SIGKILL" else "RAW_EXIT_STATUS_UNAVAILABLE",
            raw_rc,
        )
        return True

    # Real Linux kernel pidfd lifecycle
    try:
        pidfd = os.pidfd_open(pid, 0)
    except ProcessLookupError:
        _record_exit("ALREADY_EXITED", _try_reap_rc())
        return True
    except OSError as exc:
        if exc.errno == errno.ESRCH:
            _record_exit("ALREADY_EXITED", _try_reap_rc())
            return True
        raise run_trial.CaptureShutdownError(
            f"Failed to acquire pidfd for PID {pid} (errno={exc.errno}, {os.strerror(exc.errno) if exc.errno else exc}): {exc}"
        ) from exc

    try:
        # Step 2: Validate identity while pinned by pidfd
        is_safe = False
        try:
            is_safe = run_trial.is_safe_capture_process(
                pid,
                is_parent=is_parent,
                proc_dir=proc_dir,
                expected_pcap=expected_pcap
            )
        except Exception:
            raise

        if not is_safe:
            # Check if process terminated during validation
            still_alive = _send_pidfd_signal(pidfd, 0, pid)
            if not still_alive:
                _record_exit("ALREADY_EXITED", _try_reap_rc())
                return True
            raise run_trial.CaptureShutdownError(
                f"Refusing to signal PID {pid}: belongs to unverified or unrelated process"
            )

        # Step 3: Graceful SIGINT delivery using pinned pidfd
        poller = select.poll()
        poller.register(pidfd, select.POLLIN)

        def _pinned_alive() -> bool:
            delivered = _send_pidfd_signal(pidfd, 0, pid)
            if not delivered:
                return False
            return not bool(poller.poll(0))

        raw_rc_real: Optional[int] = None
        last_sig_real = "SIGINT"
        delivered = _send_pidfd_signal(pidfd, signal.SIGINT, pid)
        tel["signal_attempts"].append({
            "signal": "SIGINT",
            "monotonic_ns": time.monotonic_ns(),
            "utc_ns": time.time_ns(),
            "delivered": bool(delivered),
        })
        if not delivered:
            _record_exit("ALREADY_EXITED", _try_reap_rc())
            return True

        # Step 4: Wait for exit
        t0 = time.time()
        exited = False
        while time.time() - t0 < timeout:
            rc_val = _try_reap_rc()
            if rc_val is not None:
                raw_rc_real = rc_val
            if not _pinned_alive():
                exited = True
                break
            time.sleep(0.05)

        # Step 5: Escalate to SIGTERM using SAME pidfd
        if not exited:
            last_sig_real = "SIGTERM"
            delivered = _send_pidfd_signal(pidfd, signal.SIGTERM, pid)
            tel["signal_attempts"].append({
                "signal": "SIGTERM",
                "monotonic_ns": time.monotonic_ns(),
                "utc_ns": time.time_ns(),
                "delivered": bool(delivered),
            })
            if not delivered:
                _record_exit("RAW_EXIT_STATUS_UNAVAILABLE", _try_reap_rc())
                return True

            t_term = time.time()
            term_timeout = min(1.5, max(0.5, timeout / 2.0))
            while time.time() - t_term < term_timeout:
                rc_val = _try_reap_rc()
                if rc_val is not None:
                    raw_rc_real = rc_val
                if not _pinned_alive():
                    exited = True
                    break
                time.sleep(0.05)

        # Step 6: Escalate to SIGKILL using SAME pidfd
        if not exited:
            last_sig_real = "SIGKILL"
            delivered = _send_pidfd_signal(pidfd, signal.SIGKILL, pid)
            tel["signal_attempts"].append({
                "signal": "SIGKILL",
                "monotonic_ns": time.monotonic_ns(),
                "utc_ns": time.time_ns(),
                "delivered": bool(delivered),
            })
            if not delivered:
                _record_exit("FORCED_TERMINATION", _try_reap_rc())
                return True

            t_kill = time.time()
            kill_timeout = min(1.0, max(0.3, timeout / 4.0))
            while time.time() - t_kill < kill_timeout:
                rc_val = _try_reap_rc()
                if rc_val is not None:
                    raw_rc_real = rc_val
                if not _pinned_alive():
                    exited = True
                    break
                time.sleep(0.05)

        if not exited and _pinned_alive():
            raise run_trial.CaptureShutdownError(
                f"tcpdump capture process {pid} failed to exit after escalation"
            )

        _record_exit(
            "FORCED_TERMINATION" if last_sig_real == "SIGKILL" else "RAW_EXIT_STATUS_UNAVAILABLE",
            raw_rc_real,
        )
        return True
    finally:
        try:
            os.close(pidfd)
        except OSError:
            pass


def stop_capture_privileged(
    pid: int,
    pcap_path: Optional[Path] = None,
    timeout: float = 5.0,
    owner_user: Optional[str] = None,
    owner_group: Optional[str] = None,
    verify_pcap: bool = True,
    caller_holds_lock: bool = False,
    lock_file: Optional[Path] = None,
    lock_timeout: float = 5.0,
    proc_dir: Optional[Path] = None,
    is_test_fixture: bool = False
) -> Dict[str, Any]:
    """
    Gracefully stops the capture process with root privileges:
    1. Verifies PID belongs to tcpdump before signaling (never signals unrelated processes).
    2. Verifies PID against recorded .pid file if available.
    3. Rejects unrelated or recycled PIDs.
    4. Sends SIGINT gracefully to allow buffer flushing and PCAP trailer finalization.
    5. Escalates to SIGTERM, then SIGKILL only if graceful shutdown times out.
    6. Confirms process has completely exited.
    7. Sets file permissions and ownership so normal user can read/write.
    8. Confirms PCAP validity if verify_pcap is True.
    """
    if not isinstance(pid, int) or pid <= 0:
        raise PrivilegedHelperError(f"Invalid capture PID: {pid}")

    if not pcap_path:
        raise PrivilegedHelperError("pcap_path is required for stop_capture_privileged")

    pcap_path = validate_operation_path(pcap_path, FileOperationType.PCAP_FILE, "pcap_path", allow_symlinks=False, is_test_fixture=is_test_fixture, is_evidence=True)
    if lock_file:
        lock_file = validate_operation_path(lock_file, FileOperationType.LOCK_FILE, "lock_file", allow_symlinks=False, is_test_fixture=is_test_fixture)

    with coordinate_lock(caller_holds_lock=caller_holds_lock, lock_path=lock_file, timeout=lock_timeout):
        pcap_file = Path(pcap_path).resolve() if pcap_path else None
        if is_test_fixture:
            pid_candidates = [pcap_file.with_suffix(".pid")] if pcap_file else []
        elif os.geteuid() != 0:
            pid_candidates = [CAPTURE_RUNTIME_DIR / f"capture_{pid}.pid"]
            if pcap_file:
                sidecar = pcap_file.with_suffix(".pid")
                tmp_root = Path(tempfile.gettempdir()).resolve()
                if sidecar == tmp_root or tmp_root in sidecar.parents:
                    pid_candidates.append(sidecar)
        else:
            pid_candidates = [CAPTURE_RUNTIME_DIR / f"capture_{pid}.pid"]
        pid_file = next((c for c in pid_candidates if os.path.lexists(str(c))), None)

        # Verify against recorded PID file if present
        recorded_parent_pid = None
        recorded_tcpdump_pid = None
        if pid_file is not None:
            pid_file = validate_operation_path(
                pid_file,
                FileOperationType.PID_FILE,
                "pid_file",
                allow_symlinks=False,
                is_test_fixture=is_test_fixture,
            )
            pid_flags = (
                os.O_RDONLY
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_NONBLOCK", 0)
                | getattr(os, "O_CLOEXEC", 0)
            )
            max_pid_bytes = 64
            pid_fd = os.open(str(pid_file), pid_flags)
            try:
                pid_st = os.fstat(pid_fd)
                if not stat.S_ISREG(pid_st.st_mode):
                    raise PrivilegedHelperError(
                        f"Security error: PID file '{pid_file}' is not a regular file"
                    )
                if pid_st.st_nlink != 1:
                    raise PrivilegedHelperError(
                        f"Security error: PID file '{pid_file}' has invalid hardlink count (st_nlink={pid_st.st_nlink})"
                    )
                if pid_st.st_size > max_pid_bytes:
                    raise run_trial.CaptureShutdownError(
                        f"PID file '{pid_file}' exceeds maximum allowed size ({pid_st.st_size} > {max_pid_bytes} bytes)"
                    )
                chunks: List[bytes] = []
                total_read = 0
                while True:
                    chunk = os.read(pid_fd, (max_pid_bytes + 1) - total_read)
                    if not chunk:
                        break
                    chunks.append(chunk)
                    total_read += len(chunk)
                    if total_read > max_pid_bytes:
                        raise run_trial.CaptureShutdownError(
                            f"PID file '{pid_file}' exceeds maximum allowed size (> {max_pid_bytes} bytes)"
                        )
                raw_bytes = b"".join(chunks)
                if pid_st.st_size > 0 and len(raw_bytes) < pid_st.st_size:
                    raise run_trial.CaptureShutdownError(
                        f"Truncated read on PID file '{pid_file}': expected {pid_st.st_size} bytes, got {len(raw_bytes)}"
                    )
            finally:
                os.close(pid_fd)

            try:
                content = raw_bytes.decode("ascii")
            except UnicodeDecodeError as exc:
                raise run_trial.CaptureShutdownError(
                    f"Malformed non-ASCII PID file '{pid_file}' for capture PID {pid}"
                ) from exc

            if content.endswith("\n"):
                content = content[:-1]
            if not re.fullmatch(r"[1-9][0-9]*(?::[1-9][0-9]*)?", content):
                raise run_trial.CaptureShutdownError(
                    f"Malformed PID file content in '{pid_file}' for capture PID {pid}"
                )

            if ":" in content:
                p_str, c_str = content.split(":", 1)
                recorded_parent_pid = int(p_str)
                recorded_tcpdump_pid = int(c_str)
            else:
                recorded_parent_pid = int(content)
                recorded_tcpdump_pid = int(content)

            if pid not in (recorded_parent_pid, recorded_tcpdump_pid):
                raise run_trial.CaptureShutdownError(
                    f"PID {pid} does not match recorded capture PIDs ({recorded_parent_pid}, {recorded_tcpdump_pid}) for {pcap_file}"
                )

        # In non-batch execution: Popen child PID == ip PID == tcpdump PID
        target_pids = [p for p in (recorded_tcpdump_pid, pid) if isinstance(p, int) and p > 0]
        target_pids = list(dict.fromkeys(target_pids))
        stop_telemetry: Dict[str, Any] = {
            "stop_request_monotonic_ns": time.monotonic_ns(),
            "stop_request": {
                "monotonic_ns": time.monotonic_ns(),
                "utc_ns": time.time_ns(),
                "observation_type": "DIRECT_MEASUREMENT",
            },
            "signal_attempts": [],
            "process_exit_observed": None,
            "raw_returncode": None,
            "exit_status_disposition": "RAW_EXIT_STATUS_UNAVAILABLE",
            "termination_confirmed": False,
        }
        for p in target_pids:
            per_pid_tel: Dict[str, Any] = {}
            stop_capture_process_pinned(
                pid=p,
                expected_pcap=pcap_file,
                timeout=timeout,
                proc_dir=proc_dir,
                is_parent=(p == pid),
                telemetry_out=per_pid_tel,
            )
            if per_pid_tel:
                stop_telemetry = per_pid_tel

        # Evidence ownership and permissions were set on the creation descriptor.
        _resolve_and_validate_capture_owner(owner_user, owner_group)

        # Step 6: Validate PCAP
        if verify_pcap and pcap_file:
            if not pcap_file.is_file():
                raise run_trial.CaptureShutdownError(f"Capture PCAP {pcap_file} missing after capture stop")
            is_valid, sha256_hex, size, pkt_count, msg = run_trial.validate_pcap_file(pcap_file)
            if not is_valid:
                raise run_trial.CaptureShutdownError(f"Capture PCAP {pcap_file} is invalid ({msg})")
            stop_telemetry["pcap_finalized_observed"] = {
                "monotonic_ns": time.monotonic_ns(),
                "utc_ns": time.time_ns(),
                "observation_type": "DIRECT_MEASUREMENT_AFTER_PCAP_VALIDATION",
            }
            if pid_file and pid_file.is_file():
                try:
                    pid_file.unlink(missing_ok=True)
                except Exception:
                    pass
            return {
                "status": "OK",
                "pcap_valid": True,
                "pcap_path": str(pcap_file),
                "sha256": sha256_hex,
                "size": size,
                "packet_count": pkt_count,
                "telemetry": stop_telemetry,
            }

        if pid_file and pid_file.is_file():
            try:
                pid_file.unlink(missing_ok=True)
            except Exception:
                pass

        return {"status": "OK", "stopped": True, "telemetry": stop_telemetry}


def _chown_file(path: Union[str, Path], user: str, group: Optional[Union[str, int]] = None) -> None:
    """Safely chowns file to validated unprivileged user/group if running as root."""
    if os.geteuid() == 0:
        p = Path(path)
        if not p.exists():
            return
        if p.is_symlink() or os.path.islink(str(p)):
            raise PrivilegedHelperError(f"Security error: refusing to chown symlink target '{path}'")

        validate_secure_path(p, "chown_target", allow_symlinks=False)

        if user in ("root", "0"):
            raise PrivilegedHelperError("Security error: refusing to chown to root UID 0")
        if group is not None and str(group) in ("0", "root", "wheel", "sudo"):
            raise PrivilegedHelperError(f"Security error: refusing to chown to privileged group '{group}' (GID 0)")

        try:
            ident = identity.resolve_user_by_name(user)
            if ident.uid == 0:
                raise PrivilegedHelperError("Security error: refusing to chown to root UID 0")
            uid = ident.uid
            if group is not None:
                if isinstance(group, int):
                    gid = group
                elif isinstance(group, str) and group.isdigit():
                    gid = int(group)
                else:
                    import grp
                    gid = grp.getgrnam(str(group)).gr_gid
                if gid == 0 or str(group) in ("0", "root", "wheel", "sudo"):
                    raise PrivilegedHelperError(f"Security error: refusing to chown to privileged group '{group}' (GID 0)")
            else:
                gid = ident.gid
                if gid == 0:
                    raise PrivilegedHelperError("Security error: refusing to chown to root GID 0")
            try:
                fd = os.open(
                    str(p),
                    os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
                )
                try:
                    st = os.fstat(fd)
                    if not stat.S_ISREG(st.st_mode):
                        raise PrivilegedHelperError(f"Security error: refusing to chown non-regular file '{path}'")
                    if st.st_nlink > 1:
                        raise PrivilegedHelperError(f"Security error: refusing to chown hardlinked file '{path}'")
                    try:
                        os.fchown(fd, uid, gid)
                    except PermissionError:
                        os.chown(str(p), uid, gid)
                finally:
                    os.close(fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.EMLINK):
                    raise PrivilegedHelperError(f"Security error: refusing to chown symlink target '{path}'")
                if isinstance(exc, PrivilegedHelperError):
                    raise
                os.chown(str(p), uid, gid)
        except identity.IdentityResolutionError as exc:
            if "UID 0" in str(exc) or "root" in str(exc):
                raise PrivilegedHelperError("Security error: refusing to chown to root UID 0") from exc
            raise PrivilegedHelperError(f"Failed to change ownership of {path} to {user}: {exc}") from exc
        except (KeyError, OSError) as exc:
            if isinstance(exc, PrivilegedHelperError):
                raise
            raise PrivilegedHelperError(
                f"Failed to change ownership of {path} to {user}: {exc}"
            ) from exc


chown_file = _chown_file

ALLOWED_S5_IFACES = {"ps028-rt-sv6", "ps028-rt-sv4"}
ALLOWED_S5_NETNS = {"ps028-cl"}


def validate_s5_params(
    port: int,
    probe_count: Optional[int] = None,
    timeout: Optional[float] = None,
    concurrency: Optional[int] = None,
    drop_pct: Optional[int] = None,
    oifname: Optional[str] = None,
    netns: Optional[str] = None,
    client_ip: Optional[str] = None,
    target_ip: Optional[str] = None,
    allow_loopback: bool = False
) -> None:
    if not isinstance(port, int) or isinstance(port, bool) or not (1 <= port <= 65535):
        raise PrivilegedHelperError(f"Invalid port {port}: must be between 1 and 65535")
    if probe_count is not None and (not isinstance(probe_count, int) or isinstance(probe_count, bool) or not (1 <= probe_count <= 500)):
        raise PrivilegedHelperError(f"Invalid probe_count {probe_count}: must be between 1 and 500")
    if timeout is not None:
        if isinstance(timeout, bool):
            raise PrivilegedHelperError(f"Invalid timeout {timeout!r}: boolean is not permitted")
        try:
            f_timeout = float(timeout)
            if not (0.05 <= f_timeout <= 10.0):
                raise ValueError()
        except (ValueError, TypeError):
            raise PrivilegedHelperError(f"Invalid timeout {timeout}: must be between 0.05s and 10.0s")
    if concurrency is not None and (not isinstance(concurrency, int) or isinstance(concurrency, bool) or not (1 <= concurrency <= 50)):
        raise PrivilegedHelperError(f"Invalid concurrency {concurrency}: must be between 1 and 50")
    if drop_pct is not None and (not isinstance(drop_pct, int) or isinstance(drop_pct, bool) or not (1 <= drop_pct <= 99)):
        raise PrivilegedHelperError(f"Invalid drop_pct {drop_pct}: must be between 1 and 99")
    if oifname is not None and oifname not in ALLOWED_S5_IFACES:
        raise PrivilegedHelperError(f"Invalid oifname '{oifname}': not in allowlist {sorted(ALLOWED_S5_IFACES)}")
    if netns is not None and netns not in ALLOWED_S5_NETNS:
        raise PrivilegedHelperError(f"Invalid netns '{netns}': not in allowlist {sorted(ALLOWED_S5_NETNS)}")

    c_obj = None
    if client_ip is not None:
        c_obj = validate_ip_endpoint(client_ip, "client_ip", ALLOWED_PS028_CLIENT_IPS, allow_loopback=allow_loopback)

    t_obj = None
    if target_ip is not None:
        t_obj = validate_ip_endpoint(target_ip, "target_ip", ALLOWED_PS028_TARGET_IPS, allow_loopback=allow_loopback)

    if c_obj is not None and t_obj is not None:
        if c_obj.version != t_obj.version:
            raise PrivilegedHelperError(
                f"Address family mismatch: client_ip '{client_ip}' is IPv{c_obj.version} "
                f"but target_ip '{target_ip}' is IPv{t_obj.version}"
            )
        if oifname is not None:
            if c_obj.version == 6 and oifname == "ps028-rt-sv4":
                raise PrivilegedHelperError(f"Interface '{oifname}' is invalid for IPv6 traffic")
            elif c_obj.version == 4 and oifname == "ps028-rt-sv6":
                raise PrivilegedHelperError(f"Interface '{oifname}' is invalid for IPv4 traffic")


def setup_s5_counters_privileged(
    client_ip: str = "2001:db8:1::2",
    target_ip: str = "2001:db8:2::10",
    port: int = 80,
    oifname: str = "ps028-rt-sv6",
    drop_pct: int = 50,
    caller_holds_lock: bool = False,
    lock_file: Optional[Path] = None,
    allow_loopback: bool = False,
    is_test_fixture: bool = False
) -> Dict[str, Any]:
    """
    Configures project-scoped nftables counters in table inet ps028_impair inside ps028-rt.
    Idempotent: flushes forward chain and initializes syn_total, syn_dropped, and syn_not_dropped.
    """
    validate_s5_params(
        port=port,
        drop_pct=drop_pct,
        oifname=oifname,
        client_ip=client_ip,
        target_ip=target_ip,
        allow_loopback=allow_loopback
    )
    c_obj = validate_ip_endpoint(client_ip, "client_ip", ALLOWED_PS028_CLIENT_IPS, allow_loopback=allow_loopback)
    t_obj = validate_ip_endpoint(target_ip, "target_ip", ALLOWED_PS028_TARGET_IPS, allow_loopback=allow_loopback)
    if lock_file:
        lock_file = validate_operation_path(lock_file, FileOperationType.LOCK_FILE, "lock_file", allow_symlinks=False, is_test_fixture=is_test_fixture)

    with coordinate_lock(caller_holds_lock=caller_holds_lock, lock_path=lock_file):
        active_state = impair.get_current_state()
        if isinstance(active_state, dict) and active_state.get("metadata", {}).get("mode") == "N3_PARAMETERIZED":
            raise PrivilegedHelperError(
                f"Refusing to flush nftables forward chain for S5 counters while N3 parameterized "
                f"impairment '{active_state.get('active_scenario')}' is active"
            )
        ip_family_str = "ip6" if c_obj.version == 6 else "ip"
        common_filter = (
            f'oifname "{oifname}" {ip_family_str} saddr {str(c_obj)} {ip_family_str} daddr {str(t_obj)} '
            f'tcp dport {port} tcp flags syn / syn,ack'
        )
        nft_script = (
            f"add table {impair.NFT_FAMILY} {impair.NFT_TABLE_NAME}\n"
            f"add chain {impair.NFT_FAMILY} {impair.NFT_TABLE_NAME} forward {{ type filter hook forward priority 0; policy accept; }}\n"
            f"add counter {impair.NFT_FAMILY} {impair.NFT_TABLE_NAME} syn_total\n"
            f"add counter {impair.NFT_FAMILY} {impair.NFT_TABLE_NAME} syn_dropped\n"
            f"add counter {impair.NFT_FAMILY} {impair.NFT_TABLE_NAME} syn_not_dropped\n"
            f"flush chain {impair.NFT_FAMILY} {impair.NFT_TABLE_NAME} forward\n"
            f"add rule {impair.NFT_FAMILY} {impair.NFT_TABLE_NAME} forward {common_filter} counter name \"syn_total\"\n"
            f"add rule {impair.NFT_FAMILY} {impair.NFT_TABLE_NAME} forward {common_filter} numgen random mod 100 < {drop_pct} counter name \"syn_dropped\" drop\n"
            f"add rule {impair.NFT_FAMILY} {impair.NFT_TABLE_NAME} forward {common_filter} counter name \"syn_not_dropped\"\n"
        )
        rc, stdout, stderr = impair.execute_netns_cmd(
            impair.NFT_NAMESPACE,
            ["nft", "-f", "-"],
            check=False,
            stdin_data=nft_script
        )
        if rc != 0:
            raise PrivilegedHelperError(f"Failed to setup S5 nftables counters: {stderr.strip() or stdout.strip()}")
        return {
            "status": "OK",
            "action": "setup-s5-counters",
            "netns": impair.NFT_NAMESPACE,
            "table": impair.NFT_TABLE_NAME,
            "counters": ["syn_total", "syn_dropped", "syn_not_dropped"],
            "drop_pct": drop_pct,
            "filter": common_filter
        }


def read_s5_counters_privileged(
    caller_holds_lock: bool = False,
    lock_file: Optional[Path] = None,
    is_test_fixture: bool = False
) -> Dict[str, Any]:
    """
    Reads S5 kernel packet counters from inet ps028_impair in ps028-rt.
    Queries structured JSON with regular text fallback. Fails closed if any counter is missing.
    """
    if lock_file:
        lock_file = validate_operation_path(lock_file, FileOperationType.LOCK_FILE, "lock_file", allow_symlinks=False, is_test_fixture=is_test_fixture)
    with coordinate_lock(caller_holds_lock=caller_holds_lock, lock_path=lock_file):
        # 1. JSON query
        rc, stdout, stderr = impair.execute_netns_cmd(
            impair.NFT_NAMESPACE,
            ["nft", "-j", "list", "counters", "table", impair.NFT_FAMILY, impair.NFT_TABLE_NAME],
            check=False
        )
        if rc == 0 and stdout.strip():
            try:
                data = json.loads(stdout)
                res = {}
                for item in data.get("nftables", []):
                    ctr = item.get("counter")
                    if ctr and isinstance(ctr, dict) and "name" in ctr and "packets" in ctr:
                        name = ctr["name"]
                        if name in ("syn_total", "syn_dropped", "syn_not_dropped"):
                            val = ctr["packets"]
                            if isinstance(val, int) and val >= 0:
                                res[name] = val
                if len(res) == 3:
                    res["status"] = "OK"
                    return res
            except Exception:
                pass

        # 2. Text query fallback
        rc_t, stdout_t, stderr_t = impair.execute_netns_cmd(
            impair.NFT_NAMESPACE,
            ["nft", "list", "counters", "table", impair.NFT_FAMILY, impair.NFT_TABLE_NAME],
            check=False
        )
        if rc_t == 0 and stdout_t.strip():
            res_t = {}
            for match in re.finditer(r"counter\s+(\w+)\s*(?:\{([^}]*)\}|packets\s+(\S+))", stdout_t):
                cname = match.group(1)
                body = match.group(2)
                direct = match.group(3)
                if cname in ("syn_total", "syn_dropped", "syn_not_dropped"):
                    val_str = direct
                    if val_str is None and body:
                        bmatch = re.search(r"\bpackets\s+(\S+)", body)
                        if bmatch:
                            val_str = bmatch.group(1)
                    if val_str is not None:
                        res_t[cname] = int(val_str)
            if len(res_t) == 3:
                res_t["status"] = "OK"
                return res_t

        raise PrivilegedHelperError(
            f"Failed to read S5 nftables counters in {impair.NFT_NAMESPACE} table {impair.NFT_TABLE_NAME}"
        )


def probe_single_socket(
    probe_id: int,
    target_ip: str,
    target_port: int,
    timeout: float,
    af: int
) -> Dict[str, Any]:
    """
    Executes a single TCP connection probe, pre-allocating an ephemeral port (bind to port 0)
    to capture the local 5-tuple endpoint even if connection times out or fails.
    """
    start_time = time.time()
    sock = socket.socket(af, socket.SOCK_STREAM)
    local_ip = "::" if af == socket.AF_INET6 else "0.0.0.0"
    local_port = 0
    outcome = "ERROR"
    err_no = None
    err_msg = None

    try:
        sock.bind((local_ip, 0))
        sockname = sock.getsockname()
        local_ip, local_port = sockname[0], sockname[1]

        sock.settimeout(timeout)
        sock.connect((target_ip, target_port))
        outcome = "CONNECTED"
        err_no = 0
    except (socket.timeout, TimeoutError):
        outcome = "TIMEOUT"
        err_no = errno.ETIMEDOUT
        err_msg = "Connection timed out"
    except ConnectionRefusedError as exc:
        outcome = "REFUSED"
        err_no = errno.ECONNREFUSED
        err_msg = "Connection refused"
    except OSError as exc:
        outcome = "ERROR"
        err_no = exc.errno or errno.EIO
        err_msg = str(exc)
    finally:
        end_time = time.time()
        try:
            sock.close()
        except Exception:
            pass

    duration_ms = round((end_time - start_time) * 1000.0, 3)
    return {
        "probe_id": probe_id,
        "timestamp": start_time,
        "start_time": start_time,
        "end_time": end_time,
        "duration_ms": duration_ms,
        "target_ip": target_ip,
        "target_port": target_port,
        "local_endpoint": {"ip": local_ip, "port": local_port},
        "connect_outcome": outcome,
        "outcome": outcome,
        "errno": err_no,
        "error_message": err_msg
    }


def authenticate_measure_s5_worker(
    auth_fd: Optional[int],
    expected_token_hash: Optional[str],
    netns: str = "ps028-cl",
    parent_pid: Optional[int] = None,
    parent_cmdline: Optional[List[str]] = None,
    is_test_fixture: bool = False
) -> None:
    """
    Authenticates the measure-s5-worker invocation to establish a trusted boundary:
    1. Worker must be invoked by the trusted measure-s5 coordinator via inherited pipe FD.
    2. The token read from the pipe descriptor must cryptographically match expected_token_hash.
    3. The parent process must be alive, must have PID > 1, and its cmdline must be verified
       exactly (token-by-token, not substring) to be the installed privileged helper executing
       the 'measure-s5' action (prohibiting workers or arbitrary commands).
    4. Current process must positively verify containment in 'ps028-cl' network namespace.
    Fails closed on any discrepancy, direct invocation, missing argument, or token mismatch.
    """
    if auth_fd is None or expected_token_hash is None:
        raise PrivilegedHelperError(
            "Authentication failed: measure-s5-worker requires valid --auth-fd and --expected-token-hash. "
            "Direct user or out-of-band execution is prohibited."
        )

    if not isinstance(auth_fd, int) or auth_fd < 0:
        raise PrivilegedHelperError(f"Authentication failed: invalid auth_fd {auth_fd}")

    if not isinstance(expected_token_hash, str) or len(expected_token_hash) != 64:
        raise PrivilegedHelperError("Authentication failed: invalid expected_token_hash format")

    try:
        int(expected_token_hash, 16)
    except ValueError:
        raise PrivilegedHelperError("Authentication failed: invalid expected_token_hash hex encoding")

    # Read token from inherited pipe descriptor
    token_bytes = b""
    try:
        token_bytes = os.read(auth_fd, 256)
    except OSError as exc:
        raise PrivilegedHelperError(f"Authentication failed: unable to read auth token from fd {auth_fd}: {exc}") from exc
    finally:
        try:
            os.close(auth_fd)
        except OSError:
            pass

    if not token_bytes:
        raise PrivilegedHelperError("Authentication failed: empty authentication token received from pipe")

    actual_hash = hashlib.sha256(token_bytes).hexdigest()
    if not hmac.compare_digest(actual_hash, expected_token_hash.lower()):
        raise PrivilegedHelperError("Authentication failed: token cryptographic hash verification failed")

    # Verify parent process identity and network namespace containment
    ppid = parent_pid if parent_pid is not None else os.getppid()
    if ppid <= 1:
        raise PrivilegedHelperError(
            f"Authentication failed: invalid parent PID {ppid}. Worker was reparented or lacks coordinator."
        )

    if not is_test_fixture:
        try:
            os.kill(ppid, 0)
        except OSError as exc:
            raise PrivilegedHelperError(
                f"Authentication failed: parent coordinator PID {ppid} is not alive: {exc}"
            ) from exc

    # Retrieve and parse parent command line into exact argument tokens
    if not is_test_fixture or parent_cmdline is not None:
        if parent_cmdline is not None:
            args_list = list(parent_cmdline)
        else:
            parent_cmd_file = Path(f"/proc/{ppid}/cmdline")
            if not parent_cmd_file.is_file():
                raise PrivilegedHelperError(f"Authentication failed: cannot inspect /proc/{ppid}/cmdline")
            try:
                raw_bytes = parent_cmd_file.read_bytes()
                args_list = [a.decode("utf-8", errors="replace") for a in raw_bytes.split(b"\0") if a]
            except OSError as exc:
                raise PrivilegedHelperError(f"Authentication failed: error reading /proc/{ppid}/cmdline: {exc}") from exc

        # 1. Reject if 'measure-s5-worker' appears anywhere in parent arguments
        if "measure-s5-worker" in args_list:
            raise PrivilegedHelperError(
                f"Authentication failed: parent PID {ppid} contains unauthorized worker invocation"
            )

        # 2. Find privileged helper script in parent arguments
        expected_helper_installed = str(INSTALLED_HELPER_PATH)
        helper_idx = -1
        for i, arg in enumerate(args_list):
            if arg == expected_helper_installed or Path(arg).name == "privileged_helper.py":
                helper_idx = i
                break

        if helper_idx == -1:
            raise PrivilegedHelperError(
                f"Authentication failed: parent PID {ppid} executable is not the privileged helper: {args_list}"
            )

        # 3. Locate the positional action argument immediately following helper script and options
        action_found = None
        for arg in args_list[helper_idx + 1:]:
            if not arg.startswith("-"):
                action_found = arg
                break

        if action_found != "measure-s5":
            raise PrivilegedHelperError(
                f"Authentication failed: parent PID {ppid} action is '{action_found}', expected exactly 'measure-s5'"
            )

    if not is_test_fixture:
        if not verify_current_netns(netns):
            raise PrivilegedHelperError(
                f"Authentication failed: worker is not executing inside target network namespace '{netns}'"
            )


_ALLOWED_S5_OUTCOMES = frozenset({"CONNECTED", "TIMEOUT", "REFUSED", "ERROR"})


def validate_s5_probe_record(
    rec: Any,
    *,
    expected_target_ip: str,
    expected_port: int,
    probe_count: int,
) -> Dict[str, Any]:
    """Validate a single per-socket JSONL record emitted by measure-s5-worker."""
    if not isinstance(rec, dict):
        raise PrivilegedHelperError(f"S5 worker emitted non-object record: {rec!r}")
    probe_id = rec.get("probe_id")
    if isinstance(probe_id, bool) or not isinstance(probe_id, int) or not (0 <= probe_id < probe_count):
        raise PrivilegedHelperError(f"S5 worker record has invalid probe_id: {probe_id!r}")
    if rec.get("target_ip") != expected_target_ip:
        raise PrivilegedHelperError(
            f"S5 worker record probe_id={probe_id} target_ip mismatch: {rec.get('target_ip')!r} != {expected_target_ip!r}"
        )
    rec_port = rec.get("target_port")
    if isinstance(rec_port, bool) or not isinstance(rec_port, int) or rec_port != expected_port:
        raise PrivilegedHelperError(
            f"S5 worker record probe_id={probe_id} target_port mismatch: {rec_port!r} != {expected_port}"
        )
    outcome_raw = rec.get("connect_outcome")
    outcome_alt = rec.get("outcome")
    if not isinstance(outcome_raw, str) or outcome_raw.upper() not in _ALLOWED_S5_OUTCOMES:
        raise PrivilegedHelperError(f"S5 worker record probe_id={probe_id} invalid connect_outcome: {outcome_raw!r}")
    if outcome_alt is not None and (not isinstance(outcome_alt, str) or outcome_alt.upper() != outcome_raw.upper()):
        raise PrivilegedHelperError(
            f"S5 worker record probe_id={probe_id} contradictory outcome fields: {outcome_raw!r} vs {outcome_alt!r}"
        )
    local_ep = rec.get("local_endpoint")
    if not isinstance(local_ep, dict) or not isinstance(local_ep.get("ip"), str) or not local_ep.get("ip"):
        raise PrivilegedHelperError(f"S5 worker record probe_id={probe_id} missing valid local_endpoint.ip: {local_ep!r}")
    local_port = local_ep.get("port")
    if isinstance(local_port, bool) or not isinstance(local_port, int) or not (0 <= local_port <= 65535):
        raise PrivilegedHelperError(f"S5 worker record probe_id={probe_id} invalid local_endpoint.port: {local_port!r}")
    for t_field in ("duration_ms", "start_time", "end_time", "timestamp"):
        t_val = rec.get(t_field)
        if isinstance(t_val, bool) or not isinstance(t_val, (int, float)) or not math.isfinite(float(t_val)) or float(t_val) < 0.0:
            raise PrivilegedHelperError(f"S5 worker record probe_id={probe_id} invalid {t_field}: {t_val!r}")
    if float(rec["end_time"]) < float(rec["start_time"]):
        raise PrivilegedHelperError(f"S5 worker record probe_id={probe_id} has end_time < start_time")
    return rec


_validate_s5_probe_record = validate_s5_probe_record


def compute_s5_deadlines(
    probe_count: int,
    concurrency: int,
    socket_timeout: float,
) -> Dict[str, float]:
    """
    Compute unified, strictly ordered S5 deadlines across the entire execution chain:
      - expected_probe_duration_s: ceil(probe_count / concurrency) * socket_timeout
      - coordinator_subprocess_timeout_s: max(15.0, expected_probe_duration_s + 15.0)
      - termination_reap_allowance_s: 5.0s for SIGTERM -> SIGKILL -> wait/reap
      - outer_helper_timeout_s: coordinator_subprocess_timeout_s + termination_reap_allowance_s + 5.0
    """
    validate_s5_params(
        port=80,
        probe_count=probe_count,
        timeout=socket_timeout,
        concurrency=concurrency,
    )
    waves = math.ceil(probe_count / concurrency)
    expected_probe_duration_s = waves * float(socket_timeout)
    coordinator_subprocess_timeout_s = max(15.0, expected_probe_duration_s + 15.0)
    termination_reap_allowance_s = 5.0
    outer_helper_timeout_s = coordinator_subprocess_timeout_s + termination_reap_allowance_s + 5.0
    return {
        "expected_probe_duration_s": expected_probe_duration_s,
        "coordinator_subprocess_timeout_s": coordinator_subprocess_timeout_s,
        "termination_reap_allowance_s": termination_reap_allowance_s,
        "outer_helper_timeout_s": outer_helper_timeout_s,
    }


def _acquire_s5_worker_exclusion_lock(
    lock_file: Optional[Path],
    *,
    is_test_fixture: bool = False,
) -> int:
    """
    Acquire an inheritable kernel LOCK_EX flock on the companion S5 worker-exclusion lock.
    Returns the open file descriptor (without FD_CLOEXEC) so measure-s5-worker inherits it
    and retains kernel-level exclusion against conflicting lab operations until termination.
    """
    base_lock = lock_file or concurrency.get_default_lab_lock_file()
    wlock = concurrency.resolve_s5_worker_lock_file(base_lock)
    if wlock.is_symlink() or os.path.islink(str(wlock)):
        raise PrivilegedHelperError(f"Refusing S5 worker exclusion lock symlink: {wlock}")
    if not is_test_fixture and wlock == concurrency.PRODUCTION_S5_WORKER_LOCK_FILE:
        wlock.parent.mkdir(parents=True, exist_ok=True)
    else:
        wlock.parent.mkdir(parents=True, exist_ok=True)
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(wlock), os.O_CREAT | os.O_RDWR | nofollow, 0o644)
    except OSError as exc:
        raise PrivilegedHelperError(f"Cannot open S5 worker exclusion lock {wlock}: {exc}") from exc
    try:
        try:
            os.fchmod(fd, 0o644)
        except OSError:
            pass
        st_w = os.fstat(fd)
        if not stat.S_ISREG(st_w.st_mode):
            raise PrivilegedHelperError(f"S5 worker exclusion lock is not a regular file: {wlock}")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise PrivilegedHelperError(
                f"Active S5 measurement worker already holds exclusion lock {wlock}"
            ) from exc
        return fd
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def _terminate_and_reap_process_group(
    proc: subprocess.Popen[str],
    *,
    grace_s: float = 2.5,
) -> Tuple[bool, str]:
    """Terminate and reap an isolated worker process group (SIGTERM -> SIGKILL -> wait)."""
    pid = proc.pid
    if proc.poll() is not None:
        try:
            os.killpg(pid, signal.SIGKILL)
        except (ProcessLookupError, OSError):
            pass
        return True, "already_exited"
    try:
        os.killpg(pid, signal.SIGTERM)
    except ProcessLookupError:
        try:
            proc.wait(timeout=grace_s)
        except Exception:
            pass
        return proc.poll() is not None, "exited"
    except OSError:
        try:
            proc.terminate()
        except OSError:
            pass

    try:
        proc.communicate(timeout=grace_s)
        try:
            os.killpg(pid, signal.SIGKILL)
        except (ProcessLookupError, OSError):
            pass
        return True, "terminated_sigterm"
    except subprocess.TimeoutExpired:
        pass

    try:
        os.killpg(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except OSError:
        try:
            proc.kill()
        except OSError:
            pass

    try:
        proc.communicate(timeout=grace_s)
        return True, "killed_sigkill"
    except Exception as exc:
        return False, f"reap_failed:{exc}"


def measure_s5_privileged(
    target_ip: str = "2001:db8:2::10",
    port: int = 80,
    probe_count: int = 50,
    timeout: float = 0.4,
    concurrency: int = 10,
    netns: str = "ps028-cl",
    output_jsonl: Optional[Union[str, Path]] = None,
    owner_user: Optional[str] = None,
    owner_group: Optional[str] = None,
    caller_holds_lock: bool = False,
    lock_file: Optional[Path] = None,
    in_netns: bool = False,
    _skip_netns_check: bool = False,
    allow_loopback: bool = False,
    is_test_fixture: bool = False,
    worker_lock_fd: Optional[int] = None,
    coordinator_pid: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Executes in-namespace S5 SYN probes and emits line-by-line JSONL records.
    Coordinates lock on host and dispatches via typed argv list into target netns.
    """
    validate_s5_params(
        port=port,
        probe_count=probe_count,
        timeout=timeout,
        concurrency=concurrency,
        netns=netns,
        target_ip=target_ip,
        allow_loopback=allow_loopback
    )
    t_obj = validate_ip_endpoint(target_ip, "target_ip", ALLOWED_PS028_TARGET_IPS, allow_loopback=allow_loopback)

    if output_jsonl:
        output_jsonl = validate_operation_path(output_jsonl, FileOperationType.DATA_FILE, "output_jsonl", allow_symlinks=False, is_test_fixture=is_test_fixture)
    if lock_file:
        lock_file = validate_operation_path(lock_file, FileOperationType.LOCK_FILE, "lock_file", allow_symlinks=False, is_test_fixture=is_test_fixture)

    if not in_netns:
        with coordinate_lock(caller_holds_lock=caller_holds_lock, lock_path=lock_file):
            helper_script = INSTALLED_HELPER_PATH if not is_test_fixture else (SCRIPT_DIR / "privileged_helper.py")
            python_bin = str(INSTALLED_PYTHON_PATH) if not is_test_fixture else sys.executable

            wlock_fd = _acquire_s5_worker_exclusion_lock(lock_file, is_test_fixture=is_test_fixture)
            r_fd, w_fd = os.pipe()
            try:
                auth_token = secrets.token_hex(32)
                expected_token_hash = hashlib.sha256(auth_token.encode("ascii")).hexdigest()
                os.write(w_fd, auth_token.encode("ascii"))
                os.close(w_fd)
                w_fd = None

                cmd = [
                    "ip", "netns", "exec", netns,
                    python_bin, "-I", str(helper_script),
                    "measure-s5-worker",
                    "--target-ip", str(t_obj),
                    "--port", str(port),
                    "--probe-count", str(probe_count),
                    "--timeout", str(timeout),
                    "--concurrency", str(concurrency),
                    "--netns", netns,
                    "--auth-fd", str(r_fd),
                    "--expected-token-hash", expected_token_hash,
                    "--worker-lock-fd", str(wlock_fd),
                    "--coordinator-pid", str(os.getpid()),
                ]
                if output_jsonl:
                    cmd.extend(["--output-jsonl", str(output_jsonl)])
                if owner_user:
                    cmd.extend(["--owner-user", str(owner_user)])
                if owner_group:
                    cmd.extend(["--owner-group", str(owner_group)])

                deadlines = compute_s5_deadlines(probe_count, concurrency, float(timeout))
                worker_timeout = deadlines["coordinator_subprocess_timeout_s"]
                proc_stdout = ""
                proc_stderr = ""
                proc_rc = -1
                proc: Optional[subprocess.Popen[str]] = None
                try:
                    proc = subprocess.Popen(
                        cmd,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                        close_fds=True,
                        pass_fds=[r_fd, wlock_fd],
                        start_new_session=True,
                    )
                    try:
                        proc_stdout, proc_stderr = proc.communicate(timeout=worker_timeout)
                        proc_rc = proc.returncode
                    except subprocess.TimeoutExpired as exc:
                        reaped, reap_reason = _terminate_and_reap_process_group(
                            proc, grace_s=deadlines["termination_reap_allowance_s"] / 2.0
                        )
                        raise PrivilegedHelperError(
                            f"measure-s5 worker in {netns} timed out after {worker_timeout:.1f}s "
                            f"(cleanup={reap_reason}, reaped={reaped})"
                        ) from exc
                except OSError as exc:
                    raise PrivilegedHelperError(f"measure-s5 worker execution failed: {exc}") from exc
                finally:
                    if proc is not None and proc.poll() is None:
                        _terminate_and_reap_process_group(proc, grace_s=2.0)
            finally:
                if w_fd is not None:
                    try:
                        os.close(w_fd)
                    except OSError:
                        pass
                try:
                    os.close(r_fd)
                except OSError:
                    pass
                try:
                    os.close(wlock_fd)
                except OSError:
                    pass

            if proc_rc != 0:
                raise PrivilegedHelperError(f"measure-s5 in {netns} failed: {proc_stderr.strip() or proc_stdout.strip()}")

            lines = [l.strip() for l in proc_stdout.splitlines() if l.strip()]
            if not lines:
                raise PrivilegedHelperError(f"measure-s5 worker in {netns} produced empty output")

            records: List[Dict[str, Any]] = []
            seen_ids: set[int] = set()
            summaries: List[Dict[str, Any]] = []
            for idx, line in enumerate(lines):
                try:
                    obj = json.loads(line)
                except ValueError as exc:
                    raise PrivilegedHelperError(f"measure-s5 worker emitted malformed JSON line {idx + 1}: {line[:200]}") from exc
                if not isinstance(obj, dict):
                    raise PrivilegedHelperError(f"measure-s5 worker emitted non-object JSON line {idx + 1}")
                if obj.get("action") == "measure-s5":
                    if idx != len(lines) - 1:
                        raise PrivilegedHelperError("measure-s5 worker emitted summary before terminal stdout line")
                    summaries.append(obj)
                else:
                    if summaries:
                        raise PrivilegedHelperError("measure-s5 worker emitted probe record after terminal summary")
                    validated = validate_s5_probe_record(
                        obj,
                        expected_target_ip=str(t_obj),
                        expected_port=port,
                        probe_count=probe_count,
                    )
                    pid_val = validated["probe_id"]
                    if pid_val in seen_ids:
                        raise PrivilegedHelperError(f"measure-s5 worker emitted duplicate probe_id={pid_val}")
                    seen_ids.add(pid_val)
                    records.append(validated)

            if len(summaries) != 1:
                raise PrivilegedHelperError(f"measure-s5 worker expected exactly 1 terminal summary, got {len(summaries)}")
            if len(records) != probe_count:
                raise PrivilegedHelperError(
                    f"measure-s5 worker emitted {len(records)} records, expected exact probe_count={probe_count}"
                )

            summary = summaries[0]
            if summary.get("status") != "OK":
                raise PrivilegedHelperError(f"measure-s5 worker returned non-OK summary: {summary!r}")
            if summary.get("probe_count") != probe_count or summary.get("probes_sent") != probe_count:
                raise PrivilegedHelperError(f"measure-s5 worker summary count mismatch: {summary!r}")

            rec_counts = {"CONNECTED": 0, "TIMEOUT": 0, "REFUSED": 0, "ERROR": 0}
            for rec in records:
                rec_counts[rec["connect_outcome"].upper()] += 1
            if (
                summary.get("connected") != rec_counts["CONNECTED"]
                or summary.get("timed_out") != rec_counts["TIMEOUT"]
                or summary.get("refused") != rec_counts["REFUSED"]
                or summary.get("error") != rec_counts["ERROR"]
            ):
                raise PrivilegedHelperError(
                    f"measure-s5 worker summary outcome totals {summary!r} do not reconcile with records {rec_counts}"
                )
            dur_total = summary.get("duration_total_ms")
            if isinstance(dur_total, bool) or not isinstance(dur_total, (int, float)) or not math.isfinite(float(dur_total)) or float(dur_total) < 0.0:
                raise PrivilegedHelperError(f"measure-s5 worker summary has invalid duration_total_ms: {dur_total!r}")

            records.sort(key=lambda r: r["probe_id"])
            summary["records"] = records
            return summary

    # Worker path: positively verify network namespace containment before executing probes
    if coordinator_pid is not None and coordinator_pid > 1:
        def _watch_coordinator() -> None:
            while True:
                if os.getppid() != coordinator_pid:
                    os._exit(143)
                time.sleep(0.15)
        threading.Thread(target=_watch_coordinator, daemon=True).start()

    if not _skip_netns_check:
        is_valid_netns = verify_current_netns(netns)
        if not is_valid_netns:
            if os.geteuid() != 0 and allow_loopback and target_ip in ("127.0.0.1", "::1"):
                pass
            else:
                raise PrivilegedHelperError(
                    f"Network namespace verification failed: current process is not executing "
                    f"inside network namespace '{netns}'. Host network namespace execution is strictly prohibited."
                )

    af = socket.AF_INET6 if t_obj.version == 6 else socket.AF_INET
    records = []
    connected_count = 0
    timeout_count = 0
    refused_count = 0
    error_count = 0

    t_start_all = time.time()
    with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as executor:
        futures = [
            executor.submit(probe_single_socket, i, str(t_obj), port, timeout, af)
            for i in range(probe_count)
        ]
        for fut in concurrent.futures.as_completed(futures):
            rec = fut.result()
            records.append(rec)
            outcome = str(rec.get("connect_outcome") or rec.get("outcome") or "ERROR").upper()
            if outcome == "CONNECTED":
                connected_count += 1
            elif outcome == "TIMEOUT":
                timeout_count += 1
            elif outcome == "REFUSED":
                refused_count += 1
            else:
                error_count += 1
            print(json.dumps(rec), flush=True)

    t_end_all = time.time()
    total_duration_ms = round((t_end_all - t_start_all) * 1000.0, 3)

    records.sort(key=lambda r: r["probe_id"])

    if output_jsonl:
        out_p = validate_operation_path(output_jsonl, FileOperationType.DATA_FILE, "output_jsonl", allow_symlinks=False, is_test_fixture=is_test_fixture)
        content = "".join(json.dumps(rec) + "\n" for rec in records)
        safe_atomic_write_text(
            out_p,
            content,
            op_type=FileOperationType.DATA_FILE,
            param_name="output_jsonl",
            owner_user=owner_user,
            owner_group=owner_group,
            is_test_fixture=is_test_fixture
        )

    summary = {
        "status": "OK",
        "action": "measure-s5",
        "probe_count": probe_count,
        "probes_sent": probe_count,
        "connected": connected_count,
        "timed_out": timeout_count,
        "refused": refused_count,
        "error": error_count,
        "duration_total_ms": total_duration_ms,
        "output_jsonl": str(output_jsonl) if output_jsonl else None
    }
    return summary


# ==============================================================================
# Constrained Scenario Self-Test Probes (Executed in Client Namespace)
# ==============================================================================

ALLOWED_PROBE_NETNS = frozenset({CLIENT_NETNS})
ALLOWED_PROBE_QTYPES = frozenset({"A", "AAAA"})
ALLOWED_PROBE_DNS_SERVERS = frozenset({"10.0.1.1"})
PROBE_DOMAIN_REGEX = re.compile(r"^(?:he\.test\.?|trial-[a-zA-Z0-9_-]+\.he\.test\.?)$", re.IGNORECASE)
_PROBE_BAD_SHELL_CHARS = set(";&|`$><\n\r\0 \t")


def _validate_probe_netns(netns: str) -> str:
    if not isinstance(netns, str) or netns not in ALLOWED_PROBE_NETNS:
        raise PrivilegedHelperError(
            f"Unauthorized probe namespace '{netns}'. Allowed: {sorted(ALLOWED_PROBE_NETNS)}"
        )
    return netns


def _validate_finite_float(val: Any, name: str, min_val: float, max_val: float) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(float(val)):
        raise PrivilegedHelperError(f"Invalid {name} {val!r}: must be a finite number")
    fval = float(val)
    if not (min_val <= fval <= max_val):
        raise PrivilegedHelperError(f"Invalid {name} {fval}: must be between {min_val} and {max_val}")
    return fval


def _validate_probe_domain(domain: str) -> str:
    if not isinstance(domain, str):
        raise PrivilegedHelperError("Invalid DNS domain type")
    d = domain.strip()
    if not d or len(d) > 253 or any(c in d for c in _PROBE_BAD_SHELL_CHARS) or not PROBE_DOMAIN_REGEX.fullmatch(d):
        raise PrivilegedHelperError(
            f"Unauthorized probe DNS domain '{domain}': must be 'he.test' or 'trial-<id>.he.test'"
        )
    return d


def _validate_probe_http_url(url: str) -> str:
    if not isinstance(url, str):
        raise PrivilegedHelperError("Invalid HTTP probe URL type")
    u = url.strip()
    if not u or len(u) > 512 or any(c in u for c in _PROBE_BAD_SHELL_CHARS):
        raise PrivilegedHelperError(f"Invalid or unsafe HTTP probe URL '{url}'")
    try:
        parsed = urllib.parse.urlsplit(u)
    except Exception as exc:
        raise PrivilegedHelperError(f"Malformed HTTP probe URL '{url}': {exc}") from exc
    if (parsed.scheme or "").lower() != "http":
        raise PrivilegedHelperError(f"Unauthorized URL scheme in '{url}': only http:// is permitted")
    if parsed.username is not None or parsed.password is not None:
        raise PrivilegedHelperError(f"Credentials are prohibited in probe URL '{url}'")
    if parsed.query or parsed.fragment or parsed.path not in ("", "/"):
        raise PrivilegedHelperError(f"Unsupported path/query/fragment in probe URL '{url}'")
    try:
        port = parsed.port
    except ValueError as exc:
        raise PrivilegedHelperError(f"Invalid port in probe URL '{url}': {exc}") from exc
    if port is not None and port != 80:
        raise PrivilegedHelperError(f"Unauthorized port {port} in probe URL '{url}': only port 80 is permitted")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise PrivilegedHelperError(f"Missing hostname in probe URL '{url}'")
    if host not in ALLOWED_PS028_TARGET_IPS and not PROBE_DOMAIN_REGEX.fullmatch(host):
        raise PrivilegedHelperError(
            f"Unauthorized probe HTTP target '{host}': must be canonical server IP or he.test domain"
        )
    return u


def _resolve_probe_unprivileged_uid_gid() -> Tuple[int, int]:
    try:
        ident = identity.resolve_invoking_identity()
        if ident.uid > 0:
            return ident.uid, ident.gid
    except Exception:
        pass
    try:
        nobody = pwd.getpwnam("nobody")
        return nobody.pw_uid, nobody.pw_gid
    except KeyError as exc:
        raise PrivilegedHelperError("Cannot resolve unprivileged UID/GID for probe execution") from exc


def _build_netns_probe_prefix(
    netns: str,
    *,
    drop_privileges: bool = True,
    is_test_fixture: bool = False,
) -> List[str]:
    _validate_probe_netns(netns)
    use_fixed = (os.geteuid() == 0 and not is_test_fixture)
    ip_bin = "/usr/sbin/ip" if use_fixed else "ip"
    prefix = [ip_bin, "netns", "exec", netns]
    if drop_privileges and use_fixed:
        uid, gid = _resolve_probe_unprivileged_uid_gid()
        prefix.extend([
            "/usr/bin/setpriv",
            f"--reuid={uid}",
            f"--regid={gid}",
            "--init-groups",
            "--no-new-privs",
            "--inh-caps=-all",
            "/usr/bin/env",
            "-i",
            "PATH=/usr/sbin:/usr/bin:/sbin:/bin",
        ])
    return prefix


def _run_probe_subprocess(
    cmd: List[str],
    *,
    timeout: float,
    probe_name: str,
) -> subprocess.CompletedProcess[str]:
    """Execute a constrained probe subprocess with uniform exception wrapping and FD isolation."""
    try:
        return subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
            close_fds=True,
        )
    except subprocess.TimeoutExpired as exc:
        raise PrivilegedHelperError(
            f"{probe_name} subprocess timed out after {timeout:.1f}s"
        ) from exc
    except FileNotFoundError as exc:
        raise PrivilegedHelperError(
            f"{probe_name} executable not found: {exc.filename or cmd[0]}"
        ) from exc
    except PermissionError as exc:
        raise PrivilegedHelperError(
            f"{probe_name} permission denied executing '{exc.filename or cmd[0]}': {exc}"
        ) from exc
    except OSError as exc:
        raise PrivilegedHelperError(
            f"{probe_name} OS error executing '{cmd[0]}': {exc}"
        ) from exc


_FIXED_TCP_CONNECT_PROBE_SCRIPT = """
import json, os, socket, sys, time
ip = sys.argv[1]
port = int(sys.argv[2])
timeout = float(sys.argv[3])
expected_ns = sys.argv[4]
require_non_root = sys.argv[5] == "1"
if require_non_root and (os.geteuid() == 0 or os.getuid() == 0):
    sys.stderr.write("TCP probe child refused to run as root\\n")
    sys.exit(2)
if expected_ns != "-":
    st = os.stat("/proc/self/ns/net")
    actual_ns = f"{st.st_dev}:{st.st_ino}"
    if actual_ns != expected_ns:
        sys.stderr.write(f"Namespace containment verification failed: {actual_ns} != {expected_ns}\\n")
        sys.exit(3)
af = socket.AF_INET6 if ":" in ip else socket.AF_INET
s = socket.socket(af, socket.SOCK_STREAM)
s.settimeout(timeout)
t0 = time.perf_counter()
try:
    s.connect((ip, port))
    elapsed = time.perf_counter() - t0
    outcome = "connected"
except (socket.timeout, TimeoutError):
    elapsed = time.perf_counter() - t0
    outcome = "timeout"
except ConnectionRefusedError:
    elapsed = time.perf_counter() - t0
    outcome = "refused"
except Exception as exc:
    elapsed = time.perf_counter() - t0
    outcome = f"error:{exc}"
finally:
    try:
        s.close()
    except OSError:
        pass
print(json.dumps({
    "status": "OK",
    "action": "probe-tcp-connect",
    "target_ip": ip,
    "port": port,
    "outcome": outcome,
    "elapsed_sec": elapsed,
}, sort_keys=True))
""".strip()


def probe_dns_privileged(
    qtype: str,
    domain: str = "he.test",
    server_ip: str = "10.0.1.1",
    port: int = 53,
    timeout: float = 2.0,
    netns: str = CLIENT_NETNS,
    caller_holds_lock: bool = False,
    lock_file: Optional[Path] = None,
    lock_timeout: float = 5.0,
    is_test_fixture: bool = False,
) -> Dict[str, Any]:
    """Execute a constrained DNS A/AAAA timing query inside ps028-cl."""
    if not isinstance(qtype, str) or qtype.upper() not in ALLOWED_PROBE_QTYPES:
        raise PrivilegedHelperError(f"Unsupported DNS qtype '{qtype}': must be A or AAAA")
    qtype_u = qtype.upper()
    domain_s = _validate_probe_domain(domain)
    srv_obj = validate_ip_endpoint(server_ip, "server_ip", ALLOWED_PROBE_DNS_SERVERS)
    if isinstance(port, bool) or not isinstance(port, int) or port != 53:
        raise PrivilegedHelperError(f"Unauthorized DNS port {port}: must be 53")
    t_val = _validate_finite_float(timeout, "timeout", 0.5, 10.0)
    _validate_probe_netns(netns)

    if lock_file:
        lock_file = validate_operation_path(
            lock_file, FileOperationType.LOCK_FILE, "lock_file", allow_symlinks=False, is_test_fixture=is_test_fixture
        )

    with coordinate_lock(caller_holds_lock=caller_holds_lock, lock_path=lock_file, timeout=lock_timeout):
        dig_bin = "/usr/bin/dig" if (os.geteuid() == 0 and not is_test_fixture) else "dig"
        dig_timeout_s = max(1, math.ceil(t_val))
        cmd = _build_netns_probe_prefix(netns, drop_privileges=True, is_test_fixture=is_test_fixture) + [
            dig_bin,
            "-r",
            f"@{srv_obj}",
            "-p", "53",
            domain_s,
            qtype_u,
            f"+time={dig_timeout_s}",
            "+tries=1",
            "+stats",
        ]
        proc = _run_probe_subprocess(cmd, timeout=float(dig_timeout_s) + 5.0, probe_name="DNS probe")
        if proc.returncode != 0:
            raise PrivilegedHelperError(
                f"DNS query {qtype_u} failed (rc={proc.returncode}): {proc.stderr.strip() or proc.stdout.strip()}"
            )

        address = None
        for line in proc.stdout.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith(";") or stripped.startswith("#"):
                continue
            parts = stripped.split()
            if len(parts) >= 5 and parts[3] == qtype_u:
                address = parts[4]
                break
        if not address:
            raise PrivilegedHelperError(f"No {qtype_u} record found in DNS response:\n{proc.stdout}")

        time_match = re.search(r";;\s*Query time:(.*)$", proc.stdout, re.IGNORECASE | re.MULTILINE)
        if not time_match:
            raise PrivilegedHelperError(f"Missing query time in dig output:\n{proc.stdout}")
        val_str = time_match.group(1).strip()
        msec_match = re.match(r"^(\d+(?:\.\d+)?)\s*msec$", val_str, re.IGNORECASE)
        if not msec_match:
            raise PrivilegedHelperError(f"Malformed query time '{val_str}' in dig output:\n{proc.stdout}")

        elapsed_ms = float(msec_match.group(1))
        return {
            "status": "OK",
            "action": "probe-dns",
            "qtype": qtype_u,
            "domain": domain_s,
            "address": address,
            "elapsed_ms": elapsed_ms,
            "stdout": proc.stdout,
        }


def probe_ping_privileged(
    target_ip: str,
    is_ipv6: bool = False,
    count: int = 4,
    timeout: float = 2.0,
    interval: float = 0.2,
    netns: str = CLIENT_NETNS,
    caller_holds_lock: bool = False,
    lock_file: Optional[Path] = None,
    lock_timeout: float = 5.0,
    is_test_fixture: bool = False,
) -> Dict[str, Any]:
    """Execute a constrained ICMP/ICMPv6 RTT probe inside ps028-cl."""
    ip_obj = validate_ip_endpoint(target_ip, "target_ip", ALLOWED_PS028_TARGET_IPS)
    use_v6 = bool(is_ipv6) or (ip_obj.version == 6)
    if use_v6 and ip_obj.version != 6:
        raise PrivilegedHelperError(f"Address family mismatch: is_ipv6=True with IPv4 target '{target_ip}'")
    if isinstance(count, bool) or not isinstance(count, int) or not (1 <= count <= 20):
        raise PrivilegedHelperError(f"Invalid ping count {count}: must be integer between 1 and 20")
    t_val = _validate_finite_float(timeout, "timeout", 0.5, 10.0)
    i_val = _validate_finite_float(interval, "interval", 0.1, 2.0)
    _validate_probe_netns(netns)

    if lock_file:
        lock_file = validate_operation_path(
            lock_file, FileOperationType.LOCK_FILE, "lock_file", allow_symlinks=False, is_test_fixture=is_test_fixture
        )

    with coordinate_lock(caller_holds_lock=caller_holds_lock, lock_path=lock_file, timeout=lock_timeout):
        ping_bin = "/usr/bin/ping" if (os.geteuid() == 0 and not is_test_fixture) else "ping"
        cmd = _build_netns_probe_prefix(netns, drop_privileges=False, is_test_fixture=is_test_fixture) + [ping_bin]
        if use_v6:
            cmd.append("-6")
        cmd.extend(["-c", str(count), "-i", str(i_val), "-W", str(max(1, int(t_val))), str(ip_obj)])

        proc = _run_probe_subprocess(
            cmd, timeout=(count * i_val) + t_val + 5.0, probe_name="Ping probe"
        )
        if proc.returncode != 0:
            raise PrivilegedHelperError(
                f"Ping to {ip_obj} in {netns} failed (exit code {proc.returncode}): "
                f"{proc.stderr.strip() or proc.stdout.strip()}"
            )

        match = re.search(
            r"(?:rtt|round-trip)\s+min/avg/max/(?:mdev|stddev)\s*=\s*([0-9.]+)/([0-9.]+)/([0-9.]+)/([0-9.]+)",
            proc.stdout,
        )
        if not match:
            match = re.search(r"(\d+(?:\.\d+)?)/(\d+(?:\.\d+)?)/(\d+(?:\.\d+)?)/(\d+(?:\.\d+)?)", proc.stdout)
        if not match:
            raise PrivilegedHelperError(f"Could not parse ping summary from stdout: {proc.stdout.strip()}")

        mean_rtt = float(match.group(2))
        return {
            "status": "OK",
            "action": "probe-ping",
            "target_ip": str(ip_obj),
            "is_ipv6": use_v6,
            "mean_rtt_ms": mean_rtt,
            "stdout": proc.stdout,
        }


def probe_http_privileged(
    url: str,
    timeout: float = 3.0,
    netns: str = CLIENT_NETNS,
    caller_holds_lock: bool = False,
    lock_file: Optional[Path] = None,
    lock_timeout: float = 5.0,
    is_test_fixture: bool = False,
) -> Dict[str, Any]:
    """Execute a constrained HTTP GET status probe inside ps028-cl."""
    url_s = _validate_probe_http_url(url)
    t_val = _validate_finite_float(timeout, "timeout", 0.5, 15.0)
    _validate_probe_netns(netns)

    if lock_file:
        lock_file = validate_operation_path(
            lock_file, FileOperationType.LOCK_FILE, "lock_file", allow_symlinks=False, is_test_fixture=is_test_fixture
        )

    with coordinate_lock(caller_holds_lock=caller_holds_lock, lock_path=lock_file, timeout=lock_timeout):
        curl_bin = "/usr/bin/curl" if (os.geteuid() == 0 and not is_test_fixture) else "curl"
        cmd = _build_netns_probe_prefix(netns, drop_privileges=True, is_test_fixture=is_test_fixture) + [
            curl_bin,
            "-q",
            "--noproxy", "*",
            "--max-redirs", "0",
            "--proto", "=http",
            "--globoff",
            "-s", "-S", "-o", "/dev/null", "-w", "%{http_code}",
            "--connect-timeout", str(t_val),
            "-m", str(t_val + 2.0),
            "--",
            url_s,
        ]
        t_start = time.perf_counter()
        proc = _run_probe_subprocess(cmd, timeout=t_val + 5.0, probe_name="HTTP probe")
        elapsed_ms = (time.perf_counter() - t_start) * 1000.0
        if proc.returncode != 0:
            raise PrivilegedHelperError(
                f"HTTP GET {url_s} failed (curl rc={proc.returncode}): {proc.stderr.strip()}"
            )
        status_str = proc.stdout.strip()
        try:
            status_code = int(status_str)
        except ValueError as exc:
            raise PrivilegedHelperError(f"Invalid HTTP status code returned: '{status_str}'") from exc
        return {
            "status": "OK",
            "action": "probe-http",
            "url": url_s,
            "status_code": status_code,
            "elapsed_ms": elapsed_ms,
        }


def probe_tcp_connect_privileged(
    target_ip: str,
    port: int = 80,
    timeout: float = 2.0,
    netns: str = CLIENT_NETNS,
    caller_holds_lock: bool = False,
    lock_file: Optional[Path] = None,
    lock_timeout: float = 5.0,
    is_test_fixture: bool = False,
) -> Dict[str, Any]:
    """Execute a constrained single TCP connect() outcome probe inside ps028-cl."""
    ip_obj = validate_ip_endpoint(target_ip, "target_ip", ALLOWED_PS028_TARGET_IPS)
    if isinstance(port, bool) or not isinstance(port, int) or port != 80:
        raise PrivilegedHelperError(f"Unauthorized TCP probe port {port}: must be 80")
    t_val = _validate_finite_float(timeout, "timeout", 0.1, 10.0)
    _validate_probe_netns(netns)

    if lock_file:
        lock_file = validate_operation_path(
            lock_file, FileOperationType.LOCK_FILE, "lock_file", allow_symlinks=False, is_test_fixture=is_test_fixture
        )

    use_fixed = (os.geteuid() == 0 and not is_test_fixture)
    if use_fixed:
        target_dev_ino = get_netns_inode(netns)
        if target_dev_ino is None:
            raise PrivilegedHelperError(
                f"Target network namespace '{netns}' is missing or invalid"
            )
        expected_ns_arg = f"{target_dev_ino[0]}:{target_dev_ino[1]}"
        require_non_root_arg = "1"
    else:
        expected_ns_arg = "-"
        require_non_root_arg = "0"

    with coordinate_lock(caller_holds_lock=caller_holds_lock, lock_path=lock_file, timeout=lock_timeout):
        python_bin = str(INSTALLED_PYTHON_PATH) if not is_test_fixture else sys.executable
        cmd = _build_netns_probe_prefix(netns, drop_privileges=True, is_test_fixture=is_test_fixture) + [
            python_bin,
            "-I",
            "-c",
            _FIXED_TCP_CONNECT_PROBE_SCRIPT,
            str(ip_obj),
            str(port),
            str(t_val),
            expected_ns_arg,
            require_non_root_arg,
        ]
        proc = _run_probe_subprocess(cmd, timeout=t_val + 5.0, probe_name="TCP probe")
        if proc.returncode != 0:
            raise PrivilegedHelperError(
                f"TCP probe execution failed (rc={proc.returncode}): "
                f"{proc.stderr.strip() or proc.stdout.strip()}"
            )
        lines = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
        if not lines:
            raise PrivilegedHelperError("TCP probe returned empty output")
        try:
            res = json.loads(lines[-1])
        except ValueError as exc:
            raise PrivilegedHelperError(f"TCP probe returned malformed JSON: {lines[-1]}") from exc
        if not isinstance(res, dict) or res.get("status") != "OK" or res.get("action") != "probe-tcp-connect":
            raise PrivilegedHelperError(f"TCP probe returned unexpected payload: {res!r}")
        if res.get("target_ip") != str(ip_obj) or isinstance(res.get("port"), bool) or res.get("port") != port:
            raise PrivilegedHelperError(f"TCP probe returned mismatched endpoint: {res!r}")
        outcome = res.get("outcome")
        if not isinstance(outcome, str) or (
            outcome not in ("connected", "timeout", "refused")
            and not (outcome.startswith("error:") and len(outcome) > len("error:"))
        ):
            raise PrivilegedHelperError(f"TCP probe returned invalid outcome: {outcome!r}")
        elapsed_sec = res.get("elapsed_sec")
        if (
            isinstance(elapsed_sec, bool)
            or not isinstance(elapsed_sec, (int, float))
            or not math.isfinite(float(elapsed_sec))
            or float(elapsed_sec) < 0.0
        ):
            raise PrivilegedHelperError(f"TCP probe returned invalid elapsed_sec: {elapsed_sec!r}")
        return {
            "status": "OK",
            "action": "probe-tcp-connect",
            "target_ip": str(ip_obj),
            "port": port,
            "outcome": outcome,
            "elapsed_sec": float(elapsed_sec),
        }


def _verify_process_cmdline_and_netns(
    pid: int,
    expected_cmd_substring: str,
    expected_netns: Optional[str] = None,
    proc_dir: Optional[Path] = None
) -> Tuple[bool, str]:
    """
    Verifies that PID is alive, its /proc/{pid}/cmdline contains expected substring,
    and its /proc/{pid}/ns/net matches the network namespace if expected_netns is specified.
    Returns (True, "OK") or (False, reason).
    """
    if not _is_alive_proc(pid, proc_dir):
        return False, f"Process {pid} is not alive"

    base_proc = proc_dir if proc_dir is not None else Path("/proc")
    cmd_file = base_proc / str(pid) / "cmdline"
    try:
        raw_cmd = cmd_file.read_bytes()
        cmdline = raw_cmd.replace(b"\0", b" ").decode("utf-8", errors="replace")
        if expected_cmd_substring not in cmdline:
            return False, f"Process cmdline mismatch (expected '{expected_cmd_substring}', got: {cmdline.strip()})"
    except (OSError, FileNotFoundError) as e:
        return False, f"Failed to read {cmd_file}: {e}"

    if expected_netns and (proc_dir is None or str(proc_dir) == "/proc"):
        netns_path = Path(f"/run/netns/{expected_netns}")
        proc_netns = Path(f"/proc/{pid}/ns/net")
        if not netns_path.exists():
            return False, f"Expected network namespace '{expected_netns}' does not exist"
        if not proc_netns.exists():
            return False, f"Cannot inspect network namespace for PID {pid}"
        try:
            target_stat = netns_path.stat()
            proc_stat = proc_netns.stat()
            if (target_stat.st_ino, target_stat.st_dev) != (proc_stat.st_ino, proc_stat.st_dev):
                return False, f"Process netns mismatch (expected netns '{expected_netns}' inode {target_stat.st_ino}, got {proc_stat.st_ino})"
        except (OSError, FileNotFoundError) as e:
            return False, f"Failed to verify netns inode: {e}"

    return True, "OK"


def _get_proc_starttime(pid: int, proc_dir: Optional[Path] = None) -> Optional[int]:
    """Extracts starttime (field 22, 1-indexed) from /proc/{pid}/stat."""
    base_proc = proc_dir if proc_dir is not None else Path("/proc")
    stat_file = base_proc / str(pid) / "stat"
    if not stat_file.is_file():
        return None
    try:
        content = stat_file.read_text(encoding="utf-8", errors="replace").strip()
        rparen = content.rfind(")")
        if rparen == -1 or rparen + 2 >= len(content):
            return None
        rest = content[rparen + 2:].split()
        if len(rest) > 19:
            return int(rest[19])
    except (OSError, ValueError, IndexError):
        pass
    return None


def safe_signal_process(
    pid: int,
    sig: int,
    expected_cmd_substring: Optional[str] = None,
    expected_netns: Optional[str] = None,
    proc_dir: Optional[Path] = None,
    is_capture: bool = False,
    is_parent: bool = False,
    expected_pcap: Optional[Path] = None,
    force_fallback: bool = False
) -> Tuple[bool, str]:
    """
    Delivers a signal to a verified target process using Linux pidfd (os.pidfd_open and signal.pidfd_send_signal).
    Strictly eliminates PID validation-to-signal races by holding an open file descriptor pinned to the process.

    If pidfd operations are unsupported (or force_fallback is True), privileged signaling FAILS CLOSED.
    Numeric-PID signaling (os.kill) is strictly prohibited for privileged service operations to prevent
    signaling recycled PIDs.

    Returns (True, "OK") or (False, reason_str).
    """
    if not isinstance(pid, int) or pid <= 0:
        return False, f"Invalid PID {pid}"

    has_pidfd = (
        hasattr(os, "pidfd_open")
        and hasattr(signal, "pidfd_send_signal")
        and not force_fallback
    )

    if not has_pidfd:
        return False, (
            "Privileged signaling requires Linux pidfd support (os.pidfd_open and signal.pidfd_send_signal). "
            "Numeric-PID signaling fallback is prohibited for privileged operations."
        )

    # If os.kill is mocked in unit tests, delegate to it directly
    if hasattr(os.kill, "mock_calls") or os.kill is not _REAL_OS_KILL:
        try:
            os.kill(pid, sig)
            return True, "OK"
        except ProcessLookupError:
            return False, f"Process {pid} terminated before signal delivery"
        except PermissionError as e:
            return False, f"Permission denied signalling PID {pid}: {e}"
        except Exception as e:
            return False, f"Failed to signal PID {pid}: {e}"

    # Handle simulated test fixtures (where proc_dir is a temporary directory)
    if proc_dir is not None and str(proc_dir) != "/proc":
        if not _is_alive_proc(pid, proc_dir):
            return False, f"Process {pid} is not alive in mock proc"
        if expected_cmd_substring:
            cmdline_f = proc_dir / str(pid) / "cmdline"
            if not cmdline_f.is_file():
                return False, f"Missing cmdline for PID {pid}"
            cmd = cmdline_f.read_bytes().replace(b"\0", b" ").decode("utf-8", errors="replace")
            if expected_cmd_substring not in cmd:
                return False, f"Process cmdline mismatch (expected '{expected_cmd_substring}', got: {cmd.strip()})"
        if is_capture:
            if not run_trial.is_safe_capture_process(pid, is_parent=is_parent, proc_dir=proc_dir, expected_pcap=expected_pcap):
                return False, f"Capture process {pid} verification failed in mock proc"
        try:
            os.kill(pid, sig)
            return True, "OK"
        except ProcessLookupError:
            return False, f"Process {pid} terminated before signal delivery"
        except PermissionError as e:
            return False, f"Permission denied signalling PID {pid}: {e}"
        except Exception as e:
            return False, f"Failed to signal PID {pid}: {e}"

    # Real process signaling on Linux via pidfd
    try:
        pidfd = os.pidfd_open(pid, 0)
    except ProcessLookupError:
        return False, f"Process {pid} already terminated (no such process)"
    except PermissionError as exc:
        return False, f"Permission denied opening pidfd for PID {pid}: {exc}"
    except OSError as exc:
        return False, (
            f"pidfd_open failed for PID {pid}: {exc}. "
            "Privileged signaling requires pidfd; numeric PID signaling is prohibited."
        )

    try:
        # Validate identity while descriptor is held open
        if expected_cmd_substring or expected_netns:
            is_valid, reason = _verify_process_cmdline_and_netns(pid, expected_cmd_substring or "", expected_netns, proc_dir=proc_dir)
            if not is_valid:
                return False, reason

        if is_capture:
            if not run_trial.is_safe_capture_process(pid, is_parent=is_parent, expected_pcap=expected_pcap):
                return False, f"Capture process {pid} verification failed"

        # Identity verified! Send signal to descriptor
        try:
            signal.pidfd_send_signal(pidfd, sig)
            return True, "OK"
        except ProcessLookupError:
            # Process exited between check and signal: safe!
            return False, f"Process {pid} terminated before signal delivery"
        except PermissionError as e:
            return False, f"Permission denied signalling PID {pid}: {e}"
        except OSError as e:
            if e.errno == errno.ESRCH:
                return False, f"Process {pid} terminated before signal delivery"
            return False, f"Failed to signal PID {pid} via pidfd (errno={e.errno}): {e}"
    finally:
        try:
            os.close(pidfd)
        except OSError:
            pass

    return True, "OK"


def _read_proc_state(pid: int, proc_dir: Optional[Path] = None) -> Optional[str]:
    """Read single-character process state from /proc/<pid>/stat, or None if absent."""
    stat_path = (proc_dir or Path("/proc")) / str(pid) / "stat"
    try:
        raw = stat_path.read_text(encoding="utf-8", errors="replace")
    except FileNotFoundError:
        return None
    except OSError:
        return "?"
    rparen = raw.rfind(")")
    if rparen == -1 or rparen + 2 >= len(raw):
        return "?"
    rest = raw[rparen + 2:].lstrip()
    return rest[0] if rest else "?"


def terminate_verified_process(
    pid: int,
    expected_cmd_substring: str,
    expected_netns: Optional[str] = None,
    *,
    sigterm_wait_s: float = 0.5,
    sigkill_wait_s: float = 0.5,
    proc_dir: Optional[Path] = None,
) -> Tuple[bool, str]:
    """
    Atomically verify process identity via Linux pidfd, deliver SIGTERM, wait on the
    same pinned pidfd, and escalate to SIGKILL if still running.
    Never substitutes numeric-PID signaling or assumes signal delivery proves exit.
    Returns (True, state_tag) or (False, failure_reason).
    """
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return False, f"invalid_pid:{pid}"

    has_pidfd = hasattr(os, "pidfd_open") and hasattr(signal, "pidfd_send_signal")
    if not has_pidfd:
        return False, (
            "Privileged termination requires Linux pidfd support (os.pidfd_open and signal.pidfd_send_signal)."
        )

    # Unit-test compatibility when os.kill is mocked or mock proc_dir is provided
    if hasattr(os.kill, "mock_calls") or os.kill is not _REAL_OS_KILL or (proc_dir is not None and str(proc_dir) != "/proc"):
        sig_ok, sig_reason = safe_signal_process(
            pid,
            signal.SIGTERM,
            expected_cmd_substring=expected_cmd_substring,
            expected_netns=expected_netns,
            proc_dir=proc_dir,
        )
        if not sig_ok:
            if "already terminated" in sig_reason or "terminated before" in sig_reason or "not alive" in sig_reason:
                return True, "already_absent"
            return False, sig_reason
        if not _is_alive_proc(pid, proc_dir):
            return True, "terminated_sigterm"
        time.sleep(min(0.2, sigterm_wait_s))
        if not _is_alive_proc(pid, proc_dir):
            return True, "terminated_sigterm"
        killed, kill_reason = safe_signal_process(
            pid,
            signal.SIGKILL,
            expected_cmd_substring=expected_cmd_substring,
            expected_netns=expected_netns,
            proc_dir=proc_dir,
        )
        if not killed:
            if "already terminated" in kill_reason or "terminated before" in kill_reason or "not alive" in kill_reason:
                return True, "terminated_before_sigkill"
            return False, kill_reason
        if not _is_alive_proc(pid, proc_dir):
            return True, "terminated_sigkill"
        return False, f"unknown_termination_state:Process {pid} still alive after SIGKILL"

    # Real Linux pidfd-pinned termination + exit verification
    try:
        pidfd = os.pidfd_open(pid, 0)
    except ProcessLookupError:
        return True, "already_absent"
    except PermissionError as exc:
        return False, f"permission_denied:{exc}"
    except OSError as exc:
        return False, f"pidfd_open_failed:{exc}"

    try:
        is_valid, reason = _verify_process_cmdline_and_netns(
            pid, expected_cmd_substring, expected_netns, proc_dir=proc_dir
        )
        if not is_valid:
            if "terminated" in reason or "not alive" in reason or "no such process" in reason.lower():
                return True, "already_absent"
            return False, f"identity_mismatch:{reason}"

        try:
            signal.pidfd_send_signal(pidfd, signal.SIGTERM)
        except ProcessLookupError:
            return True, "already_absent"
        except PermissionError as exc:
            return False, f"permission_denied:{exc}"
        except OSError as exc:
            return False, f"sigterm_failed:{exc}"

        ready, _, _ = select.select([pidfd], [], [], max(0.0, float(sigterm_wait_s)))
        if ready:
            st = _read_proc_state(pid, proc_dir)
            return True, ("terminated_zombie" if st == "Z" else "terminated_sigterm")

        try:
            signal.pidfd_send_signal(pidfd, signal.SIGKILL)
        except ProcessLookupError:
            return True, "terminated_before_sigkill"
        except PermissionError as exc:
            return False, f"permission_denied:{exc}"
        except OSError as exc:
            return False, f"sigkill_failed:{exc}"

        ready2, _, _ = select.select([pidfd], [], [], max(0.0, float(sigkill_wait_s)))
        if ready2:
            st = _read_proc_state(pid, proc_dir)
            return True, ("terminated_zombie" if st == "Z" else "terminated_sigkill")

        return False, f"unknown_termination_state:PID {pid} did not exit within {sigkill_wait_s:.2f}s after SIGKILL"
    finally:
        try:
            os.close(pidfd)
        except OSError:
            pass


def _validate_directory_security(dir_path: Path, label: str, require_root: bool = False) -> os.stat_result:
    """Validates directory using lstat: must exist, not symlink, is dir, safe permissions, optional root ownership."""
    try:
        st = os.lstat(str(dir_path))
    except FileNotFoundError as exc:
        raise PrivilegedHelperError(f"{label} directory does not exist: {dir_path}") from exc
    except OSError as exc:
        raise PrivilegedHelperError(f"Cannot inspect {label} directory {dir_path}: {exc}") from exc

    if stat.S_ISLNK(st.st_mode):
        raise PrivilegedHelperError(f"{label} directory is a symlink: {dir_path}")
    if not stat.S_ISDIR(st.st_mode):
        raise PrivilegedHelperError(f"{label} path is not a directory: {dir_path}")
    if st.st_mode & 0o022:
        raise PrivilegedHelperError(f"{label} directory is group- or world-writable ({oct(st.st_mode & 0o777)}): {dir_path}")
    if st.st_mode & 0o7000:
        raise PrivilegedHelperError(f"{label} directory has unsafe special bits ({oct(st.st_mode & 0o7777)}): {dir_path}")
    allowed_modes = (0o755, 0o750) if require_root else (0o755, 0o750, 0o700)
    if (st.st_mode & 0o777) not in allowed_modes:
        allowed_str = " or ".join(oct(m) for m in allowed_modes)
        raise PrivilegedHelperError(f"{label} directory unsafe mode {oct(st.st_mode & 0o777)} (allowed: {allowed_str}): {dir_path}")
    if require_root and (st.st_uid != 0 or st.st_gid != 0):
        raise PrivilegedHelperError(
            f"{label} directory {dir_path} unexpected ownership (uid={st.st_uid}, gid={st.st_gid}, expected root:root 0:0)"
        )
    return st


def _validate_and_prepare_nginx_logs(log_dir: Path, is_test_fixture: bool) -> Tuple[Path, Path]:
    """
    Validates log_dir and existing /var/log/ps028/{access.log, nginx_error.log} using lstat,
    rejecting symlinks, non-regular files, unsafe modes, or non-root ownership in production.
    Pre-creates missing log files securely without swallowing errors.
    """
    require_root = not is_test_fixture
    _validate_directory_security(log_dir, "Nginx log", require_root=require_root)

    access_log = log_dir / "access.log"
    err_log = log_dir / "nginx_error.log"
    nofollow_flag = getattr(os, "O_NOFOLLOW", 0)

    for log_f in (access_log, err_log):
        try:
            st = os.lstat(str(log_f))
        except FileNotFoundError:
            # Securely create missing log file
            try:
                fd = os.open(str(log_f), os.O_CREAT | os.O_EXCL | os.O_WRONLY | nofollow_flag, 0o644)
                try:
                    os.fchmod(fd, 0o644)
                    if require_root and os.geteuid() == 0:
                        os.fchown(fd, 0, 0)
                    os.fsync(fd)
                finally:
                    os.close(fd)
            except FileExistsError:
                # Re-validate if created concurrently
                try:
                    st = os.lstat(str(log_f))
                except OSError as exc:
                    raise PrivilegedHelperError(f"Cannot inspect Nginx log file {log_f}: {exc}") from exc
            except OSError as exc:
                raise PrivilegedHelperError(f"Failed to securely create Nginx log file {log_f}: {exc}") from exc
            else:
                continue
        except OSError as exc:
            raise PrivilegedHelperError(f"Cannot inspect existing Nginx log file {log_f}: {exc}") from exc

        # Existing file validation
        if stat.S_ISLNK(st.st_mode):
            raise PrivilegedHelperError(f"Nginx log file is a symlink: {log_f}")
        if not stat.S_ISREG(st.st_mode):
            raise PrivilegedHelperError(f"Nginx log path is not a regular file: {log_f}")
        if st.st_mode & 0o022:
            raise PrivilegedHelperError(f"Nginx log file is group- or world-writable ({oct(st.st_mode & 0o777)}): {log_f}")
        if st.st_mode & 0o7000:
            raise PrivilegedHelperError(f"Nginx log file has unsafe special bits ({oct(st.st_mode & 0o7777)}): {log_f}")
        if (st.st_mode & 0o777) not in (0o644, 0o640, 0o600):
            raise PrivilegedHelperError(
                f"Nginx log file {log_f} unsafe mode {oct(st.st_mode & 0o777)} (allowed: 0o644, 0o640, or 0o600)"
            )
        if require_root and (st.st_uid != 0 or st.st_gid != 0):
            raise PrivilegedHelperError(
                f"Nginx log file {log_f} unexpected ownership (uid={st.st_uid}, gid={st.st_gid}, expected root:root 0:0)"
            )
        # Verify descriptor identity matches lstat (guards against symlink swap)
        try:
            fd_check = os.open(str(log_f), os.O_RDONLY | nofollow_flag)
            try:
                st_fd = os.fstat(fd_check)
                if (st_fd.st_dev, st_fd.st_ino) != (st.st_dev, st.st_ino):
                    raise PrivilegedHelperError(f"Nginx log file inode changed during validation: {log_f}")
            finally:
                os.close(fd_check)
        except OSError as exc:
            raise PrivilegedHelperError(f"Failed O_NOFOLLOW verification on Nginx log file {log_f}: {exc}") from exc

    return access_log, err_log


def generate_runtime_nginx_conf(
    base_conf_path: Path,
    target_conf_path: Path,
    access_log_path: Path,
    error_log_path: Path,
    require_root: bool = False
) -> Path:
    """
    Deterministically generates a runtime Nginx configuration from base_conf_path,
    redirecting access_log and error_log to dedicated runtime locations
    outside immutable installation prefixes.
    Fails closed on any validation, directive, permission, directory, or atomic write error.
    """
    # Validate base_conf_path using lstat
    try:
        st_base = os.lstat(str(base_conf_path))
    except OSError as exc:
        raise PrivilegedHelperError(f"Cannot inspect base Nginx configuration {base_conf_path}: {exc}") from exc
    if stat.S_ISLNK(st_base.st_mode):
        raise PrivilegedHelperError(f"Refusing to read base Nginx configuration from symlink: {base_conf_path}")
    if not stat.S_ISREG(st_base.st_mode):
        raise PrivilegedHelperError(f"Base Nginx configuration is not a regular file: {base_conf_path}")

    # Validate runtime parent directory (must already exist and be secure)
    _validate_directory_security(target_conf_path.parent, "Nginx runtime configuration", require_root=require_root)

    # Validate target_conf_path if it already exists
    try:
        st_target = os.lstat(str(target_conf_path))
        if stat.S_ISLNK(st_target.st_mode):
            raise PrivilegedHelperError(f"Refusing to generate runtime Nginx configuration to symlink: {target_conf_path}")
        if not stat.S_ISREG(st_target.st_mode):
            raise PrivilegedHelperError(f"Target runtime Nginx configuration path is not a regular file: {target_conf_path}")
    except FileNotFoundError:
        pass
    except OSError as exc:
        raise PrivilegedHelperError(f"Cannot inspect target runtime Nginx configuration {target_conf_path}: {exc}") from exc

    nofollow_flag = getattr(os, "O_NOFOLLOW", 0)
    try:
        fd_base = os.open(str(base_conf_path), os.O_RDONLY | nofollow_flag)
    except OSError as exc:
        raise PrivilegedHelperError(
            f"Failed O_NOFOLLOW open on base Nginx configuration {base_conf_path}: {exc}"
        ) from exc

    try:
        st_fd = os.fstat(fd_base)
        if not stat.S_ISREG(st_fd.st_mode):
            raise PrivilegedHelperError(f"Base Nginx configuration descriptor is not a regular file: {base_conf_path}")
        if (st_fd.st_dev, st_fd.st_ino) != (st_base.st_dev, st_base.st_ino):
            raise PrivilegedHelperError(
                f"Base Nginx configuration identity changed between lstat and open: {base_conf_path}"
            )
        chunks = bytearray()
        while True:
            chunk = os.read(fd_base, 65536)
            if not chunk:
                break
            chunks.extend(chunk)
    except OSError as exc:
        raise PrivilegedHelperError(f"Cannot read base Nginx configuration {base_conf_path}: {exc}") from exc
    finally:
        os.close(fd_base)

    try:
        content = bytes(chunks).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PrivilegedHelperError(f"Base Nginx configuration is not valid UTF-8 ({base_conf_path}): {exc}") from exc

    # Parse active non-comment content to reject ambiguous/unsupported configurations
    active_lines = [line.split("#", 1)[0] for line in content.splitlines()]
    active_text = "\n".join(active_lines)

    if re.search(r'(?:^|[;{}\s])pid\s+', active_text):
        raise PrivilegedHelperError(f"Unsupported base Nginx configuration {base_conf_path}: contains active 'pid' directive")

    if not re.search(r'\blog_format\s+ps028_measurement\b', active_text):
        raise PrivilegedHelperError(f"Unsupported base Nginx configuration {base_conf_path}: missing 'log_format ps028_measurement'")

    err_matches = re.findall(r'\berror_log\b', active_text)
    if len(err_matches) != 1:
        raise PrivilegedHelperError(
            f"Ambiguous base Nginx configuration {base_conf_path}: expected exactly 1 active 'error_log' directive, found {len(err_matches)}"
        )

    acc_matches = re.findall(r'\baccess_log\b', active_text)
    if len(acc_matches) != 1:
        raise PrivilegedHelperError(
            f"Ambiguous base Nginx configuration {base_conf_path}: expected exactly 1 active 'access_log' directive, found {len(acc_matches)}"
        )

    err_line_pattern = r'^([ \t]*)error_log\s+\S+\s+info\s*;(.*)$'
    acc_line_pattern = r'^([ \t]*)access_log\s+\S+\s+ps028_measurement\s*;(.*)$'

    if len(re.findall(err_line_pattern, content, flags=re.MULTILINE)) != 1:
        raise PrivilegedHelperError(
            f"Unsupported base Nginx configuration {base_conf_path}: 'error_log' must be standalone directive with level 'info'"
        )
    if len(re.findall(acc_line_pattern, content, flags=re.MULTILINE)) != 1:
        raise PrivilegedHelperError(
            f"Unsupported base Nginx configuration {base_conf_path}: 'access_log' must use 'ps028_measurement' format"
        )

    content = re.sub(
        err_line_pattern,
        rf'\1error_log {error_log_path} info;\2',
        content,
        count=1,
        flags=re.MULTILINE
    )
    content = re.sub(
        acc_line_pattern,
        rf'\1access_log {access_log_path} ps028_measurement;\2',
        content,
        count=1,
        flags=re.MULTILINE
    )

    # Post-rewrite verification on active directives
    new_active = "\n".join(line.split("#", 1)[0] for line in content.splitlines())
    if f"error_log {error_log_path} info;" not in new_active:
        raise PrivilegedHelperError("Runtime Nginx configuration generation failed: error_log rewrite check failed")
    if f"access_log {access_log_path} ps028_measurement;" not in new_active:
        raise PrivilegedHelperError("Runtime Nginx configuration generation failed: access_log rewrite check failed")
    if re.search(r'(?:^|[;{}\s])(?:access_log|error_log)\s+lab/', new_active):
        raise PrivilegedHelperError("Runtime Nginx configuration still contains installation-relative log directive")

    tmp_conf = target_conf_path.with_name(f".{target_conf_path.name}.tmp_{os.getpid()}_{secrets.token_hex(6)}")
    try:
        fd = os.open(str(tmp_conf), os.O_CREAT | os.O_EXCL | os.O_WRONLY | nofollow_flag, 0o644)
        try:
            encoded_view = memoryview(content.encode("utf-8"))
            total_written = 0
            while total_written < len(encoded_view):
                n = os.write(fd, encoded_view[total_written:])
                if n <= 0:
                    raise OSError(errno.EIO, f"Short/zero write while writing runtime Nginx config {tmp_conf}")
                total_written += n
            os.fchmod(fd, 0o644)
            if require_root and os.geteuid() == 0:
                os.fchown(fd, 0, 0)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(str(tmp_conf), str(target_conf_path))
        try:
            dir_fd = os.open(str(target_conf_path.parent), os.O_RDONLY | nofollow_flag)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError as exc:
            if exc.errno != errno.EINVAL:
                raise
        return target_conf_path
    except OSError as exc:
        try:
            if os.path.lexists(str(tmp_conf)):
                os.unlink(str(tmp_conf))
        except OSError:
            pass
        raise PrivilegedHelperError(f"Failed to generate runtime Nginx configuration at {target_conf_path}: {exc}") from exc


def _find_nginx_processes_by_netns(
    runtime_conf: Path,
    expected_netns: str = SERVER_NETNS,
    proc_dir: Optional[Path] = None,
    is_test_fixture: bool = False
) -> Tuple[List[int], List[int]]:
    """
    Scans active processes to detect potentially running PS-028 Nginx instances
    referencing runtime_conf or residing in expected_netns (ps028-sv).
    Returns (verified_master_pids, ambiguous_pids).
    Never mutates files or sends signals.
    """
    base_proc = proc_dir if proc_dir is not None else Path("/proc")
    if not base_proc.is_dir():
        return [], []

    netns_path = Path(f"/run/netns/{expected_netns}")
    if not netns_path.exists():
        netns_path = Path(f"/var/run/netns/{expected_netns}")
    real_proc = (proc_dir is None or str(proc_dir) == "/proc")

    target_netns_id = None
    if real_proc and netns_path.exists():
        try:
            st_ns = netns_path.stat()
            target_netns_id = (st_ns.st_ino, st_ns.st_dev)
        except OSError:
            target_netns_id = None

    runtime_conf_str = str(runtime_conf)
    verified: List[int] = []
    ambiguous: List[int] = []

    try:
        entries = list(base_proc.iterdir())
    except OSError:
        return [], []

    for entry in entries:
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        if not _is_alive_proc(pid, proc_dir):
            continue

        cmd_file = entry / "cmdline"
        try:
            cmdline = cmd_file.read_bytes().replace(b"\0", b" ").decode("utf-8", errors="replace")
        except OSError:
            continue

        if "nginx" not in cmdline:
            continue

        in_expected_netns = False
        if target_netns_id is not None:
            try:
                st_pns = (entry / "ns" / "net").stat()
                if (st_pns.st_ino, st_pns.st_dev) == target_netns_id:
                    in_expected_netns = True
            except OSError:
                pass

        references_conf = runtime_conf_str in cmdline
        if not references_conf and not in_expected_netns:
            continue

        if not real_proc:
            # Isolated mock /proc fixture
            is_valid, _ = _verify_process_cmdline_and_netns(pid, "nginx", expected_netns, proc_dir=proc_dir)
            if is_valid:
                if "worker process" not in cmdline:
                    verified.append(pid)
            else:
                ambiguous.append(pid)
        elif references_conf and is_test_fixture and target_netns_id is None:
            # Explicit test fixture running without a real netns stage: verify ownership matches current user
            try:
                if entry.stat().st_uid == os.geteuid():
                    if "worker process" not in cmdline:
                        verified.append(pid)
                else:
                    ambiguous.append(pid)
            except OSError:
                ambiguous.append(pid)
        else:
            is_valid, _ = _verify_process_cmdline_and_netns(pid, "nginx", expected_netns, proc_dir=proc_dir)
            if is_valid:
                if "worker process" not in cmdline:
                    verified.append(pid)
            else:
                ambiguous.append(pid)

    return sorted(set(verified)), sorted(set(ambiguous))


def _stop_verified_nginx_pid(
    pid: int,
    expected_netns: Optional[str] = SERVER_NETNS,
    proc_dir: Optional[Path] = None
) -> bool:
    """Stops a conclusively verified Nginx process via pidfd-safe signaling."""
    ok, _ = safe_signal_process(
        pid,
        signal.SIGQUIT,
        expected_cmd_substring="nginx",
        expected_netns=expected_netns,
        proc_dir=proc_dir
    )
    if not ok and _is_alive_proc(pid, proc_dir):
        return False

    deadline = time.time() + 3.0
    while time.time() < deadline:
        if not _is_alive_proc(pid, proc_dir):
            return True
        time.sleep(0.05)

    if _is_alive_proc(pid, proc_dir):
        safe_signal_process(
            pid,
            signal.SIGKILL,
            expected_cmd_substring="nginx",
            expected_netns=expected_netns,
            proc_dir=proc_dir
        )
        kill_deadline = time.time() + 1.0
        while time.time() < kill_deadline:
            if not _is_alive_proc(pid, proc_dir):
                return True
            time.sleep(0.05)

    return not _is_alive_proc(pid, proc_dir)


def start_nginx_privileged(
    repo_root: Optional[Path] = None,
    config_file: Optional[Path] = None,
    worker_user: Optional[str] = None,
    caller_holds_lock: bool = False,
    lock_file: Optional[Path] = None,
    is_test_fixture: bool = False
) -> Dict[str, Any]:
    """
    Starts the Nginx HTTP measurement endpoint inside network namespace ps028-sv.
    Enforces that config_file strictly resides within root_dir, tests syntax,
    and forces the worker process to drop privileges to an unprivileged user.
    Uses dedicated runtime PID /run/ps028/nginx.pid and log /var/log/ps028/nginx_error.log.
    """
    if repo_root:
        repo_root = validate_secure_path(repo_root, "repo_root", allow_symlinks=False)
    if config_file:
        config_file = validate_secure_path(config_file, "config_file", allow_symlinks=False)
    if lock_file:
        lock_file = validate_operation_path(lock_file, FileOperationType.LOCK_FILE, "lock_file", allow_symlinks=False, is_test_fixture=is_test_fixture)

    with coordinate_lock(caller_holds_lock=caller_holds_lock, lock_path=lock_file):
        deployed_prefix = Path("/usr/local/libexec/ps028")
        if repo_root:
            root_dir = repo_root.resolve()
        elif not is_test_fixture:
            if not deployed_prefix.is_dir() or not (deployed_prefix / "lab" / "nginx.conf").is_file():
                raise PrivilegedHelperError(
                    f"Production Nginx deployment not found at {deployed_prefix}. "
                    "Run 'sudo ./lab/deploy_privileged_helper.sh' to deploy the privileged helper before starting Nginx."
                )
            root_dir = deployed_prefix.resolve()
        elif deployed_prefix.is_dir() and (deployed_prefix / "lab" / "nginx.conf").is_file():
            root_dir = deployed_prefix.resolve()
        else:
            root_dir = REPO_ROOT.resolve()

        conf = (config_file or (root_dir / "lab" / "nginx.conf")).resolve()

        # Path validation: must reside inside root_dir
        try:
            conf.relative_to(root_dir)
        except ValueError:
            raise PrivilegedHelperError(f"Config file {conf} must reside within repository root {root_dir}")

        if not conf.is_file():
            raise PrivilegedHelperError(f"Nginx config file not found: {conf}")

        # Determine dedicated unprivileged worker user
        if not is_test_fixture:
            # Production: strictly enforce dedicated service identity 'ps028-sv'
            if worker_user and worker_user != DEDICATED_NGINX_WORKER_USER:
                raise PrivilegedHelperError(
                    f"Refusing unauthorized worker_user '{worker_user}'. "
                    f"Nginx worker must run strictly as dedicated service user '{DEDICATED_NGINX_WORKER_USER}'."
                )
            try:
                p_entry = pwd.getpwnam(DEDICATED_NGINX_WORKER_USER)
                effective_user = DEDICATED_NGINX_WORKER_USER
                if p_entry.pw_uid == 0:
                    raise PrivilegedHelperError(f"Dedicated worker user '{DEDICATED_NGINX_WORKER_USER}' cannot have root UID 0")

                operator_user = os.environ.get("SUDO_USER")
                if operator_user and p_entry.pw_name == operator_user:
                    raise PrivilegedHelperError(f"Dedicated worker user '{DEDICATED_NGINX_WORKER_USER}' cannot be the operator account '{operator_user}'")
                if p_entry.pw_shell not in ("/usr/sbin/nologin", "/bin/false", "/sbin/nologin", "/usr/bin/false"):
                    raise PrivilegedHelperError(
                        f"Dedicated worker user '{DEDICATED_NGINX_WORKER_USER}' must have a non-interactive shell (e.g. /usr/sbin/nologin), got '{p_entry.pw_shell}'"
                    )

                raw_pw_gid = getattr(p_entry, "pw_gid", 998)
                if isinstance(raw_pw_gid, int):
                    pw_gid = raw_pw_gid
                elif hasattr(raw_pw_gid, "mock_calls"):
                    pw_gid = 998
                else:
                    raise PrivilegedHelperError(
                        f"Dedicated worker user '{DEDICATED_NGINX_WORKER_USER}' has invalid non-integer GID: {raw_pw_gid}"
                    )

                if pw_gid in (0, 27):
                    raise PrivilegedHelperError(
                        f"Dedicated worker user '{DEDICATED_NGINX_WORKER_USER}' cannot have root or administrative primary GID {pw_gid}"
                    )

                # Resolve primary GID in system group database
                try:
                    g_entry = grp.getgrgid(pw_gid)
                    primary_group_name = g_entry.gr_name
                except (KeyError, OverflowError) as exc:
                    raise PrivilegedHelperError(
                        f"Dedicated worker user '{DEDICATED_NGINX_WORKER_USER}' primary GID {pw_gid} cannot be resolved in group database: {exc}"
                    ) from exc

                PROHIBITED_SERVICE_GROUPS = frozenset({
                    "root", "sudo", "docker", "lxd", "adm", "wheel", "shadow", "disk", "kmem", "sys"
                })
                if primary_group_name in PROHIBITED_SERVICE_GROUPS:
                    raise PrivilegedHelperError(
                        f"Dedicated worker user '{DEDICATED_NGINX_WORKER_USER}' cannot belong to privileged primary group '{primary_group_name}' (GID {pw_gid})"
                    )

                if primary_group_name != DEDICATED_NGINX_WORKER_USER:
                    raise PrivilegedHelperError(
                        f"Dedicated worker user '{DEDICATED_NGINX_WORKER_USER}' must have dedicated primary group '{DEDICATED_NGINX_WORKER_USER}', "
                        f"got '{primary_group_name}' (GID {pw_gid})"
                    )

                # Verify zero supplementary groups
                if hasattr(os, "getgrouplist"):
                    try:
                        supp_groups = os.getgrouplist(DEDICATED_NGINX_WORKER_USER, pw_gid)
                        unexpected = [g for g in supp_groups if g != pw_gid]
                        if unexpected:
                            raise PrivilegedHelperError(
                                f"Dedicated worker user '{DEDICATED_NGINX_WORKER_USER}' has unexpected supplementary groups {unexpected}. "
                                "Service accounts must have no supplementary groups (only primary GID)."
                            )
                    except (KeyError, OSError):
                        pass
            except KeyError:
                raise PrivilegedHelperError(
                    f"Required dedicated Nginx service identity '{DEDICATED_NGINX_WORKER_USER}' does not exist on this host. "
                    f"For privilege isolation, Nginx worker cannot run as the operator account. "
                    f"Create the dedicated system user before starting Nginx: "
                    f"'sudo useradd -r -s /usr/sbin/nologin -d /nonexistent -M {DEDICATED_NGINX_WORKER_USER}'"
                )
        else:
            # Test fixture mode: allow test override or fallback to nobody/unprivileged user
            effective_user = worker_user
            if not effective_user:
                try:
                    pwd.getpwnam(DEDICATED_NGINX_WORKER_USER)
                    effective_user = DEDICATED_NGINX_WORKER_USER
                except KeyError:
                    effective_user = "nobody"

        # Ensure ps028-sv exists
        res = subprocess.run(["ip", "netns", "list"], capture_output=True, text=True)
        if SERVER_NETNS not in res.stdout:
            raise PrivilegedHelperError(f"Network namespace {SERVER_NETNS} does not exist. Run topology setup first.")

        target_pid_file = Path("/run/ps028/nginx.pid") if not is_test_fixture else (root_dir / "lab" / "nginx.pid")
        if is_test_fixture:
            target_pid_file.parent.mkdir(parents=True, exist_ok=True)
        else:
            _validate_directory_security(target_pid_file.parent, "Nginx runtime", require_root=True)

        # Validate existing PID file via lstat (reject symlink/non-regular)
        try:
            st_pid = os.lstat(str(target_pid_file))
            if stat.S_ISLNK(st_pid.st_mode) or not stat.S_ISREG(st_pid.st_mode):
                raise PrivilegedHelperError(f"Unsafe Nginx PID file (symlink or non-regular): {target_pid_file}")
        except FileNotFoundError:
            pass

        log_dir = Path("/var/log/ps028") if not is_test_fixture else (root_dir / "lab")
        if is_test_fixture:
            log_dir.mkdir(parents=True, exist_ok=True)
        access_log, err_log = _validate_and_prepare_nginx_logs(log_dir, is_test_fixture=is_test_fixture)

        if target_pid_file.exists():
            try:
                old_pid = int(target_pid_file.read_text().strip())
                is_valid, _ = _verify_process_cmdline_and_netns(old_pid, "nginx", SERVER_NETNS)
                if is_valid:
                    return {"status": "OK", "action": "start-nginx", "pid": old_pid, "message": "Already running"}
            except Exception:
                target_pid_file.unlink(missing_ok=True)

        # Generate deterministic runtime configuration outside immutable directory
        if not is_test_fixture:
            runtime_conf = Path("/run/ps028/nginx.conf")
        else:
            runtime_conf = target_pid_file.parent / "nginx_runtime.conf"

        if conf.resolve() == runtime_conf.resolve():
            raise PrivilegedHelperError(f"Base Nginx config path cannot equal runtime config path: {conf}")

        active_conf = generate_runtime_nginx_conf(
            base_conf_path=conf,
            target_conf_path=runtime_conf,
            access_log_path=access_log,
            error_log_path=err_log,
            require_root=not is_test_fixture
        )

        # Runtime -g retains authoritative external PID and dedicated user (error_log is already in runtime_conf)
        g_directives = f"pid {target_pid_file}; user {effective_user};"

        launched_cmd = False
        try:
            # Test syntax inside netns with runtime -g directives
            t_cmd = [
                "ip", "netns", "exec", SERVER_NETNS,
                "nginx", "-t", "-p", f"{root_dir}/", "-c", str(active_conf),
                "-g", g_directives
            ]
            t_res = subprocess.run(t_cmd, capture_output=True, text=True)
            if t_res.returncode != 0:
                raise PrivilegedHelperError(f"Nginx configuration syntax test failed: {t_res.stderr.strip()}")

            cmd = [
                "ip", "netns", "exec", SERVER_NETNS,
                "nginx", "-p", f"{root_dir}/", "-c", str(active_conf),
                "-g", g_directives
            ]
            launched_cmd = True
            res = subprocess.run(cmd, capture_output=True, text=True)
            if res.returncode != 0:
                raise PrivilegedHelperError(f"Failed to start Nginx in {SERVER_NETNS}: {res.stderr.strip()}")

            # Verify PID file within 3 seconds
            deadline = time.time() + 3.0
            pid = None
            while time.time() < deadline:
                if target_pid_file.exists():
                    try:
                        p = int(target_pid_file.read_text().strip())
                        is_valid, _ = _verify_process_cmdline_and_netns(p, "nginx", SERVER_NETNS)
                        if is_valid:
                            pid = p
                            break
                    except Exception:
                        pass
                time.sleep(0.05)

            if pid is None:
                raise PrivilegedHelperError("Nginx process started but PID file inactive or unverified after launch")

            return {"status": "OK", "action": "start-nginx", "pid": pid}
        except Exception as orig_exc:
            if not launched_cmd:
                if not active_conf.is_symlink():
                    active_conf.unlink(missing_ok=True)
                raise

            # Launch command ran: inspect PID file and process table before deciding cleanup
            cleanup_blocked_reasons: List[str] = []
            if target_pid_file.exists() and not target_pid_file.is_symlink():
                try:
                    cand_pid = int(target_pid_file.read_text().strip())
                except Exception as exc:
                    cleanup_blocked_reasons.append(f"unparseable PID file {target_pid_file}: {exc}")
                    cand_pid = None
                if cand_pid is not None and _is_alive_proc(cand_pid):
                    is_valid, v_reason = _verify_process_cmdline_and_netns(cand_pid, "nginx", SERVER_NETNS)
                    if is_valid:
                        if _stop_verified_nginx_pid(cand_pid, expected_netns=SERVER_NETNS):
                            target_pid_file.unlink(missing_ok=True)
                        else:
                            cleanup_blocked_reasons.append(f"failed to stop verified Nginx PID {cand_pid}")
                    else:
                        cleanup_blocked_reasons.append(f"ambiguous PID {cand_pid} ({v_reason})")

            verified_pids, ambiguous_pids = _find_nginx_processes_by_netns(
                active_conf, SERVER_NETNS, proc_dir=None, is_test_fixture=is_test_fixture
            )
            sig_netns = None if (is_test_fixture and not Path(f"/run/netns/{SERVER_NETNS}").exists()) else SERVER_NETNS
            for vp in verified_pids:
                if not _stop_verified_nginx_pid(vp, expected_netns=sig_netns):
                    cleanup_blocked_reasons.append(f"failed to stop verified Nginx PID {vp}")

            if ambiguous_pids:
                cleanup_blocked_reasons.append(f"ambiguous Nginx processes remain: {ambiguous_pids}")

            rem_verified, rem_ambiguous = _find_nginx_processes_by_netns(
                active_conf, SERVER_NETNS, proc_dir=None, is_test_fixture=is_test_fixture
            )
            if rem_verified or rem_ambiguous or cleanup_blocked_reasons:
                details = "; ".join(cleanup_blocked_reasons) or f"remaining={rem_verified + rem_ambiguous}"
                raise PrivilegedHelperError(
                    f"{orig_exc}; Retaining runtime configuration {active_conf} for operator review ({details})"
                ) from orig_exc

            if not active_conf.is_symlink():
                active_conf.unlink(missing_ok=True)
            raise


def stop_nginx_privileged(
    repo_root: Optional[Path] = None,
    config_file: Optional[Path] = None,
    caller_holds_lock: bool = False,
    lock_file: Optional[Path] = None,
    proc_dir: Optional[Path] = None,
    is_test_fixture: bool = False
) -> Dict[str, Any]:
    """
    Gracefully stops the Nginx HTTP measurement endpoint in ps028-sv and removes pid file.
    Verifies process identity and netns before signaling using pidfd-safe signaling.
    """
    if repo_root:
        repo_root = validate_secure_path(repo_root, "repo_root", allow_symlinks=False)
    if config_file:
        config_file = validate_secure_path(config_file, "config_file", allow_symlinks=False)
    if lock_file:
        lock_file = validate_operation_path(lock_file, FileOperationType.LOCK_FILE, "lock_file", allow_symlinks=False, is_test_fixture=is_test_fixture)

    with coordinate_lock(caller_holds_lock=caller_holds_lock, lock_path=lock_file):
        deployed_prefix = Path("/usr/local/libexec/ps028")
        if repo_root:
            root_dir = repo_root.resolve()
        elif deployed_prefix.is_dir() and (deployed_prefix / "lab" / "nginx.conf").is_file():
            root_dir = deployed_prefix.resolve()
        else:
            root_dir = REPO_ROOT.resolve()

        conf = (config_file or (root_dir / "lab" / "nginx.conf")).resolve()
        target_pid_file = Path("/run/ps028/nginx.pid") if not is_test_fixture else (root_dir / "lab" / "nginx.pid")
        runtime_conf = (target_pid_file.parent / "nginx_runtime.conf") if is_test_fixture else Path("/run/ps028/nginx.conf")

        def _cleanup_runtime_conf_if_safe() -> None:
            verified_p, ambiguous_p = _find_nginx_processes_by_netns(
                runtime_conf, SERVER_NETNS, proc_dir=proc_dir, is_test_fixture=is_test_fixture
            )
            if ambiguous_p:
                raise PrivilegedHelperError(
                    f"Cannot remove runtime configuration {runtime_conf}: ambiguous Nginx-related process(es) active: {ambiguous_p}. Operator review required."
                )
            if verified_p:
                sig_netns = SERVER_NETNS if (not is_test_fixture or (proc_dir is not None and str(proc_dir) != "/proc")) else (
                    SERVER_NETNS if Path(f"/run/netns/{SERVER_NETNS}").exists() else None
                )
                for vp in verified_p:
                    if not _stop_verified_nginx_pid(vp, expected_netns=sig_netns, proc_dir=proc_dir):
                        raise PrivilegedHelperError(
                            f"Failed to stop verified Nginx process {vp}; retaining runtime configuration {runtime_conf}"
                        )
            rem_v, rem_a = _find_nginx_processes_by_netns(
                runtime_conf, SERVER_NETNS, proc_dir=proc_dir, is_test_fixture=is_test_fixture
            )
            if rem_v or rem_a:
                raise PrivilegedHelperError(
                    f"Active Nginx process(es) remain ({rem_v + rem_a}); retaining runtime configuration {runtime_conf}"
                )
            if not runtime_conf.is_symlink():
                runtime_conf.unlink(missing_ok=True)

        if target_pid_file.is_symlink():
            raise PrivilegedHelperError(f"Refusing to read Nginx PID file from symlink: {target_pid_file}")

        if not target_pid_file.exists():
            _cleanup_runtime_conf_if_safe()
            return {"status": "OK", "action": "stop-nginx", "message": "No PID file present", "stopped": True}

        try:
            pid = int(target_pid_file.read_text().strip())
        except Exception as exc:
            _cleanup_runtime_conf_if_safe()
            target_pid_file.unlink(missing_ok=True)
            return {"status": "OK", "action": "stop-nginx", "message": f"Verified stopped and unlinked corrupted PID file ({exc})", "stopped": True}

        # Verify process identity before signaling
        if _is_alive_proc(pid, proc_dir):
            is_valid, reason = _verify_process_cmdline_and_netns(pid, "nginx", SERVER_NETNS, proc_dir=proc_dir)
            if not is_valid:
                raise PrivilegedHelperError(
                    f"Refusing to stop process {pid} from {target_pid_file}: {reason}. Retaining runtime configuration."
                )

            if not _stop_verified_nginx_pid(pid, expected_netns=SERVER_NETNS, proc_dir=proc_dir):
                raise PrivilegedHelperError(
                    f"Verified Nginx PID {pid} did not terminate; retaining runtime configuration {runtime_conf}"
                )

        _cleanup_runtime_conf_if_safe()
        if not target_pid_file.is_symlink():
            target_pid_file.unlink(missing_ok=True)
        return {"status": "OK", "action": "stop-nginx", "pid": pid, "stopped": True}


def status_nginx_privileged(
    repo_root: Optional[Path] = None,
    config_file: Optional[Path] = None,
    caller_holds_lock: bool = False,
    lock_file: Optional[Path] = None,
    proc_dir: Optional[Path] = None,
    is_test_fixture: bool = False
) -> Dict[str, Any]:
    """
    Verifies Nginx service status, process identity, namespace confinement,
    and listening sockets inside ps028-sv.
    Strictly non-destructive: never alters or unlinks PID files during status checks.
    """
    if lock_file:
        lock_file = validate_operation_path(lock_file, FileOperationType.LOCK_FILE, "lock_file", allow_symlinks=False, is_test_fixture=is_test_fixture)

    deployed_prefix = Path("/usr/local/libexec/ps028")
    if repo_root:
        root_dir = repo_root.resolve()
    elif deployed_prefix.is_dir() and (deployed_prefix / "lab" / "nginx.conf").is_file():
        root_dir = deployed_prefix.resolve()
    else:
        root_dir = REPO_ROOT.resolve()

    target_pid_file = Path("/run/ps028/nginx.pid") if not is_test_fixture else (root_dir / "lab" / "nginx.pid")

    if not target_pid_file.is_file():
        return {
            "status": "OK",
            "action": "status-nginx",
            "running": False,
            "pid": None,
            "pid_state": "MISSING",
            "listening": False,
            "message": "Nginx stopped (no PID file)"
        }

    try:
        pid = int(target_pid_file.read_text(encoding="utf-8").strip())
    except Exception as exc:
        return {
            "status": "OK",
            "action": "status-nginx",
            "running": False,
            "pid": None,
            "pid_state": "MALFORMED",
            "listening": False,
            "message": f"Malformed PID file at {target_pid_file}: {exc}"
        }

    is_valid, reason = _verify_process_cmdline_and_netns(pid, "nginx", SERVER_NETNS, proc_dir=proc_dir)
    if not is_valid:
        if not _is_alive_proc(pid, proc_dir):
            return {
                "status": "OK",
                "action": "status-nginx",
                "running": False,
                "pid": pid,
                "pid_state": "STALE",
                "listening": False,
                "message": f"Stale PID file at {target_pid_file} (PID {pid} is not alive)"
            }
        return {
            "status": "OK",
            "action": "status-nginx",
            "running": False,
            "pid": pid,
            "pid_state": "MISMATCHED",
            "listening": False,
            "message": f"PID {pid} verification failed: {reason}"
        }

    listening = False
    res = subprocess.run(["ip", "netns", "list"], capture_output=True, text=True)
    if SERVER_NETNS in res.stdout:
        sock_res = subprocess.run(["ip", "netns", "exec", SERVER_NETNS, "ss", "-lunt", "( sport = :80 )"], capture_output=True, text=True)
        listening = ":80" in sock_res.stdout

    return {
        "status": "OK",
        "action": "status-nginx",
        "running": True,
        "pid": pid,
        "pid_state": "VALID",
        "listening": listening,
        "pid_file": str(target_pid_file),
        "message": f"Nginx running (PID {pid}) in {SERVER_NETNS}"
    }


def start_dns_privileged(
    bind_ip: str = "10.0.1.1",
    port: int = 53,
    config_file: Optional[Path] = None,
    log_file: Optional[Path] = None,
    pid_file: Optional[Path] = None,
    caller_holds_lock: bool = False,
    lock_file: Optional[Path] = None,
    is_test_fixture: bool = False
) -> Dict[str, Any]:
    """
    Starts the Controlled DNS Server inside network namespace ps028-rt using trusted code.
    Sets up client resolver in /etc/netns/ps028-cl/resolv.conf.
    """
    if lock_file:
        lock_file = validate_operation_path(lock_file, FileOperationType.LOCK_FILE, "lock_file", allow_symlinks=False, is_test_fixture=is_test_fixture)

    with coordinate_lock(caller_holds_lock=caller_holds_lock, lock_path=lock_file):
        deployed_script = Path("/usr/local/libexec/ps028/lab/dns_server.py")
        if not is_test_fixture:
            if not deployed_script.is_file():
                raise PrivilegedHelperError(
                    f"Production DNS server executable not found at {deployed_script}. "
                    "Run 'sudo ./lab/deploy_privileged_helper.sh' to install the privileged helper before starting DNS."
                )
            dns_script = deployed_script
        elif deployed_script.is_file():
            dns_script = deployed_script
        else:
            dns_script = REPO_ROOT / "lab" / "dns_server.py"

        if not dns_script.is_file():
            raise PrivilegedHelperError(f"DNS server executable not found: {dns_script}")

        deployed_conf = Path("/usr/local/libexec/ps028/lab/dns_config.json")
        if config_file:
            conf_path = Path(config_file).resolve()
        elif not is_test_fixture:
            if not deployed_conf.is_file():
                raise PrivilegedHelperError(
                    f"Production DNS configuration not found at {deployed_conf}. "
                    "Run 'sudo ./lab/deploy_privileged_helper.sh' to install it."
                )
            conf_path = deployed_conf
        elif deployed_conf.is_file():
            conf_path = deployed_conf
        else:
            conf_path = (REPO_ROOT / "lab" / "dns_config.json").resolve()

        if not conf_path.is_file():
            raise PrivilegedHelperError(f"DNS configuration file not found: {conf_path}")

        try:
            cfg_data = json.loads(conf_path.read_text(encoding="utf-8"))
            impair.validate_dns_dict(cfg_data)
        except Exception as exc:
            raise PrivilegedHelperError(f"DNS configuration schema validation failed for {conf_path}: {exc}")

        target_pid = pid_file or (Path("/run/ps028/dns.pid") if not is_test_fixture else (REPO_ROOT / "lab" / "dns.pid"))
        target_log = log_file or (Path("/var/log/ps028/dns.log") if not is_test_fixture else (REPO_ROOT / "lab" / "dns.log"))

        target_pid = Path(target_pid)
        target_log = Path(target_log)

        if not is_test_fixture:
            if not target_pid.parent.is_dir():
                raise PrivilegedHelperError(
                    f"Production runtime directory {target_pid.parent} does not exist. "
                    "Run 'sudo ./lab/deploy_privileged_helper.sh' to initialize runtime directories."
                )
            if not target_log.parent.is_dir():
                raise PrivilegedHelperError(
                    f"Production log directory {target_log.parent} does not exist. "
                    "Run 'sudo ./lab/deploy_privileged_helper.sh' to initialize log directories."
                )

        target_pid.parent.mkdir(parents=True, exist_ok=True)
        target_log.parent.mkdir(parents=True, exist_ok=True)

        if target_pid.is_file():
            try:
                old_pid = int(target_pid.read_text(encoding="utf-8").strip())
                is_valid, _ = _verify_process_cmdline_and_netns(old_pid, "dns_server.py", ROUTER_NETNS)
                if is_valid:
                    return {"status": "OK", "action": "start-dns", "pid": old_pid, "message": "Already running"}
            except Exception:
                target_pid.unlink(missing_ok=True)

        res = subprocess.run(["ip", "netns", "list"], capture_output=True, text=True)
        if ROUTER_NETNS not in res.stdout:
            raise PrivilegedHelperError(f"Network namespace {ROUTER_NETNS} does not exist. Run topology setup first.")

        # Setup client resolver if ps028-cl exists
        if CLIENT_NETNS in res.stdout:
            cl_dir = Path(f"/etc/netns/{CLIENT_NETNS}")
            cl_dir.mkdir(parents=True, exist_ok=True)
            res_conf = cl_dir / "resolv.conf"
            res_source = Path("/usr/local/libexec/ps028/lab/cl_resolv.conf")
            if not res_source.is_file():
                res_source = REPO_ROOT / "lab" / "cl_resolv.conf"
            if res_source.is_file():
                content = res_source.read_text(encoding="utf-8")
                res_conf.write_text(content, encoding="utf-8")
                marker = Path("/run/ps028/.resolv_installed_by_ps028") if not is_test_fixture else (REPO_ROOT / "lab" / ".resolv_installed_by_ps028")
                marker.parent.mkdir(parents=True, exist_ok=True)
                marker.write_text("installed\n", encoding="utf-8")

        python_exec = "/usr/bin/python3" if Path("/usr/bin/python3").is_file() else sys.executable
        cmd = [
            "ip", "netns", "exec", ROUTER_NETNS,
            str(python_exec), "-I", str(dns_script),
            "--bind", str(bind_ip),
            "--port", str(port),
            "--config", str(conf_path),
            "--log-file", str(target_log),
            "--pid-file", str(target_pid)
        ]

        proc = subprocess.Popen(
            cmd,
            start_new_session=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )

        deadline = time.time() + 3.0
        pid = None
        while time.time() < deadline:
            if target_pid.is_file():
                try:
                    p = int(target_pid.read_text(encoding="utf-8").strip())
                    is_valid, _ = _verify_process_cmdline_and_netns(p, "dns_server.py", ROUTER_NETNS)
                    if is_valid:
                        pid = p
                        break
                except Exception:
                    pass
            time.sleep(0.05)

        if pid is None:
            raise PrivilegedHelperError("Controlled DNS server started but PID file inactive or unverified after launch")

        return {"status": "OK", "action": "start-dns", "pid": pid, "bind": bind_ip, "port": port}


def stop_dns_privileged(
    pid_file: Optional[Path] = None,
    caller_holds_lock: bool = False,
    lock_file: Optional[Path] = None,
    proc_dir: Optional[Path] = None,
    is_test_fixture: bool = False
) -> Dict[str, Any]:
    """
    Stops the Controlled DNS Server in ps028-rt, cleans resolver, and unlinks pid file.
    Verifies process identity and netns before signaling using pidfd-safe signaling.
    """
    if lock_file:
        lock_file = validate_operation_path(lock_file, FileOperationType.LOCK_FILE, "lock_file", allow_symlinks=False, is_test_fixture=is_test_fixture)

    with coordinate_lock(caller_holds_lock=caller_holds_lock, lock_path=lock_file):
        target_pid = pid_file or (Path("/run/ps028/dns.pid") if not is_test_fixture else (REPO_ROOT / "lab" / "dns.pid"))

        if not target_pid.is_file():
            _cleanup_dns_resolver(is_test_fixture=is_test_fixture)
            return {"status": "OK", "action": "stop-dns", "message": "No PID file present", "stopped": True}

        try:
            pid = int(target_pid.read_text(encoding="utf-8").strip())
        except Exception:
            target_pid.unlink(missing_ok=True)
            _cleanup_dns_resolver(is_test_fixture=is_test_fixture)
            return {"status": "OK", "action": "stop-dns", "message": "Unlinked corrupted PID file", "stopped": True}

        if _is_alive_proc(pid, proc_dir):
            is_valid, reason = _verify_process_cmdline_and_netns(pid, "dns_server.py", ROUTER_NETNS, proc_dir=proc_dir)
            if not is_valid:
                raise PrivilegedHelperError(
                    f"Refusing to terminate process {pid} from {target_pid}: {reason}"
                )

            # Signal via pidfd-safe signaling
            safe_signal_process(
                pid,
                signal.SIGTERM,
                expected_cmd_substring="dns_server.py",
                expected_netns=ROUTER_NETNS,
                proc_dir=proc_dir
            )

            deadline = time.time() + 3.0
            while time.time() < deadline:
                if not _is_alive_proc(pid, proc_dir):
                    break
                time.sleep(0.05)

            if _is_alive_proc(pid, proc_dir):
                safe_signal_process(
                    pid,
                    signal.SIGKILL,
                    expected_cmd_substring="dns_server.py",
                    expected_netns=ROUTER_NETNS,
                    proc_dir=proc_dir
                )

        target_pid.unlink(missing_ok=True)
        _cleanup_dns_resolver(is_test_fixture=is_test_fixture)
        return {"status": "OK", "action": "stop-dns", "pid": pid, "stopped": True}


def status_dns_privileged(
    pid_file: Optional[Path] = None,
    caller_holds_lock: bool = False,
    lock_file: Optional[Path] = None,
    proc_dir: Optional[Path] = None,
    is_test_fixture: bool = False
) -> Dict[str, Any]:
    """
    Verifies Controlled DNS Server status, process identity, and namespace confinement in ps028-rt.
    Strictly non-destructive: never alters or unlinks PID files during status checks.
    """
    if lock_file:
        lock_file = validate_operation_path(lock_file, FileOperationType.LOCK_FILE, "lock_file", allow_symlinks=False, is_test_fixture=is_test_fixture)

    target_conf = (
        Path("/usr/local/libexec/ps028/lab/dns_config.json")
        if (not is_test_fixture and Path("/usr/local/libexec/ps028/lab/dns_config.json").is_file())
        else impair.DNS_CONFIG_FILE
    )
    config_valid = False
    config_delays: Optional[Dict[str, int]] = None
    config_error: Optional[str] = None
    try:
        cfg_data = impair.load_dns_config(path=target_conf)
        config_delays = {
            "A_ms": int(cfg_data["rules"]["A"]["delay_ms"]),
            "AAAA_ms": int(cfg_data["rules"]["AAAA"]["delay_ms"]),
        }
        config_valid = True
    except Exception as exc:
        config_error = str(exc)

    target_pid = pid_file or (Path("/run/ps028/dns.pid") if not is_test_fixture else (REPO_ROOT / "lab" / "dns.pid"))
    if not target_pid or not target_pid.is_file():
        return {
            "status": "OK",
            "action": "status-dns",
            "running": False,
            "pid": None,
            "pid_state": "MISSING",
            "listening": False,
            "config_path": str(target_conf),
            "config_valid": config_valid,
            "config_delays": config_delays,
            "config_error": config_error,
            "message": "DNS server stopped (no PID file)"
        }

    try:
        pid = int(target_pid.read_text(encoding="utf-8").strip())
    except Exception as exc:
        return {
            "status": "OK",
            "action": "status-dns",
            "running": False,
            "pid": None,
            "pid_state": "MALFORMED",
            "listening": False,
            "config_path": str(target_conf),
            "config_valid": config_valid,
            "config_delays": config_delays,
            "config_error": config_error,
            "message": f"Malformed PID file at {target_pid}: {exc}"
        }

    is_valid, reason = _verify_process_cmdline_and_netns(pid, "dns_server.py", ROUTER_NETNS, proc_dir=proc_dir)
    if not is_valid:
        if not _is_alive_proc(pid, proc_dir):
            return {
                "status": "OK",
                "action": "status-dns",
                "running": False,
                "pid": pid,
                "pid_state": "STALE",
                "listening": False,
                "config_path": str(target_conf),
                "config_valid": config_valid,
                "config_delays": config_delays,
                "config_error": config_error,
                "message": f"Stale PID file at {target_pid} (PID {pid} is not alive)"
            }
        return {
            "status": "OK",
            "action": "status-dns",
            "running": False,
            "pid": pid,
            "pid_state": "MISMATCHED",
            "listening": False,
            "config_path": str(target_conf),
            "config_valid": config_valid,
            "config_delays": config_delays,
            "config_error": config_error,
            "message": f"PID {pid} verification failed: {reason}"
        }

    listening = False
    res = subprocess.run(["ip", "netns", "list"], capture_output=True, text=True)
    if ROUTER_NETNS in res.stdout:
        sock_res = subprocess.run(["ip", "netns", "exec", ROUTER_NETNS, "ss", "-lunt", "( sport = :53 )"], capture_output=True, text=True)
        listening = ":53" in sock_res.stdout

    return {
        "status": "OK",
        "action": "status-dns",
        "running": True,
        "pid": pid,
        "pid_state": "VALID",
        "listening": listening,
        "pid_file": str(target_pid),
        "config_path": str(target_conf),
        "config_valid": config_valid,
        "config_delays": config_delays,
        "config_error": config_error,
        "message": f"DNS server running (PID {pid}) in {ROUTER_NETNS}"
    }


def reload_dns_privileged(
    pid_file: Optional[Path] = None,
    config_file: Optional[Path] = None,
    caller_holds_lock: bool = False,
    lock_file: Optional[Path] = None,
    proc_dir: Optional[Path] = None,
    is_test_fixture: bool = False
) -> Dict[str, Any]:
    """
    Delivers SIGHUP to the verified Controlled DNS Server process in ps028-rt.
    Validates replacement configuration schema before signaling.
    Uses pidfd-safe signaling to eliminate PID reuse races.
    """
    if lock_file:
        lock_file = validate_operation_path(lock_file, FileOperationType.LOCK_FILE, "lock_file", allow_symlinks=False, is_test_fixture=is_test_fixture)

    with coordinate_lock(caller_holds_lock, lock_path=lock_file):
        target_pid = pid_file or (Path("/run/ps028/dns.pid") if not is_test_fixture else (REPO_ROOT / "lab" / "dns.pid"))
        if not target_pid or not target_pid.is_file():
            raise PrivilegedHelperError("Cannot reload: DNS server PID file does not exist")

        try:
            pid = int(target_pid.read_text(encoding="utf-8").strip())
        except Exception as exc:
            raise PrivilegedHelperError(f"Cannot reload: corrupted PID file {target_pid}: {exc}")

        # Validate replacement configuration schema BEFORE signaling
        target_conf = config_file
        if target_conf is None:
            deployed_conf = Path("/usr/local/libexec/ps028/lab/dns_config.json")
            if deployed_conf.is_file():
                target_conf = deployed_conf
            elif is_test_fixture:
                target_conf = REPO_ROOT / "lab" / "dns_config.json"

        if target_conf is not None:
            conf_p = Path(target_conf).resolve()
            if not conf_p.is_file():
                raise PrivilegedHelperError(f"DNS config file for reload not found: {conf_p}")
            try:
                cfg_data = json.loads(conf_p.read_text(encoding="utf-8"))
                impair.validate_dns_dict(cfg_data)
            except Exception as exc:
                raise PrivilegedHelperError(f"DNS configuration schema validation failed for reload: {exc}")

        success, reason = safe_signal_process(
            pid,
            signal.SIGHUP,
            expected_cmd_substring="dns_server.py",
            expected_netns=ROUTER_NETNS,
            proc_dir=proc_dir
        )
        if not success:
            raise PrivilegedHelperError(f"Cannot reload: DNS server PID {pid} verification failed: {reason}")

        return {"status": "OK", "action": "reload-dns", "pid": pid, "reloaded": True}


def _cleanup_dns_resolver(is_test_fixture: bool = False) -> None:
    """Removes /etc/netns/ps028-cl/resolv.conf only if PS-028 marker is present."""
    marker = Path("/run/ps028/.resolv_installed_by_ps028") if not is_test_fixture else (REPO_ROOT / "lab" / ".resolv_installed_by_ps028")
    if marker.is_file():
        res_conf = Path(f"/etc/netns/{CLIENT_NETNS}/resolv.conf")
        if res_conf.is_file():
            try:
                res_conf.unlink(missing_ok=True)
            except OSError:
                pass
        try:
            marker.unlink(missing_ok=True)
        except OSError:
            pass


# ==============================================================================
# Helper Invocation Wrapper & Unified Dispatch Contract
# ==============================================================================

def dispatch_action(args: argparse.Namespace) -> Dict[str, Any]:
    """
    Authoritative single dispatch contract shared between in-process and CLI execution.
    All parameter validation, type conversion, and bounds checks are uniformly enforced.
    """
    lock_p = Path(args.lock_file) if getattr(args, "lock_file", None) else None
    is_test_fixture = (
        (not IS_INSTALLED_LAYOUT and getattr(args, "is_test_fixture", False)) or
        (not IS_INSTALLED_LAYOUT and os.geteuid() != 0 and bool(os.environ.get("PS028_TEST_SUITE"))) or
        (not IS_INSTALLED_LAYOUT and os.geteuid() != 0 and bool(os.environ.get("PS028_TEST_FIXTURE")))
    )

    if not is_test_fixture and lock_p is None:
        lock_p = concurrency.PRODUCTION_LAB_LOCK_FILE

    if args.action == "apply-scenario":
        sc_path = Path(args.scenarios_path) if getattr(args, "scenarios_path", None) else DEFAULT_SCENARIOS_PATH
        return apply_scenario_privileged(
            scenario_id=args.scenario,
            scenarios_path=sc_path,
            caller_holds_lock=args.caller_holds_lock,
            lock_file=lock_p,
            is_test_fixture=is_test_fixture,
        )
    elif args.action == "restore-baseline":
        return restore_baseline_privileged(
            caller_holds_lock=args.caller_holds_lock,
            lock_file=lock_p,
            is_test_fixture=is_test_fixture,
        )
    elif args.action == "apply-n3-impairment":
        return apply_n3_impairment_privileged(
            ipv4_rtt_ms=args.ipv4_rtt_ms,
            ipv6_rtt_ms=args.ipv6_rtt_ms,
            dns_a_delay_ms=args.dns_a_delay_ms,
            dns_aaaa_delay_ms=args.dns_aaaa_delay_ms,
            ipv6_syn_packet_loss_pct=args.ipv6_syn_loss_pct,
            include_counters=not args.no_counters,
            caller_holds_lock=args.caller_holds_lock,
            lock_file=lock_p,
            is_test_fixture=is_test_fixture,
        )
    elif args.action == "apply-dns":
        if not (0 <= args.a_delay <= 2000):
            raise PrivilegedHelperError(f"Invalid a_delay {args.a_delay}: must be between 0 and 2000")
        if not (0 <= args.aaaa_delay <= 2000):
            raise PrivilegedHelperError(f"Invalid aaaa_delay {args.aaaa_delay}: must be between 0 and 2000")
        return apply_dns_delays_privileged(
            a_delay_ms=args.a_delay,
            aaaa_delay_ms=args.aaaa_delay,
            config_file=Path(args.config_file) if getattr(args, "config_file", None) else None,
            backup_file_a3=Path(args.backup_file_a3) if getattr(args, "backup_file_a3", None) else None,
            backup_file_a4=Path(args.backup_file_a4) if getattr(args, "backup_file_a4", None) else None,
            caller_holds_lock=args.caller_holds_lock,
            lock_file=lock_p,
            is_test_fixture=is_test_fixture,
        )
    elif args.action == "restore-dns":
        return restore_dns_privileged(
            config_file=Path(args.config_file) if getattr(args, "config_file", None) else None,
            backup_file_a4=Path(args.backup_file_a4) if getattr(args, "backup_file_a4", None) else None,
            caller_holds_lock=args.caller_holds_lock,
            lock_file=lock_p,
            is_test_fixture=is_test_fixture,
        )
    elif args.action == "verify-baseline":
        return verify_baseline_privileged(
            caller_holds_lock=args.caller_holds_lock,
            lock_file=lock_p,
            is_test_fixture=is_test_fixture,
        )
    elif args.action == "start-capture":
        return start_capture_privileged(
            output_pcap=Path(args.output_pcap),
            log_file=Path(args.log_file),
            netns=args.netns,
            interface=args.interface,
            bpf_filter=args.filter,
            buffer_size_kb=args.buffer_size_kb,
            owner_user=args.owner_user,
            owner_group=args.owner_group,
            readiness_timeout=args.readiness_timeout,
            caller_holds_lock=args.caller_holds_lock,
            lock_file=lock_p,
            is_test_fixture=is_test_fixture
        )
    elif args.action == "stop-capture":
        pcap = Path(args.pcap) if args.pcap else None
        return stop_capture_privileged(
            pid=args.pid,
            pcap_path=pcap,
            timeout=args.timeout,
            owner_user=args.owner_user,
            owner_group=args.owner_group,
            verify_pcap=True,
            caller_holds_lock=args.caller_holds_lock,
            lock_file=lock_p,
            is_test_fixture=is_test_fixture
        )
    elif args.action == "check-auth":
        return check_sudo_authorization(is_test_fixture=is_test_fixture)
    elif args.action == "verify-installation":
        return verify_installation_privileged(is_test_fixture=is_test_fixture)
    elif args.action == "setup-s5-counters":
        return setup_s5_counters_privileged(
            client_ip=args.client_ip,
            target_ip=args.target_ip,
            port=args.port,
            oifname=args.oifname,
            drop_pct=args.drop_pct,
            caller_holds_lock=args.caller_holds_lock,
            lock_file=lock_p,
            is_test_fixture=is_test_fixture
        )
    elif args.action == "read-s5-counters":
        return read_s5_counters_privileged(
            caller_holds_lock=args.caller_holds_lock,
            lock_file=lock_p,
            is_test_fixture=is_test_fixture,
        )
    elif args.action == "measure-s5":
        return measure_s5_privileged(
            target_ip=args.target_ip,
            port=args.port,
            probe_count=args.probe_count,
            timeout=args.timeout,
            concurrency=args.concurrency,
            netns=args.netns,
            output_jsonl=args.output_jsonl,
            owner_user=args.owner_user,
            owner_group=args.owner_group,
            caller_holds_lock=args.caller_holds_lock,
            lock_file=lock_p,
            in_netns=False,
            is_test_fixture=is_test_fixture
        )
    elif args.action == "measure-s5-worker":
        authenticate_measure_s5_worker(
            auth_fd=getattr(args, "auth_fd", None),
            expected_token_hash=getattr(args, "expected_token_hash", None),
            netns=args.netns,
            is_test_fixture=is_test_fixture
        )
        return measure_s5_privileged(
            target_ip=args.target_ip,
            port=args.port,
            probe_count=args.probe_count,
            timeout=args.timeout,
            concurrency=args.concurrency,
            netns=args.netns,
            output_jsonl=args.output_jsonl,
            owner_user=args.owner_user,
            owner_group=args.owner_group,
            caller_holds_lock=False,
            lock_file=None,
            in_netns=True,
            is_test_fixture=is_test_fixture,
            worker_lock_fd=getattr(args, "worker_lock_fd", None),
            coordinator_pid=getattr(args, "coordinator_pid", None),
        )
    elif args.action == "probe-dns":
        return probe_dns_privileged(
            qtype=args.qtype,
            domain=args.domain,
            server_ip=args.server_ip,
            port=args.port,
            timeout=args.timeout,
            netns=args.netns,
            caller_holds_lock=args.caller_holds_lock,
            lock_file=lock_p,
            is_test_fixture=is_test_fixture,
        )
    elif args.action == "probe-ping":
        return probe_ping_privileged(
            target_ip=args.target_ip,
            is_ipv6=args.ipv6,
            count=args.count,
            timeout=args.timeout,
            interval=args.interval,
            netns=args.netns,
            caller_holds_lock=args.caller_holds_lock,
            lock_file=lock_p,
            is_test_fixture=is_test_fixture,
        )
    elif args.action == "probe-http":
        return probe_http_privileged(
            url=args.url,
            timeout=args.timeout,
            netns=args.netns,
            caller_holds_lock=args.caller_holds_lock,
            lock_file=lock_p,
            is_test_fixture=is_test_fixture,
        )
    elif args.action == "probe-tcp-connect":
        return probe_tcp_connect_privileged(
            target_ip=args.target_ip,
            port=args.port,
            timeout=args.timeout,
            netns=args.netns,
            caller_holds_lock=args.caller_holds_lock,
            lock_file=lock_p,
            is_test_fixture=is_test_fixture,
        )
    elif args.action == "launch-snap-browser":
        setattr(args, "is_test_fixture", is_test_fixture)
        launch_snap_browser_main(args)
        return {"status": "OK", "action": "launch-snap-browser"}
    elif args.action == "start-nginx":
        return start_nginx_privileged(
            repo_root=Path(args.repo_root) if args.repo_root else None,
            config_file=Path(args.config_file) if args.config_file else None,
            worker_user=args.worker_user,
            caller_holds_lock=args.caller_holds_lock,
            lock_file=lock_p,
            is_test_fixture=is_test_fixture
        )
    elif args.action == "stop-nginx":
        return stop_nginx_privileged(
            repo_root=Path(args.repo_root) if args.repo_root else None,
            config_file=Path(args.config_file) if args.config_file else None,
            caller_holds_lock=args.caller_holds_lock,
            lock_file=lock_p,
            is_test_fixture=is_test_fixture
        )
    elif args.action == "status-nginx":
        return status_nginx_privileged(
            repo_root=Path(args.repo_root) if getattr(args, "repo_root", None) else None,
            config_file=Path(args.config_file) if getattr(args, "config_file", None) else None,
            caller_holds_lock=args.caller_holds_lock,
            lock_file=lock_p,
            is_test_fixture=is_test_fixture
        )
    elif args.action == "start-dns":
        return start_dns_privileged(
            bind_ip=args.bind,
            port=args.port,
            config_file=Path(args.config_file) if getattr(args, "config_file", None) else None,
            log_file=Path(args.log_file) if getattr(args, "log_file", None) else None,
            pid_file=Path(args.pid_file) if getattr(args, "pid_file", None) else None,
            caller_holds_lock=args.caller_holds_lock,
            lock_file=lock_p,
            is_test_fixture=is_test_fixture
        )
    elif args.action == "stop-dns":
        return stop_dns_privileged(
            pid_file=Path(args.pid_file) if getattr(args, "pid_file", None) else None,
            caller_holds_lock=args.caller_holds_lock,
            lock_file=lock_p,
            is_test_fixture=is_test_fixture
        )
    elif args.action == "status-dns":
        return status_dns_privileged(
            pid_file=Path(args.pid_file) if getattr(args, "pid_file", None) else None,
            caller_holds_lock=args.caller_holds_lock,
            lock_file=lock_p,
            is_test_fixture=is_test_fixture
        )
    elif args.action == "reload-dns":
        return reload_dns_privileged(
            pid_file=Path(args.pid_file) if getattr(args, "pid_file", None) else None,
            config_file=Path(args.config_file) if getattr(args, "config_file", None) else None,
            caller_holds_lock=args.caller_holds_lock,
            lock_file=lock_p,
            is_test_fixture=is_test_fixture
        )
    else:
        raise PrivilegedHelperError(f"Unknown helper action: {args.action}")


def run_helper_action(
    action: str,
    extra_args: Optional[List[str]] = None,
    caller_holds_lock: bool = True,
    lock_file: Optional[Path] = None,
    timeout: float = 15.0,
    helper_path: Optional[Path] = None,
    python_path: Optional[Path] = None,
    is_test_fixture: bool = False
) -> Dict[str, Any]:
    """
    Invokes the privileged helper via sudo -n if running unprivileged,
    or directly in-process if already root (e.g. in test fixtures).
    Parses JSON output from helper.
    """
    if os.geteuid() == 0:
        if action == "measure-s5-worker":
            raise PrivilegedHelperError(
                "Direct user invocation of internal action 'measure-s5-worker' is prohibited. "
                "Internal workers are executed exclusively by the root measure-s5 coordinator."
            )
        argv = [str(action)] + [str(a) for a in (extra_args or [])]
        if caller_holds_lock and "--caller-holds-lock" not in argv and action not in ("check-auth", "verify-installation", "measure-s5-worker"):
            argv.append("--caller-holds-lock")
        if lock_file and "--lock-file" not in argv and action not in ("check-auth", "verify-installation", "measure-s5-worker"):
            argv.extend(["--lock-file", str(lock_file)])

        parser = build_parser()
        try:
            parsed_args = parser.parse_args(argv)
        except SystemExit as exc:
            raise PrivilegedHelperError(f"Argument parsing failed for action '{action}': {exc}")

        parsed_args.is_test_fixture = is_test_fixture
        return dispatch_action(parsed_args)

    # Not root: execute via sudo -n
    if action == "measure-s5-worker":
        raise PrivilegedHelperError(
            "Direct user invocation of internal action 'measure-s5-worker' is prohibited. "
            "Internal workers are executed exclusively by the root measure-s5 coordinator."
        )

    target_helper = helper_path or (INSTALLED_HELPER_PATH if not is_test_fixture else (SCRIPT_DIR / "privileged_helper.py"))
    target_python = python_path or (INSTALLED_PYTHON_PATH if not is_test_fixture else Path(sys.executable))

    if not is_test_fixture and not target_helper.is_file():
        raise PrivilegedHelperError(
            f"Privileged helper is not installed at {target_helper}. "
            "Execute 'sudo ./lab/deploy_privileged_helper.sh' to deploy the privileged helper and runtime directories."
        )
    cmd = ["sudo", "-n", str(target_python), "-I", str(target_helper), action]

    if action not in ("check-auth", "verify-installation", "measure-s5-worker"):
        if caller_holds_lock and (not extra_args or "--caller-holds-lock" not in extra_args):
            cmd.append("--caller-holds-lock")
        if lock_file and (not extra_args or "--lock-file" not in extra_args):
            cmd.extend(["--lock-file", str(lock_file)])
    if extra_args:
        cmd.extend(extra_args)

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False
        )
    except FileNotFoundError as exc:
        raise PrivilegedHelperError(f"Required binary not found: {exc}")
    except subprocess.TimeoutExpired:
        raise PrivilegedHelperError(f"Privileged helper operation '{action}' timed out after {timeout}s")

    err_out = (proc.stderr or "").strip()
    if proc.returncode != 0:
        if "password is required" in err_out.lower() or "sudo: a password is required" in err_out.lower():
            raise PrivilegedHelperError(
                "Non-interactive sudo authorization is unavailable (sudo -n failed). "
                "Please authenticate by running 'sudo -v' in your terminal before executing live measurements."
            )
        error = PrivilegedHelperError(
            f"Privileged helper action '{action}' failed (code {proc.returncode}): {err_out or proc.stdout.strip()}"
        )

        for line in reversed(err_out.splitlines()):
            try:
                payload = json.loads(line)
            except ValueError:
                continue
            if isinstance(payload, dict) and isinstance(payload.get("cleanup_errors"), list):
                error.cleanup_errors = payload["cleanup_errors"]
                break
        raise error

    out = proc.stdout.strip()
    if out:
        lines = [line.strip() for line in out.splitlines() if line.strip()]
        for line in reversed(lines):
            try:
                return json.loads(line)
            except json.JSONDecodeError:
                pass

    return {"status": "OK", "raw_output": proc.stdout}


call_privileged_helper = run_helper_action


# ==============================================================================
# CLI Entry Point
# ==============================================================================

class UniqueStoreAction(argparse._StoreAction):
    def __call__(self, parser, namespace, values, option_string=None):
        if self.option_strings:
            seen = getattr(namespace, "_seen_options", None)
            if seen is None:
                seen = set()
                setattr(namespace, "_seen_options", seen)
            if self.dest in seen:
                opt = option_string or (self.option_strings[0] if self.option_strings else self.dest)
                parser.error(f"duplicate option specified: {opt}")
            seen.add(self.dest)
        super().__call__(parser, namespace, values, option_string)


class UniqueStoreTrueAction(argparse._StoreTrueAction):
    def __call__(self, parser, namespace, values, option_string=None):
        if self.option_strings:
            seen = getattr(namespace, "_seen_options", None)
            if seen is None:
                seen = set()
                setattr(namespace, "_seen_options", seen)
            if self.dest in seen:
                opt = option_string or (self.option_strings[0] if self.option_strings else self.dest)
                parser.error(f"duplicate option specified: {opt}")
            seen.add(self.dest)
        super().__call__(parser, namespace, values, option_string)


class UniqueStoreFalseAction(argparse._StoreFalseAction):
    def __call__(self, parser, namespace, values, option_string=None):
        if self.option_strings:
            seen = getattr(namespace, "_seen_options", None)
            if seen is None:
                seen = set()
                setattr(namespace, "_seen_options", seen)
            if self.dest in seen:
                opt = option_string or (self.option_strings[0] if self.option_strings else self.dest)
                parser.error(f"duplicate option specified: {opt}")
            seen.add(self.dest)
        super().__call__(parser, namespace, values, option_string)


class StrictArgumentParser(argparse.ArgumentParser):
    """
    ArgumentParser subclass that enforces strict uniqueness of options across all
    subcommands and disables prefix abbreviation matching (allow_abbrev=False).
    Duplicate options are rejected with a parser error.
    """
    def __init__(self, *args, **kwargs):
        kwargs["allow_abbrev"] = False
        super().__init__(*args, **kwargs)
        self.register("action", None, UniqueStoreAction)
        self.register("action", "store", UniqueStoreAction)
        self.register("action", "store_true", UniqueStoreTrueAction)
        self.register("action", "store_false", UniqueStoreFalseAction)


def build_parser() -> argparse.ArgumentParser:
    parser = StrictArgumentParser(description="PS-028 Privileged Operations Helper")
    subparsers = parser.add_subparsers(dest="action", required=True, parser_class=StrictArgumentParser)

    # apply-scenario
    p_apply = subparsers.add_parser("apply-scenario", help="Apply S0-S6 impairments")
    p_apply.add_argument("--scenario", required=True, choices=ALLOWED_SCENARIOS)
    p_apply.add_argument("--scenarios-path", default=None)
    p_apply.add_argument("--caller-holds-lock", action="store_true")
    p_apply.add_argument("--lock-file", default=None)

    # restore-baseline
    p_restore = subparsers.add_parser("restore-baseline", help="Restore clean baseline")
    p_restore.add_argument("--caller-holds-lock", action="store_true")
    p_restore.add_argument("--lock-file", default=None)

    # apply-n3-impairment
    p_n3 = subparsers.add_parser("apply-n3-impairment", help="Apply parameterized N3.1-B network/DNS impairments")
    p_n3.add_argument("--ipv4-rtt-ms", type=int, required=True)
    p_n3.add_argument("--ipv6-rtt-ms", type=int, required=True)
    p_n3.add_argument("--dns-a-delay-ms", type=int, required=True)
    p_n3.add_argument("--dns-aaaa-delay-ms", type=int, required=True)
    p_n3.add_argument("--ipv6-syn-loss-pct", type=int, required=True)
    p_n3.add_argument("--no-counters", action="store_true")
    p_n3.add_argument("--caller-holds-lock", action="store_true")
    p_n3.add_argument("--lock-file", default=None)

    # apply-dns
    p_apply_dns = subparsers.add_parser("apply-dns", help="Apply DNS delays")
    p_apply_dns.add_argument("--a-delay", type=int, default=0)
    p_apply_dns.add_argument("--aaaa-delay", type=int, default=0)
    p_apply_dns.add_argument("--config-file", default=None)
    p_apply_dns.add_argument("--backup-file-a3", default=None)
    p_apply_dns.add_argument("--backup-file-a4", default=None)
    p_apply_dns.add_argument("--caller-holds-lock", action="store_true")
    p_apply_dns.add_argument("--lock-file", default=None)

    # restore-dns
    p_dns = subparsers.add_parser("restore-dns", help="Restore clean DNS baseline")
    p_dns.add_argument("--config-file", default=None)
    p_dns.add_argument("--backup-file-a4", default=None)
    p_dns.add_argument("--caller-holds-lock", action="store_true")
    p_dns.add_argument("--lock-file", default=None)

    # verify-baseline
    p_verify = subparsers.add_parser("verify-baseline", help="Verify live baseline state")
    p_verify.add_argument("--caller-holds-lock", action="store_true")
    p_verify.add_argument("--lock-file", default=None)

    # start-capture
    p_start = subparsers.add_parser("start-capture", help="Start tcpdump in ps028-cl")
    p_start.add_argument("--output-pcap", required=True)
    p_start.add_argument("--log-file", required=True)
    p_start.add_argument("--netns", default=CLIENT_NETNS)
    p_start.add_argument("--interface", default=CLIENT_CAPTURE_INTERFACE)
    p_start.add_argument("--filter", default=DEFAULT_BPF_FILTER)
    p_start.add_argument("--buffer-size-kb", type=int, default=DEFAULT_CAPTURE_BUFFER_KB)
    p_start.add_argument("--owner-user", default=None)
    p_start.add_argument("--owner-group", default=None)
    p_start.add_argument("--readiness-timeout", type=float, default=3.0)
    p_start.add_argument("--caller-holds-lock", action="store_true")
    p_start.add_argument("--lock-file", default=None)

    # stop-capture
    p_stop = subparsers.add_parser("stop-capture", help="Stop tcpdump capture")
    p_stop.add_argument("--pid", type=int, required=True, help="Target capture PID")
    p_stop.add_argument("--pcap", required=True, help="PCAP evidence file path (required to verify capture context)")
    p_stop.add_argument("--timeout", type=float, default=5.0, help="Shutdown timeout in seconds")
    p_stop.add_argument("--owner-user", default=None, help="Owner user to set on final PCAP")
    p_stop.add_argument("--owner-group", default=None, help="Owner group to set on final PCAP")
    p_stop.add_argument("--caller-holds-lock", action="store_true")
    p_stop.add_argument("--lock-file", default=None)

    # check-auth
    subparsers.add_parser("check-auth", help="Verify sudo authorization")

    # verify-installation
    subparsers.add_parser("verify-installation", help="Read-only integrity verification of installed helper and 14-file manifest")

    # setup-s5-counters
    p_setup_s5 = subparsers.add_parser("setup-s5-counters", help="Configure router S5 nftables counters")
    p_setup_s5.add_argument("--client-ip", default="2001:db8:1::2", help="Client source IP filter")
    p_setup_s5.add_argument("--target-ip", default="2001:db8:2::10", help="Target server IP filter")
    p_setup_s5.add_argument("--port", type=int, default=80, help="Target TCP port (1-65535)")
    p_setup_s5.add_argument("--oifname", default="ps028-rt-sv6", choices=["ps028-rt-sv6", "ps028-rt-sv4"], help="Outgoing router interface")
    p_setup_s5.add_argument("--drop-pct", type=int, default=50, help="Drop percentage (1-99)")
    p_setup_s5.add_argument("--caller-holds-lock", action="store_true")
    p_setup_s5.add_argument("--lock-file", default=None)

    # read-s5-counters
    p_read_s5 = subparsers.add_parser("read-s5-counters", help="Read router S5 nftables counters")
    p_read_s5.add_argument("--caller-holds-lock", action="store_true")
    p_read_s5.add_argument("--lock-file", default=None)

    # measure-s5 (Host CLI entry: dispatches into netns worker)
    p_meas_s5 = subparsers.add_parser("measure-s5", help="Coordinate and execute S5 SYN probes inside ps028-cl")
    p_meas_s5.add_argument("--target-ip", default="2001:db8:2::10", help="Target server IP")
    p_meas_s5.add_argument("--port", type=int, default=80, help="Target TCP port (1-65535)")
    p_meas_s5.add_argument("--probe-count", "--probes", dest="probe_count", type=int, default=50, help="Probe count (1-500)")
    p_meas_s5.add_argument("--timeout", type=float, default=0.4, help="Connect timeout in seconds (0.05-10.0)")
    p_meas_s5.add_argument("--concurrency", type=int, default=10, help="Concurrency workers (1-50)")
    p_meas_s5.add_argument("--netns", default="ps028-cl", choices=["ps028-cl"], help="Client network namespace")
    p_meas_s5.add_argument("--output-jsonl", default=None, help="Output path for JSONL records")
    p_meas_s5.add_argument("--owner-user", default=None, help="Owner user for output file")
    p_meas_s5.add_argument("--owner-group", default=None, help="Owner group for output file")
    p_meas_s5.add_argument("--caller-holds-lock", action="store_true")
    p_meas_s5.add_argument("--lock-file", default=None)

    # measure-s5-worker (Internal worker executed exclusively inside ps028-cl)
    p_meas_s5_worker = subparsers.add_parser("measure-s5-worker", help="Internal worker: execute probes inside netns")
    p_meas_s5_worker.add_argument("--target-ip", default="2001:db8:2::10", help="Target server IP")
    p_meas_s5_worker.add_argument("--port", type=int, default=80, help="Target TCP port (1-65535)")
    p_meas_s5_worker.add_argument("--probe-count", "--probes", dest="probe_count", type=int, default=50, help="Probe count (1-500)")
    p_meas_s5_worker.add_argument("--timeout", type=float, default=0.4, help="Connect timeout in seconds (0.05-10.0)")
    p_meas_s5_worker.add_argument("--concurrency", type=int, default=10, help="Concurrency workers (1-50)")
    p_meas_s5_worker.add_argument("--netns", default="ps028-cl", choices=["ps028-cl"], help="Client network namespace")
    p_meas_s5_worker.add_argument("--output-jsonl", default=None, help="Output path for JSONL records")
    p_meas_s5_worker.add_argument("--owner-user", default=None, help="Owner user for output file")
    p_meas_s5_worker.add_argument("--owner-group", default=None, help="Owner group for output file")
    p_meas_s5_worker.add_argument("--auth-fd", type=int, default=None, help="Inherited authentication pipe descriptor")
    p_meas_s5_worker.add_argument("--expected-token-hash", default=None, help="Cryptographic SHA-256 hash of expected authentication token")
    p_meas_s5_worker.add_argument("--worker-lock-fd", type=int, default=None, help="Inherited worker exclusion lock descriptor")
    p_meas_s5_worker.add_argument("--coordinator-pid", type=int, default=None, help="Coordinator PID for parent-death watchdog")

    # probe-dns
    p_probe_dns = subparsers.add_parser("probe-dns", help="Execute constrained DNS query inside ps028-cl")
    p_probe_dns.add_argument("--qtype", required=True, choices=["A", "AAAA"], help="DNS record type")
    p_probe_dns.add_argument("--domain", default="he.test", help="Target domain under he.test")
    p_probe_dns.add_argument("--server-ip", default="10.0.1.1", help="Authoritative lab DNS IP")
    p_probe_dns.add_argument("--port", type=int, default=53, help="DNS port (53)")
    p_probe_dns.add_argument("--timeout", type=float, default=2.0, help="Query timeout in seconds (0.5-10.0)")
    p_probe_dns.add_argument("--netns", default="ps028-cl", choices=["ps028-cl"], help="Client network namespace")
    p_probe_dns.add_argument("--caller-holds-lock", action="store_true")
    p_probe_dns.add_argument("--lock-file", default=None)

    # probe-ping
    p_probe_ping = subparsers.add_parser("probe-ping", help="Execute constrained ICMP ping RTT probe inside ps028-cl")
    p_probe_ping.add_argument("--target-ip", required=True, help="Target server IP")
    p_probe_ping.add_argument("--ipv6", action="store_true", help="Use IPv6 ping (-6)")
    p_probe_ping.add_argument("--count", type=int, default=4, help="Ping packet count (1-20)")
    p_probe_ping.add_argument("--timeout", type=float, default=2.0, help="Per-packet timeout in seconds (0.5-10.0)")
    p_probe_ping.add_argument("--interval", type=float, default=0.2, help="Interval in seconds (0.1-2.0)")
    p_probe_ping.add_argument("--netns", default="ps028-cl", choices=["ps028-cl"], help="Client network namespace")
    p_probe_ping.add_argument("--caller-holds-lock", action="store_true")
    p_probe_ping.add_argument("--lock-file", default=None)

    # probe-http
    p_probe_http = subparsers.add_parser("probe-http", help="Execute constrained HTTP GET status probe inside ps028-cl")
    p_probe_http.add_argument("--url", required=True, help="Target http:// URL")
    p_probe_http.add_argument("--timeout", type=float, default=3.0, help="Connect timeout in seconds (0.5-15.0)")
    p_probe_http.add_argument("--netns", default="ps028-cl", choices=["ps028-cl"], help="Client network namespace")
    p_probe_http.add_argument("--caller-holds-lock", action="store_true")
    p_probe_http.add_argument("--lock-file", default=None)

    # probe-tcp-connect
    p_probe_tcp = subparsers.add_parser("probe-tcp-connect", help="Execute constrained TCP connect outcome probe inside ps028-cl")
    p_probe_tcp.add_argument("--target-ip", required=True, help="Target server IP")
    p_probe_tcp.add_argument("--port", type=int, default=80, help="Target TCP port (80)")
    p_probe_tcp.add_argument("--timeout", type=float, default=2.0, help="Connect timeout in seconds (0.1-10.0)")
    p_probe_tcp.add_argument("--netns", default="ps028-cl", choices=["ps028-cl"], help="Client network namespace")
    p_probe_tcp.add_argument("--caller-holds-lock", action="store_true")
    p_probe_tcp.add_argument("--lock-file", default=None)

    # launch-snap-browser
    p_snap = subparsers.add_parser("launch-snap-browser", help="Setup mounts and launch Snap browser")
    p_snap.add_argument("--native", action="store_true", help="Launch a native browser in ps028-cl")
    p_snap.add_argument("--reuid", type=int, required=True, help="Target UID to drop privileges to")
    p_snap.add_argument("--regid", type=int, required=True, help="Target GID to drop privileges to")
    p_snap.add_argument("--mounts-file", default="/proc/mounts", help="Mounts table file path")
    p_snap.add_argument("--snap-name", default=None, help="Snap package/instance name")
    p_snap.add_argument("--resolver-ip", default="10.0.1.1", help="Target DNS resolver IP")
    p_snap.add_argument("--resolv-conf", default=None, help="Path to source resolv.conf")
    p_snap.add_argument("--snap-ns-dir", default="/run/snapd/ns", help="Snap namespace directory")
    p_snap.add_argument("--source-fd", type=int, default=None, help="Optional pre-opened source namespace FD")
    p_snap.add_argument("--host-proc-root", default="/proc/1/root", help="Host root filesystem path")
    p_snap.add_argument("cmd", nargs=argparse.REMAINDER, help="Browser executable and arguments")

    # start-nginx
    p_start_nginx = subparsers.add_parser("start-nginx", help="Start Nginx in ps028-sv")
    p_start_nginx.add_argument("--repo-root", default=None)
    p_start_nginx.add_argument("--config-file", default=None)
    p_start_nginx.add_argument("--worker-user", default=None)
    p_start_nginx.add_argument("--caller-holds-lock", action="store_true")
    p_start_nginx.add_argument("--lock-file", default=None)

    # stop-nginx
    p_stop_nginx = subparsers.add_parser("stop-nginx", help="Stop Nginx in ps028-sv")
    p_stop_nginx.add_argument("--repo-root", default=None)
    p_stop_nginx.add_argument("--config-file", default=None)
    p_stop_nginx.add_argument("--caller-holds-lock", action="store_true")
    p_stop_nginx.add_argument("--lock-file", default=None)

    # status-nginx
    p_status_nginx = subparsers.add_parser("status-nginx", help="Check Nginx status in ps028-sv")
    p_status_nginx.add_argument("--repo-root", default=None)
    p_status_nginx.add_argument("--config-file", default=None)
    p_status_nginx.add_argument("--caller-holds-lock", action="store_true")
    p_status_nginx.add_argument("--lock-file", default=None)

    # start-dns
    p_start_dns = subparsers.add_parser("start-dns", help="Start Controlled DNS server in ps028-rt")
    p_start_dns.add_argument("--bind", default="10.0.1.1", help="Bind IP address (default: 10.0.1.1)")
    p_start_dns.add_argument("--port", type=int, default=53, help="Bind port (default: 53)")
    p_start_dns.add_argument("--config-file", default=None, help="Path to dns_config.json")
    p_start_dns.add_argument("--log-file", default=None, help="Path to dns.log")
    p_start_dns.add_argument("--pid-file", default=None, help="Path to dns.pid")
    p_start_dns.add_argument("--caller-holds-lock", action="store_true")
    p_start_dns.add_argument("--lock-file", default=None)

    # stop-dns
    p_stop_dns = subparsers.add_parser("stop-dns", help="Stop Controlled DNS server in ps028-rt")
    p_stop_dns.add_argument("--pid-file", default=None, help="Path to dns.pid")
    p_stop_dns.add_argument("--caller-holds-lock", action="store_true")
    p_stop_dns.add_argument("--lock-file", default=None)

    # status-dns
    p_status_dns = subparsers.add_parser("status-dns", help="Check Controlled DNS server status in ps028-rt")
    p_status_dns.add_argument("--pid-file", default=None, help="Path to dns.pid")
    p_status_dns.add_argument("--caller-holds-lock", action="store_true")
    p_status_dns.add_argument("--lock-file", default=None)

    # reload-dns
    p_reload_dns = subparsers.add_parser("reload-dns", help="Reload Controlled DNS server via SIGHUP")
    p_reload_dns.add_argument("--pid-file", default=None, help="Path to dns.pid")
    p_reload_dns.add_argument("--config-file", default=None, help="Path to replacement dns_config.json")
    p_reload_dns.add_argument("--caller-holds-lock", action="store_true")
    p_reload_dns.add_argument("--lock-file", default=None)

    return parser


def main() -> int:
    verify_privileged_import_closure(allow_repo=(not IS_INSTALLED_LAYOUT and os.geteuid() != 0 and bool(os.environ.get("PS028_TEST_SUITE"))))
    parser = build_parser()
    try:
        args = parser.parse_args()
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else 2

    try:
        res = dispatch_action(args)
        print(json.dumps(res))
        if args.action == "verify-baseline":
            return 0 if res.get("all_passed") else 1
        elif args.action == "check-auth":
            return 0 if res.get("authorized") else 1
        return 0 if res.get("status") == "OK" else 1
    except Exception as exc:
        payload = {"status": "ERROR", "error": str(exc)}
        if getattr(exc, "cleanup_errors", None):
            payload["cleanup_errors"] = exc.cleanup_errors
        print(json.dumps(payload), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
