"""Authenticated two-tier Post-Confirmatory Reanalysis Gateway (RACOG v0.3).

Separates:
  - Tier 1: Isolated python3 -I subprocess authentication against an immutable
            checkout of the original acquisition commit (53311a7), running the
            unmodified authenticate_frozen_contract(synthetic_fixture_mode=False)
            and all authenticate_pool_manifest() checks plus original output SHA-256
            and exit-code preservation checks.
  - Tier 2: Corrected repository commit/tree integrity, ancestry/delta confinement,
            complete tracked-source closure, Python/dependency/TShark identity
            verification, and import-shadowing sys.path auditing.
  - Mechanism B: Independently reviewed authorization-document SHA-256 verification
            against an out-of-band expected digest, rejecting self-asserted approvals
            and unapproved proposals, never emitting original prospective pass.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from research.racog.dns_extractor import extract_dns_readiness
from research.racog.prospective_analysis import (
    _AuthenticatedProspectiveState,
    _execute_authenticated_scientific_core,
)
from research.racog.prospective_common import (
    DEFAULT_INVENTORY_PATH,
    HEX64_RE,
    atomic_write_json,
    collect_racog_source_hashes,
    compute_sha256,
    resolve_confined_path,
    validate_safe_output_dir,
)
from research.racog.tcp_extractor import extract_tcp_evidence

REANALYSIS_PASSED = "RACOG_V0_3_POST_CONFIRMATORY_REANALYSIS_PASSED"
REANALYSIS_FAILED = "RACOG_V0_3_POST_CONFIRMATORY_REANALYSIS_FAILED"
REANALYSIS_BLOCKED = "RACOG_V0_3_POST_CONFIRMATORY_REANALYSIS_BLOCKED"
FORBIDDEN_ORIGINAL_PASS_VERDICT = "RACOG_V0_3_VALIDATED_WITHIN_DECLARED_SCOPE"

AUTH_SCHEMA_VERSION = "racog-post-confirmatory-reanalysis-auth/v2"
APPROVED_STATUS = "APPROVED_FOR_POST_CONFIRMATORY_REANALYSIS"
PROPOSAL_STATUS = "UNAPPROVED_PROPOSAL_DO_NOT_EXECUTE"

ORIGINAL_ACQUISITION_COMMIT = "53311a7b9efb5fc4f1bed0d2d89b7defe1daa60e"
ORIGINAL_ACQUISITION_TREE = "f463dabc71048cbecd90bb8253663b244f1b0cde"
ORIGINAL_CONTRACT_SHA256 = "d66ad9f228f9f8fe3e406212f5b41daae705037db8e6ad3d571ecc6a922ff6df"
ORIGINAL_INVENTORY_SHA256 = "20491511ae570a7ed02595a52f77207487baf0a42b41c58800b06b569a03695c"
ORIGINAL_PILOT_MANIFEST_SHA256 = "b17d2822a7031cfc789d99e24d1fe07a36061d2afd6124d2e17c02d87e0a5fa2"
ORIGINAL_CALIBRATION_MANIFEST_SHA256 = "63b11c4c27aed5a01dfa862569864e36e78f6d53f9e68580e8bc5361aa13716d"
ORIGINAL_CONFIRMATORY_MANIFEST_SHA256 = "31b6e001d051fb7ff2f9da7358a81378c8b775e99c278c96cef3e673c7d70372"
ORIGINAL_ACCEPTANCE_JSON_SHA256 = "38a18068b8c7efbf5665de427d6502d6da52a7dc2c5265ee8f0fa6a6eba0e27a"
ORIGINAL_PROSP_SHA256SUMS_SHA256 = "27be90d22578bc2705e4694de16ab833be9cd7e577c82d3e26893b6804693e2b"
ORIGINAL_PILOT_SHA256SUMS_SHA256 = "20fb20328e2b38b3450a6a8900d1ef1cb9dd1162a771c491c213a65372a65248"
ORIGINAL_CALIBRATION_SHA256SUMS_SHA256 = "04d93210bd0bcae1d307c02910d929b874ad60989af4c3c05d37faaa06b95c92"
ORIGINAL_CONFIRMATORY_SHA256SUMS_SHA256 = "d8af2a87f0be1b2501d6f49a1c7605fb034191fedf3052bf6a5c5e4b1c17cddb"
ORIGINAL_RECOVERY_EXIT_CODE_SHA256 = "4355a46b19d348dc2f57c046f8ef63d4538ebb936000f3c9ee954a27460dd865"

AUTHORITATIVE_BOOTSTRAP_ITERS = 2000
AUTHORITATIVE_SEED = 20261205
AUTHORITATIVE_PER_ANALYSIS_CAPS: Dict[str, int] = {
    "calibration": 500,
    "uncertainty_propagation": 200,
    "e1_e8_stratum": 500,
    "recovery": 500,
}

RUNTIME_TRUST_ASSUMPTIONS: Tuple[str, ...] = (
    "Trusted-operator boundary: all in-process Python checks verify repository trees, inputs, outputs, and authorization bindings against accidental drift, tampering outside the runtime, or bypass calls, and do not defend against arbitrary code execution by an already trusted operating-system user account.",
    "OS kernel, libc, shared dynamic libraries loaded by Python and TShark (e.g. libwireshark, libpcap), and root-owned system interpreter paths rely on host OS package integrity rather than in-repo SHA-256 digests.",
    "Pure-Python runtime dependency modules (dnspython, PyYAML) have version strings plus resolved module file SHA-256s recorded, assuming transitive OS/stdlib integrity.",
    "Mechanism B provides tamper-evident binding to an out-of-band reviewed authorization SHA-256 supplied by the invoking maintainer; its strength depends on trusting the invocation channel rather than an asymmetric PKI key.",
)

_SHA256_LINE_RE = re.compile(r"^([0-9a-f]{64})  ([^\x00]+)$")


def _has_symlink_ancestor(path: Path, stop_at: Optional[Path] = None) -> bool:
    """Returns True if `path` or any ancestor (down to `stop_at` or filesystem root) is a symlink."""
    cur = path
    stop_res = stop_at.resolve() if stop_at is not None else None
    while True:
        if cur.is_symlink():
            return True
        if stop_res is not None and cur.resolve() == stop_res:
            return False
        parent = cur.parent
        if parent == cur:
            return False
        cur = parent


def _compute_git_blob_oid(path: Path, *, is_symlink: bool) -> str:
    """Computes Git blob SHA-1 directly from filesystem contents or symlink target."""
    if is_symlink:
        raw = os.readlink(path).encode("utf-8", errors="surrogateescape")
        h = hashlib.sha1(f"blob {len(raw)}\x00".encode("ascii"))
        h.update(raw)
        return h.hexdigest()
    size = os.lstat(path).st_size
    h = hashlib.sha1(f"blob {size}\x00".encode("ascii"))
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

_TIER1_SUBPROCESS_SCRIPT = r"""
import importlib
import json
import sys
from pathlib import Path

cfg = json.loads(sys.argv[1])
orig_root = Path(cfg["orig_checkout"]).resolve()

# Confirm isolated python3 -I execution did not inherit repo/cwd or unsafe paths
for bad in ("", "."):
    if bad in sys.path:
        raise RuntimeError(f"Unsafe relative entry {bad!r} present in isolated sys.path")
for p in list(sys.path):
    if p and (Path(p) / "research" / "racog" / "prospective_common.py").exists():
        raise RuntimeError(f"Shadowing research package pre-present in sys.path entry: {p}")

sys.path.insert(0, str(orig_root))

pc = importlib.import_module("research.racog.prospective_common")
pa = importlib.import_module("research.racog.prospective_analysis")

imported_origins = {}
for mname, mod in list(sys.modules.items()):
    if mname == "research" or mname.startswith("research."):
        mfile = getattr(mod, "__file__", None)
        if mfile:
            resolved = Path(mfile).resolve()
            if not resolved.is_relative_to(orig_root):
                raise RuntimeError(f"Module {mname} imported from outside original checkout: {resolved}")
            imported_origins[mname] = str(resolved)

contract, c_errs = pc.authenticate_frozen_contract(
    Path(cfg["frozen_contract_path"]).resolve(),
    Path(cfg["pilot_dir"]).resolve(),
    Path(cfg["inventory_path"]).resolve(),
    synthetic_fixture_mode=False,
)
inv = json.loads(Path(cfg["inventory_path"]).resolve().read_text(encoding="utf-8"))
expanded = pc.expand_planned_inventory(inv)
seen_ids = {}
seen_shas = {}
exp_commit = (contract or {}).get("candidate_source_commit")

pil_m, pil_e = pc.authenticate_pool_manifest(
    Path(cfg["pilot_dir"]).resolve(), "pilot",
    seen_global_ids=seen_ids, seen_global_shas=seen_shas,
    synthetic_fixture_mode=False, expected_git_commit=exp_commit,
)
cal_m, cal_e = pc.authenticate_pool_manifest(
    Path(cfg["calibration_dir"]).resolve(), "calibration",
    seen_global_ids=seen_ids, seen_global_shas=seen_shas,
    synthetic_fixture_mode=False, expected_git_commit=exp_commit,
)
conf_m, conf_e = pc.authenticate_pool_manifest(
    Path(cfg["confirmatory_dir"]).resolve(), "confirmatory",
    seen_global_ids=seen_ids, seen_global_shas=seen_shas,
    synthetic_fixture_mode=False, expected_git_commit=exp_commit,
)

fc_sha = pc.compute_sha256(Path(cfg["frozen_contract_path"]).resolve())
for lbl, mdata, elist in (("calibration", cal_m, cal_e), ("confirmatory", conf_m, conf_e)):
    if mdata is not None and mdata.get("frozen_contract_sha256") != fc_sha:
        elist.append(f"{lbl}: frozen_contract_sha256 mismatch")

print(json.dumps({
    "contract_errors": c_errs,
    "pilot_errors": pil_e,
    "calibration_errors": cal_e,
    "confirmatory_errors": conf_e,
    "pilot_count": len((pil_m or {}).get("entries", [])),
    "calibration_count": len((cal_m or {}).get("entries", [])),
    "confirmatory_count": len((conf_m or {}).get("entries", [])),
    "confirmatory_cells_count": len(expanded.get("confirmatory_cells", [])),
    "imported_origins": imported_origins,
    "contract_candidate_commit": exp_commit,
}))
"""


def _git_out(repo_dir: Path, *args: str) -> Tuple[int, str, str]:
    proc = subprocess.run(
        ["git", "-C", str(repo_dir), *args],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    return proc.returncode, proc.stdout, proc.stderr


def _collect_tracked_research_hashes(repo_root: Path) -> Tuple[Dict[str, str], List[str]]:
    rc, out, err = _git_out(repo_root, "ls-files", "-z", "research/")
    if rc != 0:
        return {}, [f"git ls-files research/ failed: {err.strip()}"]
    hashes: Dict[str, str] = {}
    errors: List[str] = []
    for rel in sorted(x for x in out.split("\x00") if x):
        p = repo_root / rel
        if not p.is_file() or p.is_symlink():
            errors.append(f"Tracked research path invalid or symlink: {rel}")
            continue
        hashes[rel] = compute_sha256(p)
    return hashes, errors


def verify_git_checkout_integrity(
    checkout_dir: Path,
    *,
    expected_commit: str,
    expected_tree: str,
    label: str = "checkout",
    strict_ignored: bool = True,
) -> Tuple[bool, List[str], Dict[str, Any]]:
    """
    Verifies commit, tree SHA, clean tracked/untracked status, file modes/symlinks,
    and absence of bytecode or import-shadowing artifacts inside `checkout_dir`.
    When `strict_ignored=False` (operational host checkout), pre-existing ignored
    runtime lock/log/cache artifacts under `lab/` are tolerated while tracked/untracked
    changes anywhere and any ignored/bytecode files under `research/` or `tests/` remain fatal.
    """
    errors: List[str] = []
    if not checkout_dir.exists() or not checkout_dir.is_dir() or checkout_dir.is_symlink():
        return False, [f"{label}: directory missing or symlinked: {checkout_dir}"], {}
    if not (checkout_dir / ".git").exists():
        return False, [f"{label}: missing .git metadata in {checkout_dir}"], {}

    rc_h, out_h, err_h = _git_out(checkout_dir, "rev-parse", "HEAD")
    rc_t, out_t, err_t = _git_out(checkout_dir, "rev-parse", "HEAD^{tree}")
    actual_commit = out_h.strip() if rc_h == 0 else ""
    actual_tree = out_t.strip() if rc_t == 0 else ""
    if rc_h != 0 or actual_commit != expected_commit:
        errors.append(f"{label}: HEAD commit mismatch ({actual_commit!r} != {expected_commit!r}) {err_h.strip()}")
    if rc_t != 0 or actual_tree != expected_tree:
        errors.append(f"{label}: HEAD^{{tree}} mismatch ({actual_tree!r} != {expected_tree!r}) {err_t.strip()}")

    status_args = ["status", "--porcelain=v1", "--ignored=matching"] if strict_ignored else ["status", "--porcelain=v1"]
    rc_s, out_s, err_s = _git_out(checkout_dir, *status_args)
    if rc_s != 0:
        errors.append(f"{label}: git status failed: {err_s.strip()}")
    elif out_s.strip():
        dirty_sample = out_s.splitlines()[:6]
        errors.append(f"{label}: checkout has modified/untracked/ignored files: {dirty_sample}")
    if not strict_ignored:
        rc_ri, out_ri, err_ri = _git_out(
            checkout_dir, "status", "--porcelain=v1", "--ignored=matching", "--", "research/", "tests/",
        )
        if rc_ri != 0:
            errors.append(f"{label}: git ignored status failed: {err_ri.strip()}")
        elif out_ri.strip():
            ri_sample = out_ri.splitlines()[:6]
            errors.append(f"{label}: prohibited ignored files under research/tests: {ri_sample}")

    rc_lt, out_lt, err_lt = _git_out(checkout_dir, "ls-tree", "-r", "-z", "HEAD")
    if rc_lt != 0:
        errors.append(f"{label}: git ls-tree failed: {err_lt.strip()}")
    else:
        for rec in out_lt.split("\x00"):
            if not rec:
                continue
            meta, rel = rec.split("\t", 1)
            mode_str, obj_type, blob_oid = meta.split(" ", 2)
            fpath = checkout_dir / rel
            if obj_type != "blob" or mode_str not in ("100644", "100755", "120000"):
                errors.append(f"{label}: unsupported tracked object type/mode {obj_type}/{mode_str} at {rel}")
                continue
            if not fpath.exists() and not fpath.is_symlink():
                errors.append(f"{label}: missing tracked path {rel}")
                continue
            # Check intermediate directory components between checkout_dir and rel are never symlinks
            if _has_symlink_ancestor(fpath.parent, stop_at=checkout_dir):
                errors.append(f"{label}: symlinked parent directory under tracked path {rel}")
                continue
            st = os.lstat(fpath)
            if mode_str == "120000":
                if not stat.S_ISLNK(st.st_mode):
                    errors.append(f"{label}: expected symlink at {rel}")
                    continue
                actual_oid = _compute_git_blob_oid(fpath, is_symlink=True)
                if actual_oid != blob_oid:
                    errors.append(f"{label}: symlink target mismatch at {rel} ({actual_oid} != {blob_oid})")
            else:
                if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                    errors.append(f"{label}: expected regular file at {rel}")
                    continue
                is_exec = bool(st.st_mode & 0o111)
                if mode_str == "100755" and not is_exec:
                    errors.append(f"{label}: expected executable bit at {rel}")
                elif mode_str == "100644" and is_exec:
                    errors.append(f"{label}: unexpected executable bit on 100644 file {rel}")
                actual_oid = _compute_git_blob_oid(fpath, is_symlink=False)
                if actual_oid != blob_oid:
                    errors.append(f"{label}: tracked content mismatch against committed blob at {rel} ({actual_oid} != {blob_oid})")

    # Verify zero bytecode or import-shadowing files under executable python trees
    bytecode_dirs = ("research", "lab", "tests") if strict_ignored else ("research", "tests")
    for sub in bytecode_dirs:
        sub_p = checkout_dir / sub
        if sub_p.is_dir():
            for p in sub_p.rglob("*"):
                if "__pycache__" in p.parts or p.suffix in (".pyc", ".pyo", ".pth"):
                    errors.append(f"{label}: prohibited bytecode/.pth artifact in checkout: {p.relative_to(checkout_dir)}")
                    break
    if not strict_ignored:
        for p in checkout_dir.glob("*.pth"):
            errors.append(f"{label}: prohibited .pth file at checkout root: {p.name}")
        lab_p = checkout_dir / "lab"
        if lab_p.is_dir():
            for p in lab_p.rglob("*.pth"):
                errors.append(f"{label}: prohibited .pth artifact in lab/: {p.relative_to(checkout_dir)}")
                break
    for shadow_name in ("sitecustomize.py", "usercustomize.py", "dns.py", "yaml.py"):
        if (checkout_dir / shadow_name).exists() or (checkout_dir / "research" / shadow_name).exists():
            errors.append(f"{label}: prohibited shadowing module {shadow_name}")

    tracked_research, tr_errs = _collect_tracked_research_hashes(checkout_dir)
    errors.extend(tr_errs)
    racog_hashes = collect_racog_source_hashes(checkout_dir)
    info = {
        "commit": actual_commit,
        "tree": actual_tree,
        "tracked_research_sha256s": tracked_research,
        "racog_source_sha256s": racog_hashes,
    }
    return len(errors) == 0, errors, info


def audit_runtime_sys_path(
    repo_root: Path,
    *,
    sys_path_entries: Optional[Sequence[str]] = None,
    allowed_runtime_root: Optional[Path] = None,
) -> Tuple[bool, List[str]]:
    """Checks `sys.path` for empty entries, world-writable directories, or module shadowing."""
    entries = list(sys.path if sys_path_entries is None else sys_path_entries)
    allowed = {repo_root.resolve()}
    if allowed_runtime_root is not None:
        allowed.add(allowed_runtime_root.resolve())
    errors: List[str] = []
    shadow_targets = ("research", "lab", "dns", "yaml", "sitecustomize.py", "usercustomize.py")
    for idx, raw in enumerate(entries):
        if raw in ("", "."):
            errors.append(f"Unsafe relative sys.path[{idx}] entry {raw!r}")
            continue
        p = Path(raw)
        if not p.exists():
            continue
        p_res = p.resolve()
        if p.is_symlink():
            errors.append(f"Symlinked sys.path[{idx}] entry rejected: {raw}")
            continue
        if p_res.is_dir():
            st = os.stat(p_res)
            if (st.st_mode & stat.S_IWOTH) and not ((st.st_mode & stat.S_ISVTX) and st.st_uid == 0):
                errors.append(f"World-writable sys.path[{idx}] directory rejected: {p_res}")
                continue
            if p_res not in allowed:
                for sh in shadow_targets:
                    cand_pkg = p_res / sh
                    cand_py = p_res / f"{sh}.py" if "." not in sh else p_res / sh
                    if sh in ("research", "lab") and (cand_pkg.exists() or cand_py.exists()):
                        errors.append(f"Shadowing {sh} found in external sys.path[{idx}]={p_res}")
                    elif sh in ("sitecustomize.py", "usercustomize.py") and (p_res / sh).exists():
                        if not str(p_res).startswith("/usr/"):
                            errors.append(f"Unexpected {sh} in sys.path[{idx}]={p_res}")
    return len(errors) == 0, errors


def collect_tshark_identity(tshark_bin: Optional[str] = None) -> Tuple[Optional[Dict[str, str]], Optional[str]]:
    resolved_bin = tshark_bin or shutil.which("tshark")
    if not resolved_bin:
        return None, "Required tshark binary not found in PATH"
    tp = Path(resolved_bin)
    if not tp.is_file():
        return None, f"tshark path is not a regular file: {resolved_bin}"
    real_tp = tp.resolve()
    proc = subprocess.run([str(real_tp), "--version"], capture_output=True, text=True, check=False)
    if proc.returncode != 0 or not proc.stdout.strip():
        return None, f"tshark --version failed (rc={proc.returncode}): {proc.stderr.strip()}"
    return {
        "tshark_path": str(tp),
        "tshark_realpath": str(real_tp),
        "tshark_sha256": compute_sha256(real_tp),
        "tshark_version": proc.stdout.splitlines()[0].strip(),
    }, None


def collect_executable_closure(
    repo_root: Path,
    *,
    expected_commit: Optional[str] = None,
    expected_tree: Optional[str] = None,
    tshark_bin: Optional[str] = None,
    python_exe: Optional[str] = None,
    sys_path_entries: Optional[Sequence[str]] = None,
    allowed_runtime_root: Optional[Path] = None,
) -> Tuple[Optional[Dict[str, Any]], List[str]]:
    """Captures and checks complete git/source/dependency/TShark/interpreter closure."""
    errors: List[str] = []
    rc_h, out_h, _ = _git_out(repo_root, "rev-parse", "HEAD")
    rc_t, out_t, _ = _git_out(repo_root, "rev-parse", "HEAD^{tree}")
    commit_sha = out_h.strip() if rc_h == 0 else ""
    tree_sha = out_t.strip() if rc_t == 0 else ""
    if expected_commit is not None and commit_sha != expected_commit:
        errors.append(f"Corrected commit mismatch ({commit_sha!r} != {expected_commit!r})")
    if expected_tree is not None and tree_sha != expected_tree:
        errors.append(f"Corrected tree mismatch ({tree_sha!r} != {expected_tree!r})")

    ok_ck, ck_errs, ck_info = verify_git_checkout_integrity(
        repo_root,
        expected_commit=expected_commit or commit_sha,
        expected_tree=expected_tree or tree_sha,
        label="corrected_checkout",
        strict_ignored=False,
    )
    if not ok_ck:
        errors.extend(ck_errs)

    ok_sp, sp_errs = audit_runtime_sys_path(
        repo_root, sys_path_entries=sys_path_entries, allowed_runtime_root=allowed_runtime_root,
    )
    if not ok_sp:
        errors.extend(sp_errs)

    tshark_id, t_err = collect_tshark_identity(tshark_bin)
    if t_err or tshark_id is None:
        errors.append(t_err or "tshark verification failed")

    py_path = Path(python_exe or sys.executable).resolve()
    py_sha = compute_sha256(py_path) if py_path.is_file() else ""
    req_lock = repo_root / "requirements.lock"
    sys_pkgs = repo_root / "lab" / "system_packages.txt"
    if not req_lock.is_file() or not sys_pkgs.is_file():
        errors.append("Missing requirements.lock or lab/system_packages.txt")

    module_root = (allowed_runtime_root or repo_root).resolve()
    pkg_closure: Dict[str, Any] = {}
    for pkg_name, mod_name in (("dnspython", "dns"), ("PyYAML", "yaml")):
        try:
            ver = importlib.metadata.version(pkg_name)
            mod = __import__(mod_name)
            mfile = getattr(mod, "__file__", None)
            mreal = str(Path(mfile).resolve()) if mfile else None
            if mreal and (Path(mreal).is_relative_to(repo_root.resolve()) or Path(mreal).is_relative_to(module_root)):
                errors.append(f"Dependency {mod_name} shadowed inside repo: {mreal}")
            pkg_closure[pkg_name] = {
                "version": ver,
                "module_realpath": mreal,
                "module_sha256": compute_sha256(Path(mreal)) if (mreal and Path(mreal).is_file()) else None,
            }
        except Exception as exc:
            errors.append(f"Required package {pkg_name} unavailable: {exc}")

    # Confirm loaded research modules come strictly from module_root (repo_root in production)
    loaded_research: Dict[str, str] = {}
    for mname, mod in list(sys.modules.items()):
        if mname == "research" or mname.startswith("research."):
            mf = getattr(mod, "__file__", None)
            if mf:
                rmf = Path(mf).resolve()
                if not rmf.is_relative_to(module_root):
                    errors.append(f"Loaded module {mname} originated outside repo_root: {rmf}")
                loaded_research[mname] = str(rmf)

    if errors or tshark_id is None:
        return None, errors

    closure = {
        "commit": commit_sha,
        "tree": tree_sha,
        "racog_source_sha256s": ck_info["racog_source_sha256s"],
        "tracked_research_sha256s": ck_info["tracked_research_sha256s"],
        "requirements_lock_sha256": compute_sha256(req_lock),
        "system_packages_sha256": compute_sha256(sys_pkgs),
        "python_version": sys.version.split()[0],
        "python_executable": str(py_path),
        "python_executable_sha256": py_sha,
        "tshark": tshark_id,
        "packages": pkg_closure,
        "loaded_research_origins": loaded_research,
        "runtime_trust_assumptions": list(RUNTIME_TRUST_ASSUMPTIONS),
    }
    return closure, []


def verify_checksum_inventory(
    root_dir: Path,
    sums_path: Path,
    *,
    label: str,
    expected_sums_sha256: Optional[str] = None,
) -> Tuple[bool, List[str], Dict[str, Any]]:
    """
    Strictly verifies every entry of a `SHA256SUMS` inventory inside `root_dir`.
    Rejects symlinked roots/ancestors/files, path escapes, backslashes, NULs,
    duplicate paths, malformed lines, missing files, and digest mismatches.
    """
    errors: List[str] = []
    if not root_dir.exists() or not root_dir.is_dir() or _has_symlink_ancestor(root_dir):
        return False, [f"{label}: missing, non-directory, or symlinked root/ancestor: {root_dir}"], {}
    if not sums_path.exists() or not sums_path.is_file() or _has_symlink_ancestor(sums_path):
        return False, [f"{label}: missing or symlinked SHA256SUMS inventory: {sums_path}"], {}

    root_res = root_dir.resolve()
    sums_res = sums_path.resolve()
    if not sums_res.is_relative_to(root_res):
        return False, [f"{label}: SHA256SUMS inventory resides outside root_dir: {sums_res}"], {}

    actual_sums_sha = compute_sha256(sums_res)
    if expected_sums_sha256 is not None and actual_sums_sha != expected_sums_sha256:
        errors.append(f"{label}: SHA256SUMS inventory digest mismatch ({actual_sums_sha} != {expected_sums_sha256})")

    file_hashes: Dict[str, str] = {}
    lines = sums_res.read_text(encoding="utf-8").splitlines()
    for lineno, line in enumerate(lines, start=1):
        if not line:
            errors.append(f"{label}: blank line {lineno} in {sums_path.name}")
            continue
        m = _SHA256_LINE_RE.match(line)
        if not m:
            errors.append(f"{label}: malformed SHA256SUMS line {lineno}: {line!r}")
            continue
        digest, rel = m.group(1), m.group(2)
        if "\\" in rel or rel.startswith("/") or rel.startswith("./"):
            errors.append(f"{label}: unsafe path formatting at line {lineno}: {rel!r}")
            continue
        if rel in file_hashes:
            errors.append(f"{label}: duplicate SHA256SUMS entry at line {lineno}: {rel}")
            continue
        target, p_err = resolve_confined_path(root_res, rel, label=f"{label}:{rel}")
        if p_err or target is None:
            errors.append(p_err or f"{label}: invalid path {rel}")
            continue
        if not target.is_file() or (root_res / rel).is_symlink():
            errors.append(f"{label}: missing regular file for inventory entry {rel}")
            continue
        actual_f = compute_sha256(target)
        if actual_f != digest:
            errors.append(f"{label}: file digest mismatch for {rel} ({actual_f} != {digest})")
        file_hashes[rel] = actual_f

    if not file_hashes and not errors:
        errors.append(f"{label}: SHA256SUMS inventory is empty: {sums_path}")

    return len(errors) == 0, errors, {
        "sums_sha256": actual_sums_sha,
        "entry_count": len(file_hashes),
        "file_sha256s": file_hashes,
    }


def verify_original_outputs_preservation(
    *,
    orig_results_dir: Path,
    orig_recovery_dir: Optional[Path],
    expected_acceptance_sha256: Optional[str],
    expected_sums_sha256: Optional[str],
    expected_recovery_exit_code_sha256: Optional[str] = ORIGINAL_RECOVERY_EXIT_CODE_SHA256,
    expected_verdict: str = "RACOG_V0_3_VALIDATION_FAILED",
    expected_exit_code: int = 1,
) -> Tuple[bool, List[str], Dict[str, Any]]:
    """
    Verifies preserved original scientific outputs, SHA256SUMS inventory, verdict,
    mandatory recovery directory, and actual recorded exit code 1 (never substituting defaults).
    """
    errors: List[str] = []
    if not orig_results_dir.is_dir() or _has_symlink_ancestor(orig_results_dir):
        return False, [f"Missing or symlinked orig_results_dir/ancestor: {orig_results_dir}"], {}

    sums_path = orig_results_dir / "SHA256SUMS"
    acc_path = orig_results_dir / "racog_validation_acceptance.json"
    ok_inv, inv_errs, inv_info = verify_checksum_inventory(
        orig_results_dir,
        sums_path,
        label="orig_results",
        expected_sums_sha256=expected_sums_sha256,
    )
    if not ok_inv:
        errors.extend(inv_errs)

    actual_acc_sha = ""
    if not acc_path.is_file() or _has_symlink_ancestor(acc_path):
        errors.append(f"Missing or symlinked racog_validation_acceptance.json: {acc_path}")
    else:
        actual_acc_sha = compute_sha256(acc_path)
        if expected_acceptance_sha256 is not None and actual_acc_sha != expected_acceptance_sha256:
            errors.append(f"Original acceptance JSON digest mismatch ({actual_acc_sha} != {expected_acceptance_sha256})")
        if "racog_validation_acceptance.json" not in inv_info.get("file_sha256s", {}):
            errors.append("Original SHA256SUMS missing racog_validation_acceptance.json entry")
        try:
            acc_obj = json.loads(acc_path.read_text(encoding="utf-8"))
            if acc_obj.get("verdict") != expected_verdict:
                errors.append(f"Original verdict mismatch ({acc_obj.get('verdict')!r} != {expected_verdict!r})")
        except Exception as exc:
            errors.append(f"Corrupt original acceptance JSON: {exc}")

    parsed_exit_code: Optional[int] = None
    actual_ec_sha = ""
    if orig_recovery_dir is None:
        errors.append("Missing mandatory orig_recovery_dir for empirical exit-code authentication")
    elif not orig_recovery_dir.is_dir() or _has_symlink_ancestor(orig_recovery_dir):
        errors.append(f"Missing, non-directory, or symlinked orig_recovery_dir/ancestor: {orig_recovery_dir}")
    else:
        ec_path = orig_recovery_dir / "prospective-analysis-exit-code.txt"
        if not ec_path.is_file() or _has_symlink_ancestor(ec_path):
            errors.append(f"Missing or symlinked original exit-code file: {ec_path}")
        else:
            actual_ec_sha = compute_sha256(ec_path)
            if expected_recovery_exit_code_sha256 is not None and actual_ec_sha != expected_recovery_exit_code_sha256:
                errors.append(
                    f"Original recovery exit-code SHA-256 mismatch ({actual_ec_sha} != {expected_recovery_exit_code_sha256})"
                )
            ec_raw = ec_path.read_text(encoding="utf-8").strip()
            if not re.match(r"^-?[0-9]+$", ec_raw):
                errors.append(f"Malformed original exit-code text: {ec_raw!r}")
            else:
                parsed_exit_code = int(ec_raw)
                if parsed_exit_code != expected_exit_code:
                    errors.append(f"Original exit code mismatch ({parsed_exit_code} != {expected_exit_code})")

    if errors or parsed_exit_code is None:
        return False, errors, {}

    return True, [], {
        "verdict": expected_verdict,
        "exit_code": parsed_exit_code,
        "acceptance_json_sha256": actual_acc_sha,
        "sha256sums_sha256": inv_info["sums_sha256"],
        "recovery_exit_code_sha256": actual_ec_sha,
        "file_sha256s": inv_info["file_sha256s"],
    }


def verify_complete_evidence_preservation(
    *,
    pilot_dir: Path,
    calibration_dir: Path,
    confirmatory_dir: Path,
    frozen_contract_path: Path,
    inventory_path: Path,
    orig_results_dir: Path,
    orig_recovery_dir: Optional[Path],
    expected_contract_sha256: Optional[str],
    expected_inventory_sha256: Optional[str],
    expected_manifest_sha256s: Optional[Dict[str, str]],
    expected_pool_sums_sha256s: Optional[Dict[str, str]],
    expected_acceptance_sha256: Optional[str],
    expected_sums_sha256: Optional[str],
    expected_recovery_exit_code_sha256: Optional[str],
) -> Tuple[bool, List[str], Dict[str, Any]]:
    """
    Re-verifies every original input and output evidence file:
      - Pilot, Calibration, Confirmatory SHA256SUMS (every entry)
      - Original scientific output SHA256SUMS + acceptance JSON + verdict
      - Original recovery exit-code file & actual code 1
      - Frozen contract, original inventory, and all three pool manifests
    """
    errors: List[str] = []
    manifest_exp = expected_manifest_sha256s or {}
    pool_sums_exp = expected_pool_sums_sha256s or {}

    for lbl, fp, exp in (
        ("frozen_contract_path", frozen_contract_path, expected_contract_sha256),
        ("inventory_path", inventory_path, expected_inventory_sha256),
    ):
        if not fp.is_file() or _has_symlink_ancestor(fp):
            errors.append(f"Missing or symlinked {lbl}: {fp}")
        elif exp is not None:
            actual = compute_sha256(fp.resolve())
            if actual != exp:
                errors.append(f"{lbl} SHA-256 mismatch ({actual} != {exp})")

    pool_sums_shas: Dict[str, str] = {}
    actual_manifests: Dict[str, str] = {}
    for pname, pdir in (("pilot", pilot_dir), ("calibration", calibration_dir), ("confirmatory", confirmatory_dir)):
        mp = pdir / "manifest.json"
        if not mp.is_file() or _has_symlink_ancestor(mp):
            errors.append(f"{pname}: missing or symlinked manifest.json")
        else:
            msha = compute_sha256(mp.resolve())
            actual_manifests[pname] = msha
            if manifest_exp.get(pname) is not None and msha != manifest_exp[pname]:
                errors.append(f"{pname} manifest SHA-256 mismatch ({msha} != {manifest_exp[pname]})")

        ok_ps, ps_errs, ps_info = verify_checksum_inventory(
            pdir,
            pdir / "SHA256SUMS",
            label=f"{pname}_pool",
            expected_sums_sha256=pool_sums_exp.get(pname),
        )
        if not ok_ps:
            errors.extend(ps_errs)
        else:
            pool_sums_shas[pname] = ps_info["sums_sha256"]
            if "manifest.json" not in ps_info["file_sha256s"]:
                errors.append(f"{pname}_pool: SHA256SUMS missing manifest.json entry")

    ok_out, out_errs, out_info = verify_original_outputs_preservation(
        orig_results_dir=orig_results_dir,
        orig_recovery_dir=orig_recovery_dir,
        expected_acceptance_sha256=expected_acceptance_sha256,
        expected_sums_sha256=expected_sums_sha256,
        expected_recovery_exit_code_sha256=expected_recovery_exit_code_sha256,
    )
    if not ok_out:
        errors.extend(out_errs)

    if errors:
        return False, errors, {}

    return True, [], {
        "frozen_contract_sha256": compute_sha256(frozen_contract_path.resolve()),
        "inventory_sha256": compute_sha256(inventory_path.resolve()),
        "original_manifests_sha256": actual_manifests,
        "original_pool_sha256sums_sha256": pool_sums_shas,
        "original_scientific_outputs": out_info,
    }


def prepare_isolated_original_checkout(
    repo_root: Path,
    dest_dir: Path,
    *,
    orig_commit: str,
    orig_tree: str,
) -> Tuple[Optional[Path], List[str]]:
    """Clones `repo_root` with --no-hardlinks to `dest_dir` at `orig_commit` and verifies its integrity."""
    r1 = subprocess.run(
        ["git", "clone", "--no-hardlinks", "--no-checkout", str(repo_root.resolve()), str(dest_dir)],
        capture_output=True, text=True, timeout=60, check=False,
    )
    if r1.returncode != 0:
        return None, [f"Failed isolated git clone of original commit: {r1.stderr.strip()}"]
    r2 = subprocess.run(
        ["git", "-C", str(dest_dir), "checkout", "--detach", orig_commit],
        capture_output=True, text=True, timeout=60, check=False,
    )
    if r2.returncode != 0:
        return None, [f"Failed checking out original commit {orig_commit}: {r2.stderr.strip()}"]
    ok, errs, _ = verify_git_checkout_integrity(
        dest_dir, expected_commit=orig_commit, expected_tree=orig_tree, label="original_checkout",
    )
    if not ok:
        return None, errs
    return dest_dir, []


def authenticate_original_tier1(
    *,
    repo_root: Path,
    pilot_dir: Path,
    calibration_dir: Path,
    confirmatory_dir: Path,
    frozen_contract_path: Path,
    orig_results_dir: Path,
    orig_recovery_dir: Optional[Path] = None,
    inventory_path: Path = DEFAULT_INVENTORY_PATH,
    orig_commit: str = ORIGINAL_ACQUISITION_COMMIT,
    orig_tree: str = ORIGINAL_ACQUISITION_TREE,
    expected_contract_sha256: Optional[str] = ORIGINAL_CONTRACT_SHA256,
    expected_inventory_sha256: Optional[str] = ORIGINAL_INVENTORY_SHA256,
    expected_manifest_sha256s: Optional[Dict[str, str]] = None,
    expected_pool_sums_sha256s: Optional[Dict[str, str]] = None,
    expected_acceptance_sha256: Optional[str] = ORIGINAL_ACCEPTANCE_JSON_SHA256,
    expected_sums_sha256: Optional[str] = ORIGINAL_PROSP_SHA256SUMS_SHA256,
    expected_recovery_exit_code_sha256: Optional[str] = ORIGINAL_RECOVERY_EXIT_CODE_SHA256,
    expected_pilot_count: int = 270,
    expected_calibration_count: int = 1120,
    expected_confirmatory_count: int = 960,
    expected_confirmatory_cells: int = 38,
    original_checkout_dir: Optional[Path] = None,
    python_exe: Optional[str] = None,
) -> Tuple[bool, List[str], Dict[str, Any]]:
    """
    Runs Tier 1 original-source authentication in an isolated `python3 -I -B` subprocess
    against a verified checkout of `orig_commit` using `synthetic_fixture_mode=False`,
    paired with complete pre-execution evidence and recovery exit-code preservation checks.
    """
    errors: List[str] = []
    manifest_shas_expected = expected_manifest_sha256s if expected_manifest_sha256s is not None else {
        "pilot": ORIGINAL_PILOT_MANIFEST_SHA256,
        "calibration": ORIGINAL_CALIBRATION_MANIFEST_SHA256,
        "confirmatory": ORIGINAL_CONFIRMATORY_MANIFEST_SHA256,
    }
    pool_sums_shas_expected = expected_pool_sums_sha256s if expected_pool_sums_sha256s is not None else {
        "pilot": ORIGINAL_PILOT_SHA256SUMS_SHA256,
        "calibration": ORIGINAL_CALIBRATION_SHA256SUMS_SHA256,
        "confirmatory": ORIGINAL_CONFIRMATORY_SHA256SUMS_SHA256,
    }

    for lbl, dp, is_dir in (
        ("pilot_dir", pilot_dir, True),
        ("calibration_dir", calibration_dir, True),
        ("confirmatory_dir", confirmatory_dir, True),
        ("frozen_contract_path", frozen_contract_path, False),
        ("inventory_path", inventory_path, False),
    ):
        if _has_symlink_ancestor(dp) or (is_dir and not dp.is_dir()) or (not is_dir and not dp.is_file()):
            errors.append(f"Tier1 missing or symlinked {lbl}: {dp}")

    if len({pilot_dir.resolve(), calibration_dir.resolve(), confirmatory_dir.resolve()}) != 3:
        errors.append("Tier1 pilot, calibration, and confirmatory directories must be distinct")

    ok_pres, pres_errs, pres_info = verify_complete_evidence_preservation(
        pilot_dir=pilot_dir,
        calibration_dir=calibration_dir,
        confirmatory_dir=confirmatory_dir,
        frozen_contract_path=frozen_contract_path,
        inventory_path=inventory_path,
        orig_results_dir=orig_results_dir,
        orig_recovery_dir=orig_recovery_dir,
        expected_contract_sha256=expected_contract_sha256,
        expected_inventory_sha256=expected_inventory_sha256,
        expected_manifest_sha256s=manifest_shas_expected,
        expected_pool_sums_sha256s=pool_sums_shas_expected,
        expected_acceptance_sha256=expected_acceptance_sha256,
        expected_sums_sha256=expected_sums_sha256,
        expected_recovery_exit_code_sha256=expected_recovery_exit_code_sha256,
    )
    if not ok_pres:
        errors.extend(pres_errs)

    if errors:
        return False, errors, {}

    fc_sha = pres_info["frozen_contract_sha256"]
    inv_sha = pres_info["inventory_sha256"]
    actual_manifests = pres_info["original_manifests_sha256"]
    pool_sums_shas = pres_info["original_pool_sha256sums_sha256"]
    orig_out_info = pres_info["original_scientific_outputs"]

    with tempfile.TemporaryDirectory(prefix="racog_tier1_") as td:
        if original_checkout_dir is not None:
            orig_co = original_checkout_dir
            ok_ck, ck_errs, orig_closure = verify_git_checkout_integrity(
                orig_co, expected_commit=orig_commit, expected_tree=orig_tree, label="original_checkout",
            )
            if not ok_ck:
                return False, ck_errs, {}
        else:
            orig_co, clone_errs = prepare_isolated_original_checkout(
                repo_root, Path(td) / "orig_co", orig_commit=orig_commit, orig_tree=orig_tree,
            )
            if clone_errs or orig_co is None:
                return False, clone_errs, {}
            ok_ck, ck_errs, orig_closure = verify_git_checkout_integrity(
                orig_co, expected_commit=orig_commit, expected_tree=orig_tree, label="original_checkout",
            )
            if not ok_ck:
                return False, ck_errs, {}

        cfg = {
            "orig_checkout": str(orig_co.resolve()),
            "frozen_contract_path": str(frozen_contract_path.resolve()),
            "inventory_path": str(inventory_path.resolve()),
            "pilot_dir": str(pilot_dir.resolve()),
            "calibration_dir": str(calibration_dir.resolve()),
            "confirmatory_dir": str(confirmatory_dir.resolve()),
        }
        proc = subprocess.run(
            [python_exe or sys.executable, "-I", "-B", "-c", _TIER1_SUBPROCESS_SCRIPT, json.dumps(cfg)],
            cwd=str(Path(td)),
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8"},
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        if proc.returncode != 0:
            return False, [f"Tier1 isolated subprocess failed (rc={proc.returncode}): {proc.stderr.strip() or proc.stdout.strip()}"], {}

        try:
            sub_res = json.loads(proc.stdout)
        except Exception as exc:
            return False, [f"Tier1 subprocess emitted invalid JSON: {exc}"], {}

        for key in ("contract_errors", "pilot_errors", "calibration_errors", "confirmatory_errors"):
            errors.extend(f"tier1.{key}: {e}" for e in sub_res.get(key, []))

        if sub_res.get("pilot_count") != expected_pilot_count:
            errors.append(f"Tier1 pilot count mismatch: {sub_res.get('pilot_count')} != {expected_pilot_count}")
        if sub_res.get("calibration_count") != expected_calibration_count:
            errors.append(f"Tier1 calibration count mismatch: {sub_res.get('calibration_count')} != {expected_calibration_count}")
        if sub_res.get("confirmatory_count") != expected_confirmatory_count:
            errors.append(f"Tier1 confirmatory count mismatch: {sub_res.get('confirmatory_count')} != {expected_confirmatory_count}")
        if sub_res.get("confirmatory_cells_count") != expected_confirmatory_cells:
            errors.append(f"Tier1 confirmatory cells mismatch: {sub_res.get('confirmatory_cells_count')} != {expected_confirmatory_cells}")

        ok_after, after_errs, _ = verify_git_checkout_integrity(
            orig_co, expected_commit=orig_commit, expected_tree=orig_tree, label="original_checkout_post",
        )
        if not ok_after:
            errors.extend(after_errs)

    if errors:
        return False, errors, {}

    return True, [], {
        "original_source": {"commit": orig_commit, "tree": orig_tree},
        "frozen_contract_sha256": fc_sha,
        "inventory_sha256": inv_sha,
        "original_manifests_sha256": actual_manifests,
        "original_pool_sha256sums_sha256": pool_sums_shas,
        "original_scientific_outputs": orig_out_info,
        "original_executable_closure": {
            "racog_source_sha256s": orig_closure["racog_source_sha256s"],
            "tracked_research_sha256s": orig_closure["tracked_research_sha256s"],
        },
        "populations": {
            "pilot": sub_res["pilot_count"],
            "calibration": sub_res["calibration_count"],
            "confirmatory": sub_res["confirmatory_count"],
            "confirmatory_cells": sub_res["confirmatory_cells_count"],
        },
        "subprocess_imported_origins": sub_res.get("imported_origins", {}),
    }


def _compute_delta_info(repo_root: Path, orig_commit: str, corr_commit: str) -> Tuple[Dict[str, Any], List[str]]:
    errors: List[str] = []
    rc_a, out_a, err_a = _git_out(repo_root, "rev-list", "--reverse", f"{orig_commit}..{corr_commit}")
    rc_n, out_n, err_n = _git_out(repo_root, "diff", "--name-only", f"{orig_commit}..{corr_commit}")
    rc_d, out_d, err_d = _git_out(repo_root, "diff", f"{orig_commit}..{corr_commit}")
    if rc_a != 0 or rc_n != 0 or rc_d != 0:
        errors.append(f"Failed computing git delta {orig_commit}..{corr_commit}: {err_a or err_n or err_d}")
        return {}, errors
    ancestry = [orig_commit] + [line.strip() for line in out_a.splitlines() if line.strip()]
    changed_paths = sorted(line.strip() for line in out_n.splitlines() if line.strip())
    patch_sha = hashlib.sha256(out_d.encode("utf-8")).hexdigest()
    return {
        "correction_ancestry": ancestry,
        "approved_changed_paths": changed_paths,
        "approved_delta_patch_sha256": patch_sha,
    }, []


def _path_overlaps(candidate: Path, protected: Sequence[Optional[Path]]) -> Optional[Path]:
    c_res = candidate.resolve()
    for p in protected:
        if p is None:
            continue
        p_res = Path(p).resolve()
        if c_res == p_res or c_res.is_relative_to(p_res) or p_res.is_relative_to(c_res):
            return p_res
    return None


def validate_safe_proposal_output_path(
    output_proposal: Path,
    *,
    protected_paths: Sequence[Optional[Path]],
) -> Path:
    """Prevents proposal writes from overwriting repository, original evidence, or outputs."""
    if _has_symlink_ancestor(output_proposal):
        raise ValueError(f"Proposal output path and ancestors must not be symlinks: {output_proposal}")
    if output_proposal.is_dir():
        raise IsADirectoryError(f"Proposal output path points to a directory: {output_proposal}")
    overlap = _path_overlaps(output_proposal, protected_paths)
    if overlap is not None:
        raise ValueError(f"Proposal output path {output_proposal.resolve()} overlaps protected path {overlap}")
    return output_proposal.resolve()


def build_unapproved_authorization_proposal(
    *,
    repo_root: Path = REPO_ROOT,
    orig_commit: str = ORIGINAL_ACQUISITION_COMMIT,
    orig_tree: str = ORIGINAL_ACQUISITION_TREE,
    frozen_contract_path: Path,
    pilot_dir: Path,
    calibration_dir: Path,
    confirmatory_dir: Path,
    orig_results_dir: Path,
    orig_recovery_dir: Optional[Path] = None,
    authorized_output_parent: Path,
    purpose: str = "Authoritative post-confirmatory RACOG v0.3 Gate D + E1-E8 reanalysis after F1-F4+gateway remediation",
    bootstrap_iters: int = AUTHORITATIVE_BOOTSTRAP_ITERS,
    seed: int = AUTHORITATIVE_SEED,
    original_checkout_dir: Optional[Path] = None,
    inventory_path: Path = DEFAULT_INVENTORY_PATH,
    expected_pilot_count: int = 270,
    expected_calibration_count: int = 1120,
    expected_confirmatory_count: int = 960,
    expected_confirmatory_cells: int = 38,
    allowed_runtime_root: Optional[Path] = None,
    allow_fixture_expectations: bool = False,
) -> Tuple[Optional[Dict[str, Any]], List[str]]:
    """
    Constructs an explicitly unapproved, unsigned authorization proposal reflecting the
    actual current repository HEAD/tree and verified Tier 1 & Tier 2 closures.
    Never supplies or writes an independent approved SHA-256 digest.
    """
    if not allow_fixture_expectations and (
        int(bootstrap_iters) != AUTHORITATIVE_BOOTSTRAP_ITERS or int(seed) != AUTHORITATIVE_SEED
    ):
        return None, [
            f"Authoritative proposal requires bootstrap_iters={AUTHORITATIVE_BOOTSTRAP_ITERS} and seed={AUTHORITATIVE_SEED}"
        ]
    if _has_symlink_ancestor(authorized_output_parent):
        return None, [f"authorized_output_parent and ancestors must not be symlinks: {authorized_output_parent}"]
    overlap = _path_overlaps(
        authorized_output_parent,
        [repo_root, pilot_dir, calibration_dir, confirmatory_dir, frozen_contract_path, orig_results_dir, orig_recovery_dir, inventory_path],
    )
    if overlap is not None:
        return None, [f"authorized_output_parent overlaps protected path: {overlap}"]

    tier1_ok, t1_errs, t1_info = authenticate_original_tier1(
        repo_root=repo_root,
        pilot_dir=pilot_dir,
        calibration_dir=calibration_dir,
        confirmatory_dir=confirmatory_dir,
        frozen_contract_path=frozen_contract_path,
        orig_results_dir=orig_results_dir,
        orig_recovery_dir=orig_recovery_dir,
        inventory_path=inventory_path,
        orig_commit=orig_commit,
        orig_tree=orig_tree,
        expected_contract_sha256=None if allow_fixture_expectations else ORIGINAL_CONTRACT_SHA256,
        expected_inventory_sha256=None if allow_fixture_expectations else ORIGINAL_INVENTORY_SHA256,
        expected_manifest_sha256s={} if allow_fixture_expectations else None,
        expected_pool_sums_sha256s={} if allow_fixture_expectations else None,
        expected_acceptance_sha256=None if allow_fixture_expectations else ORIGINAL_ACCEPTANCE_JSON_SHA256,
        expected_sums_sha256=None if allow_fixture_expectations else ORIGINAL_PROSP_SHA256SUMS_SHA256,
        expected_recovery_exit_code_sha256=None if allow_fixture_expectations else ORIGINAL_RECOVERY_EXIT_CODE_SHA256,
        expected_pilot_count=expected_pilot_count,
        expected_calibration_count=expected_calibration_count,
        expected_confirmatory_count=expected_confirmatory_count,
        expected_confirmatory_cells=expected_confirmatory_cells,
        original_checkout_dir=original_checkout_dir,
    )
    if not tier1_ok:
        return None, t1_errs

    t2_closure, t2_errs = collect_executable_closure(
        repo_root, allowed_runtime_root=allowed_runtime_root if allow_fixture_expectations else None,
    )
    if t2_errs or t2_closure is None:
        return None, t2_errs

    delta_info, d_errs = _compute_delta_info(repo_root, orig_commit, t2_closure["commit"])
    if d_errs:
        return None, d_errs

    proposal = {
        "schema_version": AUTH_SCHEMA_VERSION,
        "approval_status": PROPOSAL_STATUS,
        "evidence_class": "POST_CONFIRMATORY_REANALYSIS",
        "live_acquisition_permitted": False,
        "original_source": t1_info["original_source"],
        "corrected_source": {"commit": t2_closure["commit"], "tree": t2_closure["tree"]},
        "correction_ancestry": delta_info["correction_ancestry"],
        "approved_delta_patch_sha256": delta_info["approved_delta_patch_sha256"],
        "approved_changed_paths": delta_info["approved_changed_paths"],
        "frozen_contract_sha256": t1_info["frozen_contract_sha256"],
        "inventory_sha256": t1_info["inventory_sha256"],
        "original_manifests_sha256": t1_info["original_manifests_sha256"],
        "original_pool_sha256sums_sha256": t1_info["original_pool_sha256sums_sha256"],
        "original_scientific_outputs": {
            "verdict": t1_info["original_scientific_outputs"]["verdict"],
            "exit_code": t1_info["original_scientific_outputs"]["exit_code"],
            "acceptance_json_sha256": t1_info["original_scientific_outputs"]["acceptance_json_sha256"],
            "sha256sums_sha256": t1_info["original_scientific_outputs"]["sha256sums_sha256"],
            "recovery_exit_code_sha256": t1_info["original_scientific_outputs"]["recovery_exit_code_sha256"],
        },
        "original_executable_closure": t1_info["original_executable_closure"],
        "corrected_executable_closure": t2_closure,
        "analysis_purpose": purpose,
        "bootstrap_settings": {
            "bootstrap_iters": int(bootstrap_iters),
            "seed": int(seed),
            "per_analysis_caps": dict(AUTHORITATIVE_PER_ANALYSIS_CAPS),
        },
        "authorized_output_parent": str(Path(authorized_output_parent).resolve()),
    }
    return proposal, []


def verify_authorization_document(
    *,
    auth_path: Optional[Path],
    expected_auth_sha256: Optional[str],
    repo_root: Path,
    protected_paths: Sequence[Optional[Path]],
    tier1_info: Dict[str, Any],
    tier2_closure: Dict[str, Any],
    output_dir: Path,
    bootstrap_iters: int,
    seed: int,
    software_verification_mode: bool = False,
) -> Tuple[bool, List[str], Optional[Dict[str, Any]]]:
    """Enforces Mechanism B independently reviewed digest, path isolation, and strict schema binding."""
    errors: List[str] = []
    if not expected_auth_sha256 or not isinstance(expected_auth_sha256, str) or not HEX64_RE.match(expected_auth_sha256):
        return False, ["Missing or malformed --expected-auth-sha256 (must be 64-hex digest supplied externally)"], None
    if auth_path is None or not auth_path.is_file() or _has_symlink_ancestor(auth_path):
        return False, [f"Missing or symlinked authorization document/ancestor: {auth_path}"], None

    overlap_a = _path_overlaps(auth_path, protected_paths)
    if overlap_a is not None:
        return False, [f"Authorization file must reside outside repository and evidence pools ({auth_path} overlaps {overlap_a})"], None

    actual_auth_sha = compute_sha256(auth_path.resolve())
    if actual_auth_sha != expected_auth_sha256:
        return False, [f"Authorization document SHA-256 mismatch ({actual_auth_sha} != {expected_auth_sha256})"], None

    try:
        doc = json.loads(auth_path.resolve().read_text(encoding="utf-8"))
    except Exception as exc:
        return False, [f"Corrupt authorization JSON: {exc}"], None
    if not isinstance(doc, dict):
        return False, ["Authorization root must be a JSON object"], None

    if doc.get("schema_version") != AUTH_SCHEMA_VERSION:
        errors.append(f"Unsupported authorization schema_version: {doc.get('schema_version')!r}")
    if doc.get("approval_status") != APPROVED_STATUS:
        errors.append(f"Authorization approval_status must be {APPROVED_STATUS!r}, got {doc.get('approval_status')!r}")
    if doc.get("evidence_class") != "POST_CONFIRMATORY_REANALYSIS":
        errors.append(f"Invalid authorization evidence_class: {doc.get('evidence_class')!r}")
    if doc.get("live_acquisition_permitted") is not False:
        errors.append("Authorization must explicitly set live_acquisition_permitted=False")

    if doc.get("original_source") != tier1_info["original_source"]:
        errors.append("Authorization original_source mismatch")
    if doc.get("corrected_source") != {"commit": tier2_closure["commit"], "tree": tier2_closure["tree"]}:
        errors.append("Authorization corrected_source commit/tree mismatch")

    delta_info, d_errs = _compute_delta_info(
        repo_root, tier1_info["original_source"]["commit"], tier2_closure["commit"],
    )
    if d_errs:
        errors.extend(d_errs)
    else:
        if doc.get("correction_ancestry") != delta_info["correction_ancestry"]:
            errors.append("Authorization correction_ancestry mismatch")
        if doc.get("approved_delta_patch_sha256") != delta_info["approved_delta_patch_sha256"]:
            errors.append("Authorization approved_delta_patch_sha256 mismatch (unauthorized delta)")
        if doc.get("approved_changed_paths") != delta_info["approved_changed_paths"]:
            errors.append("Authorization approved_changed_paths mismatch (unauthorized modified file)")

    if doc.get("frozen_contract_sha256") != tier1_info["frozen_contract_sha256"]:
        errors.append("Authorization frozen_contract_sha256 mismatch")
    if doc.get("inventory_sha256") != tier1_info["inventory_sha256"]:
        errors.append("Authorization inventory_sha256 mismatch")
    if doc.get("original_manifests_sha256") != tier1_info["original_manifests_sha256"]:
        errors.append("Authorization original_manifests_sha256 mismatch")
    if doc.get("original_pool_sha256sums_sha256") != tier1_info["original_pool_sha256sums_sha256"]:
        errors.append("Authorization original_pool_sha256sums_sha256 mismatch")

    exp_orig_out = {
        "verdict": tier1_info["original_scientific_outputs"]["verdict"],
        "exit_code": tier1_info["original_scientific_outputs"]["exit_code"],
        "acceptance_json_sha256": tier1_info["original_scientific_outputs"]["acceptance_json_sha256"],
        "sha256sums_sha256": tier1_info["original_scientific_outputs"]["sha256sums_sha256"],
        "recovery_exit_code_sha256": tier1_info["original_scientific_outputs"]["recovery_exit_code_sha256"],
    }
    if doc.get("original_scientific_outputs") != exp_orig_out:
        errors.append("Authorization original_scientific_outputs mismatch")
    if doc.get("original_executable_closure") != tier1_info["original_executable_closure"]:
        errors.append("Authorization original_executable_closure mismatch")

    doc_corr = doc.get("corrected_executable_closure")
    if not isinstance(doc_corr, dict):
        errors.append("Authorization corrected_executable_closure missing")
    else:
        for k in (
            "commit", "tree", "racog_source_sha256s", "tracked_research_sha256s",
            "requirements_lock_sha256", "system_packages_sha256",
            "python_version", "python_executable_sha256", "tshark", "packages",
        ):
            if doc_corr.get(k) != tier2_closure.get(k):
                errors.append(f"Authorization corrected_executable_closure.{k} mismatch")

    purpose = doc.get("analysis_purpose")
    if not isinstance(purpose, str) or not purpose.strip():
        errors.append("Authorization missing non-empty analysis_purpose")

    if not software_verification_mode and (
        int(bootstrap_iters) != AUTHORITATIVE_BOOTSTRAP_ITERS or int(seed) != AUTHORITATIVE_SEED
    ):
        errors.append(
            f"Authoritative reanalysis requires bootstrap_iters={AUTHORITATIVE_BOOTSTRAP_ITERS} and seed={AUTHORITATIVE_SEED}"
        )

    exp_boot = {
        "bootstrap_iters": int(bootstrap_iters),
        "seed": int(seed),
        "per_analysis_caps": dict(AUTHORITATIVE_PER_ANALYSIS_CAPS),
    }
    if doc.get("bootstrap_settings") != exp_boot:
        errors.append("Authorization bootstrap_settings mismatch")

    out_parent_raw = doc.get("authorized_output_parent")
    if not isinstance(out_parent_raw, str) or not out_parent_raw.strip():
        errors.append("Authorization missing authorized_output_parent")
    else:
        auth_parent_p = Path(out_parent_raw)
        if _has_symlink_ancestor(auth_parent_p):
            errors.append(f"authorized_output_parent and ancestors must not be symlinks: {out_parent_raw}")
        else:
            auth_parent = auth_parent_p.resolve()
            out_res = output_dir.resolve()
            if out_res == auth_parent or not out_res.is_relative_to(auth_parent):
                errors.append(f"output_dir={out_res} must be a fresh subdirectory strictly inside authorized_output_parent={auth_parent}")
            if _path_overlaps(auth_parent, protected_paths) is not None:
                errors.append(f"authorized_output_parent={auth_parent} overlaps protected repository/evidence path")

    if errors:
        return False, errors, None
    return True, [], {"authorization_sha256": actual_auth_sha, "authorization_document": doc}


def _execute_gateway_workflow(
    *,
    repo_root: Path,
    pilot_dir: Path,
    calibration_dir: Path,
    confirmatory_dir: Path,
    frozen_contract_path: Path,
    orig_results_dir: Path,
    orig_recovery_dir: Optional[Path],
    output_dir: Path,
    authorization_path: Optional[Path],
    expected_auth_sha256: Optional[str],
    inventory_path: Path,
    bootstrap_iters: int,
    seed: int,
    orig_commit: str,
    orig_tree: str,
    corr_commit: Optional[str],
    corr_tree: Optional[str],
    expected_contract_sha256: Optional[str],
    expected_inventory_sha256: Optional[str],
    expected_manifest_sha256s: Optional[Dict[str, str]],
    expected_pool_sums_sha256s: Optional[Dict[str, str]],
    expected_acceptance_sha256: Optional[str],
    expected_sums_sha256: Optional[str],
    expected_recovery_exit_code_sha256: Optional[str],
    expected_pilot_count: int,
    expected_calibration_count: int,
    expected_confirmatory_count: int,
    expected_confirmatory_cells: int,
    original_checkout_dir: Optional[Path],
    tshark_bin: Optional[str],
    sys_path_entries: Optional[Sequence[str]],
    software_verification_mode: bool,
    allowed_runtime_root: Optional[Path],
    min_cell_trials_override: Optional[int],
    required_experiments: Optional[Sequence[str]],
    dns_extractor_fn: Optional[Callable[..., Any]],
    tcp_extractor_fn: Optional[Callable[..., Any]],
    pre_publish_test_hook: Optional[Callable[[], None]],
    stage_test_hook: Optional[Callable[[str, Path], None]],
) -> Dict[str, Any]:
    """Shared internal orchestrator enforcing strict Tier 1 + Tier 2 + Mechanism B + atomic publication."""
    repo_root = Path(repo_root).resolve()
    raw_out = Path(output_dir)
    if _has_symlink_ancestor(raw_out):
        raise FileExistsError(f"Output directory and ancestors must not be symlinks: {output_dir}")
    protected = [
        repo_root,
        pilot_dir,
        calibration_dir,
        confirmatory_dir,
        frozen_contract_path,
        orig_results_dir,
        orig_recovery_dir,
        inventory_path,
    ]
    out_dir = validate_safe_output_dir(output_dir, [*protected, authorization_path])
    if raw_out.exists():
        raise FileExistsError(f"Output destination must be fresh and non-existent before execution: {raw_out}")

    verdict_blocked = "SOFTWARE_VERIFICATION_BLOCKED" if software_verification_mode else REANALYSIS_BLOCKED
    ev_class = "SOFTWARE_VERIFICATION_SYNTHETIC" if software_verification_mode else "POST_CONFIRMATORY_REANALYSIS"

    if not software_verification_mode and (
        min_cell_trials_override is not None
        or required_experiments is not None
        or dns_extractor_fn is not None
        or tcp_extractor_fn is not None
        or allowed_runtime_root is not None
        or pre_publish_test_hook is not None
        or stage_test_hook is not None
        or original_checkout_dir is not None
        or tshark_bin is not None
        or sys_path_entries is not None
    ):
        raise ValueError("Synthetic overrides, extractors, and test hooks are forbidden outside software verification mode")

    def _emit_blocked(reasons: Sequence[str], gate_id: str) -> Dict[str, Any]:
        payload = {
            "verdict": verdict_blocked,
            "evidence_class": ev_class,
            "is_synthetic_software_verification": bool(software_verification_mode),
            "verdict_namespace": "POST_CONFIRMATORY_REANALYSIS",
            "calibration_executed": False,
            "confirmatory_validation_executed": False,
            "frozen_contract_authenticated": False,
            "all_mandatory_criteria_passed": False,
            "blocked_reasons": list(reasons),
            "mandatory_acceptance_matrix": [
                {
                    "criterion_id": gate_id,
                    "passed": False,
                    "status": "FAIL",
                    "details": "; ".join(reasons[:8]),
                }
            ],
        }
        if out_dir.parent.is_dir() and not _has_symlink_ancestor(out_dir.parent):
            atomic_write_json(out_dir.parent / f".{out_dir.name}.blocked.json", payload)
        return payload

    if not software_verification_mode and (
        int(bootstrap_iters) != AUTHORITATIVE_BOOTSTRAP_ITERS or int(seed) != AUTHORITATIVE_SEED
    ):
        return _emit_blocked(
            [f"Authoritative reanalysis requires bootstrap_iters={AUTHORITATIVE_BOOTSTRAP_ITERS} and seed={AUTHORITATIVE_SEED}"],
            "GATE_BOOTSTRAP_POLICY",
        )

    # Tier 1: Isolated original-source authentication + complete pre-execution preservation
    t1_ok, t1_errs, t1_info = authenticate_original_tier1(
        repo_root=repo_root,
        pilot_dir=pilot_dir,
        calibration_dir=calibration_dir,
        confirmatory_dir=confirmatory_dir,
        frozen_contract_path=frozen_contract_path,
        orig_results_dir=orig_results_dir,
        orig_recovery_dir=orig_recovery_dir,
        inventory_path=inventory_path,
        orig_commit=orig_commit,
        orig_tree=orig_tree,
        expected_contract_sha256=expected_contract_sha256,
        expected_inventory_sha256=expected_inventory_sha256,
        expected_manifest_sha256s=expected_manifest_sha256s,
        expected_pool_sums_sha256s=expected_pool_sums_sha256s,
        expected_acceptance_sha256=expected_acceptance_sha256,
        expected_sums_sha256=expected_sums_sha256,
        expected_recovery_exit_code_sha256=expected_recovery_exit_code_sha256,
        expected_pilot_count=expected_pilot_count,
        expected_calibration_count=expected_calibration_count,
        expected_confirmatory_count=expected_confirmatory_count,
        expected_confirmatory_cells=expected_confirmatory_cells,
        original_checkout_dir=original_checkout_dir,
    )
    if not t1_ok:
        return _emit_blocked(t1_errs, "GATE_TIER1_ORIGINAL_AUTHENTICATION")

    # Tier 2: Corrected executable & dependency closure
    t2_closure, t2_errs = collect_executable_closure(
        repo_root,
        expected_commit=corr_commit,
        expected_tree=corr_tree,
        tshark_bin=tshark_bin,
        sys_path_entries=sys_path_entries,
        allowed_runtime_root=allowed_runtime_root if software_verification_mode else None,
    )
    if t2_errs or t2_closure is None:
        return _emit_blocked(t2_errs, "GATE_TIER2_CORRECTED_CLOSURE")

    # Mechanism B: Independently approved authorization SHA-256 verification
    auth_ok, auth_errs, auth_meta = verify_authorization_document(
        auth_path=authorization_path,
        expected_auth_sha256=expected_auth_sha256,
        repo_root=repo_root,
        protected_paths=protected,
        tier1_info=t1_info,
        tier2_closure=t2_closure,
        output_dir=out_dir,
        bootstrap_iters=bootstrap_iters,
        seed=seed,
        software_verification_mode=software_verification_mode,
    )
    if not auth_ok or auth_meta is None:
        return _emit_blocked(auth_errs, "GATE_MECHANISM_B_AUTHORIZATION")

    if not out_dir.parent.exists():
        out_dir.parent.mkdir(parents=True, exist_ok=True)

    # Load validated JSON artifacts for internal core execution
    from research.racog.prospective_common import expand_planned_inventory

    contract = json.loads(frozen_contract_path.resolve().read_text(encoding="utf-8"))
    inventory = json.loads(inventory_path.resolve().read_text(encoding="utf-8"))
    expanded = expand_planned_inventory(inventory)
    cal_m = json.loads((calibration_dir / "manifest.json").resolve().read_text(encoding="utf-8"))
    conf_m = json.loads((confirmatory_dir / "manifest.json").resolve().read_text(encoding="utf-8"))
    fc_sha = t1_info["frozen_contract_sha256"]

    acceptance_matrix: List[Dict[str, Any]] = [
        {
            "criterion_id": "GATE_FROZEN_CONTRACT_AUTH",
            "passed": True,
            "status": "PASS",
            "details": f"Tier1 isolated 53311a7 authentication + Tier2 closure + Mechanism B verified m_eq={contract['acceptance_margins']['m_eq_ms']} ms, u_c={contract['acceptance_margins']['u_c_ms']} ms",
        },
        {
            "criterion_id": "GATE_MANIFEST_SCHEMA_AND_HASH_AUTH",
            "passed": True,
            "status": "PASS",
            "details": "All pilot/calibration/confirmatory manifests, inventories, hashes, slots, provenance, and paths authenticated",
        },
    ]

    pinned_tshark = str(t2_closure["tshark"]["tshark_realpath"])
    state = _AuthenticatedProspectiveState(
        out_dir=out_dir,
        pilot_dir=pilot_dir.resolve(),
        calibration_dir=calibration_dir.resolve(),
        confirmatory_dir=confirmatory_dir.resolve(),
        contract=contract,
        frozen_contract_sha=fc_sha,
        inventory=inventory,
        expanded=expanded,
        cal_m=cal_m,
        conf_m=conf_m,
        acceptance_matrix=acceptance_matrix,
        auth_errors=[],
        evidence_class=ev_class,
        synthetic_fixture_mode=software_verification_mode,
        verdict_namespace="POST_CONFIRMATORY_REANALYSIS",
        bootstrap_iters=bootstrap_iters,
        seed=seed,
        min_cell_trials_override=min_cell_trials_override,
        required_experiments=required_experiments,
        dns_extractor_fn=dns_extractor_fn or extract_dns_readiness,
        tcp_extractor_fn=tcp_extractor_fn or extract_tcp_evidence,
        tshark_bin=pinned_tshark if (dns_extractor_fn is None and tcp_extractor_fn is None) else None,
    )

    provenance_payload = {
        "schema_version": "racog-post-confirmatory-reanalysis-provenance/v1",
        "evidence_class": ev_class,
        "is_pre_registered_original_prospective_run": False,
        "authorization_sha256": auth_meta["authorization_sha256"],
        "tier1_original_authentication": t1_info,
        "tier2_corrected_closure": t2_closure,
        "authorization_document_summary": {
            "schema_version": auth_meta["authorization_document"]["schema_version"],
            "approval_status": auth_meta["authorization_document"]["approval_status"],
            "analysis_purpose": auth_meta["authorization_document"]["analysis_purpose"],
            "bootstrap_settings": auth_meta["authorization_document"]["bootstrap_settings"],
        },
    }

    def _post_execution_preservation_check(_stage_dir: Path, _acc_preview: Dict[str, Any]) -> Tuple[bool, List[str]]:
        if pre_publish_test_hook is not None:
            pre_publish_test_hook()
        ok_post, post_errs, _ = verify_complete_evidence_preservation(
            pilot_dir=pilot_dir,
            calibration_dir=calibration_dir,
            confirmatory_dir=confirmatory_dir,
            frozen_contract_path=frozen_contract_path,
            inventory_path=inventory_path,
            orig_results_dir=orig_results_dir,
            orig_recovery_dir=orig_recovery_dir,
            expected_contract_sha256=t1_info["frozen_contract_sha256"],
            expected_inventory_sha256=t1_info["inventory_sha256"],
            expected_manifest_sha256s=t1_info["original_manifests_sha256"],
            expected_pool_sums_sha256s=t1_info["original_pool_sha256sums_sha256"],
            expected_acceptance_sha256=t1_info["original_scientific_outputs"]["acceptance_json_sha256"],
            expected_sums_sha256=t1_info["original_scientific_outputs"]["sha256sums_sha256"],
            expected_recovery_exit_code_sha256=t1_info["original_scientific_outputs"]["recovery_exit_code_sha256"],
        )
        return ok_post, post_errs

    res = _execute_authenticated_scientific_core(
        state,
        pre_publish_hook=_post_execution_preservation_check,
        provenance_payload=provenance_payload,
        _stage_test_hook=stage_test_hook,
    )
    if res.get("verdict") == FORBIDDEN_ORIGINAL_PASS_VERDICT:
        raise RuntimeError("Segregation invariant failure: forbidden original pass verdict emitted")
    return res


def run_post_confirmatory_reanalysis_gateway(
    *,
    repo_root: Path = REPO_ROOT,
    pilot_dir: Path,
    calibration_dir: Path,
    confirmatory_dir: Path,
    frozen_contract_path: Path,
    orig_results_dir: Path,
    orig_recovery_dir: Path,
    output_dir: Path,
    authorization_path: Optional[Path],
    expected_auth_sha256: Optional[str],
    inventory_path: Path = DEFAULT_INVENTORY_PATH,
    bootstrap_iters: int = AUTHORITATIVE_BOOTSTRAP_ITERS,
    seed: int = AUTHORITATIVE_SEED,
) -> Dict[str, Any]:
    """
    Authoritative entry point for the two-tier Post-Confirmatory Reanalysis Gateway.

    Strictly forbids synthetic mode, mock extractors, relaxed counts, or custom overrides.
    Never publishes an output directory unless Tier 1, Tier 2, Mechanism B authorization,
    staged output verification, and complete pre+post preservation checks all succeed.
    """
    return _execute_gateway_workflow(
        repo_root=repo_root,
        pilot_dir=pilot_dir,
        calibration_dir=calibration_dir,
        confirmatory_dir=confirmatory_dir,
        frozen_contract_path=frozen_contract_path,
        orig_results_dir=orig_results_dir,
        orig_recovery_dir=orig_recovery_dir,
        output_dir=output_dir,
        authorization_path=authorization_path,
        expected_auth_sha256=expected_auth_sha256,
        inventory_path=inventory_path,
        bootstrap_iters=bootstrap_iters,
        seed=seed,
        orig_commit=ORIGINAL_ACQUISITION_COMMIT,
        orig_tree=ORIGINAL_ACQUISITION_TREE,
        corr_commit=None,
        corr_tree=None,
        expected_contract_sha256=ORIGINAL_CONTRACT_SHA256,
        expected_inventory_sha256=ORIGINAL_INVENTORY_SHA256,
        expected_manifest_sha256s={
            "pilot": ORIGINAL_PILOT_MANIFEST_SHA256,
            "calibration": ORIGINAL_CALIBRATION_MANIFEST_SHA256,
            "confirmatory": ORIGINAL_CONFIRMATORY_MANIFEST_SHA256,
        },
        expected_pool_sums_sha256s={
            "pilot": ORIGINAL_PILOT_SHA256SUMS_SHA256,
            "calibration": ORIGINAL_CALIBRATION_SHA256SUMS_SHA256,
            "confirmatory": ORIGINAL_CONFIRMATORY_SHA256SUMS_SHA256,
        },
        expected_acceptance_sha256=ORIGINAL_ACCEPTANCE_JSON_SHA256,
        expected_sums_sha256=ORIGINAL_PROSP_SHA256SUMS_SHA256,
        expected_recovery_exit_code_sha256=ORIGINAL_RECOVERY_EXIT_CODE_SHA256,
        expected_pilot_count=270,
        expected_calibration_count=1120,
        expected_confirmatory_count=960,
        expected_confirmatory_cells=38,
        original_checkout_dir=None,
        tshark_bin=None,
        sys_path_entries=None,
        software_verification_mode=False,
        allowed_runtime_root=None,
        min_cell_trials_override=None,
        required_experiments=None,
        dns_extractor_fn=None,
        tcp_extractor_fn=None,
        pre_publish_test_hook=None,
        stage_test_hook=None,
    )


def run_software_verification_gateway(
    *,
    repo_root: Path,
    pilot_dir: Path,
    calibration_dir: Path,
    confirmatory_dir: Path,
    frozen_contract_path: Path,
    orig_results_dir: Path,
    orig_recovery_dir: Optional[Path],
    output_dir: Path,
    authorization_path: Optional[Path],
    expected_auth_sha256: Optional[str],
    inventory_path: Path,
    orig_commit: str,
    orig_tree: str,
    corr_commit: Optional[str] = None,
    corr_tree: Optional[str] = None,
    bootstrap_iters: int = AUTHORITATIVE_BOOTSTRAP_ITERS,
    seed: int = AUTHORITATIVE_SEED,
    expected_pilot_count: int = 270,
    expected_calibration_count: int = 1120,
    expected_confirmatory_count: int = 960,
    expected_confirmatory_cells: int = 38,
    original_checkout_dir: Optional[Path] = None,
    tshark_bin: Optional[str] = None,
    sys_path_entries: Optional[Sequence[str]] = None,
    allowed_runtime_root: Optional[Path] = None,
    min_cell_trials_override: Optional[int] = None,
    required_experiments: Optional[Sequence[str]] = None,
    dns_extractor_fn: Optional[Callable[..., Any]] = None,
    tcp_extractor_fn: Optional[Callable[..., Any]] = None,
    pre_publish_test_hook: Optional[Callable[[], None]] = None,
    stage_test_hook: Optional[Callable[[str, Path], None]] = None,
) -> Dict[str, Any]:
    """Isolated software-verification gateway entry point for disposable fixture security testing."""
    return _execute_gateway_workflow(
        repo_root=repo_root,
        pilot_dir=pilot_dir,
        calibration_dir=calibration_dir,
        confirmatory_dir=confirmatory_dir,
        frozen_contract_path=frozen_contract_path,
        orig_results_dir=orig_results_dir,
        orig_recovery_dir=orig_recovery_dir,
        output_dir=output_dir,
        authorization_path=authorization_path,
        expected_auth_sha256=expected_auth_sha256,
        inventory_path=inventory_path,
        bootstrap_iters=bootstrap_iters,
        seed=seed,
        orig_commit=orig_commit,
        orig_tree=orig_tree,
        corr_commit=corr_commit,
        corr_tree=corr_tree,
        expected_contract_sha256=None,
        expected_inventory_sha256=None,
        expected_manifest_sha256s={},
        expected_pool_sums_sha256s={},
        expected_acceptance_sha256=None,
        expected_sums_sha256=None,
        expected_recovery_exit_code_sha256=None,
        expected_pilot_count=expected_pilot_count,
        expected_calibration_count=expected_calibration_count,
        expected_confirmatory_count=expected_confirmatory_count,
        expected_confirmatory_cells=expected_confirmatory_cells,
        original_checkout_dir=original_checkout_dir,
        tshark_bin=tshark_bin,
        sys_path_entries=sys_path_entries,
        software_verification_mode=True,
        allowed_runtime_root=allowed_runtime_root,
        min_cell_trials_override=min_cell_trials_override,
        required_experiments=required_experiments,
        dns_extractor_fn=dns_extractor_fn,
        tcp_extractor_fn=tcp_extractor_fn,
        pre_publish_test_hook=pre_publish_test_hook,
        stage_test_hook=stage_test_hook,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="RACOG v0.3 Authenticated Post-Confirmatory Reanalysis Gateway")
    sub = parser.add_subparsers(dest="command", required=True)

    def _add_common_paths(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--pilot-dir", type=Path, required=True)
        sp.add_argument("--calibration-dir", type=Path, required=True)
        sp.add_argument("--confirmatory-dir", type=Path, required=True)
        sp.add_argument("--frozen-contract", type=Path, required=True)
        sp.add_argument("--orig-results-dir", type=Path, required=True)
        sp.add_argument("--orig-recovery-dir", type=Path, required=True)
        sp.add_argument("--inventory", type=Path, default=DEFAULT_INVENTORY_PATH)
        sp.add_argument("--bootstrap-iters", type=int, default=AUTHORITATIVE_BOOTSTRAP_ITERS)
        sp.add_argument("--seed", type=int, default=AUTHORITATIVE_SEED)

    sp_prop = sub.add_parser("propose-authorization", help="Generate an UNAPPROVED authorization proposal for independent maintainer review.")
    _add_common_paths(sp_prop)
    sp_prop.add_argument("--authorized-output-parent", type=Path, required=True)
    sp_prop.add_argument("--output-proposal", type=Path, required=True)
    sp_prop.add_argument("--purpose", default="Authoritative post-confirmatory RACOG v0.3 Gate D + E1-E8 reanalysis after F1-F4+gateway remediation")

    sp_run = sub.add_parser("run-reanalysis", help="Execute authenticated post-confirmatory reanalysis with externally approved SHA-256.")
    _add_common_paths(sp_run)
    sp_run.add_argument("--output-dir", type=Path, required=True)
    sp_run.add_argument("--authorization-file", type=Path, required=True)
    sp_run.add_argument("--expected-auth-sha256", required=True)

    args = parser.parse_args()
    if args.command == "propose-authorization":
        safe_prop = validate_safe_proposal_output_path(
            args.output_proposal,
            protected_paths=[
                REPO_ROOT,
                args.pilot_dir,
                args.calibration_dir,
                args.confirmatory_dir,
                args.frozen_contract,
                args.orig_results_dir,
                args.orig_recovery_dir,
                args.inventory,
                args.authorized_output_parent,
            ],
        )
        prop, errs = build_unapproved_authorization_proposal(
            repo_root=REPO_ROOT,
            pilot_dir=args.pilot_dir,
            calibration_dir=args.calibration_dir,
            confirmatory_dir=args.confirmatory_dir,
            frozen_contract_path=args.frozen_contract,
            orig_results_dir=args.orig_results_dir,
            orig_recovery_dir=args.orig_recovery_dir,
            inventory_path=args.inventory,
            authorized_output_parent=args.authorized_output_parent,
            purpose=args.purpose,
            bootstrap_iters=args.bootstrap_iters,
            seed=args.seed,
        )
        if errs or prop is None:
            print(json.dumps({"status": "PROPOSAL_GENERATION_BLOCKED", "errors": errs}, indent=2))
            return 2
        atomic_write_json(safe_prop, prop)
        print(json.dumps({"status": "UNAPPROVED_PROPOSAL_WRITTEN", "proposal_path": str(safe_prop), "approval_status": prop["approval_status"]}, indent=2))
        return 0

    res = run_post_confirmatory_reanalysis_gateway(
        repo_root=REPO_ROOT,
        pilot_dir=args.pilot_dir,
        calibration_dir=args.calibration_dir,
        confirmatory_dir=args.confirmatory_dir,
        frozen_contract_path=args.frozen_contract,
        orig_results_dir=args.orig_results_dir,
        orig_recovery_dir=args.orig_recovery_dir,
        inventory_path=args.inventory,
        output_dir=args.output_dir,
        authorization_path=args.authorization_file,
        expected_auth_sha256=args.expected_auth_sha256,
        bootstrap_iters=args.bootstrap_iters,
        seed=args.seed,
    )
    print(json.dumps(res, indent=2))
    if res.get("verdict") == REANALYSIS_PASSED:
        return 0
    if res.get("verdict") == REANALYSIS_BLOCKED:
        return 2
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
