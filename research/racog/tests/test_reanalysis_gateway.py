"""Security, negative, and software-level positive verification tests for reanalysis_gateway."""

from __future__ import annotations

import copy
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path
from typing import Any, Dict, List, Optional

from research.racog.live_acquisition import LiveAcquisitionRunner
from research.racog.prospective_analysis import (
    _AuthenticatedProspectiveState,
    _execute_authenticated_scientific_core,
    run_prospective_validation_pipeline,
)
from research.racog.prospective_common import (
    DEFAULT_INVENTORY_PATH,
    authenticate_frozen_contract,
    collect_racog_source_hashes,
    compute_sha256,
)
from research.racog.reanalysis_gateway import (
    APPROVED_STATUS,
    AUTHORITATIVE_BOOTSTRAP_ITERS,
    AUTHORITATIVE_SEED,
    FORBIDDEN_ORIGINAL_PASS_VERDICT,
    ORIGINAL_ACQUISITION_COMMIT,
    ORIGINAL_ACQUISITION_TREE,
    PROPOSAL_STATUS,
    REANALYSIS_BLOCKED,
    REANALYSIS_PASSED,
    build_unapproved_authorization_proposal,
    run_post_confirmatory_reanalysis_gateway,
)
from research.racog.tests.test_prospective_validation import (
    _build_synthetic_prospective_pools,
    _make_synthetic_extractors,
)

REPO_ROOT = Path(__file__).resolve().parent.parent.parent.parent


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _commit_all(repo: Path, msg: str) -> tuple[str, str]:
    _git(repo, "add", "-A")
    _git(
        repo,
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
        "commit",
        "-m",
        msg,
    )
    return _git(repo, "rev-parse", "HEAD"), _git(repo, "rev-parse", "HEAD^{tree}")


def _build_gateway_fixture(base: Path) -> Dict[str, Any]:
    """Builds an isolated mini-repo (orig commit -> corrected commit), pools, contract, and orig outputs."""
    repo = base / "mini_repo"
    repo.mkdir()
    _git(repo, "init")
    # Copy tracked research/ + dependency lockfiles cleanly (no __pycache__/.pyc)
    for rel in ("requirements.lock", "lab/system_packages.txt"):
        dst = repo / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(REPO_ROOT / rel, dst)
    (repo / "lab" / "__init__.py").write_text("", encoding="utf-8")
    shutil.copytree(
        REPO_ROOT / "research",
        repo / "research",
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo"),
    )
    orig_commit, orig_tree = _commit_all(repo, "Original acquisition baseline snapshot")

    # Apply a narrow remediation commit so orig != corr inside the mini-repo
    marker_p = repo / "research" / "racog" / "remediation_marker.py"
    marker_p.write_text('"""Deterministic test remediation marker."""\nGATEWAY_TEST_MARKER = 1\n', encoding="utf-8")
    corr_commit, corr_tree = _commit_all(repo, "Corrected remediation snapshot")

    # Build synthetic pools tagged with orig_commit so Tier 1 original authenticate_pool_manifest(synthetic_fixture_mode=False) runs strictly!
    pools = _build_synthetic_prospective_pools(base / "pools")
    for pname in ("pilot_dir", "cal_dir", "conf_dir"):
        mp = pools[pname] / "manifest.json"
        mdata = json.loads(mp.read_text(encoding="utf-8"))
        for ent in mdata["entries"]:
            ent["git_commit"] = orig_commit
        mdata["git_commit"] = orig_commit
        mdata["is_synthetic_software_verification"] = False
        mdata["evidence_class"] = "EMPIRICAL_LIVE_LABORATORY_FIXTURE"
        mp.write_text(json.dumps(mdata, indent=2) + "\n", encoding="utf-8")

    inv_path = repo / "research" / "racog" / "RACOG_LIVE_EXPERIMENT_INVENTORY.json"
    orig_src_hashes = collect_racog_source_hashes(repo)
    # Use original commit hashes by reading from git show or clone
    with tempfile.TemporaryDirectory() as td_h:
        _git(repo, "clone", "--no-hardlinks", str(repo), str(Path(td_h) / "o"))
        _git(Path(td_h) / "o", "checkout", "--detach", orig_commit)
        orig_src_hashes = collect_racog_source_hashes(Path(td_h) / "o")

    pm_path = pools["pilot_dir"] / "manifest.json"
    pm_data = json.loads(pm_path.read_text(encoding="utf-8"))
    inv_data = json.loads(inv_path.read_text(encoding="utf-8"))
    from research.racog.prospective_common import (
        EXPECTED_REFERENCE_POLICY_IDS,
        EXPECTED_STATISTICAL_METHODS,
        expand_planned_inventory,
    )

    expanded = expand_planned_inventory(inv_data)
    contract = {
        "schema_version": "racog-frozen-contract/v1",
        "frozen": True,
        "status": "FROZEN_READY_FOR_ACQUISITION",
        "evidence_class": "EMPIRICAL_LIVE_LABORATORY_FIXTURE",
        "freeze_timestamp_utc": "2026-12-05T22:00:00Z",
        "execution_identity": {"hostname": "TEST"},
        "candidate_source_commit": orig_commit,
        "candidate_branch": "research/racog-timing-metric",
        "source_hashes": orig_src_hashes,
        "frozen_inventory_hash": compute_sha256(inv_path),
        "pilot_manifest_sha256": compute_sha256(pm_path),
        "pilot_evidence_sha256s": {str(e.get("probe_id") or e.get("trial_id")): e["pcap_sha256"] for e in pm_data["entries"]},
        "reference_policy_identities": list(EXPECTED_REFERENCE_POLICY_IDS),
        "statistical_methods": EXPECTED_STATISTICAL_METHODS,
        "acceptance_margins": {
            "u_c_ms": 2.194864433044191,
            "m_eq_ms": 5.49,
            "max_permissible_uc_ms": float(inv_data["uncertainty_contract"]["max_permissible_uc_ms"]),
            "max_permissible_meq_ms": float(inv_data["uncertainty_contract"]["max_permissible_meq_ms"]),
            "leakage_margin_ms": float(inv_data["uncertainty_contract"]["leakage_margin_ms"]),
            "leakage_slope_margin": float(inv_data["uncertainty_contract"]["leakage_slope_margin"]),
        },
        "required_experimental_cells": expanded["confirmatory_cells"],
        "planned_repetition_counts": expanded["planned_totals"],
        "missingness_and_expected_failure_rules": inv_data["calibration_acceptance_rules"],
    }
    fc_path = base / "frozen_contract.json"
    fc_path.write_text(json.dumps(contract, indent=2) + "\n", encoding="utf-8")
    fc_sha = compute_sha256(fc_path)

    for pname in ("cal_dir", "conf_dir"):
        mp = pools[pname] / "manifest.json"
        mdata = json.loads(mp.read_text(encoding="utf-8"))
        mdata["frozen_contract_sha256"] = fc_sha
        mp.write_text(json.dumps(mdata, indent=2) + "\n", encoding="utf-8")

    # Original scientific output directory (preserving failed verdict + exit code 1)
    orig_res_dir = base / "orig_prospective_results"
    orig_res_dir.mkdir()
    orig_acc = orig_res_dir / "racog_validation_acceptance.json"
    orig_acc.write_text(json.dumps({"verdict": "RACOG_V0_3_VALIDATION_FAILED"}) + "\n", encoding="utf-8")
    (orig_res_dir / "racog_validation_trials.csv").write_text("trial_id\n", encoding="utf-8")
    sums_text = "\n".join(
        f"{compute_sha256(orig_res_dir / fn)}  {fn}"
        for fn in sorted(("racog_validation_acceptance.json", "racog_validation_trials.csv"))
    ) + "\n"
    (orig_res_dir / "SHA256SUMS").write_text(sums_text, encoding="utf-8")
    orig_rec_dir = base / "orig_recovery"
    orig_rec_dir.mkdir()
    (orig_rec_dir / "prospective-analysis-exit-code.txt").write_text("1\n", encoding="utf-8")

    # Deterministic mock tshark binary for environments or tests without changing genuine code path
    fake_tshark = base / "fake_tshark"
    fake_tshark.write_text("#!/bin/sh\necho 'TShark (Wireshark) 4.2.2 fixture'\n", encoding="utf-8")
    fake_tshark.chmod(0o755)

    out_parent = base / "authorized_outputs"
    out_parent.mkdir()

    # Build proposal & approve it in test fixture
    # Override tshark probe via shutil.which patch only if testing fake_tshark; else pass tshark_bin directly in tests
    return {
        "base": base,
        "repo": repo,
        "orig_commit": orig_commit,
        "orig_tree": orig_tree,
        "corr_commit": corr_commit,
        "corr_tree": corr_tree,
        "inv_path": inv_path,
        "pilot_dir": pools["pilot_dir"],
        "cal_dir": pools["cal_dir"],
        "conf_dir": pools["conf_dir"],
        "spec_map": pools["spec_map"],
        "fc_path": fc_path,
        "orig_res_dir": orig_res_dir,
        "orig_rec_dir": orig_rec_dir,
        "fake_tshark": fake_tshark,
        "out_parent": out_parent,
        "counts": {
            "pilot": len(pm_data["entries"]),
            "cal": len(json.loads((pools["cal_dir"] / "manifest.json").read_text())["entries"]),
            "conf": len(json.loads((pools["conf_dir"] / "manifest.json").read_text())["entries"]),
        },
    }


class TestReanalysisGatewaySecurity(unittest.TestCase):
    _td: Optional[tempfile.TemporaryDirectory] = None
    _fx: Dict[str, Any] = {}

    @classmethod
    def setUpClass(cls) -> None:
        cls._td = tempfile.TemporaryDirectory(prefix="racog_gw_suite_")
        cls._fx = _build_gateway_fixture(Path(cls._td.name))

    @classmethod
    def tearDownClass(cls) -> None:
        if cls._td is not None:
            cls._td.cleanup()

    def _make_approved_auth(self, work: Path, **mutators: Any) -> tuple[Path, str]:
        fx = copy.deepcopy(self._fx)
        with unittest.mock.patch("research.racog.reanalysis_gateway.shutil.which", return_value=str(fx["fake_tshark"])):
            prop, errs = build_unapproved_authorization_proposal(
                repo_root=fx["repo"],
                orig_commit=fx["orig_commit"],
                orig_tree=fx["orig_tree"],
                frozen_contract_path=fx["fc_path"],
                pilot_dir=fx["pilot_dir"],
                calibration_dir=fx["cal_dir"],
                confirmatory_dir=fx["conf_dir"],
                orig_results_dir=fx["orig_res_dir"],
                orig_recovery_dir=fx["orig_rec_dir"],
                authorized_output_parent=fx["out_parent"],
                inventory_path=fx["inv_path"],
                bootstrap_iters=AUTHORITATIVE_BOOTSTRAP_ITERS,
                seed=AUTHORITATIVE_SEED,
                expected_pilot_count=fx["counts"]["pilot"],
                expected_calibration_count=fx["counts"]["cal"],
                expected_confirmatory_count=fx["counts"]["conf"],
                expected_confirmatory_cells=38,
                allowed_runtime_root=REPO_ROOT,
            )
        self.assertEqual(errs, [], errs)
        assert prop is not None
        self.assertEqual(prop["approval_status"], PROPOSAL_STATUS)
        prop["approval_status"] = APPROVED_STATUS
        for k, v in mutators.items():
            prop[k] = v
        ap = work / "auth.json"
        ap.write_text(json.dumps(prop, indent=2) + "\n", encoding="utf-8")
        return ap, compute_sha256(ap)

    def _run_gateway(
        self,
        work: Path,
        *,
        out_name: str = "run_out",
        auth_path: Optional[Path],
        auth_sha: Optional[str],
        override_fx: Optional[Dict[str, Any]] = None,
        software_mode: bool = True,
        **extra: Any,
    ) -> Dict[str, Any]:
        fx = override_fx or self._fx
        d_fn, t_fn = _make_synthetic_extractors(fx["spec_map"])
        out_dir = extra.pop("output_dir", fx["out_parent"] / f"{work.name}_{out_name}")
        kw: Dict[str, Any] = dict(
            repo_root=fx["repo"],
            pilot_dir=fx["pilot_dir"],
            calibration_dir=fx["cal_dir"],
            confirmatory_dir=fx["conf_dir"],
            frozen_contract_path=fx["fc_path"],
            orig_results_dir=fx["orig_res_dir"],
            orig_recovery_dir=fx["orig_rec_dir"],
            inventory_path=fx["inv_path"],
            output_dir=out_dir,
            authorization_path=auth_path,
            expected_auth_sha256=auth_sha,
            orig_commit=fx["orig_commit"],
            orig_tree=fx["orig_tree"],
            corr_commit=fx["corr_commit"],
            corr_tree=fx["corr_tree"],
            expected_contract_sha256=None,
            expected_inventory_sha256=None,
            expected_manifest_sha256s={},
            expected_acceptance_sha256=None,
            expected_sums_sha256=None,
            expected_pilot_count=fx["counts"]["pilot"],
            expected_calibration_count=fx["counts"]["cal"],
            expected_confirmatory_count=fx["counts"]["conf"],
            expected_confirmatory_cells=38,
            tshark_bin=str(fx["fake_tshark"]),
            software_verification_mode=software_mode,
        )
        if software_mode:
            kw.update(
                min_cell_trials_override=2,
                dns_extractor_fn=d_fn,
                tcp_extractor_fn=t_fn,
                allowed_runtime_root=REPO_ROOT,
            )
        kw.update(extra)
        return run_post_confirmatory_reanalysis_gateway(**kw)

    def test_01_positive_software_gateway_and_unapproved_proposal_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            # Proposal itself stays unapproved and is rejected if executed
            with unittest.mock.patch("research.racog.reanalysis_gateway.shutil.which", return_value=str(self._fx["fake_tshark"])):
                prop, _ = build_unapproved_authorization_proposal(
                    repo_root=self._fx["repo"], orig_commit=self._fx["orig_commit"], orig_tree=self._fx["orig_tree"],
                    frozen_contract_path=self._fx["fc_path"], pilot_dir=self._fx["pilot_dir"],
                    calibration_dir=self._fx["cal_dir"], confirmatory_dir=self._fx["conf_dir"],
                    orig_results_dir=self._fx["orig_res_dir"], orig_recovery_dir=self._fx["orig_rec_dir"],
                    authorized_output_parent=self._fx["out_parent"], inventory_path=self._fx["inv_path"],
                    expected_pilot_count=self._fx["counts"]["pilot"], expected_calibration_count=self._fx["counts"]["cal"],
                    expected_confirmatory_count=self._fx["counts"]["conf"], expected_confirmatory_cells=38,
                    allowed_runtime_root=REPO_ROOT,
                )
            prop_p = work / "proposal.json"
            prop_p.write_text(json.dumps(prop, indent=2) + "\n", encoding="utf-8")
            res_prop = self._run_gateway(work, out_name="prop_rej", auth_path=prop_p, auth_sha=compute_sha256(prop_p))
            self.assertEqual(res_prop["verdict"], "SOFTWARE_VERIFICATION_BLOCKED")

            # Approved software-fixture gateway pass (never claims empirical PASS or original prospective PASS)
            ap, asha = self._make_approved_auth(work)
            res_ok = self._run_gateway(work, out_name="pass", auth_path=ap, auth_sha=asha)
            self.assertEqual(res_ok["verdict"], "SOFTWARE_VERIFICATION_PASSED")
            self.assertEqual(res_ok["verdict_namespace"], "POST_CONFIRMATORY_REANALYSIS")
            self.assertTrue(res_ok["is_synthetic_software_verification"])
            self.assertNotEqual(res_ok["verdict"], FORBIDDEN_ORIGINAL_PASS_VERDICT)
            self.assertNotEqual(res_ok["verdict"], REANALYSIS_PASSED)
            out_pass = self._fx["out_parent"] / f"{work.name}_pass"
            self.assertTrue((out_pass / "racog_reanalysis_provenance.json").is_file())
            self.assertTrue((out_pass / "SHA256SUMS").is_file())

    def test_02_negative_authorization_and_digest_cases(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            ap, asha = self._make_approved_auth(work)
            cases = [
                ("missing_auth", None, asha),
                ("missing_digest", ap, None),
                ("malformed_digest", ap, "not-a-hex"),
                ("wrong_digest", ap, "0" * 64),
            ]
            for name, p, d in cases:
                r = self._run_gateway(work, out_name=name, auth_path=p, auth_sha=d)
                self.assertEqual(r["verdict"], "SOFTWARE_VERIFICATION_BLOCKED", name)

            # Malformed schema, self-asserted authorized=True without APPROVED_STATUS, live_acquisition_permitted=True
            for name, mut in (
                ("bad_schema", {"schema_version": "unknown/v99"}),
                ("self_asserted_only", {"approval_status": "REJECTED", "authorized": True}),
                ("live_acq_true", {"live_acquisition_permitted": True}),
                ("bad_ev_class", {"evidence_class": "EMPIRICAL_LIVE_LABORATORY"}),
            ):
                bp, bs = self._make_approved_auth(work / name if False else work, **mut)
                r = self._run_gateway(work, out_name=name, auth_path=bp, auth_sha=bs)
                self.assertEqual(r["verdict"], "SOFTWARE_VERIFICATION_BLOCKED", name)

    def test_03_negative_source_delta_dependency_and_shadowing_cases(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            ap, asha = self._make_approved_auth(work)

            # Wrong orig/corr commit or tree
            self.assertEqual(self._run_gateway(work, out_name="bad_corr_c", auth_path=ap, auth_sha=asha, corr_commit="a" * 40)["verdict"], "SOFTWARE_VERIFICATION_BLOCKED")
            self.assertEqual(self._run_gateway(work, out_name="bad_corr_t", auth_path=ap, auth_sha=asha, corr_tree="b" * 40)["verdict"], "SOFTWARE_VERIFICATION_BLOCKED")
            self.assertEqual(self._run_gateway(work, out_name="bad_orig_c", auth_path=ap, auth_sha=asha, orig_commit="c" * 40)["verdict"], "SOFTWARE_VERIFICATION_BLOCKED")

            # Unauthorized delta / changed tracked source / modified executable dependency
            bp_delta, bs_delta = self._make_approved_auth(work, approved_delta_patch_sha256="f" * 64)
            self.assertEqual(self._run_gateway(work, out_name="bad_delta", auth_path=bp_delta, auth_sha=bs_delta)["verdict"], "SOFTWARE_VERIFICATION_BLOCKED")

            # Changed tracked source in mini_repo
            fx_dirty = copy.deepcopy(self._fx)
            repo_dirty = work / "repo_dirty"
            shutil.copytree(self._fx["repo"], repo_dirty)
            (repo_dirty / "research" / "stats_utils.py").write_text("# tampered\n", encoding="utf-8")
            fx_dirty["repo"] = repo_dirty
            self.assertEqual(self._run_gateway(work, out_name="dirty_src", auth_path=ap, auth_sha=asha, override_fx=fx_dirty)["verdict"], "SOFTWARE_VERIFICATION_BLOCKED")

            # Unapproved import-shadowing content in mini_repo or sys.path
            repo_shad = work / "repo_shad"
            shutil.copytree(self._fx["repo"], repo_shad)
            (repo_shad / "sitecustomize.py").write_text("print('pwn')\n", encoding="utf-8")
            fx_shad = copy.deepcopy(self._fx)
            fx_shad["repo"] = repo_shad
            self.assertEqual(self._run_gateway(work, out_name="shad_file", auth_path=ap, auth_sha=asha, override_fx=fx_shad)["verdict"], "SOFTWARE_VERIFICATION_BLOCKED")

            ext_shad = work / "ext_shad"
            ext_shad.mkdir()
            (ext_shad / "research").mkdir()
            self.assertEqual(
                self._run_gateway(work, out_name="shad_syspath", auth_path=ap, auth_sha=asha, sys_path_entries=[str(ext_shad), *sys.path])["verdict"],
                "SOFTWARE_VERIFICATION_BLOCKED",
            )

            # Changed executable dependency (requirements.lock mismatch in auth) and incorrect tshark identity
            bp_dep, bs_dep = self._make_approved_auth(work)
            dobj = json.loads(bp_dep.read_text(encoding="utf-8"))
            dobj["corrected_executable_closure"]["requirements_lock_sha256"] = "e" * 64
            bp_dep.write_text(json.dumps(dobj), encoding="utf-8")
            self.assertEqual(self._run_gateway(work, out_name="bad_dep", auth_path=bp_dep, auth_sha=compute_sha256(bp_dep))["verdict"], "SOFTWARE_VERIFICATION_BLOCKED")

            other_tshark = work / "other_tshark"
            other_tshark.write_text("#!/bin/sh\necho 'TShark 9.9.9 spoofed'\n", encoding="utf-8")
            other_tshark.chmod(0o755)
            self.assertEqual(self._run_gateway(work, out_name="bad_tshark", auth_path=ap, auth_sha=asha, tshark_bin=str(other_tshark))["verdict"], "SOFTWARE_VERIFICATION_BLOCKED")

    def test_04_negative_evidence_outputs_symlinks_and_preservation_cases(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            ap, asha = self._make_approved_auth(work)

            # Changed frozen contract
            bad_fc = work / "bad_fc.json"
            fc_obj = json.loads(self._fx["fc_path"].read_text(encoding="utf-8"))
            fc_obj["acceptance_margins"]["m_eq_ms"] = 6.0
            bad_fc.write_text(json.dumps(fc_obj), encoding="utf-8")
            fx_fc = copy.deepcopy(self._fx)
            fx_fc["fc_path"] = bad_fc
            self.assertEqual(self._run_gateway(work, out_name="bad_fc", auth_path=ap, auth_sha=asha, override_fx=fx_fc)["verdict"], "SOFTWARE_VERIFICATION_BLOCKED")

            # Changed acquisition manifest / PCAP checksum
            bad_conf = work / "bad_conf"
            shutil.copytree(self._fx["conf_dir"], bad_conf)
            cm = json.loads((bad_conf / "manifest.json").read_text(encoding="utf-8"))
            cm["entries"][0]["pcap_sha256"] = "0" * 64
            (bad_conf / "manifest.json").write_text(json.dumps(cm), encoding="utf-8")
            fx_cm = copy.deepcopy(self._fx)
            fx_cm["conf_dir"] = bad_conf
            self.assertEqual(self._run_gateway(work, out_name="bad_pcap", auth_path=ap, auth_sha=asha, override_fx=fx_cm)["verdict"], "SOFTWARE_VERIFICATION_BLOCKED")

            # Changed original scientific result vs missing verdict / exit code
            bad_res = work / "bad_res"
            shutil.copytree(self._fx["orig_res_dir"], bad_res)
            (bad_res / "racog_validation_trials.csv").write_text("tampered\n", encoding="utf-8")
            fx_res = copy.deepcopy(self._fx)
            fx_res["orig_res_dir"] = bad_res
            self.assertEqual(self._run_gateway(work, out_name="bad_orig_res", auth_path=ap, auth_sha=asha, override_fx=fx_res)["verdict"], "SOFTWARE_VERIFICATION_BLOCKED")

            bad_rec = work / "bad_rec"
            bad_rec.mkdir()
            (bad_rec / "prospective-analysis-exit-code.txt").write_text("0\n", encoding="utf-8")
            fx_rec = copy.deepcopy(self._fx)
            fx_rec["orig_rec_dir"] = bad_rec
            self.assertEqual(self._run_gateway(work, out_name="bad_ec", auth_path=ap, auth_sha=asha, override_fx=fx_rec)["verdict"], "SOFTWARE_VERIFICATION_BLOCKED")

            # Incorrect evidence population
            self.assertEqual(self._run_gateway(work, out_name="bad_pop", auth_path=ap, auth_sha=asha, expected_confirmatory_count=999)["verdict"], "SOFTWARE_VERIFICATION_BLOCKED")

            # Output collision & outside authorized_output_parent & symlink escape
            with self.assertRaises(ValueError):
                self._run_gateway(work, out_name="coll", auth_path=ap, auth_sha=asha, output_dir=self._fx["orig_res_dir"])
            outside_out = work / "outside_dir"
            self.assertEqual(self._run_gateway(work, out_name="outside", auth_path=ap, auth_sha=asha, output_dir=outside_out)["verdict"], "SOFTWARE_VERIFICATION_BLOCKED")
            sym_auth = work / "sym_auth.json"
            sym_auth.symlink_to(ap)
            self.assertEqual(self._run_gateway(work, out_name="sym_a", auth_path=sym_auth, auth_sha=asha)["verdict"], "SOFTWARE_VERIFICATION_BLOCKED")
            sym_target = self._fx["out_parent"] / f"{work.name}_sym_target"
            sym_target.mkdir()
            sym_out = self._fx["out_parent"] / f"{work.name}_sym_out"
            sym_out.symlink_to(sym_target)
            with self.assertRaises(FileExistsError):
                self._run_gateway(work, out_name="sym_o", auth_path=ap, auth_sha=asha, output_dir=sym_out)

            # Tier 1 original checkout failure (corrupted checkout passed)
            bad_orig_co = work / "bad_orig_co"
            bad_orig_co.mkdir()
            self.assertEqual(self._run_gateway(work, out_name="bad_t1_co", auth_path=ap, auth_sha=asha, original_checkout_dir=bad_orig_co)["verdict"], "SOFTWARE_VERIFICATION_BLOCKED")

            # Attempted synthetic-mode bypass when software_verification_mode=False
            with self.assertRaises(ValueError):
                self._run_gateway(work, out_name="bypass_syn", auth_path=ap, auth_sha=asha, software_mode=False, min_cell_trials_override=2)

            # Unauthorized acquisition invocation with post-confirmatory authorization
            with self.assertRaises(ValueError):
                LiveAcquisitionRunner(mode="smoke", output_dir=work / "acq1", dry_run=True, reanalysis_authorization_path=ap)
            with self.assertRaises(ValueError):
                LiveAcquisitionRunner(mode="confirmatory", output_dir=work / "acq2", frozen_contract_path=ap, pilot_dir=self._fx["pilot_dir"], dry_run=True)

            # Post-execution preservation failure -> aborts before publish, never leaves PASSED verdict
            mut_res = work / "mut_res"
            shutil.copytree(self._fx["orig_res_dir"], mut_res)
            fx_mut = copy.deepcopy(self._fx)
            fx_mut["orig_res_dir"] = mut_res
            with unittest.mock.patch("research.racog.reanalysis_gateway.shutil.which", return_value=str(self._fx["fake_tshark"])):
                p_mut, _ = build_unapproved_authorization_proposal(
                    repo_root=fx_mut["repo"], orig_commit=fx_mut["orig_commit"], orig_tree=fx_mut["orig_tree"],
                    frozen_contract_path=fx_mut["fc_path"], pilot_dir=fx_mut["pilot_dir"],
                    calibration_dir=fx_mut["cal_dir"], confirmatory_dir=fx_mut["conf_dir"],
                    orig_results_dir=mut_res, orig_recovery_dir=fx_mut["orig_rec_dir"],
                    authorized_output_parent=fx_mut["out_parent"], inventory_path=fx_mut["inv_path"],
                    expected_pilot_count=fx_mut["counts"]["pilot"], expected_calibration_count=fx_mut["counts"]["cal"],
                    expected_confirmatory_count=fx_mut["counts"]["conf"], expected_confirmatory_cells=38,
                    allowed_runtime_root=REPO_ROOT,
                )
            p_mut["approval_status"] = APPROVED_STATUS
            ap_mut = work / "auth_mut.json"
            ap_mut.write_text(json.dumps(p_mut), encoding="utf-8")

            def _tamper_after() -> None:
                (mut_res / "racog_validation_trials.csv").write_text("corrupted_mid_run\n", encoding="utf-8")

            res_post_fail = self._run_gateway(
                work, out_name="post_fail", auth_path=ap_mut, auth_sha=compute_sha256(ap_mut),
                override_fx=fx_mut, pre_publish_test_hook=_tamper_after,
            )
            self.assertEqual(res_post_fail["verdict"], "SOFTWARE_VERIFICATION_BLOCKED")
            acc_disk = json.loads((self._fx["out_parent"] / f"{work.name}_post_fail" / "racog_validation_acceptance.json").read_text())
            self.assertEqual(acc_disk["verdict"], "SOFTWARE_VERIFICATION_BLOCKED")

            # Interrupted execution leaves NO authoritative acceptance PASS file
            def _interrupt_mid_run() -> None:
                raise RuntimeError("Simulated SIGINT interruption before publication")

            with self.assertRaises(RuntimeError):
                self._run_gateway(
                    work, out_name="interrupted", auth_path=ap, auth_sha=asha,
                    pre_publish_test_hook=_interrupt_mid_run,
                )
            int_dir = self._fx["out_parent"] / f"{work.name}_interrupted"
            self.assertFalse((int_dir / "racog_validation_acceptance.json").exists())

    def test_05_default_prospective_rejects_source_drift_and_namespace_enforced(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            # Default empirical pipeline against frozen 53311a7-hash contract rejects corrected REPO_ROOT source hashes
            out_def = work / "def_out"
            fc_drift = work / "fc_drift.json"
            fc_obj = json.loads(self._fx["fc_path"].read_text(encoding="utf-8"))
            fc_obj["source_hashes"]["research/racog/prospective_analysis.py"] = "0" * 64
            fc_drift.write_text(json.dumps(fc_obj), encoding="utf-8")
            res_def = run_prospective_validation_pipeline(
                pilot_dir=self._fx["pilot_dir"],
                calibration_dir=self._fx["cal_dir"],
                confirmatory_dir=self._fx["conf_dir"],
                output_dir=out_def,
                frozen_contract_path=fc_drift,
                inventory_path=self._fx["inv_path"],
                synthetic_fixture_mode=False,
            )
            self.assertEqual(res_def["verdict"], "RACOG_V0_3_VALIDATION_FAILED")
            self.assertFalse(res_def["frozen_contract_authenticated"])
            self.assertTrue(any("Candidate source hashes changed" in m["details"] for m in res_def["mandatory_acceptance_matrix"]))

            # Direct call to _execute_authenticated_scientific_core with POST_CONFIRMATORY_REANALYSIS but wrong issuer rejected
            bad_state = _AuthenticatedProspectiveState(
                out_dir=work / "bad_ns",
                pilot_dir=self._fx["pilot_dir"], calibration_dir=self._fx["cal_dir"], confirmatory_dir=self._fx["conf_dir"],
                contract=json.loads(self._fx["fc_path"].read_text()), frozen_contract_sha=compute_sha256(self._fx["fc_path"]),
                inventory=json.loads(self._fx["inv_path"].read_text()), expanded={}, cal_m={}, conf_m={},
                acceptance_matrix=[], auth_errors=[], evidence_class="POST_CONFIRMATORY_REANALYSIS",
                synthetic_fixture_mode=True, verdict_namespace="POST_CONFIRMATORY_REANALYSIS",
                bootstrap_iters=2000, seed=20261205, min_cell_trials_override=2, required_experiments=None,
                dns_extractor_fn=lambda *a, **k: None, tcp_extractor_fn=lambda *a, **k: None,
                _gateway_issuer="DEFAULT_PROSPECTIVE_PIPELINE",
            )
            with self.assertRaises(ValueError):
                _execute_authenticated_scientific_core(bad_state)


if __name__ == "__main__":
    unittest.main()
