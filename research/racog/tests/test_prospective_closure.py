"""Comprehensive closure regression tests for pilot-only freezing, anti-duplication, E3/E5/E7/E8, collision safety, and live_acquisition."""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence
from unittest.mock import patch

from research.racog.experimental_dns_responder import (
    ExperimentalDnsConfigError,
    ExperimentalE5DnsResponder,
    validate_experimental_dns_config,
)
from research.racog.live_acquisition import (
    AcquisitionCleanupError,
    CommandResult,
    LiveAcquisitionRunner,
    build_e5_e7_responder_config,
    build_execution_schedule,
)
from research.racog.compute_racog import evaluate_trial_racog
from research.racog.dns_extractor import extract_dns_readiness
from research.racog.pilot_analysis import run_pilot_analysis
from research.racog.empirical_regression import run_explicit_empirical_regression
from research.racog.prospective_analysis import (
    REPO_ROOT,
    _classify_wire_qtype_state,
    _load_responder_events,
    _match_responder_event,
    normalize_e5_service_condition,
    run_prospective_validation_pipeline,
)
from research.racog.prospective_common import DEFAULT_INVENTORY_PATH, authenticate_frozen_contract, compute_sha256
from research.racog.reference_policy import (
    POLICY_FR_D100_SERVICE_AWARE,
    POLICY_FR_D10_SERVICE_AWARE,
    POLICY_FT_SERVICE_AWARE,
)
from research.racog.schema import DnsTransaction, EligibilityStatus, EstimationProfile, HandshakeReference
from research.racog.statistics import summarize_stratum_racog
from research.racog.tcp_extractor import extract_tcp_evidence
from research.racog.tests.test_prospective_validation import (
    _build_synthetic_prospective_pools,
    _make_synthetic_extractors,
)


class _FastOkHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"OK")

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return


class _DummyProc:
    def __init__(
        self,
        pid: int,
        jsonl_path: Optional[Path] = None,
        log_path: Optional[Path] = None,
        uid: int = 1000,
        measured_qname: Optional[str] = None,
        *,
        exit_early_rc: Optional[int] = None,
        stderr_path: Optional[Path] = None,
        stderr_text: str = "",
        write_active_log: bool = True,
        write_jsonl: bool = True,
    ) -> None:
        self.pid = pid
        self._rc: Optional[int] = exit_early_rc
        if stderr_path is not None and stderr_text:
            stderr_path.parent.mkdir(parents=True, exist_ok=True)
            stderr_path.write_text(stderr_text, encoding="utf-8")
        if exit_early_rc is None and write_active_log and log_path is not None:
            log_path.parent.mkdir(parents=True, exist_ok=True)
            log_path.write_text(
                f"[INFO] responder_identity pid={pid} uid={uid} euid={uid} gid=1000 egid=1000 expected_netns=ps028-rt CapEff=0000000000000400\n"
                "[OK] Experimental E5 DNS responder active at 10.0.1.1:53\n",
                encoding="utf-8",
            )
        if exit_early_rc is None and write_jsonl and jsonl_path is not None:
            jsonl_path.parent.mkdir(parents=True, exist_ok=True)
            qn = measured_qname or "trial.he.test."
            evs = [
                {"qname": qn, "qtype": "A", "disposition": "RESPONDED", "rcode": "NOERROR"},
                {"qname": qn, "qtype": "AAAA", "disposition": "RESPONDED", "rcode": "NOERROR"},
                {"qname": qn, "qtype": "HTTPS", "disposition": "RESPONDED", "rcode": "NOERROR"},
            ]
            jsonl_path.write_text("".join(json.dumps(e) + "\n" for e in evs), encoding="utf-8")

    def poll(self) -> Optional[int]:
        return self._rc

    def send_signal(self, _sig: int) -> None:
        self._rc = 0

    def terminate(self) -> None:
        self._rc = 0

    def kill(self) -> None:
        self._rc = -9

    def wait(self, timeout: Optional[float] = None) -> int:
        self._rc = 0 if self._rc is None else self._rc
        return self._rc


class TestProspectiveClosure(unittest.TestCase):
    def _freeze_pilot(self, root: Path, fix: Dict[str, Any]) -> Path:
        d_fn, t_fn = _make_synthetic_extractors(fix["spec_map"])
        out_p = root / "pilot_freeze"
        res = run_pilot_analysis(
            pilot_dir=fix["pilot_dir"],
            output_dir=out_p,
            synthetic_fixture_mode=True,
            min_cell_trials_override=2,
            dns_extractor_fn=d_fn,
            tcp_extractor_fn=t_fn,
        )
        self.assertTrue(res["frozen"], res)
        return out_p / "racog_frozen_acceptance_contract.json"

    def _run_with_modified_manifest(self, root: Path, label: str, mutator_fn) -> Dict[str, Any]:
        fix = _build_synthetic_prospective_pools(root / label)
        contract_p = self._freeze_pilot(root / f"{label}_pf", fix)
        mutator_fn(fix)
        d_fn, t_fn = _make_synthetic_extractors(fix["spec_map"])
        return run_prospective_validation_pipeline(
            pilot_dir=fix["pilot_dir"],
            calibration_dir=fix["cal_dir"],
            confirmatory_dir=fix["conf_dir"],
            output_dir=root / f"{label}_out",
            frozen_contract_path=contract_p,
            synthetic_fixture_mode=True,
            min_cell_trials_override=2,
            dns_extractor_fn=d_fn,
            tcp_extractor_fn=t_fn,
        )

    def test_rejects_within_and_cross_pool_duplicates_and_missing_hashes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)

            # 1. Duplicate trial_id within confirmatory pool
            def dup_id(fix: Dict[str, Any]) -> None:
                mp = fix["conf_dir"] / "manifest.json"
                data = json.loads(mp.read_text(encoding="utf-8"))
                data["entries"][1]["trial_id"] = data["entries"][0]["trial_id"]
                mp.write_text(json.dumps(data), encoding="utf-8")

            r1 = self._run_with_modified_manifest(root, "dup_id", dup_id)
            self.assertEqual(r1["verdict"], "SOFTWARE_VERIFICATION_FAILED")
            self.assertTrue(any("duplicate ID within pool" in e for e in r1["auth_errors"]), r1["auth_errors"])

            # 2. Duplicate pcap_sha256 within confirmatory pool (exact maintainer scenario)
            def dup_pcap_within(fix: Dict[str, Any]) -> None:
                mp = fix["conf_dir"] / "manifest.json"
                data = json.loads(mp.read_text(encoding="utf-8"))
                p0 = fix["conf_dir"] / data["entries"][0]["pcap_path"]
                p1 = fix["conf_dir"] / data["entries"][1]["pcap_path"]
                p1.write_bytes(p0.read_bytes())
                data["entries"][1]["pcap_sha256"] = data["entries"][0]["pcap_sha256"]
                mp.write_text(json.dumps(data), encoding="utf-8")

            r2 = self._run_with_modified_manifest(root, "dup_pcap_within", dup_pcap_within)
            self.assertEqual(r2["verdict"], "SOFTWARE_VERIFICATION_FAILED")
            self.assertTrue(any("duplicate capture SHA-256" in e for e in r2["auth_errors"]), r2["auth_errors"])

            # 3. Cross-pool duplicate trial_id AND capture SHA-256
            def dup_cross(fix: Dict[str, Any]) -> None:
                cm = json.loads((fix["cal_dir"] / "manifest.json").read_text(encoding="utf-8"))
                km = json.loads((fix["conf_dir"] / "manifest.json").read_text(encoding="utf-8"))
                km["entries"][0]["trial_id"] = cm["entries"][0]["probe_id"]
                p_cal = fix["cal_dir"] / cm["entries"][0]["pcap_path"]
                p_conf = fix["conf_dir"] / km["entries"][1]["pcap_path"]
                p_conf.write_bytes(p_cal.read_bytes())
                km["entries"][1]["pcap_sha256"] = cm["entries"][0]["pcap_sha256"]
                (fix["conf_dir"] / "manifest.json").write_text(json.dumps(km), encoding="utf-8")

            r3 = self._run_with_modified_manifest(root, "dup_cross", dup_cross)
            self.assertEqual(r3["verdict"], "SOFTWARE_VERIFICATION_FAILED")
            self.assertTrue(any("duplicate ID across pools" in e for e in r3["auth_errors"]), r3["auth_errors"])
            self.assertTrue(any("duplicate capture SHA-256" in e for e in r3["auth_errors"]), r3["auth_errors"])

            # 4. Missing rvc_sha256, responder_log_sha256, packets_dropped_by_kernel, capture_status
            def missing_hashes(fix: Dict[str, Any]) -> None:
                mp = fix["conf_dir"] / "manifest.json"
                data = json.loads(mp.read_text(encoding="utf-8"))
                data["entries"][0].pop("rvc_sha256", None)
                data["entries"][1]["capture_status"] = "UNKNOWN"
                data["entries"][2]["packets_dropped_by_kernel"] = -1
                e5_ent = next(e for e in data["entries"] if e["experiment_id"] == "E5")
                e5_ent.pop("responder_log_sha256", None)
                mp.write_text(json.dumps(data), encoding="utf-8")

            r4 = self._run_with_modified_manifest(root, "missing_hashes", missing_hashes)
            self.assertEqual(r4["verdict"], "SOFTWARE_VERIFICATION_FAILED")
            joined = "\n".join(r4["auth_errors"])
            self.assertIn("rvc_sha256", joined)
            self.assertIn("capture_status", joined)
            self.assertIn("packets_dropped_by_kernel", joined)
            self.assertIn("responder_log_sha256", joined)

    def test_rejects_path_traversal_absolute_paths_and_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)

            def bad_paths(fix: Dict[str, Any]) -> None:
                mp = fix["conf_dir"] / "manifest.json"
                data = json.loads(mp.read_text(encoding="utf-8"))
                outside = root / "outside.pcap"
                outside.write_bytes(b"OUTSIDE")
                data["entries"][0]["pcap_path"] = str(outside)
                data["entries"][1]["rvc_json_path"] = "../outside_rvc.json"
                sym = fix["conf_dir"] / "sym.pcap"
                sym.symlink_to(outside)
                data["entries"][2]["pcap_path"] = "sym.pcap"
                mp.write_text(json.dumps(data), encoding="utf-8")

            res = self._run_with_modified_manifest(root, "bad_paths", bad_paths)
            self.assertEqual(res["verdict"], "SOFTWARE_VERIFICATION_FAILED")
            joined = "\n".join(res["auth_errors"])
            self.assertIn("absolute paths are prohibited", joined)
            self.assertIn("parent directory traversal", joined)
            self.assertIn("unauthorized symlink", joined)

    def test_rejects_missing_e7_parity_and_false_svcb_control(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fix = _build_synthetic_prospective_pools(root / "parity")
            contract_p = self._freeze_pilot(root / "pf", fix)

            # Corrupt E7 shifted_qtypes parity & turn SVCB control log into HTTPS instead of SVCB
            mp = fix["conf_dir"] / "manifest.json"
            data = json.loads(mp.read_text(encoding="utf-8"))
            for ent in data["entries"]:
                if ent["experiment_id"] == "E7":
                    ent["shifted_qtypes"] = ["A", "AAAA"]  # omits HTTPS parity
                if ent.get("is_svcb_control"):
                    # Replace responder log with wrong QTYPE ("HTTPS" instead of "SVCB")
                    rl = fix["conf_dir"] / ent["responder_log_path"]
                    b = json.dumps({"trial_id": ent["trial_id"], "qtype": "HTTPS", "disposition": "RESPONDED"}).encode("utf-8")
                    rl.write_bytes(b)
                    ent["responder_log_sha256"] = compute_sha256(rl)
                    # Also strip SVCB from wire spec
                    fix["spec_map"][(fix["conf_dir"] / ent["pcap_path"]).resolve()]["is_svcb_control"] = False
            mp.write_text(json.dumps(data), encoding="utf-8")

            d_fn, t_fn = _make_synthetic_extractors(fix["spec_map"])
            res = run_prospective_validation_pipeline(
                pilot_dir=fix["pilot_dir"],
                calibration_dir=fix["cal_dir"],
                confirmatory_dir=fix["conf_dir"],
                output_dir=root / "out_parity",
                frozen_contract_path=contract_p,
                synthetic_fixture_mode=True,
                min_cell_trials_override=2,
                dns_extractor_fn=d_fn,
                tcp_extractor_fn=t_fn,
            )
            self.assertEqual(res["verdict"], "SOFTWARE_VERIFICATION_FAILED")
            mat = {c["criterion_id"]: c for c in res["mandatory_acceptance_matrix"]}
            self.assertFalse(mat["E7_COMMON_MODE_DNS_INVARIANCE"]["passed"])
            self.assertFalse(mat["E5_SERVICE_RECORD_AND_SVCB_CONTROL"]["passed"])

    def test_rejects_s1_ipv6_missing_syn_and_disallows_empirical_overrides(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fix = _build_synthetic_prospective_pools(root / "s1_syn")
            contract_p = self._freeze_pilot(root / "pf", fix)

            # Remove first_syn_ipv6_s on S1:IPv6 calibration probes -> must FAIL syn_observed_complete
            for ent in json.loads((fix["cal_dir"] / "manifest.json").read_text(encoding="utf-8"))["entries"]:
                if ent["scenario_id"] == "S1" and ent["family"] == "IPv6":
                    fix["spec_map"][(fix["cal_dir"] / ent["pcap_path"]).resolve()]["s0_family"] = "IPv4"

            d_fn, t_fn = _make_synthetic_extractors(fix["spec_map"])
            res = run_prospective_validation_pipeline(
                pilot_dir=fix["pilot_dir"],
                calibration_dir=fix["cal_dir"],
                confirmatory_dir=fix["conf_dir"],
                output_dir=root / "out_s1",
                frozen_contract_path=contract_p,
                synthetic_fixture_mode=True,
                min_cell_trials_override=2,
                dns_extractor_fn=d_fn,
                tcp_extractor_fn=t_fn,
            )
            self.assertEqual(res["verdict"], "SOFTWARE_VERIFICATION_FAILED")
            self.assertTrue(any("syn_observed_complete" in x for x in res["calibration_issues"]), res["calibration_issues"])

            # Refusal of overrides outside synthetic_fixture_mode=True
            with self.assertRaises(ValueError):
                run_prospective_validation_pipeline(
                    pilot_dir=fix["pilot_dir"],
                    calibration_dir=fix["cal_dir"],
                    confirmatory_dir=fix["conf_dir"],
                    output_dir=root / "out_illegal_override",
                    frozen_contract_path=contract_p,
                    synthetic_fixture_mode=False,
                    min_cell_trials_override=2,
                )

    def test_pilot_only_analysis_within_condition_iqr_s6_exclusion_uc_ceiling_and_contract(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fix = _build_synthetic_prospective_pools(root / "pilot_only")
            # Set large between-condition RTT differences (S0=20ms, S3=150ms, S4=600ms) with tiny within-condition IQR!
            for ent in json.loads((fix["pilot_dir"] / "manifest.json").read_text(encoding="utf-8"))["entries"]:
                if ent.get("pilot_kind") == "probe" and ent["family"] == "IPv6":
                    p = (fix["pilot_dir"] / ent["pcap_path"]).resolve()
                    if ent["scenario_id"] == "S3":
                        fix["spec_map"][p]["cw_s"] = 10.151
                    elif ent["scenario_id"] == "S4":
                        fix["spec_map"][p]["cw_s"] = 10.601
            # Add explicit top-level array to verify pilot_analysis IGNORES manifest numeric arrays
            pm_p = fix["pilot_dir"] / "manifest.json"
            pm = json.loads(pm_p.read_text(encoding="utf-8"))
            pm["timer_wakeup_errors_ms"] = [0.0, 999.0]  # deliberately huge to verify ignored!
            pm_p.write_text(json.dumps(pm), encoding="utf-8")

            d_fn, t_fn = _make_synthetic_extractors(fix["spec_map"])
            # Delete calibration & confirmatory dirs completely to prove pilot_analysis runs standalone!
            shutil.rmtree(fix["cal_dir"])
            shutil.rmtree(fix["conf_dir"])

            out_dir = root / "pilot_only_out"
            rep = run_pilot_analysis(
                pilot_dir=fix["pilot_dir"],
                output_dir=out_dir,
                synthetic_fixture_mode=True,
                min_cell_trials_override=2,
                dns_extractor_fn=d_fn,
                tcp_extractor_fn=t_fn,
            )
            self.assertEqual(rep["status"], "FROZEN_READY_FOR_ACQUISITION")
            self.assertTrue(rep["frozen"])
            pilot_report = json.loads((out_dir / "pilot_uncertainty_report.json").read_text(encoding="utf-8"))
            # Within-condition handshake IQR stays <= 1.0 ms (not 150-600 ms pooled!) and S6 +500ms excluded from resolver IQR!
            self.assertLess(pilot_report["conservative_max_handshake_iqr_ms"], 1.0)
            self.assertLess(pilot_report["resolver_processing_iqr_ms"], 1.0)
            self.assertLess(pilot_report["socket_dispatch_sd_ms"], 1.0)
            self.assertLessEqual(pilot_report["combined_standard_uncertainty_ms"], 4.0)

            contract = json.loads((out_dir / "racog_frozen_acceptance_contract.json").read_text(encoding="utf-8"))
            for key in (
                "frozen",
                "frozen_inventory_hash",
                "pilot_manifest_sha256",
                "pilot_evidence_sha256s",
                "candidate_source_commit",
                "source_hashes",
                "execution_identity",
                "acceptance_margins",
                "reference_policy_identities",
                "statistical_methods",
                "required_experimental_cells",
            ):
                self.assertIn(key, contract, f"Missing frozen contract key: {key}")

            # Tamper contract -> prospective_analysis MUST reject
            bad_contract = root / "tampered_contract.json"
            c_tampered = dict(contract)
            c_tampered["frozen_inventory_hash"] = "0" * 64
            bad_contract.write_text(json.dumps(c_tampered), encoding="utf-8")
            fix2 = _build_synthetic_prospective_pools(root / "tamper_case")
            d2, t2 = _make_synthetic_extractors(fix2["spec_map"])
            res_tamper = run_prospective_validation_pipeline(
                pilot_dir=fix2["pilot_dir"],
                calibration_dir=fix2["cal_dir"],
                confirmatory_dir=fix2["conf_dir"],
                output_dir=root / "out_tamper",
                frozen_contract_path=bad_contract,
                synthetic_fixture_mode=True,
                min_cell_trials_override=2,
                dns_extractor_fn=d2,
                tcp_extractor_fn=t2,
            )
            self.assertEqual(res_tamper["verdict"], "SOFTWARE_VERIFICATION_FAILED")
            self.assertFalse(res_tamper["frozen_contract_authenticated"])

            # Inflated wakeup noise (u_c > 4.0 ms) -> MUST halt INSUFFICIENT_MEASUREMENT_ENVIRONMENT
            fix3 = _build_synthetic_prospective_pools(root / "noisy_pilot")
            for idx, ent in enumerate(json.loads((fix3["pilot_dir"] / "manifest.json").read_text(encoding="utf-8"))["entries"]):
                if ent.get("pilot_kind") == "rvc" and ent["variant_id"] == "RVC-BASE":
                    rp = fix3["pilot_dir"] / ent["rvc_json_path"]
                    rd = json.loads(rp.read_text(encoding="utf-8"))
                    rd["ground_truth"]["realized_telemetry_ms"]["rd_timer_wakeup_overhead_ms"] = (15.0 if idx % 2 == 0 else -15.0)
                    b = json.dumps(rd).encode("utf-8")
                    rp.write_bytes(b)
                    # Update manifest rvc_sha256
                    m3 = json.loads((fix3["pilot_dir"] / "manifest.json").read_text(encoding="utf-8"))
                    for e3 in m3["entries"]:
                        if e3.get("trial_id") == ent["trial_id"]:
                            e3["rvc_sha256"] = compute_sha256(rp)
                    (fix3["pilot_dir"] / "manifest.json").write_text(json.dumps(m3), encoding="utf-8")
            d3, t3 = _make_synthetic_extractors(fix3["spec_map"])
            noisy_rep = run_pilot_analysis(
                pilot_dir=fix3["pilot_dir"],
                output_dir=root / "noisy_pilot_out",
                synthetic_fixture_mode=True,
                min_cell_trials_override=2,
                dns_extractor_fn=d3,
                tcp_extractor_fn=t3,
            )
            self.assertEqual(noisy_rep["status"], "INSUFFICIENT_MEASUREMENT_ENVIRONMENT")
            self.assertFalse(noisy_rep["frozen"])

    def test_output_dir_collision_and_sentinel_preservation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fix = _build_synthetic_prospective_pools(root / "sentinel")
            contract_p = self._freeze_pilot(root / "pf", fix)

            existing_dir = root / "preexisting_out"
            existing_dir.mkdir(parents=True, exist_ok=True)
            sentinel = existing_dir / "racog_validation_trials.csv"
            sentinel.write_text("DO_NOT_OVERWRITE\n", encoding="utf-8")

            d_fn, t_fn = _make_synthetic_extractors(fix["spec_map"])
            with self.assertRaises(FileExistsError):
                run_pilot_analysis(pilot_dir=fix["pilot_dir"], output_dir=existing_dir, synthetic_fixture_mode=True, min_cell_trials_override=2, dns_extractor_fn=d_fn, tcp_extractor_fn=t_fn)
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "DO_NOT_OVERWRITE\n")

            with self.assertRaises(FileExistsError):
                run_prospective_validation_pipeline(
                    pilot_dir=fix["pilot_dir"], calibration_dir=fix["cal_dir"], confirmatory_dir=fix["conf_dir"],
                    output_dir=existing_dir, frozen_contract_path=contract_p, synthetic_fixture_mode=True,
                    min_cell_trials_override=2, dns_extractor_fn=d_fn, tcp_extractor_fn=t_fn,
                )
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "DO_NOT_OVERWRITE\n")

            # Overlap with input directory (descendant) must also fail before writing
            with self.assertRaises(ValueError):
                run_prospective_validation_pipeline(
                    pilot_dir=fix["pilot_dir"], calibration_dir=fix["cal_dir"], confirmatory_dir=fix["conf_dir"],
                    output_dir=fix["conf_dir"] / "nested_out", frozen_contract_path=contract_p,
                    synthetic_fixture_mode=True, min_cell_trials_override=2,
                )

            # generate_report CLI MUST also refuse non-empty output_dir without altering sentinel
            gr_res = subprocess.run(
                [
                    sys.executable, "-B", "-m", "research.racog.generate_report",
                    "--historical-raw-dir", str(fix["pilot_dir"]),
                    "--historical-attempts-csv", str(sentinel),
                    "--partner-raw-dir", str(fix["cal_dir"]),
                    "--partner-attempts-csv", str(sentinel),
                    "--output-dir", str(existing_dir),
                ],
                cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=15, check=False,
            )
            self.assertNotEqual(gr_res.returncode, 0)
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "DO_NOT_OVERWRITE\n")

    def test_e3_cli_post_completion_delayed_aaaa_over_500ms(self) -> None:
        srv = HTTPServer(("127.0.0.1", 0), _FastOkHandler)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                cfg = root / "e3_dns.json"
                log_f = root / "e3_dns.log"
                cfg.write_text(json.dumps({
                    "zone": "he.test.",
                    "default_ttl": 60,
                    "behavior": {"unknown_domain_rcode": "NXDOMAIN", "unsupported_type_rcode": "NOERROR"},
                    "rules": {
                        "A": {"address": "127.0.0.1", "delay_ms": 0, "rcode": "NOERROR", "action": "positive"},
                        "AAAA": {"address": "::1", "delay_ms": 550, "rcode": "NOERROR", "action": "positive"},
                        "HTTPS": {"delay_ms": 0, "rcode": "NOERROR", "action": "nodata"},
                        "SVCB": {"delay_ms": 0, "rcode": "NOERROR", "action": "nodata"},
                    },
                }), encoding="utf-8")

                async def _serve_and_run() -> None:
                    dns_srv = ExperimentalE5DnsResponder("127.0.0.1", 0, cfg, log_f, allow_loopback_fixture=True, expected_netns=None)
                    await dns_srv.start_background()
                    try:
                        client_py = REPO_ROOT / "research" / "racog" / "reference_client" / "client.py"
                        for var_id, exp_di in (("RVC-RD0", -50.0), ("RVC-BASE", 0.0), ("RVC-RD100", 50.0), ("RVC-RD150", 100.0)):
                            out_json = root / f"{var_id}.json"
                            # Run real client CLI in a worker thread so responder event loop keeps running
                            cmd = [
                                sys.executable, "-B", str(client_py),
                                "--variant", var_id,
                                "--hostname", f"trial-e3-{var_id.lower()}.he.test",
                                "--dns-server", "127.0.0.1",
                                "--dns-port", str(dns_srv.bound_port),
                                "--http-port", str(srv.server_port),
                                "--timeout", "5.0",
                                "--expected-ref-rd-wait-ms", "50.0",
                                "--post-completion-dns-wait-ms", "750.0",
                                "--output-json", str(out_json),
                            ]
                            proc_res = await asyncio.to_thread(
                                subprocess.run, cmd, cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=10, check=False
                            )
                            out_txt = out_json.read_text(encoding="utf-8") if out_json.is_file() else "<no out_json>"
                            self.assertEqual(proc_res.returncode, 0, f"{var_id} stdout={proc_res.stdout} stderr={proc_res.stderr} json={out_txt}")
                            data = json.loads(out_json.read_text(encoding="utf-8"))
                            self.assertEqual(data["status"], "OK")
                            self.assertEqual(data["winning_family"], "IPv4")
                            rt = data["ground_truth"]["realized_telemetry_ms"]
                            self.assertIsNotNone(rt["dns_aaaa_resp_ms"], f"{var_id} missed delayed AAAA >500ms")
                            self.assertGreater(rt["dns_aaaa_resp_ms"], 500.0)
                            # Connection completion MUST remain fast (< 300ms), before post-completion DNS window finishes
                            self.assertLess(rt["connection_completion_ms"], 300.0)
                            self.assertGreater(rt["dns_observation_end_ms"], rt["http_done_ms"])
                            self.assertGreaterEqual(rt["final_cleanup_ms"], rt["dns_observation_end_ms"])
                            self.assertIsNotNone(rt["dispatch_ready_ms"])
                            self.assertIsNotNone(rt["socket_connect_invoke_ms"].get("IPv4"))
                            self.assertIsNotNone(rt["socket_dispatch_overhead_ms"])
                            self.assertGreaterEqual(rt["socket_dispatch_overhead_ms"], 0.0)
                            self.assertIsNotNone(rt["realized_injected_delta_i_ms"])
                            self.assertLess(abs(rt["realized_injected_delta_i_ms"] - exp_di), 15.0)
                    finally:
                        await dns_srv.stop()

                asyncio.run(_serve_and_run())
        finally:
            srv.shutdown()
            srv.server_close()

    def test_live_acquisition_schedule_preservation_responder_and_cleanup_halt(self) -> None:
        inv = json.loads(DEFAULT_INVENTORY_PATH.read_text(encoding="utf-8"))
        # 1. Schedule totality & uniqueness checks
        expected_counts = {"pilot": 270, "calibration": 1120, "confirmatory": 960, "exploratory": 360}
        for mode, exp_n in expected_counts.items():
            sched = build_execution_schedule(mode, inv, seed=20261205)
            self.assertEqual(len(sched), exp_n, f"{mode}: {len(sched)} != {exp_n}")
            tids = [x["trial_id"] for x in sched]
            self.assertEqual(len(set(tids)), exp_n)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # Prepare synthetic frozen contract for confirmatory/calibration runner tests
            fix_pf = _build_synthetic_prospective_pools(root / "acq_pf_pool")
            contract_p = self._freeze_pilot(root / "acq_pf_out", fix_pf)

            # 2. Dry run preview + smoke schedule verification
            smoke_sched = build_execution_schedule("smoke", inv, seed=20261205)
            self.assertEqual(len(smoke_sched), 8)
            dry_runner = LiveAcquisitionRunner(
                mode="pilot", output_dir=root / "dry_pilot", dry_run=True, uid=1000, gid=1000, username="tester", groupname="testergrp"
            )
            dry_res = dry_runner.run(max_trials=5)
            self.assertEqual(dry_res["status"], "DRY_RUN_READY")
            self.assertTrue((root / "dry_pilot" / "schedule.json").is_file())
            self.assertTrue((root / "dry_pilot" / "dry_run_preview.json").is_file())

            # Calibration/confirmatory MUST refuse without frozen contract
            with self.assertRaises(ValueError):
                LiveAcquisitionRunner(
                    mode="confirmatory", output_dir=root / "no_contract_conf", uid=1000, gid=1000, username="tester", groupname="testergrp"
                )
            with self.assertRaises(ValueError):
                LiveAcquisitionRunner(
                    mode="calibration", output_dir=root / "no_contract_cal", uid=1000, gid=1000, username="tester", groupname="testergrp"
                )

            # 3. Stateful real-helper mock reflecting fa673daf semantics
            helper_calls: List[str] = []
            spawned_cmds: List[List[str]] = []
            state = {"scenario": "S0", "a_delay": 0, "aaaa_delay": 0, "dns_paused": False, "seq": 0}
            expected_user = "tester"

            def _make_valid_pcap(seq_n: int) -> bytes:
                # Standard little-endian microsecond PCAP global header (24 bytes) + 1 minimal packet record
                hdr = b"\xd4\xc3\xb2\xa1\x02\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff\x00\x00\x01\x00\x00\x00"
                pkt_payload = f"FRAME_{seq_n:04d}".encode("ascii")
                ln = len(pkt_payload).to_bytes(4, "little")
                rec = (1700000000).to_bytes(4, "little") + (seq_n).to_bytes(4, "little") + ln + ln + pkt_payload
                return hdr + rec

            def stateful_helper_runner(cmd: Sequence[str], _timeout: Optional[float] = None) -> CommandResult:
                if "privileged_helper.py" in str(cmd[4] if len(cmd) > 4 else ""):
                    act = cmd[5]
                    helper_calls.append(act)
                    if act == "verify-baseline":
                        if state["scenario"] != "S0" or state["a_delay"] != 0 or state["aaaa_delay"] != 0 or state["dns_paused"]:
                            return CommandResult(1, json.dumps({"status": "FAIL", "all_passed": False, "error": f"Active state {state}"}), "")
                        return CommandResult(0, json.dumps({"status": "OK", "all_passed": True}), "")
                    if act == "restore-baseline":
                        state["scenario"] = "S0"
                        state["a_delay"] = 0
                        state["aaaa_delay"] = 0
                        return CommandResult(0, json.dumps({"status": "OK"}), "")
                    if act == "apply-scenario":
                        sc = cmd[cmd.index("--scenario") + 1]
                        state["scenario"] = sc
                        if sc == "S6":
                            state["aaaa_delay"] = 500
                        return CommandResult(0, json.dumps({"status": "OK", "scenario_id": sc}), "")
                    if act == "apply-dns":
                        state["a_delay"] = int(cmd[cmd.index("--a-delay") + 1])
                        state["aaaa_delay"] = int(cmd[cmd.index("--aaaa-delay") + 1])
                        return CommandResult(0, json.dumps({"status": "OK", "a_delay_ms": state["a_delay"], "aaaa_delay_ms": state["aaaa_delay"]}), "")
                    if act == "stop-dns":
                        state["dns_paused"] = True
                        return CommandResult(0, json.dumps({"status": "OK"}), "")
                    if act == "start-dns":
                        state["dns_paused"] = False
                        return CommandResult(0, json.dumps({"status": "OK"}), "")
                    if act in ("status-dns", "status-nginx"):
                        return CommandResult(0, json.dumps({"status": "OK"}), "")
                    if act == "probe-tcp-connect":
                        ip_t = cmd[cmd.index("--target-ip") + 1]
                        if ip_t == "10.0.2.10":
                            outcome = "connected"
                        elif state["scenario"] == "S1":
                            outcome = "timeout"
                        elif state["scenario"] == "S2":
                            outcome = "refused"
                        else:
                            outcome = "connected"
                        return CommandResult(0, json.dumps({"status": "OK", "action": "probe-tcp-connect", "target_ip": ip_t, "port": 80, "outcome": outcome, "elapsed_sec": 0.02}), "")
                    if act == "probe-dns":
                        qt = cmd[cmd.index("--qtype") + 1]
                        el = float(state["aaaa_delay"] if qt == "AAAA" else state["a_delay"])
                        return CommandResult(0, json.dumps({"status": "OK", "action": "probe-dns", "qtype": qt, "elapsed_ms": el}), "")
                    if act in ("start-capture", "stop-capture"):
                        if "--owner-user" in cmd:
                            ou = cmd[cmd.index("--owner-user") + 1]
                            if ou.isdigit() or ou != expected_user:
                                return CommandResult(1, "", f"Supplied owner_user '{ou}' does not match '{expected_user}'")
                        if act == "start-capture":
                            pcap_p = Path(cmd[cmd.index("--output-pcap") + 1])
                            log_p = Path(cmd[cmd.index("--log-file") + 1])
                            state["seq"] += 1
                            pcap_p.write_bytes(_make_valid_pcap(state["seq"]))
                            log_p.write_text("1 packets captured\n0 packets dropped by kernel\n", encoding="utf-8")
                            return CommandResult(0, json.dumps({"status": "OK", "tcpdump_pid": 40000 + state["seq"]}), "")
                        return CommandResult(0, json.dumps({"status": "OK", "pcap_valid": True}), "")
                if "/usr/bin/dig" in cmd:
                    qn = cmd[cmd.index("53") + 1]
                    qt = cmd[cmd.index("53") + 2].upper()
                    if qt == "A":
                        out = f";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 101\n;; flags: qr aa rd; QUERY: 1, ANSWER: 1, AUTHORITY: 0\n{qn}.\t60\tIN\tA\t10.0.2.10\n"
                    elif qt == "AAAA":
                        out = f";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 102\n;; flags: qr aa rd; QUERY: 1, ANSWER: 1, AUTHORITY: 0\n{qn}.\t60\tIN\tAAAA\t2001:db8:2::10\n"
                    else:
                        out = f";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 103\n;; flags: qr aa rd; QUERY: 1, ANSWER: 0, AUTHORITY: 0\n"
                    return CommandResult(0, out, "")
                if "--output-json" in cmd:
                    rj = Path(cmd[cmd.index("--output-json") + 1])
                    hn = cmd[cmd.index("--hostname") + 1] if "--hostname" in cmd else ""
                    is_s6 = "s6-" in hn
                    rj.write_text(json.dumps({
                        "status": "OK",
                        "http_status": 200,
                        "cleanup": {"cleanup_ok": True},
                        "clock_mapping": {"clock_discontinuity_detected": False},
                        "ground_truth": {
                            "configured_timers": {},
                            "realized_telemetry_ms": {
                                "dispatch_ready_ms": 1.0,
                                "socket_connect_invoke_ms": {"IPv6": 1.1},
                                "socket_dispatch_overhead_ms": 0.1,
                                "first_socket_family": "IPv6",
                                "dns_aaaa_resp_ms": 510.0 if is_s6 else 1.5,
                                "connection_completion_ms": 22.0,
                                "dns_observation_end_ms": 530.0 if is_s6 else 25.0,
                            },
                        },
                    }), encoding="utf-8")
                    return CommandResult(0, "", "")
                return CommandResult(0, "200 10.0.2.10 0.020\n", "")

            def mock_spawner(cmd: Sequence[str], stdout_path: Optional[Path] = None, stderr_path: Optional[Path] = None) -> _DummyProc:
                spawned_cmds.append(list(cmd))
                jl = Path(cmd[cmd.index("--event-log-jsonl") + 1])
                lp = Path(cmd[cmd.index("--log-file") + 1])
                tid_slug = re.sub(r"[^a-z0-9-]", "-", jl.stem.lower()).strip("-")
                qn = f"trial-{tid_slug}.he.test." if not tid_slug.startswith("trial-") else f"{tid_slug}.he.test."
                return _DummyProc(50000 + len(spawned_cmds), jsonl_path=jl, log_path=lp, uid=1000, measured_qname=qn)

            # Explicit checks that stateful mock enforces fa673daf baseline-cleanliness & username owner rules
            stateful_helper_runner(["sudo", "-n", "py", "-I", "privileged_helper.py", "apply-scenario", "--scenario", "S1"])
            self.assertEqual(
                stateful_helper_runner(["sudo", "-n", "py", "-I", "privileged_helper.py", "verify-baseline"]).returncode,
                1,
            )
            self.assertEqual(
                stateful_helper_runner(["sudo", "-n", "py", "-I", "privileged_helper.py", "start-capture", "--owner-user", "1000"]).returncode,
                1,
            )
            stateful_helper_runner(["sudo", "-n", "py", "-I", "privileged_helper.py", "restore-baseline"])

            # Smoke run exercises S0/S1/S2/S6/E5/E7 against stateful helper mock cleanly!
            acq_smoke = LiveAcquisitionRunner(
                mode="smoke",
                output_dir=root / "mock_smoke",
                uid=1000,
                gid=1000,
                username="tester",
                groupname="testergrp",
                runner=stateful_helper_runner,
                spawner=mock_spawner,
                sleep_fn=lambda _s: None,
            )
            smoke_res = acq_smoke.run()
            self.assertEqual(smoke_res["status"], "SMOKE_ACCEPTED")
            self.assertTrue(smoke_res["overall_smoke_accepted"])
            smoke_m = json.loads((root / "mock_smoke" / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(len(smoke_m["entries"]), 8)
            self.assertTrue(smoke_m["overall_smoke_accepted"])
            self.assertTrue(all(e["trial_acceptance_passed"] for e in smoke_m["entries"]))
            self.assertEqual(smoke_m["owner_user"], "tester")
            self.assertEqual(smoke_m["packet_ts_precision_ms"], 0.001)
            self.assertIn("probe-tcp-connect", helper_calls)
            self.assertIn("probe-dns", helper_calls)
            self.assertIn("stop-dns", helper_calls)
            self.assertIn("start-dns", helper_calls)
            self.assertIn("verify-baseline", helper_calls)
            self.assertTrue(all("responder_log_sha256" in e for e in smoke_m["entries"] if e.get("experiment_id") in ("E5", "E7")))

            # Confirmatory runner with authenticated contract binds frozen_contract_sha256 into manifest
            acq_conf = LiveAcquisitionRunner(
                mode="confirmatory",
                output_dir=root / "mock_conf",
                experiments=["E1", "E5", "E7"],
                frozen_contract_path=contract_p,
                pilot_dir=fix_pf["pilot_dir"],
                allow_synthetic_contract_in_test=True,
                uid=1000,
                gid=1000,
                username="tester",
                groupname="testergrp",
                runner=stateful_helper_runner,
                spawner=mock_spawner,
                sleep_fn=lambda _s: None,
            )
            acq_res = acq_conf.run(max_trials=3)
            self.assertEqual(acq_res["status"], "COMPLETED")
            conf_m = json.loads((root / "mock_conf" / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(conf_m["frozen_contract_sha256"], compute_sha256(contract_p))

            # 4. Failed stop-capture MUST HALT acquisition, preserve failed trial, record unknown drops as None (never 0!), and run cleanup!
            def stop_capture_fail_runner(cmd: Sequence[str], timeout: Optional[float] = None) -> CommandResult:
                res = stateful_helper_runner(cmd, timeout)
                if "privileged_helper.py" in str(cmd[4] if len(cmd) > 4 else ""):
                    if cmd[5] == "start-capture":
                        # Unclean capture crash: log has no summary stats line
                        Path(cmd[cmd.index("--log-file") + 1]).write_text("tcpdump listening on ps028-cl-rt\n", encoding="utf-8")
                    elif cmd[5] == "stop-capture":
                        return CommandResult(2, "", "tcpdump shutdown failed cleanly")
                return res

            acq_cap_fail = LiveAcquisitionRunner(
                mode="smoke",
                output_dir=root / "halt_stop_cap",
                uid=1000,
                gid=1000,
                username="tester",
                groupname="testergrp",
                runner=stop_capture_fail_runner,
                spawner=mock_spawner,
                sleep_fn=lambda _s: None,
            )
            with self.assertRaises(AcquisitionCleanupError):
                acq_cap_fail.run(max_trials=4)
            stop_fail_m = json.loads((root / "halt_stop_cap" / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(stop_fail_m["execution_status"], "HALTED")
            self.assertEqual(stop_fail_m["status"], "SMOKE_FAILED")
            self.assertFalse(stop_fail_m["overall_smoke_accepted"])
            self.assertEqual(stop_fail_m["cleanup_status"], "CLEANUP_SUCCEEDED")
            self.assertEqual(len(stop_fail_m["entries"]), 1)
            fent = stop_fail_m["entries"][0]
            self.assertEqual(fent["capture_status"], "FAILED")
            self.assertEqual(fent["capture_stop_rc"], 2)
            self.assertIsNone(fent["packets_dropped_by_kernel"])
            self.assertFalse(fent["packets_dropped_known"])

            # 5. Missing kernel drop metadata (no tcpdump drop line, no stop field) -> unknown (None) and hard HALT!
            def missing_drops_runner(cmd: Sequence[str], timeout: Optional[float] = None) -> CommandResult:
                res = stateful_helper_runner(cmd, timeout)
                if "privileged_helper.py" in str(cmd[4] if len(cmd) > 4 else "") and cmd[5] == "start-capture":
                    Path(cmd[cmd.index("--log-file") + 1]).write_text("tcpdump aborted early\n", encoding="utf-8")
                return res

            acq_nodrops = LiveAcquisitionRunner(
                mode="smoke",
                output_dir=root / "halt_no_drops",
                uid=1000,
                gid=1000,
                username="tester",
                groupname="testergrp",
                runner=missing_drops_runner,
                spawner=mock_spawner,
                sleep_fn=lambda _s: None,
            )
            with self.assertRaises(AcquisitionCleanupError):
                acq_nodrops.run(max_trials=4)
            nodrops_m = json.loads((root / "halt_no_drops" / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(nodrops_m["execution_status"], "HALTED")
            self.assertEqual(nodrops_m["status"], "SMOKE_FAILED")
            self.assertIsNone(nodrops_m["entries"][0]["packets_dropped_by_kernel"])
            self.assertFalse(nodrops_m["entries"][0]["packets_dropped_known"])
            self.assertEqual(nodrops_m["entries"][0]["capture_status"], "INCOMPLETE")

            # 6. Cleanup failure MUST propagate CLEANUP_FAILED separately while preserving halted manifest!
            def failing_cleanup_runner(cmd: Sequence[str], _timeout: Optional[float] = None) -> CommandResult:
                if "privileged_helper.py" in str(cmd[4] if len(cmd) > 4 else ""):
                    act = cmd[5]
                    if act == "restore-baseline":
                        return CommandResult(1, "", "nftables cleanup error")
                return CommandResult(0, json.dumps({"status": "OK"}), "")

            acq_fail = LiveAcquisitionRunner(
                mode="pilot",
                output_dir=root / "halt_pilot",
                uid=1000,
                gid=1000,
                username="tester",
                groupname="testergrp",
                runner=failing_cleanup_runner,
                spawner=mock_spawner,
                sleep_fn=lambda _s: None,
            )
            with self.assertRaises(AcquisitionCleanupError):
                acq_fail.run(max_trials=2)
            halted_manifest = json.loads((root / "halt_pilot" / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(halted_manifest["status"], "HALTED")
            self.assertEqual(halted_manifest["cleanup_status"], "CLEANUP_FAILED")
            self.assertIn("nftables cleanup error", halted_manifest["halt_reason"])

    def test_prospective_reporting_banner_and_figures_gating(self) -> None:
        from research.racog.generate_report import _load_prospective_bundle, _md_table
        from research.racog.visualize_racog import generate_prospective_figures

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            p_synth = root / "synth"
            p_synth.mkdir()
            (p_synth / "racog_validation_acceptance.json").write_text(
                json.dumps({"verdict": "SOFTWARE_VERIFICATION_PASSED", "evidence_class": "SOFTWARE_VERIFICATION_SYNTHETIC"}),
                encoding="utf-8",
            )
            (p_synth / "racog_mandatory_acceptance_matrix.csv").write_text(
                "criterion_id,passed,status,details\nE1_REFERENCE_MATCHING,True,PASS,ok\n", encoding="utf-8"
            )
            figs_synth = generate_prospective_figures(p_synth, root / "figs_synth")
            self.assertEqual(figs_synth, [])
            bundle = _load_prospective_bundle(p_synth)
            tbl = _md_table(["criterion_id", "status"], bundle["mandatory_matrix"])
            self.assertIn("E1_REFERENCE_MATCHING", tbl)

            # Empirical class renders fig03, fig04, fig05, fig18 cleanly
            p_emp = root / "emp"
            p_emp.mkdir()
            (p_emp / "racog_validation_acceptance.json").write_text(
                json.dumps({"verdict": "RACOG_V0_3_VALIDATED_WITHIN_DECLARED_SCOPE", "evidence_class": "EMPIRICAL_LIVE_LABORATORY"}),
                encoding="utf-8",
            )
            (p_emp / "racog_calibration_summary.csv").write_text(
                "condition_id,family,median_ms,iqr_ms,failure_duration_median_ms,failure_duration_iqr_ms\nS0,IPv4,20.1,0.5,,\nS2,IPv6,,,1.2,0.1\n",
                encoding="utf-8",
            )
            (p_emp / "racog_deviation_recovery.csv").write_text(
                "experiment_id,truth_layer,slope,residual_mae_ms,overall_recovery_pass\nE2,configured,0.99,0.5,True\n",
                encoding="utf-8",
            )
            (p_emp / "racog_component_leakage.csv").write_text(
                "experiment_id,other_component,max_abs_excess_leakage_ms,within_margin\nE2,delta_i,0.4,True\n",
                encoding="utf-8",
            )
            (p_emp / "racog_mandatory_acceptance_matrix.csv").write_text(
                "criterion_id,passed,status,details\nE1_REFERENCE_MATCHING,True,PASS,ok\n",
                encoding="utf-8",
            )
            def _fake_chrome(cmd, **_kwargs):
                for arg in cmd:
                    if str(arg).startswith("--screenshot="):
                        Path(str(arg).split("=", 1)[1]).write_bytes(b"\x89PNG\r\n\x1a\n")
                return subprocess.CompletedProcess(cmd, 0, "", "")

            if shutil.which("google-chrome"):
                figs_emp = generate_prospective_figures(p_emp, root / "figs_emp")
            else:
                with patch("research.racog.visualize_racog.subprocess.run", side_effect=_fake_chrome):
                    figs_emp = generate_prospective_figures(p_emp, root / "figs_emp")
            self.assertEqual(len(figs_emp), 4)
            for f in figs_emp:
                ET.fromstring(Path(f["svg"]).read_text(encoding="utf-8"))
            names = {Path(f["svg"]).name for f in figs_emp}
            self.assertEqual(
                names,
                {
                    "fig03_forced_family_calibration.svg",
                    "fig04_deviation_recovery.svg",
                    "fig05_component_leakage.svg",
                    "fig18_acceptance_matrix.svg",
                },
            )

    def test_frozen_contract_counterexamples_and_rvc_dispatch_separation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fix = _build_synthetic_prospective_pools(root / "fc_pool")
            contract_p = self._freeze_pilot(root / "fc_out", fix)
            base_c = json.loads(contract_p.read_text(encoding="utf-8"))

            # 1. Exact maintainer counterexample (matching hashes, corrupt numerical bounds & leakage!)
            bad_c = json.loads(json.dumps(base_c))
            bad_c["acceptance_margins"]["u_c_ms"] = -1
            bad_c["acceptance_margins"]["m_eq_ms"] = 10
            bad_c["acceptance_margins"]["leakage_margin_ms"] = 9999
            bad_c["acceptance_margins"]["leakage_slope_margin"] = 9999
            bad_p = root / "bad_contract.json"
            bad_p.write_text(json.dumps(bad_c), encoding="utf-8")
            _, errs = authenticate_frozen_contract(bad_p, fix["pilot_dir"], DEFAULT_INVENTORY_PATH, synthetic_fixture_mode=True)
            joined = "\n".join(errs)
            self.assertIn("non-negative", joined)
            self.assertIn("inconsistent with max(5.0, 2.5*u_c_ms)", joined)
            self.assertIn("leakage_margin_ms mismatch", joined)
            self.assertIn("leakage_slope_margin mismatch", joined)

            # 2. Policy mutation, NaN/Inf, and missing key rejections
            bad_c2 = json.loads(json.dumps(base_c))
            bad_c2["reference_policy_identities"] = ["WRONG-POLICY"]
            bad_c2["acceptance_margins"]["m_eq_ms"] = 8.0  # inconsistent with u_c ~ 0.27 -> expected 5.0
            bad_p2 = root / "bad_contract2.json"
            bad_p2.write_text(json.dumps(bad_c2), encoding="utf-8")
            _, errs2 = authenticate_frozen_contract(bad_p2, fix["pilot_dir"], DEFAULT_INVENTORY_PATH, synthetic_fixture_mode=True)
            self.assertTrue(any("reference_policy_identities mismatch" in e for e in errs2))
            self.assertTrue(any("inconsistent with max(5.0, 2.5*u_c_ms)" in e for e in errs2))

            # 3. Verify pilot_analysis NEVER substitutes dispatch_timer_wakeup_overhead_ms for socket_dispatch_overhead_ms
            for ent in json.loads((fix["pilot_dir"] / "manifest.json").read_text(encoding="utf-8"))["entries"]:
                if ent.get("pilot_kind") == "rvc":
                    rp = fix["pilot_dir"] / ent["rvc_json_path"]
                    rd = json.loads(rp.read_text(encoding="utf-8"))
                    rt = rd["ground_truth"]["realized_telemetry_ms"]
                    rt.pop("socket_dispatch_overhead_ms", None)
                    rt.pop("dispatch_ready_ms", None)
                    rt.pop("socket_connect_invoke_ms", None)
                    rt["dispatch_timer_wakeup_overhead_ms"] = 0.42
                    rp.write_bytes(json.dumps(rd).encode("utf-8"))
                    m_up = json.loads((fix["pilot_dir"] / "manifest.json").read_text(encoding="utf-8"))
                    for e2 in m_up["entries"]:
                        if e2.get("trial_id") == ent["trial_id"]:
                            e2["rvc_sha256"] = compute_sha256(rp)
                    (fix["pilot_dir"] / "manifest.json").write_text(json.dumps(m_up), encoding="utf-8")
            d_fn, t_fn = _make_synthetic_extractors(fix["spec_map"])
            res_missing_sd = run_pilot_analysis(
                pilot_dir=fix["pilot_dir"],
                output_dir=root / "pilot_missing_sd",
                synthetic_fixture_mode=True,
                min_cell_trials_override=2,
                dns_extractor_fn=d_fn,
                tcp_extractor_fn=t_fn,
            )
            self.assertFalse(res_missing_sd["frozen"])
            self.assertEqual(res_missing_sd["status"], "MISSING_UNCERTAINTY_SAMPLES")
            rep_json = json.loads((root / "pilot_missing_sd" / "pilot_uncertainty_report.json").read_text(encoding="utf-8"))
            self.assertEqual(rep_json["telemetry_sample_counts"]["socket_dispatch"], 0)
            self.assertGreater(rep_json["telemetry_sample_counts"]["timer_wakeup"], 0)

    def test_dns_remediation_configs_readiness_failures_and_smoke_acceptance(self) -> None:
        import dns.message
        import dns.rcode
        import dns.rdatatype

        # 1. Every distinct E5/E7 planned DNS config satisfies strict validate_experimental_dns_config()
        e5_rules = (
            "https_0ms_nodata",
            "https_25ms_nodata",
            "https_50ms_nodata",
            "https_100ms_nodata",
            "https_drop_controlled",
            "svcb_0ms_nodata",
        )
        for rule in e5_rules:
            cfg = build_e5_e7_responder_config({"experiment_id": "E5", "dns_rule": rule}, allow_loopback_fixture=False)
            self.assertEqual(cfg["rules"]["A"]["rcode"], "NOERROR")
            self.assertEqual(cfg["rules"]["A"]["address"], "10.0.2.10")
            self.assertEqual(cfg["rules"]["AAAA"]["rcode"], "NOERROR")
            self.assertEqual(cfg["rules"]["AAAA"]["address"], "2001:db8:2::10")
            validate_experimental_dns_config(cfg, allow_loopback_fixture=False)

        for dms in (0, 100, 250, 500):
            cfg = build_e5_e7_responder_config({"experiment_id": "E7", "common_mode_delay_ms": dms}, allow_loopback_fixture=False)
            self.assertEqual(cfg["rules"]["A"]["delay_ms"], dms)
            self.assertEqual(cfg["rules"]["AAAA"]["delay_ms"], dms)
            self.assertEqual(cfg["rules"]["HTTPS"]["delay_ms"], dms)
            self.assertEqual(cfg["rules"]["HTTPS"]["rcode"], "NOERROR")
            self.assertEqual(cfg["rules"]["SVCB"]["rcode"], "NOERROR")
            validate_experimental_dns_config(cfg, allow_loopback_fixture=False)

        # 2. Genuine localhost responder execution of fixed E5 HTTPS50, E5 DROP, and E7 CM100 configs
        async def _verify_localhost_responder() -> None:
            import time as _t

            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                for lbl, item, check_qtype, exp_min_ms in (
                    ("e5_https50", {"experiment_id": "E5", "dns_rule": "https_50ms_nodata"}, "HTTPS", 40.0),
                    ("e7_cm100", {"experiment_id": "E7", "common_mode_delay_ms": 100}, "A", 85.0),
                ):
                    cfg_d = build_e5_e7_responder_config(item, allow_loopback_fixture=True)
                    validate_experimental_dns_config(cfg_d, allow_loopback_fixture=True)
                    cp, lp, jp = root / f"{lbl}.json", root / f"{lbl}.log", root / f"{lbl}.jsonl"
                    cp.write_text(json.dumps(cfg_d), encoding="utf-8")
                    srv = ExperimentalE5DnsResponder("127.0.0.1", 0, cp, lp, allow_loopback_fixture=True, expected_netns=None, event_log_jsonl=jp)
                    await srv.start_background()
                    try:
                        for qt in ("A", "AAAA", "HTTPS"):
                            req = dns.message.make_query("trial-smoke-verify.he.test.", qt)
                            loop = asyncio.get_running_loop()
                            fut = loop.create_future()

                            class _Cli(asyncio.DatagramProtocol):
                                def datagram_received(self, data: bytes, _addr: Any) -> None:
                                    if not fut.done():
                                        fut.set_result(data)

                            tr, _ = await loop.create_datagram_endpoint(_Cli, remote_addr=("127.0.0.1", srv.bound_port))
                            try:
                                t_st = _t.monotonic()
                                tr.sendto(req.to_wire())
                                wire = await asyncio.wait_for(fut, timeout=2.0)
                                elapsed_ms = (_t.monotonic() - t_st) * 1000.0
                                resp = dns.message.from_wire(wire)
                                self.assertEqual(resp.rcode(), dns.rcode.NOERROR)
                                if lbl == "e5_https50" and qt == "HTTPS":
                                    self.assertGreaterEqual(elapsed_ms, exp_min_ms)
                                if lbl == "e7_cm100":
                                    self.assertGreaterEqual(elapsed_ms, exp_min_ms)
                            finally:
                                tr.close()
                        # Check responder identity & active log lines emitted
                        ltxt = lp.read_text(encoding="utf-8")
                        self.assertIn("responder_identity", ltxt)
                        self.assertIn("Experimental E5 DNS responder active", ltxt)
                        self.assertGreaterEqual(len(jp.read_text(encoding="utf-8").splitlines()), 3)
                    finally:
                        await srv.stop()

        asyncio.run(_verify_localhost_responder())

        # 3. Runner lifecycle failure tests (invalid config before stop-dns, early exit stderr, missing readiness, DNS_TIMEOUT -> SMOKE_FAILED)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)

            def _make_base_runner(calls: List[str], *, force_timeout: bool = False, dig_fail: bool = False):
                def _run(cmd: Sequence[str], _t: Optional[float] = None) -> CommandResult:
                    if "privileged_helper.py" in str(cmd[4] if len(cmd) > 4 else ""):
                        act = cmd[5]
                        calls.append(act)
                        if act == "verify-baseline":
                            return CommandResult(0, json.dumps({"status": "OK", "all_passed": True}), "")
                        if act == "start-capture":
                            p = Path(cmd[cmd.index("--output-pcap") + 1])
                            l = Path(cmd[cmd.index("--log-file") + 1])
                            p.write_bytes(b"\xd4\xc3\xb2\xa1\x02\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff\x00\x00\x01\x00\x00\x00")
                            l.write_text("1 packets captured\n0 packets dropped by kernel\n", encoding="utf-8")
                            return CommandResult(0, json.dumps({"status": "OK", "tcpdump_pid": 44001}), "")
                        if act == "stop-capture":
                            return CommandResult(0, json.dumps({"status": "OK", "pcap_valid": True}), "")
                        return CommandResult(0, json.dumps({"status": "OK"}), "")
                    if "/usr/bin/dig" in cmd:
                        if dig_fail:
                            return CommandResult(9, ";; connection timed out; no servers could be reached\n", "")
                        qn = cmd[cmd.index("53") + 1]
                        qt = cmd[cmd.index("53") + 2].upper()
                        ans = f"{qn}.\t60\tIN\tA\t10.0.2.10\n" if qt == "A" else (f"{qn}.\t60\tIN\tAAAA\t2001:db8:2::10\n" if qt == "AAAA" else "")
                        cnt = 1 if ans else 0
                        return CommandResult(0, f";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n;; flags: qr aa; QUERY: 1, ANSWER: {cnt}\n{ans}", "")
                    if "--output-json" in cmd:
                        rj = Path(cmd[cmd.index("--output-json") + 1])
                        hn = cmd[cmd.index("--hostname") + 1] if "--hostname" in cmd else ""
                        st = "DNS_TIMEOUT" if force_timeout else "OK"
                        rc = 1 if force_timeout else 0
                        rj.write_text(json.dumps({
                            "status": st,
                            "http_status": None if force_timeout else 200,
                            "cleanup": {"cleanup_ok": True},
                            "clock_mapping": {"clock_discontinuity_detected": False},
                            "ground_truth": {"realized_telemetry_ms": {"dispatch_ready_ms": 1.0, "socket_dispatch_overhead_ms": 0.1, "dns_aaaa_resp_ms": 510.0 if "s6-" in hn else 1.5, "connection_completion_ms": 22.0, "dns_observation_end_ms": 530.0}},
                        }), encoding="utf-8")
                        return CommandResult(rc, "", "")
                    return CommandResult(0, "200 10.0.2.10 0.020\n", "")
                return _run

            # 3a. Invalid config MUST reject BEFORE stop-dns is ever called
            c_inv: List[str] = []
            cp_frozen = self._freeze_pilot(root / "p1", _build_synthetic_prospective_pools(root / "pp1"))
            r_inv = LiveAcquisitionRunner(
                mode="confirmatory",
                experiments=["E5"],
                frozen_contract_path=cp_frozen,
                pilot_dir=root / "pp1" / "pilot",
                allow_synthetic_contract_in_test=True,
                output_dir=root / "out_invalid_cfg",
                uid=1000, gid=1000, username="tester", groupname="testergrp",
                config_builder=lambda _it: {"zone": "he.test.", "default_ttl": 60, "behavior": {"unknown_domain_rcode": "NXDOMAIN", "unsupported_type_rcode": "NOERROR"}, "rules": {"A": {"action": "positive", "delay_ms": 0}, "AAAA": {"action": "positive", "delay_ms": 0}}},
                runner=_make_base_runner(c_inv),
                spawner=lambda c, stdout_path=None, stderr_path=None: _DummyProc(1),
                sleep_fn=lambda _s: None,
            )
            with self.assertRaises(AcquisitionCleanupError):
                r_inv.run(max_trials=1)
            self.assertNotIn("stop-dns", c_inv)

            # 3b. Early responder subprocess crash preserves stderr & restores production DNS (start-dns + status-dns)
            c_crash: List[str] = []
            def crash_spawner(cmd: Sequence[str], stdout_path: Optional[Path] = None, stderr_path: Optional[Path] = None) -> _DummyProc:
                return _DummyProc(99901, exit_early_rc=2, stderr_path=stderr_path, stderr_text="ExperimentalDnsConfigError: simulated crash\n")

            r_crash = LiveAcquisitionRunner(
                mode="confirmatory",
                experiments=["E5"],
                frozen_contract_path=cp_frozen,
                pilot_dir=root / "pp1" / "pilot",
                allow_synthetic_contract_in_test=True,
                output_dir=root / "out_crash",
                uid=1000, gid=1000, username="tester", groupname="testergrp",
                readiness_timeout_s=0.1,
                runner=_make_base_runner(c_crash),
                spawner=crash_spawner,
                sleep_fn=lambda _s: None,
            )
            with self.assertRaises(AcquisitionCleanupError):
                r_crash.run(max_trials=1)
            self.assertIn("stop-dns", c_crash)
            self.assertIn("start-dns", c_crash)
            self.assertIn("status-dns", c_crash)
            m_crash = json.loads((root / "out_crash" / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(m_crash["cleanup_status"], "CLEANUP_SUCCEEDED")
            self.assertFalse(m_crash["entries"][0]["responder_startup_ok"])
            self.assertEqual(m_crash["entries"][0]["responder_exit_code"], 2)
            self.assertIn("simulated crash", (root / "out_crash" / m_crash["entries"][0]["responder_stderr_log"]).read_text(encoding="utf-8"))

            # 3c. Missing dig readiness MUST halt and restore DNS
            c_nodig: List[str] = []
            r_nodig = LiveAcquisitionRunner(
                mode="confirmatory",
                experiments=["E7"],
                frozen_contract_path=cp_frozen,
                pilot_dir=root / "pp1" / "pilot",
                allow_synthetic_contract_in_test=True,
                output_dir=root / "out_nodig",
                uid=1000, gid=1000, username="tester", groupname="testergrp",
                readiness_timeout_s=0.1,
                runner=_make_base_runner(c_nodig, dig_fail=True),
                spawner=lambda c, stdout_path=None, stderr_path=None: _DummyProc(99902, log_path=Path(c[c.index("--log-file") + 1]), jsonl_path=Path(c[c.index("--event-log-jsonl") + 1]), uid=1000),
                sleep_fn=lambda _s: None,
            )
            with self.assertRaises(AcquisitionCleanupError):
                r_nodig.run(max_trials=1)
            self.assertIn("start-dns", c_nodig)

            # 3d. Unexpected DNS_TIMEOUT or missing responder JSONL MUST produce SMOKE_FAILED (overall_smoke_accepted=False)
            c_to: List[str] = []
            def ok_spawner(cmd: Sequence[str], stdout_path: Optional[Path] = None, stderr_path: Optional[Path] = None) -> _DummyProc:
                jl = Path(cmd[cmd.index("--event-log-jsonl") + 1])
                lp = Path(cmd[cmd.index("--log-file") + 1])
                tid_slug = re.sub(r"[^a-z0-9-]", "-", jl.stem.lower()).strip("-")
                qn = f"trial-{tid_slug}.he.test." if not tid_slug.startswith("trial-") else f"{tid_slug}.he.test."
                return _DummyProc(99903, jsonl_path=jl, log_path=lp, uid=1000, measured_qname=qn, write_jsonl=False)

            r_to = LiveAcquisitionRunner(
                mode="smoke",
                output_dir=root / "out_smoke_fail",
                uid=1000, gid=1000, username="tester", groupname="testergrp",
                runner=_make_base_runner(c_to, force_timeout=True),
                spawner=ok_spawner,
                sleep_fn=lambda _s: None,
            )
            res_to = r_to.run()
            self.assertEqual(res_to["status"], "SMOKE_FAILED")
            self.assertFalse(res_to["overall_smoke_accepted"])
            m_to = json.loads((root / "out_smoke_fail" / "manifest.json").read_text(encoding="utf-8"))
            self.assertFalse(m_to["overall_smoke_accepted"])
            self.assertFalse(m_to["entries"][-1]["responder_evidence_completeness_ok"])

    def test_f1_e5_dns_rule_normalization_and_strict_responder_matching(self) -> None:
        # 1. Normalized E5 condition derivation without https_delay_ms + strict conflict/inventory rejection
        for rule, exp_d in (("https_0ms_nodata", 0), ("https_25ms_nodata", 25), ("https_50ms_nodata", 50), ("https_100ms_nodata", 100)):
            n_ok = normalize_e5_service_condition(
                {"dns_rule": rule, "is_svcb_control": False},
                allowed_rules=["https_0ms_nodata", "https_25ms_nodata", "https_50ms_nodata", "https_100ms_nodata", "https_drop_controlled", "svcb_0ms_nodata"],
            )
            self.assertEqual(n_ok["https_delay_ms"], exp_d)
            self.assertEqual(n_ok["category"], "ORDINARY")

        for bad_entry in (
            {"dns_rule": "https_99ms_nodata"},
            {"dns_rule": None},
            {"dns_rule": "https_50ms_nodata", "https_delay_ms": 100},
            {"dns_rule": "https_50ms_nodata", "is_svcb_control": True},
            {"dns_rule": "svcb_0ms_nodata", "is_svcb_control": False},
            {"dns_rule": "https_drop_controlled", "https_delay_ms": 0},
        ):
            with self.assertRaises(ValueError):
                normalize_e5_service_condition(bad_entry)

        # Out-of-inventory rule rejection
        with self.assertRaises(ValueError):
            normalize_e5_service_condition({"dns_rule": "https_100ms_nodata"}, allowed_rules=["https_0ms_nodata"])

        # 2. Strict _match_responder_event() rejections vs authentic matches
        tx_ok = DnsTransaction(
            trial_id="CONF-E5-TEST-1",
            pcap_sha256="a" * 64,
            qname="trial-conf-e5-test-1.he.test",
            qtype="HTTPS",
            dns_id=4242,
            transport="UDP",
            client_endpoint=("10.0.1.2", 51000),
            resolver_endpoint=("10.0.1.1", 53),
            query_frame=1,
            query_time_s=10.000,
            response_frame=5,
            response_time_s=10.051,
            rcode="NOERROR",
            answer_count=0,
            answers=(),
            cnames=(),
            svcb_records=(),
            truncated=False,
            duplicate_response=False,
            reused_tid_ambiguity=False,
            match_status="MATCHED",
        )
        tx_unanswered = DnsTransaction(
            trial_id="CONF-E5-DROP-1",
            pcap_sha256="b" * 64,
            qname="trial-conf-e5-drop-1.he.test",
            qtype="HTTPS",
            dns_id=5252,
            transport="UDP",
            client_endpoint=("10.0.1.2", 51001),
            resolver_endpoint=("10.0.1.1", 53),
            query_frame=1,
            query_time_s=10.000,
            response_frame=None,
            response_time_s=None,
            rcode="TIMEOUT",
            answer_count=0,
            answers=(),
            cnames=(),
            svcb_records=(),
            truncated=False,
            duplicate_response=False,
            reused_tid_ambiguity=False,
            match_status="UNANSWERED_QUERY",
        )
        kw_ok = dict(qtype="HTTPS", hostname="trial-conf-e5-test-1.he.test", trial_id="CONF-E5-TEST-1", wire_transactions=[tx_ok], expected_disposition="RESPONDED")
        self.assertTrue(_match_responder_event([{"proto": "UDP", "tx_id": 4242, "qname": "trial-conf-e5-test-1.he.test.", "qtype": "HTTPS", "rcode": "NOERROR", "action": "nodata", "disposition": "RESPONDED"}], **kw_ok))
        # Wrong hostname even with matching tx_id
        self.assertFalse(_match_responder_event([{"proto": "UDP", "tx_id": 4242, "qname": "wrong-host.he.test.", "qtype": "HTTPS", "disposition": "RESPONDED"}], **kw_ok))
        # Colliding tx_id absent / different tx_id even with matching hostname
        self.assertFalse(_match_responder_event([{"proto": "UDP", "tx_id": 9999, "qname": "trial-conf-e5-test-1.he.test.", "qtype": "HTTPS", "disposition": "RESPONDED"}], **kw_ok))
        self.assertFalse(_match_responder_event([{"proto": "UDP", "qname": "trial-conf-e5-test-1.he.test.", "qtype": "HTTPS", "disposition": "RESPONDED"}], **kw_ok))
        # Wrong qtype, readiness event, wrong disposition, wrong transport, wrong explicit trial_id
        self.assertFalse(_match_responder_event([{"proto": "UDP", "tx_id": 4242, "qname": "trial-conf-e5-test-1.he.test.", "qtype": "SVCB", "disposition": "RESPONDED"}], **kw_ok))
        self.assertFalse(_match_responder_event([{"proto": "UDP", "tx_id": 4242, "qname": "trial-readiness-7.he.test.", "qtype": "HTTPS", "disposition": "RESPONDED"}], **kw_ok))
        self.assertFalse(_match_responder_event([{"proto": "UDP", "tx_id": 4242, "qname": "trial-conf-e5-test-1.he.test.", "qtype": "HTTPS", "disposition": "CONTROLLED_DROP"}], **kw_ok))
        self.assertFalse(_match_responder_event([{"proto": "TCP", "tx_id": 4242, "qname": "trial-conf-e5-test-1.he.test.", "qtype": "HTTPS", "disposition": "RESPONDED"}], **kw_ok))
        self.assertFalse(_match_responder_event([{"trial_id": "OTHER", "proto": "UDP", "tx_id": 4242, "qname": "trial-conf-e5-test-1.he.test.", "qtype": "HTTPS", "disposition": "RESPONDED"}], **kw_ok))
        # Missing wire response rejected for RESPONDED
        self.assertFalse(_match_responder_event(
            [{"proto": "UDP", "tx_id": 5252, "qname": "trial-conf-e5-drop-1.he.test.", "qtype": "HTTPS", "disposition": "RESPONDED"}],
            qtype="HTTPS", hostname="trial-conf-e5-drop-1.he.test", trial_id="CONF-E5-DROP-1", wire_transactions=[tx_unanswered], expected_disposition="RESPONDED",
        ))
        # Genuine DROP accepted only when query UNANSWERED + CONTROLLED_DROP; rejected if wire answered
        self.assertTrue(_match_responder_event(
            [{"proto": "UDP", "tx_id": 5252, "qname": "trial-conf-e5-drop-1.he.test.", "qtype": "HTTPS", "action": "drop", "disposition": "CONTROLLED_DROP"}],
            qtype="HTTPS", hostname="trial-conf-e5-drop-1.he.test", trial_id="CONF-E5-DROP-1", wire_transactions=[tx_unanswered], expected_disposition="CONTROLLED_DROP",
        ))
        self.assertFalse(_match_responder_event(
            [{"proto": "UDP", "tx_id": 4242, "qname": "trial-conf-e5-test-1.he.test.", "qtype": "HTTPS", "action": "drop", "disposition": "CONTROLLED_DROP"}],
            qtype="HTTPS", hostname="trial-conf-e5-test-1.he.test", trial_id="CONF-E5-TEST-1", wire_transactions=[tx_ok], expected_disposition="CONTROLLED_DROP",
        ))

        # 3. Synthetic pipeline pass when https_delay_ms is omitted (using authenticated dns_rule)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fix = _build_synthetic_prospective_pools(root / "f1_syn")
            contract_p = self._freeze_pilot(root / "pf", fix)
            mp = fix["conf_dir"] / "manifest.json"
            mdata = json.loads(mp.read_text(encoding="utf-8"))
            for ent in mdata["entries"]:
                if ent["experiment_id"] == "E5":
                    ent.pop("https_delay_ms", None)
            mp.write_text(json.dumps(mdata), encoding="utf-8")
            d_fn, t_fn = _make_synthetic_extractors(fix["spec_map"])
            res = run_prospective_validation_pipeline(
                pilot_dir=fix["pilot_dir"], calibration_dir=fix["cal_dir"], confirmatory_dir=fix["conf_dir"],
                output_dir=root / "out_f1", frozen_contract_path=contract_p,
                synthetic_fixture_mode=True, min_cell_trials_override=2, dns_extractor_fn=d_fn, tcp_extractor_fn=t_fn,
            )
            mat = {c["criterion_id"]: c for c in res["mandatory_acceptance_matrix"]}
            self.assertTrue(mat["E5_SERVICE_RECORD_AND_SVCB_CONTROL"]["passed"], mat["E5_SERVICE_RECORD_AND_SVCB_CONTROL"])

    def test_f2_e6_boundary_fix(self) -> None:
        # Synthetic Case B where A4 > F6 > ER passes E6 under corrected FR simulator
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fix = _build_synthetic_prospective_pools(root / "f2_syn")
            contract_p = self._freeze_pilot(root / "pf", fix)
            for ent in json.loads((fix["conf_dir"] / "manifest.json").read_text(encoding="utf-8"))["entries"]:
                if ent["experiment_id"] == "E6":
                    sp = fix["spec_map"][(fix["conf_dir"] / ent["pcap_path"]).resolve()]
                    sp["a6_s"] = 10.001
                    sp["b6_s"] = 10.001
                    sp["ah_s"] = 10.001
                    sp["bh_s"] = 10.001
                    sp["a4_s"] = 10.003
                    sw_off = 0.250 if ent["variant_id"] == "RVC-BASE" else (0.010 if ent["variant_id"] == "RVC-FR-D10" else 0.100)
                    sp["s0_s"] = 10.001
                    sp["sw_s"] = 10.001 + sw_off
                    sp["cw_s"] = 10.001 + sw_off + 0.020
            d_fn, t_fn = _make_synthetic_extractors(fix["spec_map"])
            res = run_prospective_validation_pipeline(
                pilot_dir=fix["pilot_dir"], calibration_dir=fix["cal_dir"], confirmatory_dir=fix["conf_dir"],
                output_dir=root / "out_f2", frozen_contract_path=contract_p,
                synthetic_fixture_mode=True, min_cell_trials_override=2, dns_extractor_fn=d_fn, tcp_extractor_fn=t_fn,
            )
            mat = {c["criterion_id"]: c for c in res["mandatory_acceptance_matrix"]}
            self.assertTrue(mat["E6_EXPLICIT_REJECTION_FT_FR"]["passed"], mat["E6_EXPLICIT_REJECTION_FT_FR"])

    def test_f3_experiment_specific_s6_acceptance_and_failure_gates(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            runner = LiveAcquisitionRunner(
                mode="pilot",
                output_dir=root / "runner_out",
                uid=1000, gid=1000, username="tester", groupname="testergrp",
                dry_run=True,
            )

            def _write_rvc(name: str, *, status: str = "OK", http_status: int = 200, aaaa_ms: Optional[float] = None, obs_end_ms: float = 95.0, cleanup_ok: bool = True) -> tuple[Path, str]:
                rp = root / f"{name}.json"
                payload = {
                    "status": status,
                    "http_status": http_status,
                    "cleanup": {"cleanup_ok": cleanup_ok},
                    "clock_mapping": {"clock_discontinuity_detected": False},
                    "ground_truth": {
                        "realized_telemetry_ms": {
                            "dispatch_ready_ms": 52.0,
                            "socket_dispatch_overhead_ms": 0.25,
                            "dns_aaaa_resp_ms": aaaa_ms,
                            "connection_completion_ms": 74.0,
                            "dns_observation_end_ms": obs_end_ms,
                        }
                    },
                }
                rp.write_text(json.dumps(payload), encoding="utf-8")
                return rp, compute_sha256(rp)

            def _eval(item: Dict[str, Any], rvc_p: Path, rvc_sha: str, *, cap_status: str = "COMPLETE", drops: int = 0, client_rc: int = 0) -> Dict[str, Any]:
                return runner._evaluate_trial_acceptance(
                    item,
                    execution_completed=(cap_status == "COMPLETE"),
                    capture_status=cap_status,
                    kernel_drops=drops,
                    pcap_sha256="a" * 64,
                    cap_meta={"packet_count": 12},
                    client_rc=client_rc,
                    curl_http_code=None,
                    rvc_abs=rvc_p,
                    rvc_sha256=rvc_sha,
                    needs_responder=False,
                    responder_startup_ok=True,
                    rlog_abs=None,
                    rlog_sha256=None,
                )

            # 1. E1 S6 successful connection with intentionally pending AAAA -> PASS
            r1, s1 = _write_rvc("e1_s6", aaaa_ms=None, obs_end_ms=95.0)
            res_e1 = _eval({"trial_id": "CONF-E1-RVC-BASE-S6-R000", "pool_id": "confirmatory", "experiment_id": "E1", "scenario_id": "S6", "client_kind": "rvc", "variant_id": "RVC-BASE", "post_completion_dns_wait_ms": 0.0}, r1, s1)
            self.assertTrue(res_e1["trial_acceptance_passed"])

            # 2. Pilot S6 with intentionally pending AAAA -> PASS
            res_pil = _eval({"trial_id": "PILOT-RVC-RVC-BASE-S6-R000", "pool_id": "pilot", "pilot_kind": "rvc", "scenario_id": "S6", "client_kind": "rvc", "variant_id": "RVC-BASE", "post_completion_dns_wait_ms": 0.0}, r1, s1)
            self.assertTrue(res_pil["trial_acceptance_passed"])

            # 3. E3 missing required delayed AAAA evidence -> FAIL
            res_e3_miss = _eval({"trial_id": "CONF-E3-RVC-BASE-S6-R000", "pool_id": "confirmatory", "experiment_id": "E3", "scenario_id": "S6", "client_kind": "rvc", "variant_id": "RVC-BASE", "post_completion_dns_wait_ms": 650.0}, r1, s1)
            self.assertFalse(res_e3_miss["expected_client_outcome"])
            self.assertFalse(res_e3_miss["trial_acceptance_passed"])

            # 4. E3 successful delayed AAAA observation -> PASS
            r4, s4 = _write_rvc("e3_s6_ok", aaaa_ms=504.0, obs_end_ms=650.0)
            res_e3_ok = _eval({"trial_id": "CONF-E3-RVC-BASE-S6-R000", "pool_id": "confirmatory", "experiment_id": "E3", "scenario_id": "S6", "client_kind": "rvc", "variant_id": "RVC-BASE", "post_completion_dns_wait_ms": 650.0}, r4, s4)
            self.assertTrue(res_e3_ok["trial_acceptance_passed"])

            # 5. S6 smoke missing delayed AAAA evidence -> FAIL
            res_smk_miss = _eval({"trial_id": "SMOKE-S6-RVC-BASE-000", "pool_id": "smoke", "scenario_id": "S6", "client_kind": "rvc", "variant_id": "RVC-BASE", "post_completion_dns_wait_ms": 650.0}, r1, s1)
            self.assertFalse(res_smk_miss["trial_acceptance_passed"])

            # 6. Genuine DNS timeout when OK expected -> FAIL
            r6, s6 = _write_rvc("dns_to", status="DNS_TIMEOUT", http_status=None, aaaa_ms=None)
            res_to = _eval({"trial_id": "CONF-E1-RVC-BASE-S6-R001", "pool_id": "confirmatory", "experiment_id": "E1", "scenario_id": "S6", "client_kind": "rvc", "variant_id": "RVC-BASE", "post_completion_dns_wait_ms": 0.0}, r6, s6, client_rc=1)
            self.assertFalse(res_to["trial_acceptance_passed"])

            # 7. Incomplete capture -> FAIL
            res_inc = _eval({"trial_id": "CONF-E1-RVC-BASE-S6-R002", "pool_id": "confirmatory", "experiment_id": "E1", "scenario_id": "S6", "client_kind": "rvc", "variant_id": "RVC-BASE", "post_completion_dns_wait_ms": 0.0}, r1, s1, cap_status="INCOMPLETE", drops=1)
            self.assertFalse(res_inc["capture_integrity_ok"])
            self.assertFalse(res_inc["trial_acceptance_passed"])

            # 8. Invalid cleanup -> FAIL
            r8, s8 = _write_rvc("bad_clean", aaaa_ms=None, cleanup_ok=False)
            res_cln = _eval({"trial_id": "CONF-E1-RVC-BASE-S6-R003", "pool_id": "confirmatory", "experiment_id": "E1", "scenario_id": "S6", "client_kind": "rvc", "variant_id": "RVC-BASE", "post_completion_dns_wait_ms": 0.0}, r8, s8)
            self.assertFalse(res_cln["expected_client_outcome"])
            self.assertFalse(res_cln["trial_acceptance_passed"])

    def test_f4_1_responder_matching_semantics_and_4way_wire_distinction(self) -> None:
        def _mk_tx(
            *,
            trial_id: str = "T1",
            dns_id: int = 4242,
            transport: str = "UDP",
            rcode: str = "NOERROR",
            match_status: str = "MATCHED",
            response_time_s: Optional[float] = 10.05,
            response_frame: Optional[int] = 5,
            answer_count: int = 0,
            answers: tuple[str, ...] = (),
            svcb_records: tuple[Dict[str, Any], ...] = (),
            cnames: tuple[str, ...] = (),
            truncated: bool = False,
            duplicate_response: bool = False,
            reused_tid_ambiguity: bool = False,
        ) -> DnsTransaction:
            return DnsTransaction(
                trial_id=trial_id, pcap_sha256="a" * 64, qname="t1.he.test", qtype="HTTPS",
                dns_id=dns_id, transport=transport,
                client_endpoint=("10.0.1.2", 51000), resolver_endpoint=("10.0.1.1", 53),
                query_frame=1, query_time_s=10.0,
                response_frame=response_frame, response_time_s=response_time_s,
                rcode=rcode, answer_count=answer_count, answers=answers, cnames=cnames,
                svcb_records=svcb_records, truncated=truncated,
                duplicate_response=duplicate_response, reused_tid_ambiguity=reused_tid_ambiguity,
                match_status=match_status,
            )

        nodata_ev = {"proto": "UDP", "tx_id": 4242, "qname": "t1.he.test.", "qtype": "HTTPS", "rcode": "NOERROR", "action": "nodata", "disposition": "RESPONDED"}

        # 1. Nonempty wire answer combined with NODATA responder event -> REJECTED
        tx_nonempty_cnt = _mk_tx(answer_count=1)
        tx_nonempty_ans = _mk_tx(answer_count=0, answers=("10.0.2.10",))
        tx_nonempty_svcb = _mk_tx(answer_count=0, svcb_records=({"priority": 1, "target": "."},))
        for bad_tx in (tx_nonempty_cnt, tx_nonempty_ans, tx_nonempty_svcb):
            self.assertFalse(_match_responder_event([nodata_ev], qtype="HTTPS", hostname="t1.he.test", trial_id="T1", wire_transactions=[bad_tx], expected_disposition="RESPONDED"))

        # 2. Truncated wire response alone -> REJECTED; with verified complete TCP fallback -> ACCEPTED
        tx_trunc = _mk_tx(dns_id=4242, transport="UDP", truncated=True)
        self.assertFalse(_match_responder_event([nodata_ev], qtype="HTTPS", hostname="t1.he.test", trial_id="T1", wire_transactions=[tx_trunc], expected_disposition="RESPONDED"))
        tx_tcp_ok = _mk_tx(dns_id=4243, transport="TCP", truncated=False)
        tcp_ev = {"proto": "TCP", "tx_id": 4243, "qname": "t1.he.test.", "qtype": "HTTPS", "rcode": "NOERROR", "action": "nodata", "disposition": "RESPONDED"}
        self.assertFalse(_match_responder_event([nodata_ev], qtype="HTTPS", hostname="t1.he.test", trial_id="T1", wire_transactions=[tx_trunc, tx_tcp_ok], expected_disposition="RESPONDED"))
        self.assertTrue(_match_responder_event([nodata_ev, tcp_ev], qtype="HTTPS", hostname="t1.he.test", trial_id="T1", wire_transactions=[tx_trunc, tx_tcp_ok], expected_disposition="RESPONDED"))

        # 3. Wire transaction associated with different trial ID -> REJECTED
        tx_other_tid = _mk_tx(trial_id="OTHER-TRIAL")
        self.assertFalse(_match_responder_event([nodata_ev], qtype="HTTPS", hostname="t1.he.test", trial_id="T1", wire_transactions=[tx_other_tid], expected_disposition="RESPONDED"))

        # 4. Responder event without optional trial_id accepted when wire matches; invalid/wrong optional trial_id rejected
        self.assertTrue(_match_responder_event([nodata_ev], qtype="HTTPS", hostname="t1.he.test", trial_id="T1", wire_transactions=[_mk_tx()], expected_disposition="RESPONDED"))
        self.assertFalse(_match_responder_event([{**nodata_ev, "trial_id": None}], qtype="HTTPS", hostname="t1.he.test", trial_id="T1", wire_transactions=[_mk_tx()], expected_disposition="RESPONDED"))
        self.assertFalse(_match_responder_event([{**nodata_ev, "action": "positive"}], qtype="HTTPS", hostname="t1.he.test", trial_id="T1", wire_transactions=[_mk_tx()], expected_disposition="RESPONDED"))

        # 5. Ambiguous tx_id reuse during CONTROLLED_DROP -> REJECTED
        tx_drop = _mk_tx(dns_id=5252, rcode="UNANSWERED", match_status="UNANSWERED_QUERY", response_time_s=None, response_frame=None)
        drop_ev_genuine = {"proto": "UDP", "tx_id": 5252, "qname": "t1.he.test.", "qtype": "HTTPS", "disposition": "CONTROLLED_DROP"}
        self.assertTrue(_match_responder_event([drop_ev_genuine], qtype="HTTPS", hostname="t1.he.test", trial_id="T1", wire_transactions=[tx_drop], expected_disposition="CONTROLLED_DROP"))

        tx_drop_reused = _mk_tx(dns_id=5252, rcode="UNANSWERED", match_status="UNANSWERED_QUERY", response_time_s=None, response_frame=None, reused_tid_ambiguity=True)
        self.assertFalse(_match_responder_event([drop_ev_genuine], qtype="HTTPS", hostname="t1.he.test", trial_id="T1", wire_transactions=[tx_drop_reused], expected_disposition="CONTROLLED_DROP"))

        # 6. CONTROLLED_DROP accompanied by a separate NXDOMAIN response -> REJECTED + 4-way distinction verified
        tx_nxd = _mk_tx(dns_id=5253, rcode="NXDOMAIN", match_status="MATCHED", response_time_s=10.02, response_frame=6)
        self.assertFalse(_match_responder_event([drop_ev_genuine], qtype="HTTPS", hostname="t1.he.test", trial_id="T1", wire_transactions=[tx_drop, tx_nxd], expected_disposition="CONTROLLED_DROP"))
        ws_nxd = _classify_wire_qtype_state([tx_drop, tx_nxd], trial_id="T1", hostname="t1.he.test", qtype="HTTPS")
        self.assertTrue(ws_nxd["has_query"])
        self.assertTrue(ws_nxd["has_any_response"])
        self.assertFalse(ws_nxd["has_qualifying_nodata_response"])
        self.assertFalse(ws_nxd["genuinely_unanswered"])

        # 7. Pipeline E5 rejects DROP cell accompanied by NXDOMAIN wire response on HTTPS
        with tempfile.TemporaryDirectory() as td_nxd:
            root_n = Path(td_nxd)
            fix_n = _build_synthetic_prospective_pools(root_n / "f41_nxd")
            cp_n = self._freeze_pilot(root_n / "pf_n", fix_n)
            base_d_fn, t_fn = _make_synthetic_extractors(fix_n["spec_map"])
            drop_target = next(e for e in json.loads((fix_n["conf_dir"] / "manifest.json").read_text(encoding="utf-8"))["entries"] if e["experiment_id"] == "E5" and e.get("dns_rule") == "https_drop_controlled" and e["variant_id"] == "RVC-BASE")["trial_id"]

            def d_fn_nxd(pcap_path: Path, trial_id: str, pcap_sha256: str, target_hostname: str, **kw: Any) -> Any:
                ds = base_d_fn(pcap_path, trial_id, pcap_sha256, target_hostname, **kw)
                if trial_id == drop_target:
                    ds.transactions.append(DnsTransaction(
                        trial_id=trial_id, pcap_sha256=pcap_sha256, qname=target_hostname, qtype="HTTPS",
                        dns_id=9191, transport="UDP", client_endpoint=("10.0.1.2", 52000), resolver_endpoint=("10.0.1.1", 53),
                        query_frame=2, query_time_s=10.002, response_frame=3, response_time_s=10.004,
                        rcode="NXDOMAIN", answer_count=0, answers=(), cnames=(), svcb_records=(),
                        truncated=False, duplicate_response=False, reused_tid_ambiguity=False, match_status="MATCHED",
                    ))
                return ds

            res_nxd = run_prospective_validation_pipeline(
                pilot_dir=fix_n["pilot_dir"], calibration_dir=fix_n["cal_dir"], confirmatory_dir=fix_n["conf_dir"],
                output_dir=root_n / "out_nxd", frozen_contract_path=cp_n,
                synthetic_fixture_mode=True, min_cell_trials_override=2, dns_extractor_fn=d_fn_nxd, tcp_extractor_fn=t_fn,
            )
            mat_nxd = {c["criterion_id"]: c for c in res_nxd["mandatory_acceptance_matrix"]}
            self.assertFalse(mat_nxd["E5_SERVICE_RECORD_AND_SVCB_CONTROL"]["passed"])

    def test_f4_3_explicit_empirical_regression_gates(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            p_fake = root / "missing_pilot"
            c_fake = root / "missing_cal"
            e_fake = root / "missing_conf"
            fc_fake = root / "missing_contract.json"
            pr_fake = root / "missing_prosp"

            # 1. Override / mock extractors forbidden fail-closed
            with self.assertRaises(ValueError):
                run_explicit_empirical_regression(
                    pilot_dir=p_fake, calibration_dir=c_fake, confirmatory_dir=e_fake,
                    frozen_contract_path=fc_fake, prospective_results_dir=pr_fake,
                    output_dir=root / "out_mock", dns_extractor_fn=lambda *a, **k: None,
                )

            # 2. Missing prerequisites / missing TShark -> explicit BLOCKED (never silent skip)
            res_missing = run_explicit_empirical_regression(
                pilot_dir=p_fake, calibration_dir=c_fake, confirmatory_dir=e_fake,
                frozen_contract_path=fc_fake, prospective_results_dir=pr_fake,
                output_dir=root / "out_missing",
            )
            self.assertEqual(res_missing["status"], "EMPIRICAL_REGRESSION_BLOCKED")
            self.assertTrue(any("Missing required pilot_dir" in r for r in res_missing["blocked_reasons"]))

            with patch("research.racog.empirical_regression.shutil.which", return_value=None):
                res_notshark = run_explicit_empirical_regression(
                    pilot_dir=p_fake, calibration_dir=c_fake, confirmatory_dir=e_fake,
                    frozen_contract_path=fc_fake, prospective_results_dir=pr_fake,
                    output_dir=root / "out_notshark",
                )
                self.assertEqual(res_notshark["status"], "EMPIRICAL_REGRESSION_BLOCKED")
                self.assertTrue(any("tshark" in r.lower() for r in res_notshark["blocked_reasons"]))

            # 3. Output directory collision with protected directory -> ValueError fail-closed
            pr_fake.mkdir(parents=True, exist_ok=True)
            with self.assertRaises(ValueError):
                run_explicit_empirical_regression(
                    pilot_dir=p_fake, calibration_dir=c_fake, confirmatory_dir=e_fake,
                    frozen_contract_path=fc_fake, prospective_results_dir=pr_fake,
                    output_dir=pr_fake,
                )


if __name__ == "__main__":
    unittest.main()
