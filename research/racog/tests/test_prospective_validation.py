"""Comprehensive regression tests for Sections 2-7 prospective validation, leakage, uncertainty, RVC, and responder."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import socket
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List

import dns.message
import dns.rcode
import dns.rdatatype

from research.racog.calibration import compute_uncertainty_budget
from research.racog.experimental_dns_responder import (
    ExperimentalDnsConfigError,
    ExperimentalE5DnsResponder,
    validate_bind_endpoint,
    validate_experimental_dns_config,
)
from research.racog.pilot_analysis import run_pilot_analysis
from research.racog.prospective_analysis import run_prospective_validation_pipeline
from research.racog.reference_client.client import run_rvc_trial
from research.racog.reference_client.variants import RVC_VARIANTS
from research.racog.schema import (
    DnsAnswerState,
    DnsReadinessSummary,
    DnsTransaction,
    TcpEvidenceSummary,
    TcpStreamRecord,
)
from research.racog.validation_analysis import (
    evaluate_component_leakage,
    evaluate_deviation_recovery,
)


def _sha_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


class _HttpStatusHandler(BaseHTTPRequestHandler):
    status_code = 200

    def do_GET(self) -> None:
        self.send_response(self.status_code)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"OK")

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return


def _make_synthetic_extractors(scenario_map: Dict[Path, Dict[str, Any]]):
    """Returns deterministic offline extractors over synthetic captures for software verification."""

    def dns_fn(pcap_path: Path, trial_id: str, pcap_sha256: str, target_hostname: str, **_kwargs) -> DnsReadinessSummary:
        spec = scenario_map[pcap_path.resolve()]
        q_s = 10.000
        a4_s = spec.get("a4_s", 10.001)
        a6_s = spec.get("a6_s", 10.001)
        b6_s = spec.get("b6_s", a6_s)
        qh_s = spec.get("qh_s", 10.000)
        ah_s = spec.get("ah_s", 10.001)
        bh_s = spec.get("bh_s", ah_s)
        svc_state = DnsAnswerState(spec.get("service_state", "NEGATIVE"))
        pos = [t for t in (a4_s, a6_s) if t is not None]
        def _mk_tx(dns_id: int, qt: str, qt_s: float, rs_s: Any, ans_cnt: int) -> DnsTransaction:
            return DnsTransaction(
                trial_id=trial_id,
                pcap_sha256=pcap_sha256,
                qname=target_hostname,
                qtype=qt,
                dns_id=dns_id,
                transport="UDP",
                client_endpoint=("10.0.1.2", 40000 + dns_id),
                resolver_endpoint=("10.0.1.1", 53),
                query_frame=dns_id,
                query_time_s=qt_s,
                response_frame=(dns_id + 10) if rs_s is not None else None,
                response_time_s=rs_s,
                rcode="NOERROR" if rs_s is not None else "TIMEOUT",
                answer_count=ans_cnt if rs_s is not None else 0,
                answers=("10.0.2.10",) if (qt == "A" and rs_s is not None) else (("2001:db8:2::10",) if (qt == "AAAA" and rs_s is not None) else ()),
                cnames=(),
                svcb_records=(),
                truncated=False,
                duplicate_response=False,
                reused_tid_ambiguity=False,
                match_status="MATCHED" if rs_s is not None else "UNANSWERED_QUERY",
            )

        txs = [
            _mk_tx(101, "A", q_s, a4_s, 1 if a4_s else 0),
            _mk_tx(102, "AAAA", q_s, a6_s, 1 if a6_s else 0),
        ]
        if spec.get("is_svcb_control"):
            txs.append(_mk_tx(103, "SVCB", qh_s, ah_s, 0))
        elif spec.get("include_https_tx", True):
            txs.append(_mk_tx(103, "HTTPS", qh_s, ah_s, 0))

        a_rtt = (a4_s - q_s) * 1000.0 if a4_s is not None else None
        aaaa_rtt = (a6_s - q_s) * 1000.0 if a6_s is not None else None
        https_rtt = (ah_s - qh_s) * 1000.0 if (ah_s is not None and qh_s is not None) else None
        return DnsReadinessSummary(
            target_hostname=target_hostname,
            q_earliest_s=q_s,
            q4_s=q_s,
            q6_s=q_s,
            qh_s=qh_s,
            a4_s=a4_s,
            a6_s=a6_s,
            ah_s=ah_s,
            b6_s=b6_s,
            bh_s=bh_s,
            a0_s=min(pos) if pos else None,
            a4_state=DnsAnswerState.POSITIVE if a4_s is not None else DnsAnswerState.NEGATIVE,
            a6_state=DnsAnswerState.POSITIVE if a6_s is not None else DnsAnswerState.NEGATIVE,
            service_state=svc_state,
            has_unsupported_service_params=False,
            matched_a_rtt_ms=a_rtt,
            matched_aaaa_rtt_ms=aaaa_rtt,
            matched_https_rtt_ms=https_rtt,
            transactions=txs,
        )

    def tcp_fn(pcap_path: Path, target_hostname: str, **_kwargs) -> TcpEvidenceSummary:
        spec = scenario_map[pcap_path.resolve()]
        fam = spec.get("w_family", "IPv6")
        s0_fam = spec.get("s0_family", fam)
        s0_s = spec.get("s0_s", 10.001)
        sw_s = spec.get("sw_s", s0_s)
        cw_s = spec.get("cw_s", sw_s + 0.020 if sw_s is not None else None)
        completed = spec.get("completed", True)
        rst_v6 = spec.get("rst_v6_s")
        streams: Dict[str, TcpStreamRecord] = {}
        if completed and cw_s is not None and sw_s is not None:
            streams["0"] = TcpStreamRecord(
                stream_id="0",
                family=fam,
                client_ip="10.0.1.2" if fam == "IPv4" else "2001:db8:1::2",
                client_port=50000,
                server_ip="10.0.2.10" if fam == "IPv4" else "2001:db8:2::10",
                server_port=80,
                is_target_service=True,
                syn_frame=1,
                syn_time_s=sw_s,
                syn_retransmissions=0,
                synack_frame=2,
                synack_time_s=(sw_s + cw_s) / 2.0,
                final_ack_frame=3,
                final_ack_time_s=cw_s,
                handshake_completed=True,
                handshake_state="COMPLETED",
                server_rst_received=False,
                server_rst_validated=False,
                server_rst_time_s=None,
                server_rst_frame=None,
                client_rst_sent=False,
                client_rst_time_s=None,
                first_payload_time_s=cw_s + 0.0005,
                main_get=True,
                main_request_uri="/",
                main_response_code=200,
                main_response_frame=5,
                main_response_time_s=cw_s + 0.001,
                stream_role="PRIMARY_HTTP",
            )
        return TcpEvidenceSummary(
            target_ips=("10.0.2.10", "2001:db8:2::10"),
            s0_s=s0_s,
            s0_family=s0_fam,
            s0_stream_id="0" if completed else None,
            s0_frame=1 if completed else None,
            sw_s=sw_s,
            cw_s=cw_s if completed else None,
            w_family=fam if completed else None,
            primary_stream_id="0" if completed else None,
            primary_http_status=200 if completed else None,
            primary_handshake_completed=completed,
            primary_flow_correlated=completed,
            sw_first_completed_s=sw_s if completed else None,
            cw_first_completed_s=cw_s if completed else None,
            w_first_completed_family=fam if completed else None,
            first_completed_stream_id="0" if completed else None,
            first_syn_ipv4_s=sw_s if fam == "IPv4" else None,
            first_syn_ipv6_s=s0_s if s0_fam == "IPv6" else None,
            first_server_rst_ipv6_s=rst_v6,
            first_server_rst_ipv4_s=None,
            race_membership_uncertain=False,
            race_uncertainty_reason=None,
            streams=streams,
        )

    return dns_fn, tcp_fn


def _build_synthetic_prospective_pools(base_dir: Path, *, inject_e2_leakage: bool = False, drop_s4_v6_cal: bool = False) -> Dict[str, Any]:
    """Builds a minimal n=2/cell synthetic fixture for software pipeline tests (NOT empirical evidence)."""
    pilot_dir = base_dir / "pilot"
    cal_dir = base_dir / "calibration"
    conf_dir = base_dir / "confirmatory"
    for d in (pilot_dir, cal_dir, conf_dir):
        d.mkdir(parents=True, exist_ok=True)
    spec_map: Dict[Path, Dict[str, Any]] = {}

    def add_pcap(pool: Path, name: str, spec: Dict[str, Any]) -> Tuple[str, str]:
        p = (pool / name).resolve()
        p.parent.mkdir(parents=True, exist_ok=True)
        payload = f"SYNTH:{pool.name}:{name}".encode("utf-8")
        p.write_bytes(payload)
        spec_map[p] = spec
        return name, _sha_bytes(payload)

    def _meta(pool_id: str) -> Dict[str, Any]:
        return {
            "schema_version": "0.3.2",
            "pool_id": pool_id,
            "execution_id": f"SYNTH-{pool_id.upper()}",
            "git_commit": "SYNTHETIC",
            "protocol_id": "RACOG-V0.3",
            "is_synthetic_software_verification": True,
        }

    def _entry_base(idx: int) -> Dict[str, Any]:
        return {
            "repetition_index": idx,
            "capture_status": "COMPLETE",
            "packets_dropped_by_kernel": 0,
            "executed_by": "synthetic_test",
            "capture_interface": "ps028-cl-rt",
        }

    # 1. Pilot entries across all planned pilot cells (n=2/cell for synthetic override)
    pilot_entries = []
    for sc in ("S0", "S1", "S2", "S3", "S4", "S6"):
        for fam in ("IPv4", "IPv6"):
            for k in range(2):
                if sc == "S2" and fam == "IPv6":
                    sp = {"w_family": "IPv6", "s0_s": 10.001, "completed": False, "rst_v6_s": 10.002 + k * 0.0001}
                elif sc == "S1" and fam == "IPv6":
                    sp = {"w_family": "IPv6", "s0_s": 10.001, "completed": False}
                else:
                    sp = {"w_family": fam, "sw_s": 10.001, "cw_s": 10.021 + k * 0.0001}
                pid = f"pilot-prb-{sc}-{fam}-{k}"
                rel, sha = add_pcap(pilot_dir, f"{pid}.pcap", sp)
                pilot_entries.append({
                    **_entry_base(k),
                    "probe_id": pid,
                    "pilot_kind": "probe",
                    "scenario_id": sc,
                    "family": fam,
                    "pcap_path": rel,
                    "pcap_sha256": sha,
                })
        for vid, extra_d in (("RVC-BASE", 0.0), ("RVC-DISPATCH50", 0.1)):
            for k in range(2):
                tid = f"pilot-{vid}-{sc}-{k}"
                rel_pr, sha_pr = add_pcap(pilot_dir, f"{tid}.pcap", {
                    "w_family": "IPv6", "sw_s": 10.001, "cw_s": 10.021,
                    "a6_s": 10.501 if sc == "S6" else 10.001 + 0.0001 * k,
                    "a4_s": 10.001 + 0.0001 * k,
                })
                rvc_p = pilot_dir / f"{tid}_rvc.json"
                rvc_b = json.dumps({
                    "clock_mapping": {"clock_drift_bound_ms": 0.25},
                    "ground_truth": {
                        "realized_telemetry_ms": {
                            "rd_timer_wakeup_overhead_ms": 0.2 + 0.05 * k,
                            "cad_timer_wakeup_overhead_ms": 0.25 + 0.04 * k,
                            "dispatch_timer_wakeup_overhead_ms": 0.1 + extra_d + 0.03 * k if vid == "RVC-DISPATCH50" else None,
                            "first_socket_family": "IPv6",
                            "dispatch_ready_ms": 1.0,
                            "socket_connect_invoke_ms": {"IPv6": 1.1 + 0.03 * k},
                            "socket_dispatch_overhead_ms": 0.1 + 0.03 * k,
                        }
                    },
                }).encode("utf-8")
                rvc_p.write_bytes(rvc_b)
                pilot_entries.append({
                    **_entry_base(k),
                    "trial_id": tid,
                    "pilot_kind": "rvc",
                    "variant_id": vid,
                    "scenario_id": sc,
                    "pcap_path": rel_pr,
                    "pcap_sha256": sha_pr,
                    "rvc_json_path": rvc_p.name,
                    "rvc_sha256": _sha_bytes(rvc_b),
                })

    (pilot_dir / "manifest.json").write_text(json.dumps({
        **_meta("pilot"),
        "packet_ts_precision_ms": 0.001,
        "entries": pilot_entries,
    }), encoding="utf-8")

    # 2. Calibration entries (n=2 per required stratum)
    cal_entries = []
    strata_specs = {
        ("S0", "IPv4"): {"w_family": "IPv4", "sw_s": 10.001, "cw_s": 10.021},
        ("S0", "IPv6"): {"w_family": "IPv6", "sw_s": 10.001, "cw_s": 10.021},
        ("S1", "IPv4"): {"w_family": "IPv4", "sw_s": 10.001, "cw_s": 10.021},
        ("S1", "IPv6"): {"w_family": "IPv6", "s0_s": 10.001, "completed": False},
        ("S2", "IPv4"): {"w_family": "IPv4", "sw_s": 10.001, "cw_s": 10.021},
        ("S2", "IPv6"): {"w_family": "IPv6", "s0_s": 10.001, "completed": False, "rst_v6_s": 10.002},
        ("S3", "IPv4"): {"w_family": "IPv4", "sw_s": 10.001, "cw_s": 10.021},
        ("S3", "IPv6"): {"w_family": "IPv6", "sw_s": 10.001, "cw_s": 10.151},
        ("S4", "IPv4"): {"w_family": "IPv4", "sw_s": 10.001, "cw_s": 10.021},
        ("S4", "IPv6"): {"w_family": "IPv6", "sw_s": 10.001, "cw_s": 10.601},
        ("S6", "IPv4"): {"w_family": "IPv4", "sw_s": 10.001, "cw_s": 10.021},
        ("S6", "IPv6"): {"w_family": "IPv6", "sw_s": 10.001, "cw_s": 10.021},
    }
    for (sc, fam), st_spec in strata_specs.items():
        if drop_s4_v6_cal and sc == "S4" and fam == "IPv6":
            continue
        for k in range(2):
            rel, sha = add_pcap(cal_dir, f"cal_{sc}_{fam}_{k}.pcap", st_spec)
            cal_entries.append({
                **_entry_base(k),
                "probe_id": f"cal-{sc}-{fam}-{k}",
                "scenario_id": sc,
                "family": fam,
                "pcap_path": rel,
                "pcap_sha256": sha,
            })
    (cal_dir / "manifest.json").write_text(json.dumps({**_meta("calibration"), "calibration_id": "cal-synth", "entries": cal_entries}), encoding="utf-8")

    # 3. Confirmatory E1-E8 entries (n=2 per cell)
    conf_entries = []

    def add_conf(tid: str, exp_id: str, var_id: str, sc: str, pcap_spec: Dict[str, Any], cfg_t: Dict[str, Any], real_t: Dict[str, Any], extra: Dict[str, Any] = None, rvc_status: str = "OK") -> None:
        rel, sha = add_pcap(conf_dir, f"{tid}.pcap", pcap_spec)
        rvc_rel = f"{tid}_rvc.json"
        rvc_bytes = json.dumps({
            "status": rvc_status,
            "ground_truth": {
                "configured_timers": cfg_t,
                "realized_telemetry_ms": real_t,
            },
        }).encode("utf-8")
        (conf_dir / rvc_rel).write_bytes(rvc_bytes)
        rep_idx = extra.pop("_rep", len(conf_entries)) if extra and "_rep" in extra else len(conf_entries)
        ent = {
            **_entry_base(rep_idx),
            "trial_id": tid,
            "experiment_id": exp_id,
            "variant_id": var_id,
            "scenario_id": sc,
            "hostname": f"{tid}.he.test",
            "pcap_path": rel,
            "pcap_sha256": sha,
            "rvc_json_path": rvc_rel,
            "rvc_sha256": _sha_bytes(rvc_bytes),
        }
        if extra:
            ent.update(extra)
        conf_entries.append(ent)

    # E1 across S0, S1, S3, S4, S6
    e1_specs = {
        "S0": {"s0_family": "IPv6", "w_family": "IPv6", "s0_s": 10.001, "sw_s": 10.001, "cw_s": 10.021},
        "S1": {"s0_family": "IPv6", "w_family": "IPv4", "s0_s": 10.001, "sw_s": 10.251, "cw_s": 10.271},
        "S3": {"s0_family": "IPv6", "w_family": "IPv6", "s0_s": 10.001, "sw_s": 10.001, "cw_s": 10.151},
        "S4": {"s0_family": "IPv6", "w_family": "IPv4", "s0_s": 10.001, "sw_s": 10.251, "cw_s": 10.271},
        "S6": {"s0_family": "IPv6", "w_family": "IPv4", "a6_s": 10.501, "b6_s": 10.501, "s0_s": 10.051, "sw_s": 10.051, "cw_s": 10.071},
    }
    for sc, psp in e1_specs.items():
        for k in range(2):
            add_conf(f"e1-{sc}-{k}", "E1", "RVC-BASE", sc, psp, {}, {})

    # E2 CAD sweep in S1
    for var, cad in (("RVC-CAD150", 150.0), ("RVC-CAD200", 200.0), ("RVC-BASE", 250.0), ("RVC-CAD300", 300.0), ("RVC-CAD350", 350.0)):
        exp_df = cad - 250.0
        for k in range(2):
            leak_shift = (exp_df / 1000.0) if (inject_e2_leakage and var != "RVC-BASE") else 0.0
            s0_t = 10.001 + leak_shift
            add_conf(
                f"e2-{var}-{k}", "E2", var, "S1",
                {"s0_family": "IPv6", "w_family": "IPv4", "s0_s": s0_t, "sw_s": s0_t + cad / 1000.0, "cw_s": s0_t + cad / 1000.0 + 0.020},
                {"expected_delta_f_ms": exp_df},
                {"realized_injected_delta_f_ms": exp_df},
            )

    # E3 RD sweep in S6 (AAAA delayed 500ms)
    for var, rd in (("RVC-RD0", 0.0), ("RVC-BASE", 50.0), ("RVC-RD100", 100.0), ("RVC-RD150", 150.0)):
        exp_di = rd - 50.0
        for k in range(2):
            s0_t = 10.001 + rd / 1000.0
            add_conf(
                f"e3-{var}-{k}", "E3", var, "S6",
                {"s0_family": "IPv4", "w_family": "IPv4", "a6_s": 10.501, "b6_s": 10.501, "s0_s": s0_t, "sw_s": s0_t, "cw_s": s0_t + 0.020},
                {"expected_delta_i_ms": exp_di},
                {"realized_injected_delta_i_ms": exp_di},
            )

    # E4 Dispatch delay sweep in S0
    for var, disp in (("RVC-BASE", 0.0), ("RVC-DISPATCH50", 50.0), ("RVC-DISPATCH100", 100.0)):
        for k in range(2):
            s0_t = 10.001 + disp / 1000.0
            add_conf(
                f"e4-{var}-{k}", "E4", var, "S0",
                {"s0_family": "IPv6", "w_family": "IPv6", "s0_s": s0_t, "sw_s": s0_t, "cw_s": s0_t + 0.020},
                {"expected_delta_i_ms": disp},
                {"realized_injected_delta_i_ms": disp},
            )

    # E5 HTTPS delays + controlled DROP + SVCB control (with mandatory per-trial responder JSONL logs & hashes)
    def _write_rlog(fname: str, evs: List[Dict[str, Any]]) -> Tuple[str, str]:
        p = conf_dir / fname
        b = "".join(json.dumps(e) + "\n" for e in evs).encode("utf-8")
        p.write_bytes(b)
        return fname, _sha_bytes(b)

    for dms in (0, 25, 50, 100):
        for k in range(2):
            tid_b = f"e5-base-{dms}-{k}"
            rl_b, rs_b = _write_rlog(f"{tid_b}.jsonl", [{"trial_id": tid_b, "proto": "UDP", "tx_id": 103, "qtype": "HTTPS", "qname": f"{tid_b}.he.test.", "rcode": "NOERROR", "action": "nodata", "disposition": "RESPONDED"}])
            s0_b = 10.001 + min(dms, 50) / 1000.0
            add_conf(tid_b, "E5", "RVC-BASE", "S0", {"ah_s": 10.001 + dms / 1000.0, "bh_s": 10.001 + dms / 1000.0, "s0_s": s0_b, "sw_s": s0_b, "cw_s": s0_b + 0.020}, {}, {}, {"dns_rule": f"https_{dms}ms_nodata", "responder_log_path": rl_b, "responder_log_sha256": rs_b, "_rep": k})
            tid_w = f"e5-wait-{dms}-{k}"
            rl_w, rs_w = _write_rlog(f"{tid_w}.jsonl", [{"trial_id": tid_w, "proto": "UDP", "tx_id": 103, "qtype": "HTTPS", "qname": f"{tid_w}.he.test.", "rcode": "NOERROR", "action": "nodata", "disposition": "RESPONDED"}])
            s0_w = 10.001 + dms / 1000.0
            add_conf(tid_w, "E5", "RVC-WAITALL", "S0", {"ah_s": 10.001 + dms / 1000.0, "bh_s": 10.001 + dms / 1000.0, "s0_s": s0_w, "sw_s": s0_w, "cw_s": s0_w + 0.020}, {}, {}, {"dns_rule": f"https_{dms}ms_nodata", "responder_log_path": rl_w, "responder_log_sha256": rs_w, "_rep": k})
    for k in range(2):
        tid_db = f"e5-drop-base-{k}"
        rl_db, rs_db = _write_rlog(f"{tid_db}.jsonl", [{"trial_id": tid_db, "proto": "UDP", "tx_id": 103, "qtype": "HTTPS", "qname": f"{tid_db}.he.test.", "rcode": "NOERROR", "action": "drop", "disposition": "CONTROLLED_DROP"}])
        add_conf(tid_db, "E5", "RVC-BASE", "S0", {"ah_s": None, "bh_s": None, "service_state": "UNOBSERVED_RESPONSE", "s0_s": 10.051, "sw_s": 10.051, "cw_s": 10.071}, {}, {}, {"dns_rule": "https_drop_controlled", "responder_log_path": rl_db, "responder_log_sha256": rs_db, "_rep": k})
        tid_dw = f"e5-drop-wait-{k}"
        rl_dw, rs_dw = _write_rlog(f"{tid_dw}.jsonl", [{"trial_id": tid_dw, "proto": "UDP", "tx_id": 103, "qtype": "HTTPS", "qname": f"{tid_dw}.he.test.", "rcode": "NOERROR", "action": "drop", "disposition": "CONTROLLED_DROP"}])
        add_conf(tid_dw, "E5", "RVC-WAITALL", "S0", {"ah_s": None, "bh_s": None, "completed": False, "service_state": "UNOBSERVED_RESPONSE", "s0_s": None, "sw_s": None, "cw_s": None}, {}, {}, {"dns_rule": "https_drop_controlled", "responder_log_path": rl_dw, "responder_log_sha256": rs_dw, "_rep": k}, rvc_status="DNS_TIMEOUT")
        tid_sv = f"e5-svcb-{k}"
        rl_sv, rs_sv = _write_rlog(f"{tid_sv}.jsonl", [{"trial_id": tid_sv, "proto": "UDP", "tx_id": 103, "qtype": "SVCB", "qname": f"{tid_sv}.he.test.", "rcode": "NOERROR", "action": "nodata", "disposition": "RESPONDED"}])
        add_conf(tid_sv, "E5", "RVC-BASE", "S0", {"is_svcb_control": True, "s0_s": 10.001, "sw_s": 10.001, "cw_s": 10.021}, {}, {}, {"dns_rule": "svcb_0ms_nodata", "is_svcb_control": True, "responder_log_path": rl_sv, "responder_log_sha256": rs_sv, "_rep": k})

    # E6 Explicit rejection FT / FR-D10 / FR-D100 (S2 calibrated tau_fail = 1.0 ms)
    for var, sw_off in (("RVC-BASE", 0.250), ("RVC-FR-D10", 0.010), ("RVC-FR-D100", 0.100)):
        for k in range(2):
            add_conf(f"e6-{var}-{k}", "E6", var, "S2", {"s0_family": "IPv6", "w_family": "IPv4", "s0_s": 10.001, "sw_s": 10.001 + sw_off, "cw_s": 10.001 + sw_off + 0.020}, {}, {}, {"_rep": k})

    # E7 Common-mode DNS invariance (0, 100, 250, 500 ms across A, AAAA, HTTPS + responder JSONL match)
    for dms in (0, 100, 250, 500):
        t_dns = 10.001 + dms / 1000.0
        for k in range(2):
            tid_e7 = f"e7-{dms}-{k}"
            rl_7, rs_7 = _write_rlog(f"{tid_e7}.jsonl", [{"trial_id": tid_e7, "proto": "UDP", "tx_id": 103, "qtype": "HTTPS", "qname": f"{tid_e7}.he.test.", "rcode": "NOERROR", "action": "nodata", "disposition": "RESPONDED"}])
            add_conf(tid_e7, "E7", "RVC-BASE", "S0", {"a4_s": t_dns, "a6_s": t_dns, "b6_s": t_dns, "ah_s": t_dns, "bh_s": t_dns, "s0_s": t_dns, "sw_s": t_dns, "cw_s": t_dns + 0.020}, {}, {}, {"common_mode_delay_ms": dms, "shifted_qtypes": ["A", "AAAA", "HTTPS"], "responder_log_path": rl_7, "responder_log_sha256": rs_7, "_rep": k})

    # E8 Boundary near RD=50 (48ms -> IPv6 first; 50ms -> IPv6; 52ms -> IPv4 first)
    for dms, ffam in ((48, "IPv6"), (50, "IPv6"), (52, "IPv4")):
        s0_t = 10.001 + min(dms, 50) / 1000.0
        for k in range(2):
            add_conf(f"e8-{dms}-{k}", "E8", "RVC-BASE", "S0", {"a6_s": 10.001 + dms / 1000.0, "b6_s": 10.001 + dms / 1000.0, "s0_family": ffam, "w_family": ffam, "s0_s": s0_t, "sw_s": s0_t, "cw_s": s0_t + 0.020}, {}, {}, {"aaaa_delay_ms": dms, "_rep": k})

    (conf_dir / "manifest.json").write_text(json.dumps({**_meta("confirmatory"), "entries": conf_entries}), encoding="utf-8")
    return {"pilot_dir": pilot_dir, "cal_dir": cal_dir, "conf_dir": conf_dir, "spec_map": spec_map}


class TestProspectiveValidation(unittest.TestCase):
    def test_leakage_counterexamples_and_missing_fail_closed(self):
        xs = [-100.0, -50.0, 0.0, 50.0, 100.0]

        # 1. Maintainer linear counterexample: mean=0, max=100, slope=1 -> MUST FAIL
        linear = evaluate_component_leakage("delta_f", xs, {"delta_i": [-100.0, -50.0, 0.0, 50.0, 100.0]}, leakage_margin_ms=3.0)
        self.assertFalse(linear[0]["within_margin"])
        self.assertFalse(linear[0]["slope_within_margin"])
        self.assertFalse(linear[0]["mae_within_margin"])
        self.assertAlmostEqual(linear[0]["leakage_slope"], 1.0, places=6)

        # 2. Opposing signed non-linear leakage: mean=0 AND slope=0 -> MUST FAIL via residual MAE
        opposing = evaluate_component_leakage("delta_f", xs, {"delta_i": [40.0, -40.0, 0.0, -40.0, 40.0]}, leakage_margin_ms=3.0)
        self.assertAlmostEqual(opposing[0]["mean_leakage_ms"], 0.0, places=5)
        self.assertAlmostEqual(opposing[0]["leakage_slope"], 0.0, places=5)
        self.assertFalse(opposing[0]["mae_within_margin"])
        self.assertFalse(opposing[0]["within_margin"])

        # 3. Missing / NaN component values -> MUST FAIL (never silently skipped)
        missing = evaluate_component_leakage("delta_f", xs, {"delta_i": [0.1, None, 0.2, float("nan"), 0.0]}, leakage_margin_ms=3.0)
        self.assertEqual(len(missing), 1)
        self.assertFalse(missing[0]["within_margin"])
        self.assertEqual(missing[0]["status"], "MISSING_OR_NONFINITE_OBSERVATIONS")

        # 4. Baseline offset distinguished from intervention leakage via control_components
        baseline_off = evaluate_component_leakage(
            "delta_f", xs, {"delta_i": [5.1, 4.9, 5.0, 5.2, 4.8]},
            leakage_margin_ms=3.0,
            control_components={"delta_i": [5.0, 5.0, 5.0]},
        )
        self.assertTrue(baseline_off[0]["within_margin"])
        self.assertAlmostEqual(baseline_off[0]["mean_leakage_ms"], 0.0, places=2)

        # 5. Mean bias=0 alone CANNOT pass recovery when slope != 1 (bias_ci inside M_eq, but beta=0.80 < 0.95)
        xs_many = [-20.0, -10.0, 0.0, 10.0, 20.0] * 20
        ys_bad_slope = [x * 0.80 for x in xs_many]
        bad_slope = evaluate_deviation_recovery(xs_many, ys_bad_slope, equivalence_margin_ms=5.0, bootstrap_iters=200, seed=1)
        self.assertTrue(bad_slope["bias_equivalence_pass"])
        self.assertFalse(bad_slope["slope_pass"])
        self.assertFalse(bad_slope["overall_recovery_pass"])

    def test_uncertainty_ceiling_and_missing_samples(self):
        # Missing timer wakeup samples -> NOT treated as 0.0 variability
        miss = compute_uncertainty_budget([], [0.1, 0.2], handshake_iqr_ms=1.0, resolver_iqr_ms=0.5, clock_alignment_ms=0.2)
        self.assertFalse(miss.environment_sufficient)
        self.assertIsNone(miss.recommended_equivalence_margin_ms)
        self.assertEqual(miss.status, "MISSING_UNCERTAINTY_SAMPLES")

        # Excessive jitter (u_c > 4.0 ms) -> INSUFFICIENT_MEASUREMENT_ENVIRONMENT, refuse expanding M_eq
        noisy = compute_uncertainty_budget([0.0, 10.0, -10.0, 8.0], [0.1, 0.2], handshake_iqr_ms=2.0, resolver_iqr_ms=0.5, clock_alignment_ms=0.2)
        self.assertFalse(noisy.environment_sufficient)
        self.assertIsNone(noisy.recommended_equivalence_margin_ms)
        self.assertGreater(noisy.combined_standard_uncertainty_ms or 0.0, 4.0)
        self.assertEqual(noisy.status, "INSUFFICIENT_MEASUREMENT_ENVIRONMENT")

    def test_rvc_clock_bracket_discontinuity_http_error_and_late_dns(self):
        dns_cfg = {
            "zone": "he.test.",
            "default_ttl": 60,
            "behavior": {"unknown_domain_rcode": "NXDOMAIN", "unsupported_type_rcode": "NOERROR"},
            "rules": {
                "A": {"address": "127.0.0.1", "delay_ms": 0, "rcode": "NOERROR", "action": "positive"},
                "AAAA": {"address": "::1", "delay_ms": 20, "rcode": "NOERROR", "action": "positive"},
                "HTTPS": {"delay_ms": 0, "rcode": "NOERROR", "action": "nodata"},
                "SVCB": {"delay_ms": 0, "rcode": "NOERROR", "action": "nodata"},
            },
        }
        srv_ok = HTTPServer(("127.0.0.1", 0), _HttpStatusHandler)
        t_ok = threading.Thread(target=srv_ok.serve_forever, daemon=True)
        t_ok.start()

        class _ErrHandler(_HttpStatusHandler):
            status_code = 500

        srv_err = HTTPServer(("127.0.0.1", 0), _ErrHandler)
        t_err = threading.Thread(target=srv_err.serve_forever, daemon=True)
        t_err.start()

        async def _run_cases():
            with tempfile.TemporaryDirectory() as td:
                tmp = Path(td)
                cfg_p = tmp / "dns.json"
                log_p = tmp / "dns.log"
                cfg_p.write_text(json.dumps(dns_cfg), encoding="utf-8")
                dns_srv = ExperimentalE5DnsResponder("127.0.0.1", 0, cfg_p, log_p, allow_loopback_fixture=True, expected_netns=None)
                await dns_srv.start_background()
                try:
                    # Case 1: Clock discontinuity detected -> cross_clock_supported False, within-clock fallback
                    calls = {"n": 0}

                    def _jumpy_clock(label: str) -> Dict[str, Any]:
                        calls["n"] += 1
                        mono = 1_000_000_000 if calls["n"] == 1 else 1_010_000_000
                        real = 5_000_000_000 if calls["n"] == 1 else 5_060_000_000  # +50 ms realtime jump!
                        return {
                            "label": label,
                            "mono_before_ns": mono,
                            "realtime_ns": real,
                            "mono_after_ns": mono + 1000,
                            "bracket_width_ms": 0.001,
                            "uncertainty_half_width_ms": 0.0005,
                            "offset_realtime_minus_mono_ns": real - (mono + 500),
                            "bracket_monotonic_valid": True,
                        }

                    r_jump = await run_rvc_trial(
                        variant=RVC_VARIANTS["RVC-BASE"],
                        hostname="trial-jump.he.test",
                        dns_server="127.0.0.1",
                        dns_port=dns_srv.bound_port,
                        http_port=srv_ok.server_port,
                        clock_bracket_sampler=_jumpy_clock,
                    )
                    self.assertTrue(r_jump["clock_mapping"]["clock_discontinuity_detected"])
                    self.assertFalse(r_jump["clock_mapping"]["cross_clock_supported"])
                    self.assertIn("WITHIN_CLOCK_INTERVALS_ONLY", r_jump["clock_mapping"]["comparison_rule"])
                    self.assertTrue(r_jump["cleanup"]["cleanup_ok"])

                    # Case 2: RVC-DISPATCH50 under immediate S0 loopback (no blind -50 ms subtraction)
                    r_disp = await run_rvc_trial(
                        variant=RVC_VARIANTS["RVC-DISPATCH50"],
                        hostname="trial-disp.he.test",
                        dns_server="127.0.0.1",
                        dns_port=dns_srv.bound_port,
                        http_port=srv_ok.server_port,
                    )
                    self.assertEqual(r_disp["status"], "OK")
                    self.assertGreater(r_disp["ground_truth"]["realized_telemetry_ms"]["realized_injected_delta_i_ms"], 30.0)

                    # Case 3: HTTP 500 -> INVALID_HTTP_OUTCOME (not OK)
                    r_bad_http = await run_rvc_trial(
                        variant=RVC_VARIANTS["RVC-BASE"],
                        hostname="trial-http500.he.test",
                        dns_server="127.0.0.1",
                        dns_port=dns_srv.bound_port,
                        http_port=srv_err.server_port,
                    )
                    self.assertEqual(r_bad_http["status"], "INVALID_HTTP_OUTCOME")
                    self.assertFalse(r_bad_http["http_ok"])
                    self.assertTrue(r_bad_http["cleanup"]["cleanup_ok"])

                    # Case 4: DNS timeout on unreachable port
                    r_to = await run_rvc_trial(
                        variant=RVC_VARIANTS["RVC-BASE"],
                        hostname="trial-dnsto.he.test",
                        dns_server="127.0.0.1",
                        dns_port=65530,
                        http_port=srv_ok.server_port,
                        timeout_s=0.1,
                    )
                    self.assertEqual(r_to["status"], "DNS_TIMEOUT")
                    self.assertTrue(r_to["cleanup"]["cleanup_ok"])

                    # Case 5: Early readiness vs RD=0 boundary vs explicit IPv6 RST rejection under RVC-FR-D10
                    # Use closed ephemeral IPv6 TCP port when IPv6 is returned, or immediate A+AAAA+HTTPS with RD0
                    r_rd0 = await run_rvc_trial(
                        variant=RVC_VARIANTS["RVC-RD0"],
                        hostname="trial-rd0.he.test",
                        dns_server="127.0.0.1",
                        dns_port=dns_srv.bound_port,
                        http_port=srv_ok.server_port,
                    )
                    self.assertEqual(r_rd0["status"], "OK")
                    self.assertEqual(r_rd0["winning_family"], "IPv4")  # RD=0 launches IPv4 before 20ms AAAA arrives
                    self.assertIsNone(r_rd0["ground_truth"]["realized_telemetry_ms"]["rd_wakeup_ms"])
                finally:
                    await dns_srv.stop()

            # Explicit IPv6 TCP rejection (connection refused on closed loopback port if IPv6 available; fallback to IPv4 HTTP 200)
            cfg_fr = {
                "zone": "he.test.",
                "default_ttl": 60,
                "behavior": {"unknown_domain_rcode": "NXDOMAIN", "unsupported_type_rcode": "NOERROR"},
                "rules": {
                    "A": {"address": "127.0.0.1", "delay_ms": 0, "rcode": "NOERROR", "action": "positive"},
                    "AAAA": {"address": "::1", "delay_ms": 0, "rcode": "NOERROR", "action": "positive"},
                    "HTTPS": {"delay_ms": 0, "rcode": "NOERROR", "action": "nodata"},
                    "SVCB": {"delay_ms": 0, "rcode": "NOERROR", "action": "nodata"},
                },
            }
            with tempfile.TemporaryDirectory() as td2:
                tmp2 = Path(td2)
                c2, l2 = tmp2 / "d.json", tmp2 / "d.log"
                c2.write_text(json.dumps(cfg_fr), encoding="utf-8")
                dns2 = ExperimentalE5DnsResponder("127.0.0.1", 0, c2, l2, allow_loopback_fixture=True, expected_netns=None)
                await dns2.start_background()
                try:
                    # srv_ok listens on 127.0.0.1:<port> only (IPv6 ::1:<port> actively RSTs)
                    r_fr = await run_rvc_trial(
                        variant=RVC_VARIANTS["RVC-FR-D10"],
                        hostname="trial-fr.he.test",
                        dns_server="127.0.0.1",
                        dns_port=dns2.bound_port,
                        http_port=srv_ok.server_port,
                    )
                    self.assertEqual(r_fr["status"], "OK")
                    self.assertEqual(r_fr["winning_family"], "IPv4")
                    ev_names = [e["event"] for e in r_fr["events"]]
                    self.assertIn("FR_ACCELERATED_LAUNCH", ev_names)
                finally:
                    await dns2.stop()

        try:
            asyncio.run(_run_cases())
        finally:
            srv_ok.shutdown()
            srv_ok.server_close()
            srv_err.shutdown()
            srv_err.server_close()

    def test_responder_netns_dev_ino_and_action_rcode_validation(self):
        # 1. Production bind rejects expected_netns=None and rejects allow_loopback_fixture=True
        with self.assertRaises(ExperimentalDnsConfigError):
            validate_bind_endpoint("10.0.1.1", 53, allow_loopback_fixture=False, expected_netns=None)
        with self.assertRaises(ExperimentalDnsConfigError):
            validate_bind_endpoint("10.0.1.1", 53, allow_loopback_fixture=True, expected_netns="ps028-rt")

        # 2. (st_dev, st_ino) namespace validation works & rejects mismatches
        def _match_stat(_path: str):
            return os.stat_result((0, 9999, 42, 1, 0, 0, 0, 0, 0, 0))

        self.assertEqual(
            validate_bind_endpoint("10.0.1.1", 53, allow_loopback_fixture=False, expected_netns="ps028-rt", stat_fn=_match_stat),
            ("10.0.1.1", 53),
        )

        def _mismatch_stat(path: str):
            return os.stat_result((0, 111 if "ps028-rt" in path else 222, 42, 1, 0, 0, 0, 0, 0, 0))

        with self.assertRaises(ExperimentalDnsConfigError):
            validate_bind_endpoint("10.0.1.1", 53, allow_loopback_fixture=False, expected_netns="ps028-rt", stat_fn=_mismatch_stat)

        # 3. Action+RCODE consistency checks
        bad_cfg = {
            "zone": "he.test.",
            "default_ttl": 60,
            "behavior": {"unknown_domain_rcode": "NXDOMAIN", "unsupported_type_rcode": "NOERROR"},
            "rules": {
                "A": {"address": "127.0.0.1", "delay_ms": 0, "rcode": "NXDOMAIN", "action": "positive"},
                "AAAA": {"address": "::1", "delay_ms": 0, "rcode": "NOERROR", "action": "positive"},
            },
        }
        with self.assertRaises(ExperimentalDnsConfigError):
            validate_experimental_dns_config(bad_cfg, allow_loopback_fixture=True)

    def test_prospective_pipeline_blocked_passed_failed_and_incomplete_states(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)

            # 1. Blocked state (missing input dirs)
            acc_blocked = run_prospective_validation_pipeline(
                pilot_dir=root / "missing_pilot",
                calibration_dir=root / "missing_cal",
                confirmatory_dir=root / "missing_conf",
                output_dir=root / "out_blocked",
                frozen_contract_path=root / "missing_contract.json",
                synthetic_fixture_mode=True,
            )
            self.assertEqual(acc_blocked["verdict"], "SOFTWARE_VERIFICATION_BLOCKED")

            # 2. Clean synthetic E1-E8 passing state (pilot_analysis freeze -> software verification only!)
            fix_ok = _build_synthetic_prospective_pools(root / "ok_case")
            d_fn, t_fn = _make_synthetic_extractors(fix_ok["spec_map"])
            pilot_res = run_pilot_analysis(
                pilot_dir=fix_ok["pilot_dir"],
                output_dir=root / "pilot_out_ok",
                synthetic_fixture_mode=True,
                min_cell_trials_override=2,
                dns_extractor_fn=d_fn,
                tcp_extractor_fn=t_fn,
            )
            self.assertTrue(pilot_res["frozen"], pilot_res)
            acc_ok = run_prospective_validation_pipeline(
                pilot_dir=fix_ok["pilot_dir"],
                calibration_dir=fix_ok["cal_dir"],
                confirmatory_dir=fix_ok["conf_dir"],
                output_dir=root / "out_ok",
                frozen_contract_path=root / "pilot_out_ok" / "racog_frozen_acceptance_contract.json",
                synthetic_fixture_mode=True,
                min_cell_trials_override=2,
                dns_extractor_fn=d_fn,
                tcp_extractor_fn=t_fn,
            )
            self.assertEqual(acc_ok["evidence_class"], "SOFTWARE_VERIFICATION_SYNTHETIC")
            self.assertEqual(acc_ok["verdict"], "SOFTWARE_VERIFICATION_PASSED", acc_ok)

            # 3. Leakage failure in E2 -> MUST FAIL aggregate acceptance
            fix_leak = _build_synthetic_prospective_pools(root / "leak_case", inject_e2_leakage=True)
            d_fn2, t_fn2 = _make_synthetic_extractors(fix_leak["spec_map"])
            run_pilot_analysis(
                pilot_dir=fix_leak["pilot_dir"],
                output_dir=root / "pilot_out_leak",
                synthetic_fixture_mode=True,
                min_cell_trials_override=2,
                dns_extractor_fn=d_fn2,
                tcp_extractor_fn=t_fn2,
            )
            acc_leak = run_prospective_validation_pipeline(
                pilot_dir=fix_leak["pilot_dir"],
                calibration_dir=fix_leak["cal_dir"],
                confirmatory_dir=fix_leak["conf_dir"],
                output_dir=root / "out_leak",
                frozen_contract_path=root / "pilot_out_leak" / "racog_frozen_acceptance_contract.json",
                synthetic_fixture_mode=True,
                min_cell_trials_override=2,
                dns_extractor_fn=d_fn2,
                tcp_extractor_fn=t_fn2,
            )
            self.assertEqual(acc_leak["verdict"], "SOFTWARE_VERIFICATION_FAILED")
            e2_crit = next(c for c in acc_leak["mandatory_acceptance_matrix"] if c["criterion_id"] == "E2_RECOVERY_AND_LEAKAGE")
            self.assertFalse(e2_crit["passed"])

            # 4. Missing S4:IPv6 calibration -> MUST FAIL closed (never inferred non-viable)
            fix_inc = _build_synthetic_prospective_pools(root / "incomplete_cal", drop_s4_v6_cal=True)
            d_fn3, t_fn3 = _make_synthetic_extractors(fix_inc["spec_map"])
            run_pilot_analysis(
                pilot_dir=fix_inc["pilot_dir"],
                output_dir=root / "pilot_out_inc",
                synthetic_fixture_mode=True,
                min_cell_trials_override=2,
                dns_extractor_fn=d_fn3,
                tcp_extractor_fn=t_fn3,
            )
            acc_inc = run_prospective_validation_pipeline(
                pilot_dir=fix_inc["pilot_dir"],
                calibration_dir=fix_inc["cal_dir"],
                confirmatory_dir=fix_inc["conf_dir"],
                output_dir=root / "out_inc",
                frozen_contract_path=root / "pilot_out_inc" / "racog_frozen_acceptance_contract.json",
                synthetic_fixture_mode=True,
                min_cell_trials_override=2,
                dns_extractor_fn=d_fn3,
                tcp_extractor_fn=t_fn3,
            )
            self.assertEqual(acc_inc["verdict"], "SOFTWARE_VERIFICATION_FAILED")
            self.assertFalse(acc_inc["calibration_executed"])


if __name__ == "__main__":
    unittest.main()
