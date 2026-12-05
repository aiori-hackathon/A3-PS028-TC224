"""Regression tests for RACOG v0.3 scientific, eligibility, population, HTTPS, and dual-ground-truth corrections."""

from __future__ import annotations

import asyncio
import json
import shutil
import subprocess
import tempfile
import threading
import unittest
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, Dict
from unittest.mock import patch

from research.racog.compute_racog import compute_companion_metrics, evaluate_trial_racog
from research.racog.experimental_dns_responder import ExperimentalE5DnsResponder
from research.racog.generate_report import (
    _write_academic_report_and_pdf,
    _write_findings_and_incremental_and_limitations,
    _write_runbook,
    _write_validation_protocol,
)
from research.racog.reference_client.client import run_rvc_trial
from research.racog.reference_client.variants import RVC_VARIANTS
from research.racog.reference_policy import POLICY_FR_D10_SERVICE_AWARE, POLICY_FT_SERVICE_AWARE
from research.racog.schema import (
    DnsAnswerState,
    DnsReadinessSummary,
    EligibilityStatus,
    EstimationProfile,
    HandshakeReference,
    TcpEvidenceSummary,
)
from research.racog.statistics import (
    apply_per_metric_bh_fdr,
    compare_two_groups_jointly,
    summarize_stratum_racog,
)
from research.racog.validation_analysis import evaluate_dual_ground_truth_recovery
from research.racog.visualize_racog import generate_racog_figures


def _make_dns_summary(
    *,
    q_s: float = 1.000,
    qh_s: float = 1.000,
    ah_s: float = 1.001,
    a4_s: float = 1.002,
    a6_s: float = 1.002,
    service_state: DnsAnswerState = DnsAnswerState.NEGATIVE,
    bh_s: float | None = 1.001,
) -> DnsReadinessSummary:
    return DnsReadinessSummary(
        target_hostname="racog.test",
        q_earliest_s=q_s,
        q4_s=q_s,
        q6_s=q_s,
        qh_s=qh_s,
        a4_s=a4_s,
        a6_s=a6_s,
        ah_s=ah_s,
        b6_s=a6_s,
        bh_s=bh_s,
        a0_s=min(a4_s, a6_s),
        a4_state=DnsAnswerState.POSITIVE,
        a6_state=DnsAnswerState.POSITIVE,
        service_state=service_state,
        has_unsupported_service_params=False,
        matched_a_rtt_ms=2.0,
        matched_aaaa_rtt_ms=2.0,
        matched_https_rtt_ms=(ah_s - qh_s) * 1000.0 if ah_s >= qh_s else None,
    )


def _make_tcp_summary(
    *,
    s0_s: float = 1.003,
    s0_family: str = "IPv6",
    sw_s: float = 1.300,
    cw_s: float = 1.320,
    w_family: str = "IPv4",
    race_uncertain: bool = False,
    uncertainty_reason: str | None = None,
) -> TcpEvidenceSummary:
    return TcpEvidenceSummary(
        target_ips=("10.0.2.10", "2001:db8:2::10"),
        s0_s=s0_s,
        s0_family=s0_family,
        s0_stream_id="0",
        s0_frame=10,
        sw_s=sw_s,
        cw_s=cw_s,
        w_family=w_family,
        primary_stream_id="1" if w_family != s0_family else "0",
        primary_http_status=200,
        primary_handshake_completed=True,
        primary_flow_correlated=True,
        sw_first_completed_s=sw_s,
        cw_first_completed_s=cw_s,
        w_first_completed_family=w_family,
        first_completed_stream_id="1" if w_family != s0_family else "0",
        first_syn_ipv4_s=sw_s if w_family == "IPv4" else None,
        first_syn_ipv6_s=s0_s if s0_family == "IPv6" else None,
        first_server_rst_ipv6_s=None,
        first_server_rst_ipv4_s=None,
        race_membership_uncertain=race_uncertain,
        race_uncertainty_reason=uncertainty_reason,
    )


class _QuietHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"OK")

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return


class TestScientificCorrections(unittest.TestCase):
    def test_independent_eligibility_indicators_and_oracle_mode(self):
        dns = _make_dns_summary()
        href_s1 = HandshakeReference(
            profile=EstimationProfile.NOMINAL,
            h_ipv4_ms=20.0,
            h_ipv6_ms=None,
            viable_ipv4=True,
            viable_ipv6=False,
        )

        clean = evaluate_trial_racog(dns, _make_tcp_summary(race_uncertain=False), POLICY_FT_SERVICE_AWARE, href_s1)
        self.assertEqual(clean.racog_p_eligibility, EligibilityStatus.ELIGIBLE)
        self.assertEqual(clean.racog_o_eligibility, EligibilityStatus.ELIGIBLE)
        self.assertTrue(clean.decomposition_arithmetic_eligible)
        self.assertTrue(clean.supported_component_interpretation_eligible)
        self.assertTrue(clean.fallback_interpretation_eligible)
        self.assertEqual(clean.oracle_service_gating_mode, "OMITTED_UNCONSTRAINED_ORACLE")
        self.assertAlmostEqual(clean.decomposition_residual_ms or 0.0, 0.0, places=9)

        uncertain = evaluate_trial_racog(
            dns,
            _make_tcp_summary(race_uncertain=True, uncertainty_reason="EARLIEST_SYN_LATER_SERVED_FAVICON"),
            POLICY_FT_SERVICE_AWARE,
            href_s1,
        )
        self.assertEqual(uncertain.racog_p_eligibility, EligibilityStatus.ELIGIBLE)
        self.assertEqual(uncertain.racog_o_eligibility, EligibilityStatus.ELIGIBLE)
        self.assertTrue(uncertain.decomposition_arithmetic_eligible)
        self.assertFalse(uncertain.supported_component_interpretation_eligible)
        self.assertFalse(uncertain.fallback_interpretation_eligible)

        # Under FR without failure calibration, RACOG-O stays eligible independently of FR policy
        fr_unavail = evaluate_trial_racog(
            dns,
            _make_tcp_summary(race_uncertain=False),
            POLICY_FR_D10_SERVICE_AWARE,
            href_s1,
            expects_explicit_failure_ipv6=True,
        )
        self.assertEqual(fr_unavail.racog_p_eligibility, EligibilityStatus.REFERENCE_UNAVAILABLE)
        self.assertEqual(fr_unavail.racog_o_eligibility, EligibilityStatus.ELIGIBLE)
        self.assertFalse(fr_unavail.decomposition_arithmetic_eligible)
        self.assertFalse(fr_unavail.supported_component_interpretation_eligible)
        self.assertFalse(fr_unavail.fallback_interpretation_eligible)

    def test_https_initiation_vs_matched_rtt_separation(self):
        dns = _make_dns_summary(q_s=1.000, qh_s=1.125, ah_s=1.126, a4_s=1.002, a6_s=1.003, bh_s=1.126)
        tcp = _make_tcp_summary(s0_s=1.004, s0_family="IPv6", sw_s=1.004, cw_s=1.024, w_family="IPv6")
        comp = compute_companion_metrics(dns, tcp, sim_p_family="IPv6", sim_eligible=True)
        self.assertAlmostEqual(comp["https_query_initiation_delay_ms"], 125.0, places=4)
        self.assertAlmostEqual(comp["matched_https_rtt_ms"], 1.0, places=4)
        self.assertAlmostEqual(comp["https_answer_availability_interval_ms"], 126.0, places=4)
        self.assertAlmostEqual(comp["https_query_after_a0_ms"], 123.0, places=4)

    def test_separated_populations_equal_denominators_and_independent_bh_fdr(self):
        rows = []
        # Build 12 rows: 4 clean fallback, 4 clean non-fallback, 4 race-uncertain
        for i in range(12):
            uncertain = i >= 8
            fallback = i < 4
            di = 1.0 + i
            df = 5.0 + i
            ds = 0.0
            dt = 0.5
            rows.append(
                {
                    "scenario_id": "S4",
                    "browser": "firefox",
                    "racog_p_eligibility": "ELIGIBLE",
                    "delta_i_eligibility": "RACE_MEMBERSHIP_UNCERTAIN" if uncertain else "ELIGIBLE",
                    "delta_f_eligibility": "RACE_MEMBERSHIP_UNCERTAIN" if uncertain else "ELIGIBLE",
                    "delta_s_eligibility": "ELIGIBLE",
                    "delta_t_eligibility": "ELIGIBLE",
                    "decomposition_arithmetic_eligible": True,
                    "supported_component_interpretation_eligible": not uncertain,
                    "fallback_interpretation_eligible": fallback,
                    "race_membership_uncertain": uncertain,
                    "gp_ms": di + df + ds + dt,
                    "go_ms": di + df + ds + dt + 20.0,
                    "k_pi_ms": 20.0,
                    "delta_i_ms": di,
                    "delta_f_ms": df,
                    "delta_s_ms": ds,
                    "delta_t_ms": dt,
                }
            )

        s_tot = summarize_stratum_racog(rows, n_iters=100, seed=7, population_scope="ALL_ELIGIBLE_TOTAL")
        s_dec = summarize_stratum_racog(rows, n_iters=100, seed=7, population_scope="COMPLETE_DECOMPOSITION")
        s_str = summarize_stratum_racog(rows, n_iters=100, seed=7, population_scope="STRICT_SUPPORTED_CHRONOLOGY")
        s_fb = summarize_stratum_racog(rows, n_iters=100, seed=7, population_scope="FALLBACK_INTERPRETATION_ELIGIBLE")
        self.assertEqual(s_tot["n_eligible"], 12)
        self.assertEqual(s_dec["n_eligible"], 12)
        self.assertEqual(s_str["n_eligible"], 8)
        self.assertEqual(s_fb["n_eligible"], 4)
        for st in (s_tot, s_dec, s_str, s_fb):
            self.assertAlmostEqual(st["mean_identity_residual_ms"], 0.0, places=8)

        # Verify independent BH FDR per (population_scope, metric) family without cross-population q copying
        fdr_rows = [
            {"population_scope": "ALL_ELIGIBLE_TOTAL", "metric": "gp_ms", "p_value": 0.0179},
            {"population_scope": "ALL_ELIGIBLE_TOTAL", "metric": "gp_ms", "p_value": 0.00163},
            {"population_scope": "ALL_ELIGIBLE_TOTAL", "metric": "gp_ms", "p_value": 0.30},
            {"population_scope": "ALL_ELIGIBLE_TOTAL", "metric": "gp_ms", "p_value": 0.40},
            {"population_scope": "STRICT_SUPPORTED_CHRONOLOGY", "metric": "gp_ms", "p_value": 0.0179},
            {"population_scope": "STRICT_SUPPORTED_CHRONOLOGY", "metric": "gp_ms", "p_value": 0.00163},
        ]
        apply_per_metric_bh_fdr(fdr_rows, family_key="metric", population_key="population_scope", family_prefix="TEST:")
        self.assertEqual(fdr_rows[0]["fdr_family_name"], "TEST:ALL_ELIGIBLE_TOTAL:gp_ms")
        self.assertEqual(fdr_rows[0]["fdr_family_size"], 4)
        self.assertEqual(fdr_rows[4]["fdr_family_name"], "TEST:STRICT_SUPPORTED_CHRONOLOGY:gp_ms")
        self.assertEqual(fdr_rows[4]["fdr_family_size"], 2)
        self.assertNotAlmostEqual(fdr_rows[0]["q_value_bh"], fdr_rows[4]["q_value_bh"], places=6)

        cmp_fb = compare_two_groups_jointly(rows, rows, n_iters=50, seed=7, population_scope="FALLBACK_INTERPRETATION_ELIGIBLE")
        self.assertEqual(cmp_fb["gp_ms"]["n_a"], 4)
        self.assertEqual(cmp_fb["delta_f_ms"]["n_a"], 4)

    def test_rvc_dual_ground_truth_and_bracketed_clock_mapping(self):
        dns_cfg = {
            "zone": "he.test.",
            "default_ttl": 60,
            "behavior": {"unknown_domain_rcode": "NXDOMAIN", "unsupported_type_rcode": "NOERROR"},
            "rules": {
                "A": {"address": "127.0.0.1", "delay_ms": 0, "rcode": "NOERROR", "action": "positive"},
                "AAAA": {"address": "::1", "delay_ms": 0, "rcode": "NOERROR", "action": "nodata"},
                "HTTPS": {"delay_ms": 0, "rcode": "NOERROR", "action": "nodata"},
                "SVCB": {"delay_ms": 0, "rcode": "NOERROR", "action": "nodata"},
            },
        }
        http_srv = HTTPServer(("127.0.0.1", 0), _QuietHandler)
        http_thread = threading.Thread(target=http_srv.serve_forever, daemon=True)
        http_thread.start()

        async def _run_client() -> Dict[str, Any]:
            with tempfile.TemporaryDirectory() as td:
                tmp_p = Path(td)
                cfg_p = tmp_p / "e5_dns.json"
                log_p = tmp_p / "e5_dns.log"
                cfg_p.write_text(json.dumps(dns_cfg), encoding="utf-8")
                dns_srv = ExperimentalE5DnsResponder(
                    bind_ip="127.0.0.1",
                    port=0,
                    config_path=cfg_p,
                    log_file=log_p,
                    allow_loopback_fixture=True,
                    expected_netns=None,
                )
                await dns_srv.start_background()
                try:
                    return await run_rvc_trial(
                        variant=RVC_VARIANTS["RVC-DISPATCH50"],
                        hostname="trial-gt.he.test",
                        dns_server="127.0.0.1",
                        dns_port=dns_srv.bound_port,
                        http_port=http_srv.server_port,
                        timeout_s=3.0,
                        seed=1,
                    )
                finally:
                    await dns_srv.stop()

        try:
            res = asyncio.run(_run_client())
        finally:
            http_srv.shutdown()
            http_srv.server_close()

        self.assertEqual(res["status"], "OK")
        gt = res["ground_truth"]
        self.assertIn("configured_timers", gt)
        self.assertIn("intended_deadlines_ms", gt)
        self.assertIn("realized_telemetry_ms", gt)
        self.assertEqual(gt["configured_timers"]["dispatch_delay_ms"], 50.0)
        cm = res["clock_mapping"]
        self.assertEqual(cm["comparison_rule"], "WITHIN_CLOCK_INTERVALS_AND_BRACKETED_CLOCK_MAPPING")
        self.assertGreaterEqual(cm["monotonic_end_ns"], cm["monotonic_origin_ns"])
        self.assertGreaterEqual(cm["clock_drift_bound_ms"], 0.0)

        dual = evaluate_dual_ground_truth_recovery(
            configured_x=[-50.0, 0.0, 50.0, 100.0],
            realized_x=[-49.4, 0.7, 50.6, 100.8],
            recovered_x_hat=[-49.3, 0.8, 50.6, 100.7],
            equivalence_margin_ms=5.0,
            bootstrap_iters=100,
            seed=11,
        )
        self.assertIn("relative_to_configured", dual)
        self.assertIn("relative_to_realized", dual)
        self.assertGreater(dual["execution_overhead_realized_minus_configured"]["mean_ms"], 0.0)

    def test_corrected_figures_render_valid_svg_xml(self):
        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td)
            records = []
            for camp in ("ps028-a10-live-20261030-01", "ps028-jarvis-fa673da-20261203T075250Z"):
                for sc in ("S0", "S1", "S2", "S3", "S4", "S5", "S6"):
                    for br in ("google-chrome", "firefox"):
                        st_p = "REFERENCE_NOT_MODELLED_STOCHASTIC" if sc == "S5" else "ELIGIBLE"
                        uncert = sc == "S4" and br == "firefox"
                        fb_ok = sc in ("S1", "S2") or (sc == "S4" and br == "google-chrome")
                        records.append(
                            {
                                "campaign_id": camp,
                                "scenario_id": sc,
                                "browser": br,
                                "validity_category": "VALID_LIVE",
                                "racog_p_eligibility": st_p,
                                "racog_o_eligibility": st_p,
                                "decomposition_arithmetic_eligible": st_p == "ELIGIBLE",
                                "supported_component_interpretation_eligible": (st_p == "ELIGIBLE" and not uncert),
                                "fallback_interpretation_eligible": (st_p == "ELIGIBLE" and not uncert and fb_ok),
                                "dns_summary": _make_dns_summary(
                                    qh_s=1.128 if br == "firefox" else 1.000,
                                    ah_s=1.129 if br == "firefox" else 1.001,
                                    bh_s=1.129 if br == "firefox" else 1.001,
                                ),
                                "tcp_summary": _make_tcp_summary(race_uncertain=uncert),
                                "companion": {
                                    "t_connect_ms": 20.5,
                                    "dns_to_primary_handshake_ms": 520.0 if sc == "S6" else 25.0,
                                    "https_query_initiation_delay_ms": 128.0 if br == "firefox" else 0.0,
                                    "matched_https_rtt_ms": 0.72 if br == "firefox" else 1.17,
                                    "https_answer_availability_interval_ms": 128.7 if br == "firefox" else 1.17,
                                },
                                "policy_results": {
                                    "D04-TCP-RD50-CAD250-FT": type(
                                        "SimRes",
                                        (),
                                        {
                                            "gp_ms": None if sc == "S5" else 2.0,
                                            "go_ms": None if sc == "S5" else 5.0,
                                            "k_pi_ms": None if sc == "S5" else 3.0,
                                            "delta_i_ms": None if sc == "S5" else 1.0,
                                            "delta_f_ms": None if sc == "S5" else 0.5,
                                            "delta_s_ms": None if sc == "S5" else 0.0,
                                            "delta_t_ms": None if sc == "S5" else 0.5,
                                            "racog_p_eligibility": getattr(EligibilityStatus, st_p),
                                            "racog_o_eligibility": getattr(EligibilityStatus, st_p),
                                            "decomposition_arithmetic_eligible": (st_p == "ELIGIBLE"),
                                            "supported_component_interpretation_eligible": (st_p == "ELIGIBLE" and not uncert),
                                            "fallback_interpretation_eligible": (st_p == "ELIGIBLE" and not uncert and fb_ok),
                                        },
                                    )(),
                                    "D04-TCP-RD50-CAD250-FR-D10": type(
                                        "SimRes2",
                                        (),
                                        {
                                            "racog_p_eligibility": EligibilityStatus.REFERENCE_UNAVAILABLE if sc == "S2" else getattr(EligibilityStatus, st_p),
                                            "supported_component_interpretation_eligible": (st_p == "ELIGIBLE" and sc != "S2" and not uncert),
                                            "fallback_interpretation_eligible": (st_p == "ELIGIBLE" and sc != "S2" and not uncert and fb_ok),
                                        },
                                    )(),
                                },
                            }
                        )
            camp_stats = [
                {
                    "group_type": "CAMPAIGN_ELIGIBLE_OVERALL",
                    "campaign_id": "ps028-a10-live-20261030-01",
                    "mean_gp_ms": 2.0,
                    "mean_go_ms": 5.0,
                    "mean_kpi_ms": 3.0,
                    "mean_delta_i_ms": 1.0,
                    "mean_delta_f_ms": 0.5,
                    "mean_delta_s_ms": 0.0,
                    "mean_delta_t_ms": 0.5,
                },
                {
                    "group_type": "CAMPAIGN_ELIGIBLE_OVERALL",
                    "campaign_id": "ps028-jarvis-fa673da-20261203T075250Z",
                    "mean_gp_ms": 2.0,
                    "mean_go_ms": 5.0,
                    "mean_kpi_ms": 3.0,
                    "mean_delta_i_ms": 1.0,
                    "mean_delta_f_ms": 0.5,
                    "mean_delta_s_ms": 0.0,
                    "mean_delta_t_ms": 0.5,
                },
            ]
            for camp in ("ps028-a10-live-20261030-01", "ps028-jarvis-fa673da-20261203T075250Z"):
                for sc in ("S0", "S1", "S2", "S3", "S4", "S6"):
                    for br in ("google-chrome", "firefox"):
                        camp_stats.append(
                            {
                                "group_type": "SCENARIO_BROWSER",
                                "campaign_id": camp,
                                "scenario_id": sc,
                                "browser": br,
                                "n_eligible": 20,
                                "mean_gp_ms": 2.0,
                                "mean_go_ms": 5.0,
                                "mean_kpi_ms": 3.0,
                                "mean_delta_i_ms": 1.0,
                                "mean_delta_f_ms": 0.5,
                                "mean_delta_s_ms": 0.0,
                                "mean_delta_t_ms": 0.5,
                            }
                        )
            for sc in ("S0", "S1", "S2", "S3", "S4", "S6"):
                for br in ("google-chrome", "firefox"):
                    is_s4_ff = sc == "S4" and br == "firefox"
                    camp_stats.append(
                        {
                            "group_type": "CAMPAIGN_CONTRAST",
                            "scenario_id": sc,
                            "browser": br,
                            "metric": "gp_ms",
                            "mean_diff_b_minus_a": 39.0 if is_s4_ff else (73.2 if (sc == "S2" and br == "firefox") else 0.5),
                            "ci_mean_diff_low": 5.0,
                            "ci_mean_diff_high": 70.0,
                            "p_value": 0.0179 if is_s4_ff else 0.5,
                            "q_value_bh": 0.0668 if is_s4_ff else (0.0195 if (sc == "S2" and br == "firefox") else 0.6),
                        }
                    )
            sens_rows = [
                {
                    "campaign_id": camp,
                    "scenario_id": sc,
                    "browser": br,
                    "sensitivity_variant": v,
                    "mean_gp_ms": 2.0,
                }
                for camp in ("ps028-a10-live-20261030-01", "ps028-jarvis-fa673da-20261203T075250Z")
                for sc in ("S0", "S1", "S2", "S4", "S6")
                for br in ("google-chrome", "firefox")
                for v in ("BASELINE_FT_RD50_CAD250_SA", "FR_D10_S2FAIL10MS_SA", "FR_D100_S2FAIL10MS_SA", "RD25_CAD250_FT_SA", "RD100_CAD250_FT_SA", "FT_RD50_CAD250_A4A6_ONLY")
            ]

            def _fake_chrome(cmd, **_kwargs):
                for arg in cmd:
                    if str(arg).startswith("--screenshot="):
                        Path(str(arg).split("=", 1)[1]).write_bytes(b"\x89PNG\r\n\x1a\n")
                return subprocess.CompletedProcess(cmd, 0, "", "")

            if shutil.which("google-chrome"):
                figs = generate_racog_figures(records=records, camp_stats=camp_stats, sens_rows=sens_rows, figures_dir=out_dir)
            else:
                with patch("research.racog.visualize_racog.subprocess.run", side_effect=_fake_chrome):
                    figs = generate_racog_figures(records=records, camp_stats=camp_stats, sens_rows=sens_rows, figures_dir=out_dir)

            self.assertEqual(len(figs), 12)
            for fig in figs:
                svg_text = Path(fig["svg"]).read_text(encoding="utf-8")
                ET.fromstring(svg_text)
            fig09_path = next(Path(f["svg"]) for f in figs if Path(f["svg"]).name.startswith("fig09_"))
            fig09 = fig09_path.read_text(encoding="utf-8")
            self.assertIn("NS", fig09)
            fig16 = (out_dir / "fig16_eligibility_missingness_matrix.svg").read_text(encoding="utf-8")
            self.assertIn("Supported", fig16)

    def test_report_writer_helpers_smoke(self):
        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td)
            res = {
                "valid_records": [],
                "camp_stats_rows": [
                    {
                        "group_type": "CAMPAIGN_ELIGIBLE_OVERALL",
                        "campaign_id": "ps028-a10-live-20261030-01",
                        "mean_gp_ms": 1.0,
                        "mean_delta_i_ms": 0.5,
                        "mean_delta_f_ms": 0.2,
                        "mean_delta_s_ms": 0.0,
                        "mean_delta_t_ms": 0.3,
                        "mean_go_ms": 10.0,
                        "mean_kpi_ms": 9.0,
                    },
                    {
                        "group_type": "CAMPAIGN_ELIGIBLE_OVERALL",
                        "campaign_id": "ps028-jarvis-fa673da-20261203T075250Z",
                        "mean_gp_ms": 1.1,
                        "mean_delta_i_ms": 0.5,
                        "mean_delta_f_ms": 0.3,
                        "mean_delta_s_ms": 0.0,
                        "mean_delta_t_ms": 0.3,
                        "mean_go_ms": 10.1,
                        "mean_kpi_ms": 9.0,
                    },
                ],
                "pop_stats_rows": [],
                "https_timing_rows": [
                    {
                        "campaign_id": "ALL",
                        "browser": "google-chrome",
                        "n_trials": 280,
                        "https_query_initiation_delay_ms_median": 0.0,
                        "https_query_initiation_delay_ms_min": 0.0,
                        "https_query_initiation_delay_ms_max": 0.0,
                        "matched_https_rtt_ms_median": 1.17,
                        "matched_https_rtt_ms_min": 0.39,
                        "matched_https_rtt_ms_max": 18.28,
                        "https_answer_availability_interval_ms_median": 1.17,
                        "https_query_after_a0_ms_median": -2.58,
                    },
                    {
                        "campaign_id": "ALL",
                        "browser": "firefox",
                        "n_trials": 280,
                        "https_query_initiation_delay_ms_median": 127.96,
                        "https_query_initiation_delay_ms_min": 92.17,
                        "https_query_initiation_delay_ms_max": 633.69,
                        "matched_https_rtt_ms_median": 0.72,
                        "matched_https_rtt_ms_min": 0.45,
                        "matched_https_rtt_ms_max": 4.94,
                        "https_answer_availability_interval_ms_median": 128.68,
                        "https_query_after_a0_ms_median": 126.9,
                    },
                ],
                "elig_summary": {
                    "ft_independent_eligibility_indicators": {
                        "valid_original_trials": 560,
                        "total_racog_p_eligible": 480,
                        "total_racog_o_eligible": 480,
                        "decomposition_arithmetic_eligible": 480,
                        "supported_component_interpretation_eligible": 427,
                        "ft_eligible_race_membership_uncertain": 53,
                        "fallback_interpretation_eligible": 125,
                        "s4_firefox_total": 40,
                        "s4_firefox_race_uncertain": 34,
                        "s4_firefox_fallback_ineligible": 35,
                        "oracle_service_gating_mode": "OMITTED_UNCONSTRAINED_ORACLE",
                    }
                },
            }
            prov = {
                "git_commit": "0000000",
                "git_branch": "research/racog-timing-metric",
                "environment": {"hostname": "TEST"},
            }
            _write_validation_protocol(out_dir)
            _write_findings_and_incremental_and_limitations(out_dir, res, prov)
            _write_runbook(out_dir)
            _write_academic_report_and_pdf(out_dir, res, prov, [])
            report_txt = (out_dir / "RACOG_RESEARCH_REPORT.md").read_text(encoding="utf-8")
            self.assertIn("OMITTED_UNCONSTRAINED_ORACLE", report_txt)
            self.assertIn("427/560", report_txt)
            self.assertIn("127.96", report_txt)
            self.assertNotIn("__ORACLE_MODE__", report_txt)
            self.assertNotIn("__FF_QH_Q__", report_txt)


if __name__ == "__main__":
    unittest.main()
