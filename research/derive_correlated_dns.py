"""Reprocess verified October and December captures into a private N1.1 bundle."""
import argparse
from collections import Counter, defaultdict
import csv
import hashlib
import json
from pathlib import Path
import subprocess

from lab.dns_correlation import ADDRESS_TYPES, elapsed_ms
from lab.export_campaign_evidence import _verify_trial_result_and_capture
from lab.run_trial import dissect_pcap
from research.analyze_replication import _prepare_campaign_records
from research.stats_utils import summarize_continuous


LEGACY_COMPARATORS = {
    "dns_a_transaction_latency_ms": "dns_a_latency_ms",
    "dns_aaaa_transaction_latency_ms": "dns_aaaa_latency_ms",
    "dns_aaaa_minus_a_response_gap_ms": None,
    "dns_matched_observation_window_ms": "dns_resolution_window_ms",
    "dns_answer_to_primary_syn_ms": None,
    "dns_answer_to_primary_request_ms": None,
    "dns_answer_to_primary_response_first_byte_ms": "dns_resp_to_first_payload_ms",
    "dns_query_to_primary_response_first_byte_ms": "dns_query_to_first_payload_ms",
}
ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "ps028-n1.1-dns-v1"


def metrics_for_trial(evidence):
    """Emit values (ms) or a reason for every metric, with DNS and HTTP kept distinct."""
    by_type = {family: [] for family in ADDRESS_TYPES}
    positive = []
    for transaction in evidence["transactions"]:
        if transaction["status"] == "MATCHED":
            by_type[transaction["qtype"]].append(transaction)
            if transaction["rcode"] == 0 and transaction["answers"]:
                positive.append(transaction)

    values = {}
    for family, transactions in by_type.items():
        metric = f"dns_{family.lower()}_transaction_latency_ms"
        if transactions:
            first = min(transactions, key=lambda row: (row["response_ns"], row["response_frames"][0]))
            values[metric] = elapsed_ms(first["query_ns"], first["response_ns"]), None
        else:
            statuses = {row["status"] for row in evidence["transactions"] if row["qtype"] == family}
            if any(status.startswith("AMBIGUOUS_") for status in statuses):
                reason = "AMBIGUOUS_DNS_TRANSACTION"
            elif "INVALID_CHRONOLOGY" in statuses:
                reason = "INVALID_DNS_CHRONOLOGY"
            elif any(status.startswith("INCOMPLETE_") for status in statuses):
                reason = "INCOMPLETE_DNS_EVIDENCE"
            elif "UNANSWERED_QUERY" in statuses:
                reason = "UNANSWERED_DNS_QUERY"
            elif "ORPHAN_RESPONSE" in statuses:
                reason = "ORPHAN_DNS_RESPONSE"
            else:
                reason = "NO_OBSERVED_FAMILY_TRANSACTION"
            values[metric] = None, reason

    first_positive = {
        family: min((r["response_ns"] for r in positive if r["qtype"] == family), default=None)
        for family in ADDRESS_TYPES
    }
    a, aaaa = (first_positive[family] for family in ADDRESS_TYPES)
    values["dns_aaaa_minus_a_response_gap_ms"] = (
        (elapsed_ms(a, aaaa), None) if a is not None and aaaa is not None
        else (None, "NO_MATCHED_POSITIVE_RESPONSE_FOR_BOTH_FAMILIES")
    )
    matched = by_type["A"] + by_type["AAAA"]
    values["dns_matched_observation_window_ms"] = (
        (elapsed_ms(min(r["query_ns"] for r in matched), max(r["response_ns"] for r in matched)), None)
        if all(by_type.values()) else (None, "NO_MATCHED_TRANSACTION_FOR_BOTH_FAMILIES")
    )

    application = evidence["application"]
    syn = application.get("syn_ns")
    candidates = [
        r for r in positive if application.get("server_ip") in r["answers"]
        and syn is not None and (r["response_ns"], r["response_frames"][0])
        < (syn, application["syn_frame"])
    ]
    reason = None
    if syn is None:
        reason = evidence["application_reason"] or "NO_VERIFIED_PRIMARY_SYN"
    elif not candidates:
        reason = "NO_PRE_SYN_MATCHING_POSITIVE_ANSWER"
    elif len(candidates) > 1:
        reason = "MULTIPLE_PRE_SYN_MATCHING_POSITIVE_ANSWERS"

    for metric, event, anchor in (
        ("dns_answer_to_primary_syn_ms", "syn_ns", "response_ns"),
        ("dns_answer_to_primary_request_ms", "request_ns", "response_ns"),
        ("dns_answer_to_primary_response_first_byte_ms", "response_first_byte_ns", "response_ns"),
        ("dns_query_to_primary_response_first_byte_ms", "response_first_byte_ns", "query_ns"),
    ):
        end = application.get(event)
        if reason:
            values[metric] = None, reason
        elif end is None:
            values[metric] = None, evidence["application_reason"]
        else:
            values[metric] = elapsed_ms(candidates[0][anchor], end), None

    return values


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def campaign_rows(label, raw, derived):
    prepared = _prepare_campaign_records(derived, raw, label)
    manifest_path = raw / "campaign_manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    accepted = {r["trial_id"]: r for r in prepared["valid_attempts"]}
    for slot in manifest["matrix_slots"]:
        for attempt in slot["attempts"]:
            if (attempt["status"], attempt["validity"]) != ("COMPLETED", "VALID_LIVE"):
                continue
            trial = attempt["trial_id"]
            directory = raw / "trials" / trial
            digest = _verify_trial_result_and_capture(directory, trial, slot, attempt)
            if accepted[trial]["pcap_sha256"].lower() != digest.lower():
                raise ValueError(f"{label}: capture hash differs from accepted attempt ledger")
            evidence_path = directory / "capture.pcap"
            hostname = f"{trial}.he.test"
            strict = dissect_pcap(evidence_path, hostname, digest, include_dns_evidence=True)
            evidence = strict.pop("dns_correlation_evidence")
            unchanged = strict == dissect_pcap(evidence_path, hostname, digest)
            if not unchanged:
                raise ValueError(f"{label}: opt-in extraction changed existing dissection outputs")
            values = metrics_for_trial(evidence)
            identity = {
                "campaign": label, "scenario": slot["scenario_id"], "browser": slot["browser"],
                "repetition": accepted[trial]["repetition"], "trial_id": trial, "pcap_sha256": digest,
            }
            yield identity, values, prepared["trial_metrics"][trial], evidence


def summary_rows(trial_rows):
    groups = defaultdict(list)
    for row in trial_rows:
        for scenario, browser in (
            (row["scenario"], row["browser"]), (row["scenario"], "ALL"), ("ALL", "ALL")
        ):
            groups[(row["campaign"], scenario, browser, row["metric"])].append(row)

    for (campaign, scenario, browser, metric), rows in sorted(groups.items()):
        current = [r["value_ms"] for r in rows if r["value_ms"] is not None]
        legacy = [r["legacy_ms"] for r in rows if r["legacy_ms"] is not None]
        paired = [r for r in rows if r["value_ms"] is not None and r["legacy_ms"] is not None]
        delta = [r["value_ms"] - r["legacy_ms"] for r in paired]
        yield {
            "campaign": campaign, "scenario": scenario, "browser": browser, "metric": metric,
            "trials": len(rows), "available": len(current), "legacy_available": len(legacy),
            "paired": len(delta),
            "median_ms": summarize_continuous(current, len(rows))["median"],
            "legacy_median_ms": summarize_continuous(legacy, len(rows))["median"],
            "paired_median_new_ms": summarize_continuous([r["value_ms"] for r in paired], len(paired))["median"],
            "paired_median_legacy_ms": summarize_continuous([r["legacy_ms"] for r in paired], len(paired))["median"],
            "median_paired_delta_ms": summarize_continuous(delta, len(rows))["median"],
            "min_paired_delta_ms": min(delta, default=None), "max_paired_delta_ms": max(delta, default=None),
            "null_reasons": json.dumps(Counter(r["null_reason"] for r in rows if r["null_reason"]), sort_keys=True),
        }


def write_csv(path, rows):
    with path.open("x", encoding="utf-8", newline="") as output:
        writer = csv.DictWriter(output, fieldnames=list(rows[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for label in ("historical", "partner"):
        parser.add_argument(f"--{label}-raw", type=Path, required=True)
        parser.add_argument(f"--{label}-derived", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    output = args.output_dir.resolve()
    existing = next(parent for parent in output.parents if parent.exists())
    if output.exists() or subprocess.run(
        ["git", "-C", str(existing), "rev-parse", "--git-dir"],
        capture_output=True, check=False,
    ).returncode == 0:
        parser.error("Use a fresh output directory outside Git")
    inputs = {
        label: (getattr(args, f"{label}_raw").resolve(), getattr(args, f"{label}_derived").resolve())
        for label in ("historical", "partner")
    }
    if any(output.is_relative_to(directory) for paths in inputs.values() for directory in paths):
        parser.error("Output cannot be inside an evidence input directory")

    trial_rows, transaction_rows = [], []
    for label, (raw, derived) in inputs.items():
        count = 0
        for identity, values, legacy, evidence in campaign_rows(label, raw, derived):
            count += 1
            for metric, (value, null_reason) in values.items():
                comparator = LEGACY_COMPARATORS[metric]
                trial_rows.append({
                    **identity, "metric": metric, "value_ms": value, "null_reason": null_reason,
                    "legacy_metric": comparator, "legacy_ms": legacy.get(comparator),
                })
            transaction_rows.append({**identity, **evidence})
        print(f"{label}: {count} verified live captures, unchanged legacy dissection", flush=True)

    output.mkdir(mode=0o700, exist_ok=False)
    write_csv(output / "trial_dns_metrics.csv", trial_rows)
    write_csv(output / "scenario_browser_dns_summary.csv", list(summary_rows(trial_rows)))
    (output / "transaction_evidence.jsonl").write_text(
        "".join(json.dumps(row, sort_keys=True) + "\n" for row in transaction_rows), encoding="utf-8"
    )
    provenance = {
        "schema": SCHEMA, "evidence_class": "RECORDED_LIVE_OFFLINE_DERIVATION",
        "command": "python3 -B -m research.derive_correlated_dns",
        "git_head": subprocess.check_output(["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True).strip(),
        "source_sha256": {path: sha256(ROOT / path) for path in (
            "lab/run_trial.py", "lab/dns_correlation.py", "lab/export_campaign_evidence.py",
            "research/derive_correlated_dns.py", "research/analyze_replication.py", "research/stats_utils.py",
        )},
        "tshark_version": subprocess.check_output(["tshark", "--version"], text=True).splitlines()[0],
        "tshark_dissection": "Two-pass TShark fields, standard dissector preferences, strict N1.1 evidence enabled",
        "tshark_currentprefs_sha256": hashlib.sha256(subprocess.check_output(["tshark", "-G", "currentprefs"])).hexdigest(),
        "capture_vantage": "Client namespace interface ps028-cl-rt",
        "inputs": {
            label: {
                "campaign_manifest_sha256": sha256(raw / "campaign_manifest.json"),
                "accepted_exports_sha256": {
                    p.name: sha256(p) for p in sorted(derived.glob("*.csv*")) if p.is_file()
                },
            } for label, (raw, derived) in inputs.items()
        },
        "legacy_comparators": LEGACY_COMPARATORS,
    }
    (output / "provenance.json").write_text(json.dumps(provenance, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    (output / "SHA256SUMS").write_text(
        "".join(f"{sha256(p)}  {p.name}\n" for p in sorted(output.iterdir())), encoding="utf-8"
    )


if __name__ == "__main__":
    main()
