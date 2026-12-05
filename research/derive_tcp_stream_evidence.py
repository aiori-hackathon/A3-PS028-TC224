"""Derive private, additive TCP evidence from accepted recorded live campaigns."""
import argparse
from collections import Counter, defaultdict
import csv
from decimal import Decimal
import hashlib
import json
from pathlib import Path
import subprocess

from lab.export_campaign_evidence import _verify_trial_result_and_capture
from lab.run_trial import dissect_pcap
from lab.tcp_stream_evidence import VERSION, capture_window
from research.analyze_replication import _prepare_campaign_records
from research.derive_correlated_dns import metrics_for_trial


ROOT = Path(__file__).resolve().parents[1]
LABELS = {"historical": "October", "partner": "December"}


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def csv_records(path):
    with path.open(encoding="utf-8", newline="") as stream:
        return list(csv.DictReader(stream))


def jsonl(path, rows):
    with path.open("x", encoding="utf-8") as stream:
        for row in rows:
            stream.write(json.dumps(row, sort_keys=True, allow_nan=False) + "\n")


def verify_legacy_stream(row, state):
    expected = {
        "family": state["family"],
        "is_primary": str(bool(state["tcp_handshake_completed"] and state["main_get"])),
        "retransmitted_syn_count": str(state["retransmitted_syn_count"]),
    }
    for field, key in (("syn_time", "syn_time"), ("synack_time", "syn_ack_time"),
                       ("final_ack_time", "final_ack_time"), ("rst_time", "rst_time")):
        time = state.get(key)
        expected[field] = f"{time:.6f}" if time is not None else ""
    if any(row[key] != value for key, value in expected.items()):
        raise ValueError("Accepted stream row differs from the replayed legacy fields")


def campaign(trial_raw, derived, label):
    accepted = _prepare_campaign_records(derived, trial_raw, label)
    valid = {row["trial_id"]: row for row in accepted["valid_attempts"]}
    manifest = json.loads((trial_raw / "campaign_manifest.json").read_text(encoding="utf-8"))
    yielded = set()
    for slot in manifest["matrix_slots"]:
        for attempt in slot["attempts"]:
            tid = attempt["trial_id"]
            if tid not in valid:
                continue
            if tid in yielded:
                raise ValueError(f"{label}: duplicated valid-trial record")
            yielded.add(tid)
            directory = trial_raw / "trials" / tid
            digest = _verify_trial_result_and_capture(directory, tid, slot, attempt)
            if valid[tid]["pcap_sha256"].lower() != digest:
                raise ValueError(f"{label}: PCAP digest differs from accepted trial ledger")
            pcap = directory / "capture.pcap"
            hostname = f"{tid}.he.test"
            both = dissect_pcap(pcap, hostname, digest, include_dns_evidence=True, include_stream_evidence=True)
            evidence = both.pop("stream_evidence")
            if both != dissect_pcap(pcap, hostname, digest, include_dns_evidence=True):
                raise ValueError(f"{label}: additive evidence changed an existing dissection result")
            result = json.loads((directory / "result.json").read_text(encoding="utf-8"))
            metadata = result.get("capture_metadata") or {}
            packets = evidence["capture_frames"]
            if not packets or (metadata.get("packet_count") is not None and len(packets) != metadata["packet_count"]):
                raise ValueError(f"{label}: TShark capture-frame count differs from accepted metadata")
            capture_log = directory / "tcpdump.log"
            observed_readiness = "listening on " in capture_log.read_text(errors="replace") if capture_log.is_file() else None
            window = capture_window(packets, result.get("timestamps"), metadata, observed_readiness)
            stream_rows = {row["tcp_stream"]: row for row in accepted["conn_by_trial"][tid]}
            if set(stream_rows) != set(evidence["streams"]) or len(stream_rows) != len(accepted["conn_by_trial"][tid]):
                raise ValueError(f"{label}: dissector stream inventory differs from accepted ledger")
            streams = []
            for sid, observation in sorted(evidence["streams"].items(), key=lambda entry: int(entry[0])):
                legacy = stream_rows[sid]
                verify_legacy_stream(legacy, both["tcp_streams"][sid])
                streams.append(observation | {"legacy_classification": legacy["outcome"]})
            row = valid[tid]
            alias = f'{LABELS[label]}-{"Chrome" if row["browser"] == "google-chrome" else "Firefox"}-{int(row["repetition"]):02}'
            identity = {
                "schema_version": VERSION, "campaign": label, "trial": f'{row["scenario_id"]}-{alias}',
                "scenario": row["scenario_id"], "browser": row["browser"], "repetition": int(row["repetition"]),
            }
            yield tid, identity, window, streams, metrics_for_trial(both["dns_correlation_evidence"])
    if yielded != valid.keys():
        raise ValueError(f"{label}: valid trials omitted from replay")


def verify_s4(rows, reference_dir):
    forensic = {(r["trial"], r["stream"]): r for r in csv_records(reference_dir / "stream_forensics.csv")}
    timeline = {r["trial"]: r for r in csv_records(reference_dir / "trial_observation_windows.csv")}
    seen_streams, seen_trials = set(), set()
    for trial, streams in rows:
        if trial["scenario"] != "S4":
            continue
        alias = trial["trial"].removeprefix("S4-")
        r = timeline[alias]
        seen_trials.add(alias)
        window = trial["capture_window"]
        if (window["last_packet"]["frame"] != int(r["last_packet_frame"])
                or window["packet_count"] != int(r["packet_count"])
                or abs(window["pcap_span_ms"] - float(r["pcap_observation_span_ms"])) > 0.000001):
            raise ValueError("S4 trial capture window differs from the accepted forensic reconstruction")
        for s in streams:
            key = (alias, str(s["stream_id"]))
            seen_streams.add(key)
            expected = forensic[key]
            def frame(event):
                return str(event["frame"]) if event else ""
            observed = {
                "family": s["address_family"], "legacy_classification": s["legacy_classification"],
                "initial_SYN_frame": frame(s["initial_syn"]), "matched_SYNACK_frame": frame(s["matching_synack"]),
                "matching_final_ACK_frame": frame(s["matching_final_ack"]),
                "last_stream_frame": frame(s["last_stream_packet"]),
                "same_ISN_SYN_retries": str(s["observed_syn_retransmission_count"]),
            }
            for direction, prefix in (("CLIENT_TO_SERVER", "client"), ("SERVER_TO_CLIENT", "server")):
                for flag in ("RST", "FIN"):
                    observed[f"{prefix}_{flag}_frames"] = ";".join(str(e["frame"]) for e in s["termination_packets"]
                                                                  if e["direction"] == direction and e["kind"] == flag)
            observed["first_linked_client_RST_frame"] = next(
                (str(e["frame"]) for e in s["termination_packets"] if e["client_rst_sequence_matches_synack_ack"]), ""
            )
            if any(str(v) != expected[k] for k, v in observed.items()):
                diff = sorted(k for k, v in observed.items() if str(v) != expected[k])
                raise ValueError(f"S4 forensic discrepancy for {alias} stream {s['stream_id']}: {diff}")
    if seen_trials != timeline.keys() or seen_streams != forensic.keys():
        raise ValueError("S4 inventory differs from accepted forensic reference")
    return {"matched_trials": len(seen_trials), "matched_streams": len(seen_streams)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for label in LABELS:
        parser.add_argument(f"--{label}-raw", type=Path, required=True)
        parser.add_argument(f"--{label}-derived", type=Path, required=True)
    parser.add_argument("--n11-reference", type=Path, required=True, help="Accepted N1.1 trial DNS CSV")
    parser.add_argument("--s4-reference", type=Path, required=True, help="Accepted private N1.2 forensic directory")
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    output = args.output_dir.resolve()
    if output.exists() or not output.parent.is_dir() or subprocess.run(
        ["git", "-C", str(output.parent), "rev-parse", "--git-dir"], capture_output=True
    ).returncode == 0:
        parser.error("Choose a fresh output directory under an existing directory outside Git")
    locations = {label: (
        getattr(args, f"{label}_raw").resolve(), getattr(args, f"{label}_derived").resolve()
    ) for label in LABELS}
    if any(output.is_relative_to(directory) for paths in locations.values() for directory in paths):
        parser.error("Output cannot be inside an evidence input directory")

    n11 = {(r["campaign"], r["trial_id"], r["metric"]): r for r in csv_records(args.n11_reference)}
    seen_n11 = set()
    trials, stream_records, incomplete = [], [], []
    counts = defaultdict(Counter)
    inventory = {}
    for label, (raw, derived) in locations.items():
        for r in csv_records(derived / "attempts.csv"):
            if (r["status"], r["validity_category"]) != ("COMPLETED", "VALID_LIVE"):
                incomplete.append({"campaign": label, "scenario": r["scenario_id"], "browser": r["browser"],
                    "repetition": int(r["repetition"]), "attempt_number": int(r["attempt_number"]),
                    "status": r["status"], "validity": r["validity_category"]})
        trial_count = stream_count = 0
        for tid, identity, window, streams, dns in campaign(raw, derived, label):
            for metric, (value, reason) in dns.items():
                key = label, tid, metric
                old = n11[key]
                if (old["value_ms"] != "" and (value is None or Decimal(str(value)) != Decimal(old["value_ms"]))
                        or old["value_ms"] == "" and value is not None or (reason or "") != old["null_reason"]):
                    raise ValueError(f"{label}: N1.1 value or null reason changed")
                seen_n11.add(key)
            trial = identity | {"capture_window": window}
            trials.append((trial, streams))
            stream_records.extend(identity | stream for stream in streams)
            for stream in streams:
                count = counts[(label, identity["scenario"], identity["browser"], stream["address_family"])]
                count.update(["streams", "legacy:" + stream["legacy_classification"], "handshake:" + stream["handshake"],
                              "availability:" + stream["availability"], "followup:" + stream["pre_establishment_followup"]])
                count.update("limited:" + reason for reason in stream["reasons"])
            trial_count += 1
            stream_count += len(streams)
        inventory[label] = {"valid_trials": trial_count, "streams": stream_count,
                           "incomplete_attempts": sum(r["campaign"] == label for r in incomplete)}
        print(f"{label}: {trial_count} valid trials and {stream_count} streams reconciled", flush=True)

    if seen_n11 != n11.keys():
        raise ValueError("N1.1 accepted trial/metric inventory differs from the replay")
    s4 = verify_s4(trials, args.s4_reference)
    output.mkdir(mode=0o700, exist_ok=False)
    jsonl(output / "trial_capture_windows.jsonl", (trial for trial, _ in trials))
    jsonl(output / "stream_evidence.jsonl", stream_records)
    jsonl(output / "incomplete_attempts.jsonl", incomplete)
    jsonl(output / "stratified_counts.jsonl", (
        dict(zip(("campaign", "scenario", "browser", "address_family"), key)) | {"counts": counter}
        for key, counter in sorted(counts.items())
    ))
    provenance = {
        "schema_version": VERSION, "evidence_class": "RECORDED_LIVE_OFFLINE_DERIVATION",
        "git_head": subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
        "source_sha256": {p: sha256(ROOT / p) for p in (
            "lab/run_trial.py", "lab/tcp_stream_evidence.py", "lab/export_campaign_evidence.py",
            "research/derive_tcp_stream_evidence.py", "research/derive_correlated_dns.py",
            "research/analyze_replication.py", "docs/tcp-stream-evidence-v1.schema.json"
        )},
        "tshark_version": subprocess.check_output(["tshark", "--version"], text=True).splitlines()[0],
        "tshark_mode": "Two-pass fields and existing validated TCP state machine",
        "inputs": {
            label: {"raw_manifest_sha256": sha256(raw / "campaign_manifest.json"),
                    "accepted_exports": {p.name: sha256(p) for p in sorted(derived.glob("*.csv*"))}}
            for label, (raw, derived) in locations.items()
        },
        "s4_reference_sha256": {p: sha256(args.s4_reference / p) for p in
                               ("trial_observation_windows.csv", "stream_forensics.csv")},
        "n11_reference_sha256": sha256(args.n11_reference),
        "n11_metrics_verified": len(seen_n11), "s4": s4, "inventory": inventory,
    }
    (output / "provenance.json").write_text(json.dumps(provenance, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    (output / "SHA256SUMS").write_text(
        "".join(f"{sha256(p)}  {p.name}\n" for p in sorted(output.iterdir())), encoding="utf-8"
    )


if __name__ == "__main__":
    main()
