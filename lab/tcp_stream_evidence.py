"""Bounded TCP observations built from the existing packet dissector's frames."""
from datetime import datetime, timezone

VERSION = "ps028-tcp-stream-evidence-v1"
FRAME_FIELDS = ("frame.cap_len", "frame.len", "_ws.malformed")
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def epoch_ns(timestamp):
    """Parse the TShark epoch field without losing packet timestamp precision."""
    seconds, dot, fraction = timestamp.partition(".")
    if not seconds.isascii() or not seconds.isdecimal():
        return None
    if dot and (not fraction.isascii() or not fraction.isdecimal() or len(fraction) > 9):
        return None
    return int(seconds) * 10**9 + int(fraction.ljust(9, "0"))


def harness_ns(timestamp):
    if not isinstance(timestamp, str):
        return None
    try:
        recorded = datetime.fromisoformat(timestamp)
        if recorded.utcoffset() is None:
            return None
        delta = recorded - EPOCH
    except (ValueError, OverflowError):
        return None
    return (delta.days * 86400 + delta.seconds) * 10**9 + delta.microseconds * 1000


def ms(end, start):
    return (end - start) / 10**6 if end is not None and start is not None else None


def packet_point(frame, raw_ns, origin_ns):
    return {"frame": frame, "capture_offset_ms": ms(raw_ns, origin_ns)}


def capture_window(packets, timestamps=None, capture_metadata=None, readiness_message=None):
    """Record bounds as separate evidence, with no assumed exact recorder cutoff."""
    timestamps = timestamps or {}
    metadata = capture_metadata or {}
    first = last = first_ns = last_ns = None
    if packets:
        first_frame, first_ns, _ = packets[0]
        last_frame, last_ns, _ = packets[-1]
        first = packet_point(first_frame, first_ns, first_ns) if first_frame is not None else None
        last = packet_point(last_frame, last_ns, first_ns) if last_frame is not None else None
    start = harness_ns(timestamps.get("capture_start_time"))
    stop = harness_ns(timestamps.get("capture_stop_time"))
    ordered = (
        bool(packets)
        and all(frame is not None and ns is not None for frame, ns, _ in packets)
        and all(b[0] > a[0] and b[1] >= a[1] for a, b in zip(packets, packets[1:]))
    )
    bracketed = ordered and start is not None and stop is not None and start <= first_ns <= last_ns <= stop
    loss = metadata.get("capture_loss")
    loss = loss if isinstance(loss, bool) else None
    reasons = ["EXACT_RECORDER_CUTOFF_UNAVAILABLE"]
    if not ordered:
        reasons.append("MISSING_OR_NONMONOTONIC_PACKET_CLOCK")
    if not bracketed:
        reasons.append("HARNESS_PACKET_CLOCK_RELATION_UNVERIFIED")
    if readiness_message is not True:
        reasons.append("READINESS_MARKER_UNAVAILABLE")
    if loss is not False:
        reasons.append("CAPTURE_LOSS_REPORTED" if loss else "CAPTURE_LOSS_METADATA_UNAVAILABLE")
    incomplete = sum(not complete for _, _, complete in packets)
    if incomplete:
        reasons.append("INCOMPLETE_PACKET_RECORDS_PRESENT")
    return {
        "capture_clock": "PCAP_FRAME_TIME_EPOCH", "harness_clock": "HOST_WALL_CLOCK_UTC",
        "first_packet": first, "last_packet": last, "packet_count": len(packets),
        "incomplete_packet_count": incomplete,
        "pcap_span_ms": ms(last_ns, first_ns) if ordered else None,
        "harness_start_epoch_ns": str(start) if start is not None else None,
        "harness_stop_epoch_ns": str(stop) if stop is not None else None,
        "harness_markers_bracket_packets": bracketed if start is not None and stop is not None and ordered else None,
        "last_packet_to_harness_stop_ms": ms(stop, last_ns) if bracketed else None,
        "readiness": "MESSAGE_WITHOUT_TIMESTAMP" if readiness_message is True else "UNAVAILABLE",
        "readiness_epoch_ns": None, "recorder_cutoff_epoch_ns": None,
        "capture_loss_reported": loss, "limitations": reasons,
    }


def interpret_stream(state, packets, origin_ns, primary_id):
    """Interpret reviewed state-machine results and retain directional packet evidence."""
    by_frame = {p["frame"]: p for p in packets if p["frame"] is not None}
    clock_missing = any(p["ns"] is None or p["frame"] is None for p in packets)
    unusable = clock_missing or any(not p["complete"] or p["flags"] is None for p in packets)
    duplicate_frames = len(by_frame) != sum(p["frame"] is not None for p in packets)
    chronology = any(a["frame"] >= b["frame"] or a["ns"] > b["ns"]
                     for a, b in zip(packets, packets[1:])
                     if None not in (a["frame"], b["frame"], a["ns"], b["ns"]))
    anomaly_codes = sorted({item.split(":", 1)[0].split(" ", 1)[0] for item in state.get("anomalies", ())})
    handshake_ambiguity = any(code.startswith(("CONFLICTING_", "UNEXPECTED_SYNACK", "INVALID_SYNACK",
                                               "MIDSTREAM", "MISMATCHED_FINAL_ACK")) for code in anomaly_codes)

    def confirmed(frame, direction, required, forbidden):
        p = by_frame.get(frame)
        return (p if p and p["complete"] and p["ns"] is not None and
                p["client"] == direction and p["flags"] is not None and
                p["flags"] & required == required and not p["flags"] & forbidden else None)

    syn = confirmed(state.get("syn_frame"), True, 2, 0x15)
    synack = confirmed(state.get("syn_ack_frame"), False, 0x12, 5)
    final = confirmed(state.get("final_ack_frame"), True, 0x10, 6)
    ordered = (syn and synack and final and syn["frame"] < synack["frame"] < final["frame"]
               and syn["ns"] <= synack["ns"] <= final["ns"] and not duplicate_frames and not chronology)
    verified = bool(state.get("tcp_handshake_completed") and ordered)
    reasons = []
    if not packets or unusable or duplicate_frames or chronology:
        reasons.append("INCOMPLETE_OR_NONMONOTONIC_STREAM_PACKET_EVIDENCE")
    if not syn:
        reasons.append("NO_VERIFIED_INITIAL_SYN_FRAME")
    if syn and syn["seq"] is None:
        reasons.append("SYN_SEQUENCE_UNAVAILABLE")
    if handshake_ambiguity:
        reasons.append("HANDSHAKE_SEQUENCE_AMBIGUITY")
    if state.get("tcp_handshake_completed") and not verified:
        reasons.append("HANDSHAKE_FRAME_EVIDENCE_UNAVAILABLE")
    if state.get("syn_ack_received") and not synack:
        reasons.append("MATCHED_SYNACK_FRAME_EVIDENCE_UNAVAILABLE")

    def point(p):
        return packet_point(p["frame"], p["ns"], origin_ns) if p is not None and p["frame"] is not None else None

    def observation(p):
        return True if p else (None if reasons else False)

    termination = []
    raw_synack = []
    retransmissions = []
    variants = set(v["frame"] for v in state.get("syn_ack_variants", ()) if v.get("frame") is not None)
    for p in packets:
        flags = p["flags"]
        if flags is None:
            continue
        if flags & 0x17 == 0x12 and not p["client"] and point(p):
            raw_synack.append(point(p))
        if (syn and p["frame"] is not None and p["frame"] > syn["frame"] and p["client"]
                and p["complete"] and flags & 0x17 == 2 and p["seq"] is not None and p["seq"] == syn["seq"]
                and p["payload"] in (0, syn["payload"])):
            retransmissions.append(point(p))
        if not flags & 5 or point(p) is None:
            continue
        phase = (
            "UNKNOWN" if chronology or duplicate_frames or not p["complete"] or p["ns"] is None or (not syn and not verified)
            else "NO_VERIFIED_ESTABLISHMENT" if not verified
            else "AFTER_ESTABLISHMENT" if p["frame"] > final["frame"]
            else "ON_FINAL_ACK" if p["frame"] == final["frame"] else "BEFORE_ESTABLISHMENT"
        )
        for mask, kind in ((4, "RST"), (1, "FIN")):
            if not flags & mask:
                continue
            previous_reply = next((r for r in reversed(packets) if r["frame"] in variants and
                                   r["frame"] < p["frame"] and r["complete"] and
                                   r["ns"] is not None and p["ns"] is not None and r["ns"] <= p["ns"]), None)
            termination.append(point(p) | {
                "kind": kind, "direction": "CLIENT_TO_SERVER" if p["client"] else "SERVER_TO_CLIENT",
                "phase": phase, "packet_complete": p["complete"],
                "server_rst_sequence_validated": p.get("server_rst_valid") if kind == "RST" and not p["client"] and p["complete"] else None,
                "preceding_matched_synack_frame": previous_reply["frame"] if previous_reply else None,
                "client_rst_sequence_matches_synack_ack": (
                    p["seq"] == previous_reply["ack"] if kind == "RST" and p["client"] and p["complete"]
                    and previous_reply and p["seq"] is not None and previous_reply["ack"] is not None else None
                ),
            })
    role = (
        "PRIMARY_HTTP" if state["stream_id"] == primary_id and state["main_get"]
        else "ANCILLARY_ESTABLISHED" if verified else "UNRESOLVED"
    )
    terminal_signal = any(e["packet_complete"] for e in termination)
    first, last = (packets[0], packets[-1]) if packets else (None, None)
    return {
        "stream_id": state["stream_id"], "address_family": state["family"], "role": role,
        "availability": "PARTIAL_OR_AMBIGUOUS" if reasons else "PACKET_WINDOW_OBSERVED",
        "reasons": reasons, "anomaly_codes": anomaly_codes,
        "initial_syn_observed": observation(syn), "initial_syn": point(syn),
        "matching_synack_observed": observation(synack), "matching_synack": point(synack),
        "matching_final_ack_observed": observation(final if verified else None),
        "matching_final_ack": point(final if verified else None),
        "handshake": "VERIFIED" if verified else "INDETERMINATE" if reasons else "NOT_OBSERVED",
        "server_synack_packets": raw_synack, "termination_packets": termination,
        "observed_syn_retransmission_count": len(retransmissions) if syn and not unusable and not chronology and not duplicate_frames and syn["seq"] is not None and not handshake_ambiguity else None,
        "syn_retransmission_packets": retransmissions,
        "first_stream_packet": point(first), "last_stream_packet": point(last),
        "stream_packet_span_ms": ms(last["ns"], first["ns"]) if first and not clock_missing and not chronology and not duplicate_frames else None,
        "pre_establishment_followup": (
            "HANDSHAKE_OBSERVED" if verified else "DIRECTIONAL_RST_OR_FIN_OBSERVED" if terminal_signal
            else "UNRESOLVED_AT_OBSERVATION_BOUNDARY"
        ),
    }
