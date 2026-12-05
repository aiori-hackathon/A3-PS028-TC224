"""Strict, opt-in DNS and primary HTTP evidence from the existing TShark dissection."""
from dataclasses import dataclass
import ipaddress
import re


ADDRESS_TYPES = ("A", "AAAA")
EXTRA_FIELDS = (
    "dns.count.queries", "dns.qry.class", "dns.flags.truncated",
    "frame.cap_len", "frame.len", "tcp.payload", "_ws.malformed", "tcp.reassembled_in",
)


def epoch_ns(value):
    """Keep the precision of the capture timestamp without floating-point subtraction."""
    if not re.fullmatch(r"[0-9]+(?:\.[0-9]{1,9})?", value):
        return None
    seconds, _, fraction = value.partition(".")
    return int(seconds) * 1_000_000_000 + int(fraction.ljust(9, "0"))


def elapsed_ms(start, end):
    return (end - start) / 1_000_000


@dataclass(frozen=True)
class DNSPacket:
    frame: int | None
    time_ns: int | None
    qtype: str
    key: tuple | None
    response: bool
    rcode: int | None
    answers: tuple[str, ...]
    problem: str | None = None


def dns_packet(*, frame, time_ns, qname, qtype, dns_id, qr, src, dst,
               udp_ports, tcp_ports, tcp_stream, query_count, query_class,
               truncated, caplen, wirelen, malformed, rcode, answer_text):
    """Normalize one exact-target question. Ambiguous field occurrences fail closed."""
    response = qr in ("1", "True")
    transport = "TCP" if any(tcp_ports) else "UDP"
    ports = tcp_ports if transport == "TCP" else udp_ports
    client, resolver = ((dst, ports[1]), (src, ports[0])) if response else (
        (src, ports[0]), (dst, ports[1])
    )
    try:
        client_ip, resolver_ip = (str(ipaddress.ip_address(ep[0])) for ep in (client, resolver))
        client_port, resolver_port = (int(ep[1]) for ep in (client, resolver))
        valid_endpoints = client_ip != resolver_ip and 0 < client_port <= 65535 and client_port != 53 and resolver_port == 53
    except ValueError:
        valid_endpoints = False

    key = None
    if (valid_endpoints and dns_id is not None and qr in ("0", "False", "1", "True")
            and query_count == "1" and query_class in ("1", "0x0001")
            and qname and "," not in qname and (transport == "UDP" or tcp_stream.isdecimal())
            and not (any(tcp_ports) and any(udp_ports))):
        key = (dns_id, qname, qtype, transport, client_ip, client_port, resolver_ip,
               resolver_port, tcp_stream if transport == "TCP" else "")

    answers = []
    problem = None
    if qtype and qtype not in ADDRESS_TYPES:
        problem = "UNSUPPORTED_QUERY_TYPE"
    elif not qtype or key is None or frame is None or time_ns is None or "," in rcode:
        problem = "INCOMPLETE_DNS_IDENTITY"
    elif not caplen.isdecimal() or caplen != wirelen or malformed or truncated not in ("0", "False"):
        problem = "INCOMPLETE_DNS_PACKET"
    try:
        rcode_int = int(rcode) if response else None
        for answer in filter(None, answer_text.split(",")):
            address = ipaddress.ip_address(answer)
            if address.version != (4 if qtype == "A" else 6):
                raise ValueError("unexpected answer family")
            answers.append(str(address))
    except ValueError:
        rcode_int = None
        problem = problem or "INCOMPLETE_DNS_PACKET"
    return DNSPacket(frame, time_ns, qtype, key, response, rcode_int, tuple(sorted(set(answers))), problem)


def correlate_dns(packets):
    """Pair by full identity and frame order. Report unresolved response ownership."""
    pending = {}
    previous = {}
    records = []

    def record(status, queries, responses, packet=None):
        representative = (queries or responses or [packet])[0]
        row = {
            "qtype": representative.qtype,
            "evidence_frame": representative.frame,
            "status": status,
            "query_frames": [p.frame for p in queries],
            "response_frames": [p.frame for p in responses],
            "query_ns": queries[0].time_ns if queries else None,
            "response_ns": responses[0].time_ns if responses else None,
            "rcode": responses[0].rcode if responses else None,
            "answers": responses[0].answers if responses else (),
        }
        records.append(row)
        return row

    for packet in packets:
        key = packet.key
        if packet.problem:
            record(packet.problem, [], [], packet)
            # Do not let later packets manufacture a clean sample for this identity.
            if key is not None and packet.problem != "UNSUPPORTED_QUERY_TYPE":
                previous.setdefault(key, None)
            continue
        if not packet.response:
            pending.setdefault(key, []).append(packet)
            continue
        queries = pending.pop(key, [])
        if queries:
            if any(q.frame >= packet.frame or q.time_ns > packet.time_ns for q in queries):
                status = "INVALID_CHRONOLOGY"
            elif len(queries) > 1:
                status = "AMBIGUOUS_RETRANSMISSION"
            elif key in previous:
                status = "AMBIGUOUS_ID_REUSE"
            else:
                status = "MATCHED"
            previous[key] = record(status, queries, [packet])
        else:
            prior = previous.get(key)
            if prior and (packet.rcode, packet.answers) == (prior["rcode"], prior["answers"]):
                record("DUPLICATE_RESPONSE", [], [packet])
            elif prior:
                if prior["status"] == "MATCHED":
                    prior["status"] = "AMBIGUOUS_CONFLICTING_RESPONSE"
                record("CONFLICTING_RESPONSE", [], [packet])
            else:
                record("ORPHAN_RESPONSE", [], [packet])
                previous.setdefault(key, None)

    for queries in pending.values():
        record("UNANSWERED_QUERY", queries, [])
    return records


def primary_http_events(stream, packets):
    """Locate a root GET and prove the first server payload begins its linked response."""
    if not stream or not stream.get("main_get") or not stream.get("tcp_handshake_completed"):
        return {}, "NO_PRIMARY_HTTP_STREAM"
    syn_frame = stream.get("syn_frame")
    req_frame = stream.get("main_request_frame")
    resp_frame = stream.get("main_response_frame")
    events = {"server_ip": stream["server_endpoint"][0]}
    syn = packets.get(syn_frame)
    request = packets.get(req_frame)
    response = packets.get(resp_frame)
    first_frame = stream.get("first_payload_frame")
    first_byte = packets.get(first_frame)
    if syn and syn["client"] and syn["time_ns"] is not None:
        events["syn_ns"] = syn["time_ns"]
        events["syn_frame"] = syn_frame
    if not (request and request["client"] and request["full"] and request["time_ns"] is not None
            and request["payload"].startswith("47455420")
            and stream.get("client_isn") is not None
            and request["seq"] == (stream["client_isn"] + 1) % (2 ** 32)
            and syn_frame is not None and req_frame > syn_frame and "syn_ns" in events
            and request["time_ns"] >= events["syn_ns"]):
        return events, "UNVERIFIED_PRIMARY_REQUEST_START"
    events["request_ns"] = request["time_ns"]
    req_ref = stream["requests_by_frame"][req_frame]["response_in"]
    resp_ref = stream["responses_by_frame"].get(resp_frame, {}).get("request_in")
    code = stream.get("main_response_code")
    status_bytes = str(code).encode("ascii").hex()
    status_prefixes = tuple(version + status_bytes + "20" for version in ("485454502f312e3020", "485454502f312e3120"))
    if not (response and not response["client"] and response["full"] and response["time_ns"] is not None
            and first_byte and not first_byte["client"] and first_byte["full"]
            and first_byte["time_ns"] is not None
            and req_frame < first_frame <= resp_frame
            and request["time_ns"] <= first_byte["time_ns"] <= response["time_ns"]
            and (first_frame == resp_frame or first_byte["reassembled_in"] == resp_frame)
            and first_byte["payload"].startswith(status_prefixes)
            and stream.get("server_isn") is not None
            and first_byte["seq"] == (stream["server_isn"] + 1) % (2 ** 32)
            and (req_ref, resp_ref) != (None, None)
            and req_ref in (None, resp_frame) and resp_ref in (None, req_frame)
            and code is not None and 200 <= code <= 599):
        return events, "UNVERIFIED_PRIMARY_RESPONSE_FIRST_BYTE"
    events["response_first_byte_ns"] = first_byte["time_ns"]
    events["response_first_byte_frame"] = first_frame
    return events, None
