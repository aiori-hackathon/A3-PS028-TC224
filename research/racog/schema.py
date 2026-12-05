"""Canonical schemas, status codes, and provenance models for RACOG v0.3."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple


class EligibilityStatus(str, Enum):
    ELIGIBLE = "ELIGIBLE"
    DNS_READINESS_UNOBSERVABLE = "DNS_READINESS_UNOBSERVABLE"
    DNS_TRANSACTION_AMBIGUOUS = "DNS_TRANSACTION_AMBIGUOUS"
    SERVICE_RECORD_DEPENDENCY_UNOBSERVABLE = "SERVICE_RECORD_DEPENDENCY_UNOBSERVABLE"
    UNSUPPORTED_SERVICE_PARAMETERS = "UNSUPPORTED_SERVICE_PARAMETERS"
    HANDSHAKE_INCOMPLETE = "HANDSHAKE_INCOMPLETE"
    PRIMARY_FLOW_UNRESOLVED = "PRIMARY_FLOW_UNRESOLVED"
    RACE_MEMBERSHIP_UNCERTAIN = "RACE_MEMBERSHIP_UNCERTAIN"
    REFERENCE_UNAVAILABLE = "REFERENCE_UNAVAILABLE"
    REFERENCE_NOT_MODELLED_STOCHASTIC = "REFERENCE_NOT_MODELLED_STOCHASTIC"
    CONNECTION_FAILED = "CONNECTION_FAILED"
    CAPTURE_INCOMPLETE = "CAPTURE_INCOMPLETE"
    INVALID_EVENT_CHRONOLOGY = "INVALID_EVENT_CHRONOLOGY"


class DnsReadinessMode(str, Enum):
    SERVICE_AWARE = "SERVICE_AWARE"
    A_AAAA_ONLY = "A_AAAA_ONLY"


class PolicyKind(str, Enum):
    FIXED_TIMER = "FT"
    FAILURE_RESPONSIVE = "FR"


class EstimationProfile(str, Enum):
    NOMINAL = "NOMINAL"
    CALIBRATED = "CALIBRATED"


class DnsAnswerState(str, Enum):
    POSITIVE = "POSITIVE"
    NEGATIVE = "NEGATIVE"
    PENDING = "PENDING"
    UNOBSERVED_RESPONSE = "UNOBSERVED_RESPONSE"
    QUERY_NOT_OBSERVED = "QUERY_NOT_OBSERVED"
    UNSUPPORTED_SERVICE_INFO = "UNSUPPORTED_SERVICE_INFO"
    AMBIGUOUS = "AMBIGUOUS"


@dataclass(frozen=True)
class DnsTransaction:
    trial_id: str
    pcap_sha256: str
    qname: str
    qtype: str
    dns_id: Optional[int]
    transport: str
    client_endpoint: Tuple[Optional[str], Optional[int]]
    resolver_endpoint: Tuple[Optional[str], Optional[int]]
    query_frame: Optional[int]
    query_time_s: Optional[float]
    response_frame: Optional[int]
    response_time_s: Optional[float]
    rcode: str
    answer_count: int
    answers: Tuple[str, ...]
    cnames: Tuple[str, ...]
    svcb_records: Tuple[Dict[str, Any], ...]
    truncated: bool
    duplicate_response: bool
    reused_tid_ambiguity: bool
    match_status: str  # MATCHED, ORPHAN_RESPONSE, UNANSWERED_QUERY, DUPLICATE_RESPONSE, AMBIGUOUS

    @property
    def rtt_ms(self) -> Optional[float]:
        if self.query_time_s is not None and self.response_time_s is not None and self.response_time_s >= self.query_time_s:
            return (self.response_time_s - self.query_time_s) * 1000.0
        return None


@dataclass
class DnsReadinessSummary:
    target_hostname: str
    q_earliest_s: Optional[float]
    q4_s: Optional[float]
    q6_s: Optional[float]
    qh_s: Optional[float]
    a4_s: Optional[float]
    a6_s: Optional[float]
    ah_s: Optional[float]
    b6_s: Optional[float]
    bh_s: Optional[float]
    a0_s: Optional[float]
    a4_state: DnsAnswerState
    a6_state: DnsAnswerState
    service_state: DnsAnswerState
    has_unsupported_service_params: bool
    unsupported_service_reasons: List[str] = field(default_factory=list)
    ambiguity_reasons: List[str] = field(default_factory=list)
    matched_a_rtt_ms: Optional[float] = None
    matched_aaaa_rtt_ms: Optional[float] = None
    matched_https_rtt_ms: Optional[float] = None
    transactions: List[DnsTransaction] = field(default_factory=list)


@dataclass
class TcpStreamRecord:
    stream_id: str
    family: str  # "IPv4" or "IPv6"
    client_ip: str
    client_port: Optional[int]
    server_ip: str
    server_port: Optional[int]
    is_target_service: bool
    syn_frame: Optional[int]
    syn_time_s: Optional[float]
    syn_retransmissions: int
    synack_frame: Optional[int]
    synack_time_s: Optional[float]
    final_ack_frame: Optional[int]
    final_ack_time_s: Optional[float]
    handshake_completed: bool
    handshake_state: str
    server_rst_received: bool
    server_rst_validated: bool
    server_rst_time_s: Optional[float]
    server_rst_frame: Optional[int]
    client_rst_sent: bool
    client_rst_time_s: Optional[float]
    first_payload_time_s: Optional[float]
    main_get: bool
    main_request_uri: Optional[str]
    main_response_code: Optional[int]
    main_response_frame: Optional[int]
    main_response_time_s: Optional[float]
    stream_role: str  # PRIMARY_HTTP, COMPLETED_ALT, SPECULATIVE_OR_FAILED, ANCILLARY
    anomalies: List[str] = field(default_factory=list)


@dataclass
class TcpEvidenceSummary:
    target_ips: Tuple[str, str]
    s0_s: Optional[float]
    s0_family: Optional[str]
    s0_stream_id: Optional[str]
    s0_frame: Optional[int]
    sw_s: Optional[float]
    cw_s: Optional[float]
    w_family: Optional[str]
    primary_stream_id: Optional[str]
    primary_http_status: Optional[int]
    primary_handshake_completed: bool
    primary_flow_correlated: bool
    sw_first_completed_s: Optional[float]
    cw_first_completed_s: Optional[float]
    w_first_completed_family: Optional[str]
    first_completed_stream_id: Optional[str]
    first_syn_ipv4_s: Optional[float]
    first_syn_ipv6_s: Optional[float]
    first_server_rst_ipv6_s: Optional[float]
    first_server_rst_ipv4_s: Optional[float]
    race_membership_uncertain: bool
    race_uncertainty_reason: Optional[str]
    streams: Dict[str, TcpStreamRecord] = field(default_factory=dict)


@dataclass(frozen=True)
class ReferencePolicyConfig:
    policy_id: str
    policy_kind: PolicyKind
    dns_mode: DnsReadinessMode
    rd_ms: float = 50.0
    cad_ms: float = 250.0
    fr_dmin_ms: float = 10.0
    preferred_family: str = "IPv6"
    preferred_count: int = 1
    observation_deadline_ms: float = 15000.0
    spec_pin: str = "draft-ietf-happy-happyeyeballs-v3-04"


@dataclass(frozen=True)
class HandshakeReference:
    profile: EstimationProfile
    h_ipv4_ms: Optional[float]
    h_ipv6_ms: Optional[float]
    viable_ipv4: bool
    viable_ipv6: bool
    fail_duration_ipv6_ms: Optional[float] = None
    fail_duration_ipv4_ms: Optional[float] = None
    is_stochastic: bool = False
    calibration_id: Optional[str] = None
    h_ipv4_iqr_ms: Optional[float] = None
    h_ipv6_iqr_ms: Optional[float] = None
    n_cal_ipv4: Optional[int] = None
    n_cal_ipv6: Optional[int] = None
    notes: str = ""


@dataclass(frozen=True)
class SimulatorEvent:
    timestamp_ms: float
    priority: int
    seq_id: int
    event_type: str
    family: Optional[str] = None
    details: Dict[str, Any] = field(default_factory=dict)


@dataclass
class SimulationResult:
    policy_id: str
    eligibility: EligibilityStatus
    reason: str
    a0_ms: Optional[float]
    dr_ms: Optional[float]
    er_ms: Optional[float]
    l0_ms: Optional[float]
    l_ipv6_ms: Optional[float]
    l_ipv4_ms: Optional[float]
    lp_ms: Optional[float]
    p_family: Optional[str]
    c_pi_ms: Optional[float]
    first_launched_family: Optional[str]
    launched_families: List[str] = field(default_factory=list)
    successful_families: List[str] = field(default_factory=list)
    events: List[SimulatorEvent] = field(default_factory=list)


@dataclass
class OracleResult:
    eligibility: EligibilityStatus
    reason: str
    c_o_ms: Optional[float]
    oracle_family: Optional[str]
    oracle_service_gating_mode: str = "OMITTED_UNCONSTRAINED_ORACLE"


@dataclass
class RacogMetricsResult:
    policy_id: str
    profile: EstimationProfile
    dns_mode: DnsReadinessMode
    racog_p_eligibility: EligibilityStatus
    racog_p_reason: str
    racog_o_eligibility: EligibilityStatus
    racog_o_reason: str
    delta_i_eligibility: EligibilityStatus
    delta_f_eligibility: EligibilityStatus
    delta_s_eligibility: EligibilityStatus
    delta_t_eligibility: EligibilityStatus
    fallback_interpretation_eligible: bool
    fallback_interpretation_note: str
    gp_ms: Optional[float]
    go_ms: Optional[float]
    k_pi_ms: Optional[float]
    delta_i_ms: Optional[float]
    delta_f_ms: Optional[float]
    delta_s_ms: Optional[float]
    delta_t_ms: Optional[float]
    decomposition_residual_ms: Optional[float]
    dual_ref_residual_ms: Optional[float]
    c_pi_ms: Optional[float]
    c_o_ms: Optional[float]
    l0_ms: Optional[float]
    lp_ms: Optional[float]
    p_family: Optional[str]
    o_family: Optional[str]
    decomposition_arithmetic_eligible: bool = False
    supported_component_interpretation_eligible: bool = False
    supported_component_interpretation_note: str = ""
    oracle_service_gating_mode: str = "OMITTED_UNCONSTRAINED_ORACLE"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
