"""Socket Analysis: SEC_001 to SEC_003.

The rules read only the listening sockets of the snapshot (operation
listening_sockets) through its socket evidence: protocol, local address,
local port and state of each targeted socket. The target is
<protocol>:<local_address>:<local_port>; sockets that share it are one target
and are evaluated once, using the first reported value of each field.

What the rules do not show: a listening or bound socket does not prove that it
is reachable from the internet or another network, that a firewall allows
access, that the service is vulnerable, malicious, unauthenticated or
compromised, or which process owns it. A well-known port number is not used.

Address classes, from the address text exactly as ss reports it:

- The text is split into the host and an optional %scope; the scope may be
  inside or after the brackets of an IPv6 address and is ignored for the
  class. The host is parsed with the ipaddress module.
- SEC_001 matches only the IPv4 address 0.0.0.0. SEC_002 matches only the IPv6
  unspecified address ::. Neither claims what the other family accepts.
- "*" (with or without a scope) does not name an address family in ss output,
  so it is never guessed: SEC_001 to SEC_003 give INSUFFICIENT_DATA.
- IPv4-mapped IPv6 addresses (::ffff:a.b.c.d) are classified by the embedded
  IPv4 address as a specific address, never as a wildcard: ::ffff:0.0.0.0 is
  matched by no rule, ::ffff:127.0.0.1 counts as loopback and any other mapped
  address is a specific non-loopback address (SEC_003).
- Loopback addresses (127.0.0.0/8 and ::1) are not matched by any rule.
- Link-local addresses are specific non-loopback addresses (SEC_003); the
  finding does not claim that they are reachable beyond the local link.
- Multicast addresses and the IPv4 limited broadcast address are group or
  broadcast bindings, not a binding to one host address: NOT_MATCHED.
- An address that cannot be parsed (snapshot validation prevents it) gives
  INSUFFICIENT_DATA.

TCP and UDP stay apart: a TCP socket is evaluated only in state LISTEN and a
UDP socket only in state UNCONN (bound, not connected). Any other protocol or
state is NOT_APPLICABLE or, for an unknown protocol, INSUFFICIENT_DATA. The
texts name a UDP socket as bound, never as a listening service.

Technical collection failures belong to SYS_001 to SYS_005; here they only
give INSUFFICIENT_DATA. Severity is INFO: the observation is not a problem.
"""

import ipaddress

from network_diagnostic.diagnostic_analysis.context import (
    AnalysisContext, Availability, availability_reason_code, result_availability,
)
from network_diagnostic.diagnostic_analysis.evidence import sockets_evidence
from network_diagnostic.diagnostic_analysis.models import (
    DiagnosticFinding, EvaluationReasonCode, EvaluationStatus, RuleEvaluation, RuleResult, Severity,
)

SEC_001 = "SEC_001"
SEC_002 = "SEC_002"
SEC_003 = "SEC_003"
CATEGORY = "sockets"
COLLECTION_TARGET = "listening_sockets"
FINDING_FIELDS = ("protocol", "local_address", "local_port", "state")

KIND_AMBIGUOUS = "ambiguous"
KIND_INVALID = "invalid"
KIND_WILDCARD_IPV4 = "wildcard_ipv4"
KIND_WILDCARD_IPV6 = "wildcard_ipv6"
KIND_MAPPED_WILDCARD = "mapped_wildcard"
KIND_LOOPBACK = "loopback"
KIND_GROUP = "group"
KIND_SPECIFIC = "specific"

NOTE = (
    "This does not show that the socket is reachable from another network, that a firewall allows access, "
    "that a vulnerability exists or which process owns the socket."
)

# rule id -> protocol -> (title, description)
TEXTS = {
    SEC_001: {
        "tcp": (
            "TCP socket listening on the IPv4 wildcard address",
            "A TCP socket is in the listening state on 0.0.0.0, which stands for all IPv4 addresses of this host. "
            + NOTE,
        ),
        "udp": (
            "UDP socket bound to the IPv4 wildcard address",
            "A UDP socket is bound to 0.0.0.0, which stands for all IPv4 addresses of this host. "
            "A bound UDP socket is not a connection-accepting service. " + NOTE,
        ),
    },
    SEC_002: {
        "tcp": (
            "TCP socket listening on the IPv6 wildcard address",
            "A TCP socket is in the listening state on the IPv6 unspecified address (::), which stands for all "
            "IPv6 addresses of this host. Whether it also accepts IPv4 connections depends on socket settings "
            "that the listing does not show. " + NOTE,
        ),
        "udp": (
            "UDP socket bound to the IPv6 wildcard address",
            "A UDP socket is bound to the IPv6 unspecified address (::), which stands for all IPv6 addresses of "
            "this host. Whether it also receives IPv4 datagrams depends on socket settings that the listing "
            "does not show. A bound UDP socket is not a connection-accepting service. " + NOTE,
        ),
    },
    SEC_003: {
        "tcp": (
            "TCP socket listening on a non-loopback address",
            "A TCP socket is in the listening state on a specific address that is not a loopback address, so it "
            "is not limited to local connections through the loopback interface. " + NOTE,
        ),
        "udp": (
            "UDP socket bound to a non-loopback address",
            "A UDP socket is bound to a specific address that is not a loopback address, so it is not limited "
            "to the loopback interface. A bound UDP socket is not a connection-accepting service. " + NOTE,
        ),
    },
}

UNUSABLE_REASONS = {
    Availability.TIME_BUDGET_EXHAUSTED: "The listening sockets were not collected because the time budget ran out.",
    Availability.TIMEOUT: "The listening socket collection was stopped by a timeout.",
    Availability.SOURCE_UNAVAILABLE: "The socket listing command was not available, so no sockets were observed.",
    Availability.PERMISSION_DENIED: "Permission to list sockets was denied, so no sockets were observed.",
    Availability.DEPENDENCY_UNAVAILABLE: "The listening socket collection depends on data that was not available.",
    Availability.FAILED: "The listening socket collection did not produce a usable result.",
}


def _split_host_and_scope(address: str):
    """The host text of an ss address without brackets and %scope, or None when malformed."""
    host = address
    if host.startswith("["):
        closing = host.find("]")
        if closing == -1:
            return None
        suffix = host[closing + 1:]
        host = host[1:closing]
        if suffix != "" and not suffix.startswith("%"):
            return None
    host = host.partition("%")[0]
    if host == "":
        return None
    return host


def _classify_ipv4(address) -> str:
    if address.is_unspecified:
        return KIND_WILDCARD_IPV4
    if address.is_loopback:
        return KIND_LOOPBACK
    if address.is_multicast or address == ipaddress.IPv4Address("255.255.255.255"):
        return KIND_GROUP
    return KIND_SPECIFIC


def classify_address(address: str) -> str:
    """The address class of one ss local address, see the module description."""
    host = _split_host_and_scope(address)
    if host is None:
        return KIND_INVALID
    if host == "*":
        return KIND_AMBIGUOUS
    if ":" not in host:
        try:
            return _classify_ipv4(ipaddress.IPv4Address(host))
        except ValueError:
            return KIND_INVALID
    try:
        ipv6 = ipaddress.IPv6Address(host)
    except ValueError:
        return KIND_INVALID
    if ipv6.ipv4_mapped is not None:
        kind = _classify_ipv4(ipv6.ipv4_mapped)
        if kind == KIND_WILDCARD_IPV4:
            return KIND_MAPPED_WILDCARD
        return kind
    if ipv6.is_unspecified:
        return KIND_WILDCARD_IPV6
    if ipv6.is_loopback:
        return KIND_LOOPBACK
    if ipv6.is_multicast:
        return KIND_GROUP
    return KIND_SPECIFIC


def _group_sockets(items) -> tuple:
    """(targets in first-seen order, {target: {field: first Evidence}}) of the socket evidence."""
    targets = []
    fields_by_target = {}
    for item in items:
        if item.target is None or item.field not in FINDING_FIELDS:
            continue
        if item.target not in fields_by_target:
            fields_by_target[item.target] = {}
            targets.append(item.target)
        fields = fields_by_target[item.target]
        if item.field not in fields:
            fields[item.field] = item
    return targets, fields_by_target


def _untargeted_count(items) -> int:
    """The untargeted_socket_count evidence, which every usable socket result has."""
    count = 0
    for item in items:
        if item.target is None and item.field == "untargeted_socket_count":
            count = item.value
    return count


def _kind_matches(rule_id: str, kind: str) -> bool:
    if rule_id == SEC_001:
        return kind == KIND_WILDCARD_IPV4
    if rule_id == SEC_002:
        return kind == KIND_WILDCARD_IPV6
    return kind == KIND_SPECIFIC


def _evaluation(rule_id: str, status, target: str, reason=None, reason_code=None) -> RuleEvaluation:
    """One evaluation; reason_code is required for INSUFFICIENT_DATA and NOT_APPLICABLE."""
    return RuleEvaluation(rule_id, status, target, reason, reason_code)


def _evaluate_socket(rule_id: str, target: str, fields: dict, index: int):
    """(RuleEvaluation, DiagnosticFinding or None) of one socket target."""
    protocol = fields["protocol"].value
    state = fields["state"].value
    if protocol != "tcp" and protocol != "udp":
        reason = "The socket protocol is neither TCP nor UDP."
        return _evaluation(
            rule_id, EvaluationStatus.INSUFFICIENT_DATA, target, reason, EvaluationReasonCode.UNRECOGNIZED_VALUE,
        ), None
    if protocol == "tcp" and state != "LISTEN":
        reason = "The TCP socket is not in the listening state."
        return _evaluation(rule_id, EvaluationStatus.NOT_APPLICABLE, target, reason, EvaluationReasonCode.NO_SUBJECT), None
    if protocol == "udp" and state != "UNCONN":
        reason = "The UDP socket is not in the bound, unconnected state."
        return _evaluation(rule_id, EvaluationStatus.NOT_APPLICABLE, target, reason, EvaluationReasonCode.NO_SUBJECT), None

    kind = classify_address(fields["local_address"].value)
    # An invalid address cannot pass snapshot validation; it is never treated as NOT_MATCHED.
    if kind == KIND_AMBIGUOUS or kind == KIND_INVALID:
        reason = "The socket address does not name one IP address family, so it is not classified."
        return _evaluation(
            rule_id, EvaluationStatus.INSUFFICIENT_DATA, target, reason, EvaluationReasonCode.UNRECOGNIZED_VALUE,
        ), None
    if not _kind_matches(rule_id, kind):
        return _evaluation(rule_id, EvaluationStatus.NOT_MATCHED, target), None

    title, description = TEXTS[rule_id][protocol]
    evidence = []
    for field_name in FINDING_FIELDS:
        evidence.append(fields[field_name])
    finding = DiagnosticFinding(
        finding_id=rule_id + "." + str(index), rule_id=rule_id, category=CATEGORY, severity=Severity.INFO,
        title=title, description=description, evidence=tuple(evidence), target=target,
    )
    return _evaluation(rule_id, EvaluationStatus.MATCHED, target), finding


def _single(rule_id: str, status, reason: str, reason_code: EvaluationReasonCode) -> RuleResult:
    return RuleResult(evaluations=(_evaluation(rule_id, status, COLLECTION_TARGET, reason, reason_code),))


def _evaluate_rule(context: AnalysisContext, rule_id: str) -> RuleResult:
    result = context.snapshot.listening_sockets
    availability = result_availability(result)
    if availability is Availability.NOT_PRESENT or availability is Availability.NOT_REQUESTED:
        return _single(
            rule_id, EvaluationStatus.NOT_APPLICABLE, "The listening sockets were not requested.",
            availability_reason_code(availability),
        )
    if availability is Availability.UNSUPPORTED:
        return _single(
            rule_id, EvaluationStatus.NOT_APPLICABLE, "Listening sockets are not supported on this platform.",
            availability_reason_code(availability),
        )
    if availability is not Availability.OBSERVED and availability is not Availability.PARTIAL:
        return _single(
            rule_id, EvaluationStatus.INSUFFICIENT_DATA, UNUSABLE_REASONS[availability],
            availability_reason_code(availability),
        )

    items = sockets_evidence(result)
    targets, fields_by_target = _group_sockets(items)
    untargeted = _untargeted_count(items)
    evaluations = []
    findings = []
    index = 0
    for target in targets:
        index += 1
        # sockets_evidence gives every targeted socket all four fields.
        evaluation, finding = _evaluate_socket(rule_id, target, fields_by_target[target], index)
        evaluations.append(evaluation)
        if finding is not None:
            findings.append(finding)
    if untargeted > 0:
        reason = "Some sockets lack a protocol, address or port and could not be evaluated."
        evaluations.append(_evaluation(
            rule_id, EvaluationStatus.INSUFFICIENT_DATA, COLLECTION_TARGET, reason, EvaluationReasonCode.INCOMPLETE_DATA,
        ))
    elif not targets:
        evaluations.append(_evaluation(rule_id, EvaluationStatus.NOT_MATCHED, COLLECTION_TARGET))
    return RuleResult(evaluations=tuple(evaluations), findings=tuple(findings))


def evaluate_ipv4_wildcard_socket(context: AnalysisContext) -> RuleResult:
    """SEC_001: sockets bound to 0.0.0.0."""
    return _evaluate_rule(context, SEC_001)


def evaluate_ipv6_wildcard_socket(context: AnalysisContext) -> RuleResult:
    """SEC_002: sockets bound to ::."""
    return _evaluate_rule(context, SEC_002)


def evaluate_non_loopback_socket(context: AnalysisContext) -> RuleResult:
    """SEC_003: sockets bound to a specific non-loopback address."""
    return _evaluate_rule(context, SEC_003)
