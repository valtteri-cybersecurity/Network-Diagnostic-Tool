"""Correlate validated findings without producing new observations.

The report builder calls this after execute_rules has verified every finding,
evaluation and evidence reference. Snapshot sections are consulted only to
check identities and context that can contradict a proposed correlation.
"""

from ipaddress import ip_address

from network_diagnostic.common.exceptions import ValidationError
from network_diagnostic.common.validation import validate_host
from network_diagnostic.diagnostic_analysis.context import (
    AnalysisContext, is_field_usable, is_usable,
)
from network_diagnostic.diagnostic_analysis.engine import RuleExecutionResult
from network_diagnostic.diagnostic_analysis.models import (
    CorrelationDecision, CorrelationEvaluation, CorrelationReasonCode, DiagnosticConclusion, EvaluationStatus,
    Evidence, EvidenceStrength,
)
from network_diagnostic.snapshot.status import CollectionStatus, PING_TARGETS

DNS_RESPONSES = (("DNS_002", None), ("DNS_005", "NXDOMAIN"), ("DNS_006", "SERVFAIL"), ("DNS_007", "REFUSED"))
INPUT_RULES = frozenset((
    "IFACE_001", "IFACE_003", "ROUTE_001", "NET_001", "NET_006", "NET_009",
    "DNS_001", "DNS_002", "DNS_005", "DNS_006", "DNS_007",
))
COMPLETED = CollectionStatus.COMPLETED.value
SEPARATE_COLLECTIONS = "The snapshot sections were collected separately and may reflect different states."


def _finding_index(execution):
    findings = {}
    for finding in execution.findings:
        if finding.rule_id in INPUT_RULES:
            key = (finding.rule_id, finding.target)
            if key in findings:
                raise ValueError(f"multiple correlation input findings for {finding.rule_id} and one target")
            findings[key] = finding
    return findings


def _conclusion(identifier, description, first, second, *limitations):
    return DiagnosticConclusion(
        conclusion_id=identifier, description=description, evidence_strength=EvidenceStrength.SUPPORTED,
        supporting_findings=(first.finding_id, second.finding_id), limitations=limitations,
    )


def _record(evaluations, correlation_id, decision, reason_code, *findings):
    """Append the CorrelationEvaluation of one candidate; findings are the input findings that were present."""
    finding_ids = []
    for finding in findings:
        if finding is not None:
            finding_ids.append(finding.finding_id)
    evaluations.append(CorrelationEvaluation(correlation_id, decision, reason_code, tuple(finding_ids)))


def _not_evaluated(evaluations, correlation_id, *findings):
    _record(
        evaluations, correlation_id, CorrelationDecision.NOT_EVALUATED, CorrelationReasonCode.INPUT_FINDINGS_ABSENT,
        *findings,
    )


def _withheld(evaluations, limitations, correlation_id, reason_code, limitation, *findings):
    """Record a withheld correlation and emit its limitation once."""
    if limitation not in limitations:
        limitations.append(limitation)
    _record(evaluations, correlation_id, CorrelationDecision.WITHHELD, reason_code, *findings)


def _formed(evaluations, conclusions, conclusion, *findings):
    conclusions.append(conclusion)
    _record(evaluations, conclusion.conclusion_id, CorrelationDecision.FORMED, None, *findings)


CORR_001_ID = "CORR_001.ipv4"
CORR_001_WITHHELD = "CORR_001 was withheld because the route or interface evidence was incomplete or inconsistent."


def _route_link_check(route, link, item, statuses):
    """None when every check passes, otherwise the reason code of the first failed check."""
    if Evidence("routing", "default_route_inventory_complete", True, "ipv4") not in route.evidence:
        return CorrelationReasonCode.INCOMPLETE_INVENTORY
    if Evidence("routing", "recognized_unicast_default_count", 1, "ipv4") not in route.evidence:
        return CorrelationReasonCode.AMBIGUOUS_INPUT
    if Evidence("routing", "dead", False, item.target) not in route.evidence:
        return CorrelationReasonCode.EVIDENCE_MISMATCH
    if statuses.get(("ROUTE_004", "ipv4")) is not EvaluationStatus.NOT_MATCHED:
        return CorrelationReasonCode.EVIDENCE_MISMATCH
    if statuses.get(("ROUTE_005", "ipv4")) is EvaluationStatus.MATCHED:
        return CorrelationReasonCode.CONTRADICTORY_EVIDENCE
    if Evidence("interface_statistics", "lower_up", False, item.value) not in link.evidence:
        return CorrelationReasonCode.EVIDENCE_MISMATCH
    return None


def _route_link(_context, findings, statuses, conclusions, limitations, evaluations):
    route = findings.get(("ROUTE_001", "ipv4"))
    if route is None:
        _not_evaluated(evaluations, CORR_001_ID)
        return
    for item in route.evidence:
        if item.operation_id != "routing" or item.field != "interface":
            continue
        link = findings.get(("IFACE_001", item.value))
        if link is None:
            continue
        reason_code = _route_link_check(route, link, item, statuses)
        if reason_code is not None:
            _withheld(evaluations, limitations, CORR_001_ID, reason_code, CORR_001_WITHHELD, route, link)
            return
        _formed(evaluations, conclusions, _conclusion(
            CORR_001_ID,
            "The captured IPv4 default route references an interface reported without an active lower link.",
            route, link, SEPARATE_COLLECTIONS,
            "The snapshot does not show which route a packet used or the cause of the reported link state.",
        ), route, link)
        return
    _not_evaluated(evaluations, CORR_001_ID, route)


def _loopback_identity(snapshot):
    """None when 127.0.0.1 is confirmed on the interface lo, otherwise the reason code."""
    addresses = snapshot.local_addresses
    links = snapshot.interface_statistics
    if addresses is None or addresses.status is not CollectionStatus.COMPLETED or not is_field_usable(links, "interfaces"):
        return CorrelationReasonCode.INCOMPLETE_INVENTORY
    address_interface = None
    lo_index = None
    for interface in addresses.value.interfaces:
        name = interface.interface_name
        if name == "lo":
            if lo_index is not None:
                return CorrelationReasonCode.AMBIGUOUS_INPUT
            lo_index = interface.interface_index
        for address in interface.addresses:
            if address.family == 4 and address.address == "127.0.0.1":
                if address_interface is not None:
                    return CorrelationReasonCode.AMBIGUOUS_INPUT
                address_interface = (name, interface.interface_index)
    if address_interface != ("lo", lo_index):
        return CorrelationReasonCode.TARGET_MISMATCH
    for interface in links.value.interfaces:
        if interface.interface_name == "lo" and interface.interface_index == lo_index:
            return None
    return CorrelationReasonCode.TARGET_MISMATCH


CORR_002_ID = "CORR_002.localhost"
CORR_002_WITHHELD = "CORR_002 was withheld because the IPv4 loopback probe and link could not be tied to the same address."


def _loopback_check(context, link, ping):
    """None when every check passes, otherwise the reason code of the first failed check."""
    if Evidence("interface_statistics", "administrative_up", False, "lo") not in link.evidence:
        return CorrelationReasonCode.EVIDENCE_MISMATCH
    if Evidence("ping.localhost", "packets_received", 0, "localhost", "packets") not in ping.evidence:
        return CorrelationReasonCode.EVIDENCE_MISMATCH
    if Evidence("ping.localhost", "address_family", 4, "localhost") not in ping.evidence:
        return CorrelationReasonCode.EVIDENCE_MISMATCH
    return _loopback_identity(context.snapshot)


def _loopback(context, findings, _statuses, conclusions, limitations, evaluations):
    link = findings.get(("IFACE_003", "lo"))
    ping = findings.get(("NET_001", "ping.localhost"))
    if link is None or ping is None:
        _not_evaluated(evaluations, CORR_002_ID, link, ping)
        return
    reason_code = _loopback_check(context, link, ping)
    if reason_code is not None:
        _withheld(evaluations, limitations, CORR_002_ID, reason_code, CORR_002_WITHHELD, link, ping)
        return
    _formed(evaluations, conclusions, _conclusion(
        CORR_002_ID,
        "The interface recorded with the IPv4 loopback probe address was administratively down, "
        "and the probe received no Echo Replies.",
        link, ping, SEPARATE_COLLECTIONS,
        "The probe does not establish a cause or the state of other loopback traffic.",
    ), link, ping)


def _same_name_has_address(context, hostname):
    for lookup in context.snapshot.dns_addresses:
        if lookup.target.lower() != hostname.lower() or not is_usable(lookup):
            continue
        if lookup.value.ipv4_addresses or lookup.value.ipv6_addresses:
            return True
    return False


def _is_lookup_name(hostname):
    try:
        validate_host(hostname)
    except ValidationError:
        return False
    try:
        ip_address(hostname)
    except ValueError:
        return True
    return False


def _dns_response_matches(finding, response, hostname):
    if response is None:
        return finding.evidence == (
            Evidence("dns.latency", "collection_status", CollectionStatus.FAILED.value, hostname),
            Evidence("dns.latency", "issue_code", "dns_no_response", hostname),
        )
    return (
        Evidence("dns.latency", "dns_status", response, hostname) in finding.evidence
        and Evidence("dns.latency", "resolved", False, hostname) in finding.evidence
        and Evidence("dns.latency", "answer_count", 0, hostname) in finding.evidence
    )


CORR_003_ID = "CORR_003.name_lookup"
CORR_003_MULTIPLE = "CORR_003 was withheld because multiple DNS outcomes were reported for one query."
CORR_003_DISAGREE = "CORR_003 was withheld because the lookup names or reported outcomes did not agree."


def _dns_check(context, query, response_finding, response):
    """None when every check passes, otherwise the reason code of the first failed check."""
    hostname = context.snapshot.dns_query.target
    latency_hostname = context.snapshot.dns_latency.target
    if hostname.lower() != latency_hostname.lower():
        return CorrelationReasonCode.TARGET_MISMATCH
    if not _is_lookup_name(hostname):
        return CorrelationReasonCode.EVIDENCE_MISMATCH
    if Evidence("dns.query", "resolved", False, hostname) not in query.evidence:
        return CorrelationReasonCode.EVIDENCE_MISMATCH
    if not _dns_response_matches(response_finding, response, latency_hostname):
        return CorrelationReasonCode.EVIDENCE_MISMATCH
    if _same_name_has_address(context, hostname):
        return CorrelationReasonCode.COUNTER_EVIDENCE
    return None


def _dns(context, findings, _statuses, conclusions, limitations, evaluations):
    query = findings.get(("DNS_001", "dns.query"))
    candidates = []
    response_finding = None
    response = None
    for rule_id, status in DNS_RESPONSES:
        candidate = findings.get((rule_id, "dns.latency"))
        if candidate is not None:
            candidates.append(candidate)
            if response_finding is None:
                response_finding = candidate
                response = status
    if query is None or response_finding is None:
        _not_evaluated(evaluations, CORR_003_ID, query, *candidates)
        return
    if len(candidates) > 1:
        _withheld(
            evaluations, limitations, CORR_003_ID, CorrelationReasonCode.CONTRADICTORY_EVIDENCE, CORR_003_MULTIPLE,
            query, *candidates,
        )
        return
    reason_code = _dns_check(context, query, response_finding, response)
    if reason_code is not None:
        _withheld(evaluations, limitations, CORR_003_ID, reason_code, CORR_003_DISAGREE, query, response_finding)
        return
    _formed(evaluations, conclusions, _conclusion(
        CORR_003_ID,
        "The system name lookup returned no address, and the separate DNS query for the same name "
        "reported an unsuccessful outcome.",
        query, response_finding,
        "The system lookup uses NSS. The two operations can use different resolution paths and were collected separately.",
        "The observations concern one name. An NXDOMAIN response can be expected for a name that does not exist.",
    ), query, response_finding)


def _icmp_evidence_check(loss, errors, operation, name):
    """None when the two findings cite the same ICMP measurement, otherwise the reason code."""
    if loss.evidence != errors.evidence:
        return CorrelationReasonCode.EVIDENCE_MISMATCH
    fields = {}
    for item in loss.evidence:
        if item.operation_id != operation or item.target != name:
            return CorrelationReasonCode.TARGET_MISMATCH
        fields[item.field] = item.value
    sent = fields.get("packets_sent")
    received = fields.get("packets_received")
    error_count = fields.get("icmp_errors")
    if fields.get("collection_status") != COMPLETED:
        return CorrelationReasonCode.EVIDENCE_MISMATCH
    if type(sent) is not int or type(received) is not int or not 0 < received < sent:
        return CorrelationReasonCode.EVIDENCE_MISMATCH
    if type(error_count) is not int or error_count <= 0:
        return CorrelationReasonCode.EVIDENCE_MISMATCH
    return None


CORR_004_WITHHELD = "CORR_004 was withheld because the two findings did not cite the same ICMP measurement evidence."


def _icmp(_context, findings, _statuses, conclusions, limitations, evaluations):
    for name in PING_TARGETS:
        operation = "ping." + name
        correlation_id = "CORR_004." + name
        loss = findings.get(("NET_006", operation))
        errors = findings.get(("NET_009", operation))
        if loss is None or errors is None:
            _not_evaluated(evaluations, correlation_id, loss, errors)
            continue
        reason_code = _icmp_evidence_check(loss, errors, operation, name)
        if reason_code is not None:
            _withheld(evaluations, limitations, correlation_id, reason_code, CORR_004_WITHHELD, loss, errors)
            continue
        _formed(evaluations, conclusions, _conclusion(
            correlation_id,
            "The same ICMP measurement reported both partial Echo Reply loss and ping error events.",
            loss, errors,
            "The error count does not measure lost probes or identify why replies were missing.",
        ), loss, errors)


CORRELATION_RULES = (_route_link, _loopback, _dns, _icmp)


def correlate_findings(context: AnalysisContext, execution: RuleExecutionResult) -> tuple:
    """Return (conclusions, limitations, correlation_evaluations) in fixed order.

    Every candidate correlation gets exactly one CorrelationEvaluation (formed,
    withheld or not evaluated); a withheld reason code names the first failed check.
    Raises ValueError when the execution belongs to another snapshot than the context's.
    """
    if execution.snapshot_id != context.snapshot.snapshot_id:
        raise ValueError("the rule execution and the analysis context refer to different snapshots")
    findings = _finding_index(execution)
    statuses = {}
    for evaluation in execution.evaluations:
        if evaluation.target == "ipv4" and evaluation.rule_id in ("ROUTE_004", "ROUTE_005"):
            statuses[(evaluation.rule_id, evaluation.target)] = evaluation.status
    conclusions = []
    limitations = []
    evaluations = []
    for evaluate in CORRELATION_RULES:
        evaluate(context, findings, statuses, conclusions, limitations, evaluations)
    return tuple(conclusions), tuple(limitations), tuple(evaluations)
