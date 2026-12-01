"""Correlate validated findings without producing new observations.

The report builder calls this after execute_rules has verified every finding,
evaluation and evidence reference. Snapshot sections are consulted only to
check identities and context that can contradict a proposed correlation.
"""

from ipaddress import ip_address

from network_diagnostic.common.exceptions import ValidationError
from network_diagnostic.common.validation import validate_host
from network_diagnostic.diagnostic_analysis.context import (
    AnalysisContext, address_lookup_result, is_field_usable, is_usable,
)
from network_diagnostic.diagnostic_analysis.engine import RuleExecutionResult
from network_diagnostic.diagnostic_analysis.models import (
    DiagnosticConclusion, EvaluationStatus, Evidence, EvidenceStrength,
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


def _route_link(_context, findings, statuses, conclusions, limitations):
    route = findings.get(("ROUTE_001", "ipv4"))
    if route is None:
        return
    for item in route.evidence:
        if item.operation_id != "routing" or item.field != "interface":
            continue
        link = findings.get(("IFACE_001", item.value))
        if link is None:
            continue
        if (
            Evidence("routing", "default_route_inventory_complete", True, "ipv4") not in route.evidence
            or Evidence("routing", "recognized_unicast_default_count", 1, "ipv4") not in route.evidence
            or Evidence("routing", "dead", False, item.target) not in route.evidence
            or statuses.get(("ROUTE_004", "ipv4")) is not EvaluationStatus.NOT_MATCHED
            or statuses.get(("ROUTE_005", "ipv4")) is EvaluationStatus.MATCHED
            or Evidence("interface_statistics", "lower_up", False, item.value) not in link.evidence
        ):
            limitations.append(
                "CORR_001 was withheld because the route or interface evidence was incomplete or inconsistent.",
            )
            return
        conclusions.append(_conclusion(
            "CORR_001.ipv4",
            "The captured IPv4 default route references an interface reported without an active lower link.",
            route, link, SEPARATE_COLLECTIONS,
            "The snapshot does not show which route a packet used or the cause of the reported link state.",
        ))
        return


def _loopback_identity(snapshot):
    addresses = snapshot.local_addresses
    links = snapshot.interface_statistics
    if addresses is None or addresses.status is not CollectionStatus.COMPLETED or not is_field_usable(links, "interfaces"):
        return False
    address_interface = None
    lo_index = None
    for interface in addresses.value.interfaces:
        name = interface.interface_name
        if name == "lo":
            if lo_index is not None:
                return False
            lo_index = interface.interface_index
        for address in interface.addresses:
            if address.family == 4 and address.address == "127.0.0.1":
                if address_interface is not None:
                    return False
                address_interface = (name, interface.interface_index)
    if address_interface != ("lo", lo_index):
        return False
    for interface in links.value.interfaces:
        if interface.interface_name == "lo" and interface.interface_index == lo_index:
            return True
    return False


def _loopback(context, findings, _statuses, conclusions, limitations):
    link = findings.get(("IFACE_003", "lo"))
    ping = findings.get(("NET_001", "ping.localhost"))
    if link is None or ping is None:
        return
    if (
        Evidence("interface_statistics", "administrative_up", False, "lo") not in link.evidence
        or Evidence("ping.localhost", "packets_received", 0, "localhost", "packets") not in ping.evidence
        or not _loopback_identity(context.snapshot)
    ):
        limitations.append("CORR_002 was withheld because the IPv4 loopback probe and link could not be tied to the same address.")
        return
    conclusions.append(_conclusion(
        "CORR_002.localhost",
        "The interface recorded with the IPv4 loopback probe address was administratively down, "
        "and the probe received no Echo Replies.",
        link, ping, SEPARATE_COLLECTIONS,
        "The probe does not establish a cause or the state of other loopback traffic.",
    ))


def _same_name_has_address(context, hostname):
    lookup = address_lookup_result(context, hostname)
    # Validated legacy lists agree with per-family results. A failed family
    # has an empty list, including in an otherwise usable partial result.
    return is_usable(lookup) and bool(lookup.value.ipv4_addresses or lookup.value.ipv6_addresses)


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


def _dns(context, findings, _statuses, conclusions, limitations):
    query = findings.get(("DNS_001", "dns.query"))
    if query is None:
        return
    response_finding = None
    response = None
    for rule_id, status in DNS_RESPONSES:
        candidate = findings.get((rule_id, "dns.latency"))
        if candidate is not None:
            if response_finding is not None:
                limitations.append("CORR_003 was withheld because multiple DNS outcomes were reported for one query.")
                return
            response_finding = candidate
            response = status
    if response_finding is None:
        return
    hostname = context.snapshot.dns_query.target
    if (
        hostname != context.snapshot.dns_latency.target
        or not _is_lookup_name(hostname)
        or Evidence("dns.query", "resolved", False, hostname) not in query.evidence
        or not _dns_response_matches(response_finding, response, hostname)
        or _same_name_has_address(context, hostname)
    ):
        limitations.append("CORR_003 was withheld because the lookup names or reported outcomes did not agree.")
        return
    conclusions.append(_conclusion(
        "CORR_003.name_lookup",
        "The system name lookup returned no address, and the separate DNS query for the same name "
        "reported an unsuccessful outcome.",
        query, response_finding,
        "The system lookup uses NSS. The two operations can use different resolution paths and were collected separately.",
        "The observations concern one name. An NXDOMAIN response can be expected for a name that does not exist.",
    ))


def _icmp_evidence_matches(loss, errors, operation, name):
    if loss.evidence != errors.evidence:
        return False
    fields = {}
    for item in loss.evidence:
        if item.operation_id != operation or item.target != name:
            return False
        fields[item.field] = item.value
    sent = fields.get("packets_sent")
    received = fields.get("packets_received")
    error_count = fields.get("icmp_errors")
    return (
        fields.get("collection_status") == COMPLETED
        and type(sent) is int and type(received) is int and 0 < received < sent
        and type(error_count) is int and error_count > 0
    )


def _icmp(_context, findings, _statuses, conclusions, limitations):
    for name in PING_TARGETS:
        operation = "ping." + name
        loss = findings.get(("NET_006", operation))
        errors = findings.get(("NET_009", operation))
        if loss is None or errors is None:
            continue
        if not _icmp_evidence_matches(loss, errors, operation, name):
            reason = "CORR_004 was withheld because the two findings did not cite the same ICMP measurement evidence."
            if reason not in limitations:
                limitations.append(reason)
            continue
        conclusions.append(_conclusion(
            "CORR_004." + name,
            "The same ICMP measurement reported both partial Echo Reply loss and ICMP error messages.",
            loss, errors,
            "The short measurement does not identify the device that reported the errors or why replies were missing.",
        ))


CORRELATION_RULES = (_route_link, _loopback, _dns, _icmp)


def correlate_findings(context: AnalysisContext, execution: RuleExecutionResult) -> tuple:
    """Return conclusions and correlation limitations in fixed order."""
    findings = _finding_index(execution)
    statuses = {}
    for evaluation in execution.evaluations:
        if evaluation.target == "ipv4" and evaluation.rule_id in ("ROUTE_004", "ROUTE_005"):
            statuses[(evaluation.rule_id, evaluation.target)] = evaluation.status
    conclusions = []
    limitations = []
    for evaluate in CORRELATION_RULES:
        evaluate(context, findings, statuses, conclusions, limitations)
    return tuple(conclusions), tuple(limitations)
