"""DNS Analysis: DNS_001, DNS_002, DNS_004, DNS_005, DNS_006, DNS_007 and DNS_008.

The rules read only structured observations of the snapshot: the system
resolver query (dns.query, getent hosts), the dig response (dns.latency), the
per-family address lookups (dns.addresses:<hostname>) and the resolver
configuration (dns_configuration). Raw output and free-form error text are
never read.

- DNS_001 Name Lookup Returned No Address: dns.query completed with
  resolved False. getent uses the name service switch, not necessarily DNS, and
  an empty result is never read as NXDOMAIN.
- DNS_002 DNS Response Not Received: dns.latency failed with the measurement
  outcome dns_no_response. It is not a command timeout or a missing tool.
- DNS_004 Resolver Configuration Limitation: a usable resolver configuration
  with an observed empty nameserver list, or with more retained entries than glibc uses.
  Local stub resolvers (127.0.0.53), per-link DNS and split DNS are not
  limitations, and a configured server is never the upstream of a query.
- DNS_005, DNS_006, DNS_007: dig reported the response status NXDOMAIN,
  SERVFAIL or REFUSED. Only the status is reported, never its cause.
- DNS_008 Address Family Lookup Failure: a completed lookup of one address
  family returned no address. IPv4 and IPv6 are kept apart; either family may
  legitimately have no address, which does not establish a network fault.

DNS_003 (elevated response time) is not implemented: the snapshot holds no
accepted comparison basis for a DNS response time.

Technical collection failures (missing or untrusted tools, permission, timeout,
parsing, time budget) are reported by SYS_001 to SYS_005. These rules give
INSUFFICIENT_DATA for them and never a DNS finding. NOERROR without answers is
a normal response and no technical failure.
"""

from network_diagnostic.diagnostic_analysis.context import (
    AnalysisContext, Availability, availability_reason_code, field_availability, is_usable, issue_codes,
    result_availability,
)
from network_diagnostic.diagnostic_analysis.evidence import (
    address_lookup_evidence, dns_configuration_evidence, dns_latency_evidence, dns_query_evidence,
)
from network_diagnostic.diagnostic_analysis.models import (
    DiagnosticFinding, EvaluationReasonCode, EvaluationStatus, RuleEvaluation, RuleResult, Severity,
)
from network_diagnostic.snapshot.status import CollectionStatus

CATEGORY = "dns"
QUERY_TARGET = "dns.query"
LATENCY_TARGET = "dns.latency"
CONFIGURATION_TARGET = "dns_configuration"
NO_RESPONSE_CODE = "dns_no_response"
# glibc uses at most this many nameserver entries of resolv.conf (MAXNS).
GLIBC_NAMESERVER_LIMIT = 3

DNS_001 = "DNS_001"
DNS_002 = "DNS_002"
DNS_004 = "DNS_004"
DNS_005 = "DNS_005"
DNS_006 = "DNS_006"
DNS_007 = "DNS_007"
DNS_008 = "DNS_008"

QUERY_FIELDS = ("collection_status", "resolved", "ip_address")
STATUS_FIELDS = ("collection_status", "dns_status", "resolved", "answer_count")
CONFIGURATION_FIELDS_EMPTY = ("collection_status", "resolv_conf_source", "nameserver_count", "rejected_nameserver_count")
CONFIGURATION_FIELDS_LIMIT = ("collection_status", "resolv_conf_source", "nameserver_count")

# Why a result cannot be evaluated: "<subject> " + one of these texts.
UNUSABLE_REASONS = {
    Availability.TIME_BUDGET_EXHAUSTED: " was not started because the time budget ran out.",
    Availability.TIMEOUT: " was stopped by a timeout before it completed.",
    Availability.SOURCE_UNAVAILABLE: " could not run because its command or file was not available.",
    Availability.PERMISSION_DENIED: " could not run because permission was denied.",
    Availability.DEPENDENCY_UNAVAILABLE: " could not run because a required observation was missing.",
    Availability.FAILED: " did not produce a usable observation.",
}


def _result(rule_id, status, target, reason, reason_code=None) -> RuleResult:
    """One evaluation; reason_code is required for INSUFFICIENT_DATA and NOT_APPLICABLE."""
    return RuleResult(evaluations=(RuleEvaluation(rule_id, status, target, reason, reason_code),))


def _not_evaluable(rule_id, target, result, subject) -> RuleResult:
    """INSUFFICIENT_DATA or NOT_APPLICABLE for a result without a usable value."""
    availability = result_availability(result)
    if availability is Availability.NOT_PRESENT or availability is Availability.NOT_REQUESTED:
        return _result(
            rule_id, EvaluationStatus.NOT_APPLICABLE, target, subject + " was not requested.",
            availability_reason_code(availability),
        )
    if availability is Availability.UNSUPPORTED:
        return _result(
            rule_id, EvaluationStatus.NOT_APPLICABLE, target, subject + " is not supported on this platform.",
            availability_reason_code(availability),
        )
    if availability is Availability.FAILED and NO_RESPONSE_CODE in issue_codes(result):
        return _result(
            rule_id, EvaluationStatus.INSUFFICIENT_DATA, target,
            "No DNS server replied, so the DNS response status is unknown.", EvaluationReasonCode.DNS_NO_RESPONSE,
        )
    return _result(
        rule_id, EvaluationStatus.INSUFFICIENT_DATA, target, subject + UNUSABLE_REASONS[availability],
        availability_reason_code(availability),
    )


def _select(evidence, fields) -> tuple:
    """The evidence items of the given fields, in builder order."""
    items = []
    for item in evidence:
        if item.field in fields:
            items.append(item)
    return tuple(items)


def _matched(rule_id, target, finding) -> RuleResult:
    return RuleResult(
        evaluations=(RuleEvaluation(rule_id, EvaluationStatus.MATCHED, target),), findings=(finding,),
    )


# --- DNS_001 -------------------------------------------------------------------------

DNS_001_TITLE = "Name lookup returned no address"
DNS_001_DESCRIPTION = (
    "The system name lookup (getent hosts) completed without returning an address for the checked hostname. "
    "The lookup uses the name service switch and not necessarily DNS, so this observation alone does not "
    "show a DNS NXDOMAIN response or an unreachable DNS server."
)


def evaluate_name_lookup_no_address(context: AnalysisContext) -> RuleResult:
    """DNS_001: the system resolver query completed and returned no address."""
    result = context.snapshot.dns_query
    subject = "The system name lookup"
    if not is_usable(result):
        return _not_evaluable(DNS_001, QUERY_TARGET, result, subject)
    resolved = result.value.resolved
    address = result.value.ip_address
    if resolved is None:
        return _result(
            DNS_001, EvaluationStatus.INSUFFICIENT_DATA, QUERY_TARGET,
            "The system name lookup did not report whether the name was resolved.",
            EvaluationReasonCode.INCOMPLETE_DATA,
        )
    if resolved and address is None:
        return _result(
            DNS_001, EvaluationStatus.INSUFFICIENT_DATA, QUERY_TARGET,
            "The system name lookup reported a resolved name without an address.",
            EvaluationReasonCode.INCONSISTENT_DATA,
        )
    if not resolved and address is not None:
        return _result(
            DNS_001, EvaluationStatus.INSUFFICIENT_DATA, QUERY_TARGET,
            "The system name lookup reported an address for a name that it did not resolve.",
            EvaluationReasonCode.INCONSISTENT_DATA,
        )
    if resolved:
        return _result(DNS_001, EvaluationStatus.NOT_MATCHED, QUERY_TARGET, None)
    finding = DiagnosticFinding(
        finding_id="DNS_001.query", rule_id=DNS_001, category=CATEGORY, severity=Severity.WARNING,
        title=DNS_001_TITLE, description=DNS_001_DESCRIPTION,
        evidence=_select(dns_query_evidence(result), QUERY_FIELDS), target=QUERY_TARGET,
    )
    return _matched(DNS_001, QUERY_TARGET, finding)


# --- DNS_002 -------------------------------------------------------------------------

DNS_002_TITLE = "DNS response not received"
DNS_002_DESCRIPTION = (
    "No DNS server replied to the dig query during the measurement. This is a result of the query itself, "
    "separate from a missing or timed-out dig command, and it does not show which server was asked or why "
    "no reply arrived."
)


def evaluate_dns_response_not_received(context: AnalysisContext) -> RuleResult:
    """DNS_002: dig reported that no DNS server replied (issue code dns_no_response)."""
    result = context.snapshot.dns_latency
    if is_usable(result):
        return _result(DNS_002, EvaluationStatus.NOT_MATCHED, LATENCY_TARGET, None)
    if result.status is not CollectionStatus.FAILED or NO_RESPONSE_CODE not in issue_codes(result):
        return _not_evaluable(DNS_002, LATENCY_TARGET, result, "The DNS response measurement")
    finding = DiagnosticFinding(
        finding_id="DNS_002.latency", rule_id=DNS_002, category=CATEGORY, severity=Severity.WARNING,
        title=DNS_002_TITLE, description=DNS_002_DESCRIPTION,
        evidence=dns_latency_evidence(result), target=LATENCY_TARGET,
    )
    return _matched(DNS_002, LATENCY_TARGET, finding)


# --- DNS_005, DNS_006, DNS_007 -------------------------------------------------------


def _response_status_result(context, rule_id, status_text, severity, finding_id, title, description) -> RuleResult:
    """One rule for one dig response status; the status is reported, never its cause."""
    result = context.snapshot.dns_latency
    if not is_usable(result):
        return _not_evaluable(rule_id, LATENCY_TARGET, result, "The DNS response measurement")
    observed = result.value.dns_status
    if observed is None:
        return _result(
            rule_id, EvaluationStatus.INSUFFICIENT_DATA, LATENCY_TARGET,
            "The DNS response measurement did not report a response status.",
            EvaluationReasonCode.INCOMPLETE_DATA,
        )
    if observed != status_text:
        return _result(rule_id, EvaluationStatus.NOT_MATCHED, LATENCY_TARGET, None)
    finding = DiagnosticFinding(
        finding_id=finding_id, rule_id=rule_id, category=CATEGORY, severity=severity,
        title=title, description=description,
        evidence=_select(dns_latency_evidence(result), STATUS_FIELDS), target=LATENCY_TARGET,
    )
    return _matched(rule_id, LATENCY_TARGET, finding)


def evaluate_nxdomain_response(context: AnalysisContext) -> RuleResult:
    """DNS_005: dig reported NXDOMAIN; a normal answer for a name that does not exist."""
    return _response_status_result(
        context, DNS_005, "NXDOMAIN", Severity.INFO, "DNS_005.latency", "NXDOMAIN response received",
        "The DNS response status for the queried name was NXDOMAIN, which means that the queried DNS data "
        "has no such name. This can be a normal answer for a name that is not registered.",
    )


def evaluate_servfail_response(context: AnalysisContext) -> RuleResult:
    """DNS_006: dig reported SERVFAIL; the cause is not part of the observation."""
    return _response_status_result(
        context, DNS_006, "SERVFAIL", Severity.WARNING, "DNS_006.latency", "SERVFAIL response received",
        "A DNS server replied to the query with the response status SERVFAIL. "
        "The response status alone does not identify the reason.",
    )


def evaluate_refused_response(context: AnalysisContext) -> RuleResult:
    """DNS_007: dig reported REFUSED; the cause is not part of the observation."""
    return _response_status_result(
        context, DNS_007, "REFUSED", Severity.WARNING, "DNS_007.latency", "REFUSED response received",
        "A DNS server replied to the query with the response status REFUSED. "
        "The response status alone does not identify the reason.",
    )


# --- DNS_004 -------------------------------------------------------------------------

DNS_004_EMPTY_TITLE = "No nameserver entry in resolver configuration"
DNS_004_EMPTY_DESCRIPTION = (
    "The resolv.conf file that was read has no nameserver entry, and no nameserver entries were rejected. "
    "The GNU C library defaults to a nameserver on the local machine in this configuration. "
    "This observation alone does not show which servers the system resolver uses or establish a DNS failure."
)
DNS_004_LIMIT_TITLE = "Nameserver entries beyond the resolver limit"
DNS_004_LIMIT_DESCRIPTION = (
    "The resolv.conf file lists more nameserver entries than the GNU C library uses (the first three). "
    "The entries beyond the third are not used by that library."
)


def evaluate_resolver_configuration_limitation(context: AnalysisContext) -> RuleResult:
    """DNS_004: a bounded limitation in a usable resolv.conf observation."""
    result = context.snapshot.dns_configuration
    if not is_usable(result):
        return _not_evaluable(DNS_004, CONFIGURATION_TARGET, result, "The resolver configuration read")
    count = len(result.value.nameservers)
    if count <= GLIBC_NAMESERVER_LIMIT and field_availability(result, "nameservers") is not Availability.OBSERVED:
        return _result(
            DNS_004, EvaluationStatus.INSUFFICIENT_DATA, CONFIGURATION_TARGET,
            "Some nameserver entries were rejected, so their absence or total usable count cannot be established.",
            EvaluationReasonCode.INCOMPLETE_DATA,
        )
    evidence = dns_configuration_evidence(result)
    findings = []
    if count == 0:
        findings.append(DiagnosticFinding(
            finding_id="DNS_004.no_nameserver", rule_id=DNS_004, category=CATEGORY, severity=Severity.INFO,
            title=DNS_004_EMPTY_TITLE, description=DNS_004_EMPTY_DESCRIPTION,
            evidence=_select(evidence, CONFIGURATION_FIELDS_EMPTY), target=CONFIGURATION_TARGET,
            discriminator="no_nameserver",
        ))
    if count > GLIBC_NAMESERVER_LIMIT:
        findings.append(DiagnosticFinding(
            finding_id="DNS_004.nameserver_limit", rule_id=DNS_004, category=CATEGORY, severity=Severity.INFO,
            title=DNS_004_LIMIT_TITLE, description=DNS_004_LIMIT_DESCRIPTION,
            evidence=_select(evidence, CONFIGURATION_FIELDS_LIMIT), target=CONFIGURATION_TARGET,
            discriminator="nameserver_limit",
        ))
    if not findings:
        return _result(DNS_004, EvaluationStatus.NOT_MATCHED, CONFIGURATION_TARGET, None)
    return RuleResult(
        evaluations=(RuleEvaluation(DNS_004, EvaluationStatus.MATCHED, CONFIGURATION_TARGET),),
        findings=tuple(findings),
    )


# --- DNS_008 -------------------------------------------------------------------------

DNS_008_IPV4_TITLE = "IPv4 address lookup returned no address"
DNS_008_IPV4_DESCRIPTION = (
    "The completed IPv4 address lookup returned an empty address list. A name can legitimately have no "
    "IPv4 address, and this observation does not indicate an IPv4 network fault."
)
DNS_008_IPV6_TITLE = "IPv6 address lookup returned no address"
DNS_008_IPV6_DESCRIPTION = (
    "The completed IPv6 address lookup returned an empty address list. A name without an IPv6 address "
    "is common and this observation does not indicate an IPv6 network fault."
)


def _family_finding(position, name, result) -> DiagnosticFinding:
    fields = ("collection_status", name + ".execution_status", name + ".address_count")
    title = DNS_008_IPV4_TITLE
    description = DNS_008_IPV4_DESCRIPTION
    if name == "ipv6":
        title = DNS_008_IPV6_TITLE
        description = DNS_008_IPV6_DESCRIPTION
    return DiagnosticFinding(
        finding_id=DNS_008 + "." + str(position) + "." + name, rule_id=DNS_008, category=CATEGORY,
        severity=Severity.INFO, title=title, description=description,
        evidence=_select(address_lookup_evidence(result), fields), target=result.operation_id,
        discriminator=name,
    )


def _evaluate_address_lookup(position, result) -> tuple:
    """Return (evaluation, findings) of one hostname; the families are checked apart."""
    target = result.operation_id
    subject = "The address lookup"
    if not is_usable(result):
        outcome = _not_evaluable(DNS_008, target, result, subject)
        return outcome.evaluations[0], []
    value = result.value
    if value.ipv4 is None or value.ipv6 is None:
        reason = "The address lookup has no per-family results."
        return RuleEvaluation(
            DNS_008, EvaluationStatus.INSUFFICIENT_DATA, target, reason, EvaluationReasonCode.INCOMPLETE_DATA,
        ), []

    findings = []
    unevaluated = False
    for name, family in (("ipv4", value.ipv4), ("ipv6", value.ipv6)):
        if field_availability(result, name) is not Availability.OBSERVED or family.addresses is None:
            unevaluated = True
        elif len(family.addresses) == 0:
            findings.append(_family_finding(position, name, result))
    if findings:
        return RuleEvaluation(DNS_008, EvaluationStatus.MATCHED, target), findings
    if unevaluated:
        reason = "An address family lookup did not complete, so its addresses are unknown."
        return RuleEvaluation(
            DNS_008, EvaluationStatus.INSUFFICIENT_DATA, target, reason, EvaluationReasonCode.INCOMPLETE_DATA,
        ), []
    return RuleEvaluation(DNS_008, EvaluationStatus.NOT_MATCHED, target), []


def evaluate_address_family_lookup_failure(context: AnalysisContext) -> RuleResult:
    """DNS_008: per hostname, a completed family lookup with no address (IPv4 and IPv6 apart)."""
    results = context.snapshot.dns_addresses
    if not results:
        return _result(
            DNS_008, EvaluationStatus.NOT_APPLICABLE, None, "No address lookup was requested.",
            EvaluationReasonCode.NOT_REQUESTED,
        )
    evaluations = []
    findings = []
    position = 0
    for result in results:
        position += 1
        evaluation, found = _evaluate_address_lookup(position, result)
        evaluations.append(evaluation)
        for finding in found:
            findings.append(finding)
    return RuleResult(evaluations=tuple(evaluations), findings=tuple(findings))
