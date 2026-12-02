"""ICMP rules: NET_001, NET_004, NET_005, NET_006 and NET_009.

NET_004 – Gateway ICMP No Response.

The rule uses only the gateway ping of the snapshot (operation ping.gateway).
It matches when a completed measurement sent packets, received no ICMP Echo
Reply and reports 100 % loss. That is all it shows: not a failed gateway or
router, a firewall, a broken internet connection or a local network outage.
ICMP error messages (icmp_errors) are also no Echo Replies and do not change
the outcome. Partial loss is not total no-response (NOT_MATCHED here).

The gateway ping targets the IPv4 default route gateway; when the collector
could not determine it, the issue code is dependency_unavailable. That is
INSUFFICIENT_DATA, not NOT_APPLICABLE: a missing gateway alone does not show
that the system needs none.
"""

from network_diagnostic.diagnostic_analysis.context import (
    AnalysisContext, Availability, availability_reason_code, ping_result, result_availability,
)
from network_diagnostic.diagnostic_analysis.evidence import ping_evidence
from network_diagnostic.diagnostic_analysis.models import (
    DiagnosticFinding, EvaluationReasonCode, EvaluationStatus, RuleEvaluation, RuleResult, Severity,
)

RULE_ID = "NET_004"
CATEGORY = "icmp"
PING_TARGET = "gateway"
TARGET = "ping.gateway"
FINDING_ID = "NET_004.gateway"
TITLE = "Gateway ICMP response not received"
DESCRIPTION = (
    "The gateway did not return any ICMP Echo Replies during the completed measurement. "
    "This observation alone does not establish a gateway failure or a general network outage."
)
FINDING_FIELDS = ("collection_status", "packets_sent", "packets_received", "packet_loss_percent")

UNUSABLE_REASONS = {
    Availability.TIME_BUDGET_EXHAUSTED: "The gateway ping was not started because the time budget ran out.",
    Availability.TIMEOUT: "The gateway ping was stopped by a timeout before it completed.",
    Availability.SOURCE_UNAVAILABLE: "The ping command was not available, so no gateway measurement exists.",
    Availability.PERMISSION_DENIED: "Permission to run ping was denied, so no gateway measurement exists.",
    Availability.DEPENDENCY_UNAVAILABLE: "The gateway ping target could not be determined.",
    Availability.FAILED: "The gateway ping did not produce a usable measurement.",
}


def _insufficient(reason: str, reason_code: EvaluationReasonCode) -> RuleResult:
    evaluation = RuleEvaluation(RULE_ID, EvaluationStatus.INSUFFICIENT_DATA, TARGET, reason, reason_code)
    return RuleResult(evaluations=(evaluation,))


def _not_applicable(reason: str, reason_code: EvaluationReasonCode) -> RuleResult:
    evaluation = RuleEvaluation(RULE_ID, EvaluationStatus.NOT_APPLICABLE, TARGET, reason, reason_code)
    return RuleResult(evaluations=(evaluation,))


def _finding_evidence(result) -> tuple:
    """Usability, packet counts and loss, plus the ICMP error count when reported."""
    items = []
    for item in ping_evidence(result):
        if item.field in FINDING_FIELDS:
            items.append(item)
        elif item.field == "icmp_errors" and item.value is not None:
            items.append(item)
    return tuple(items)


def evaluate_gateway_icmp_no_response(context: AnalysisContext) -> RuleResult:
    """NET_004: one evaluation of the gateway ping, target ping.gateway."""
    result = ping_result(context, PING_TARGET)
    availability = result_availability(result)
    if availability is Availability.NOT_PRESENT or availability is Availability.NOT_REQUESTED:
        return _not_applicable("The gateway ping was not requested.", availability_reason_code(availability))
    if availability is Availability.UNSUPPORTED:
        return _not_applicable(
            "The gateway ping is not supported on this platform.", availability_reason_code(availability),
        )
    if availability is not Availability.OBSERVED:
        # A ping result is either COMPLETED or has no value; no partial ping exists.
        return _insufficient(UNUSABLE_REASONS[availability], availability_reason_code(availability))

    value = result.value
    sent = value.packets_sent
    received = value.packets_received
    loss = value.packet_loss_percent
    if sent is None or received is None or loss is None:
        return _insufficient("The gateway ping did not report packet counts and loss.", EvaluationReasonCode.INCOMPLETE_DATA)
    if sent == 0:
        return _insufficient("The gateway ping sent no packets.", EvaluationReasonCode.INCOMPLETE_DATA)
    replied = received > 0
    if replied and loss >= 100:
        return _insufficient(
            "The gateway ping reported replies together with 100 % loss.", EvaluationReasonCode.INCONSISTENT_DATA,
        )
    if not replied and loss != 100:
        return _insufficient(
            "The gateway ping reported no replies without 100 % loss.", EvaluationReasonCode.INCONSISTENT_DATA,
        )
    if value.reachable is not None and value.reachable != replied:
        return _insufficient(
            "The gateway ping reachability contradicts its reply count.", EvaluationReasonCode.INCONSISTENT_DATA,
        )
    if replied:
        return RuleResult(evaluations=(RuleEvaluation(RULE_ID, EvaluationStatus.NOT_MATCHED, TARGET),))

    finding = DiagnosticFinding(
        finding_id=FINDING_ID, rule_id=RULE_ID, category=CATEGORY, severity=Severity.WARNING,
        title=TITLE, description=DESCRIPTION, evidence=_finding_evidence(result), target=TARGET,
    )
    return RuleResult(
        evaluations=(RuleEvaluation(RULE_ID, EvaluationStatus.MATCHED, TARGET),), findings=(finding,),
    )


# --- Shared helpers of the other ICMP rules (NET_004 above does not use them) --------

RULE_LOOPBACK = "NET_001"
RULE_EXTERNAL = "NET_005"
RULE_PARTIAL_LOSS = "NET_006"
RULE_ICMP_ERRORS = "NET_009"

# Predefined snapshot ping targets (diagnostics/icmp/collector.py): localhost pings
# 127.0.0.1, internet pings 8.8.8.8 and google.com pings that hostname. These two
# are the only targets known to be external; gateway is a local next hop.
LOOPBACK_PING_TARGETS = ("localhost",)
EXTERNAL_PING_TARGETS = ("internet", "google.com")
ALL_PING_TARGETS = ("localhost", "gateway", "internet", "google.com")


def _operation_target(name: str) -> str:
    return "ping." + name


def _not_requested_fallback(rule_id: str) -> RuleResult:
    """No ping of the rule's targets is in the snapshot: one untargeted evaluation."""
    reason = "None of the ping targets used by this rule was requested."
    evaluation = RuleEvaluation(
        rule_id, EvaluationStatus.NOT_APPLICABLE, None, reason, EvaluationReasonCode.NO_SUBJECT,
    )
    return RuleResult(evaluations=(evaluation,))


def _unusable_reason(availability, name: str) -> str:
    prefix = "The " + name + " ping "
    if availability is Availability.TIME_BUDGET_EXHAUSTED:
        return prefix + "was not started because the time budget ran out."
    if availability is Availability.TIMEOUT:
        return prefix + "was stopped by a timeout before it completed."
    if availability is Availability.SOURCE_UNAVAILABLE:
        return "The ping command was not available, so no " + name + " measurement exists."
    if availability is Availability.PERMISSION_DENIED:
        return "Permission to run ping was denied, so no " + name + " measurement exists."
    if availability is Availability.DEPENDENCY_UNAVAILABLE:
        return prefix + "target could not be determined."
    return prefix + "did not produce a usable measurement."


def _precheck(rule_id: str, name: str, result):
    """An evaluation when the ping is not a usable measurement, otherwise None."""
    target = _operation_target(name)
    availability = result_availability(result)
    if availability is Availability.NOT_PRESENT or availability is Availability.NOT_REQUESTED:
        return RuleEvaluation(
            rule_id, EvaluationStatus.NOT_APPLICABLE, target, "The " + name + " ping was not requested.",
            availability_reason_code(availability))
    if availability is Availability.UNSUPPORTED:
        return RuleEvaluation(
            rule_id, EvaluationStatus.NOT_APPLICABLE, target, "The " + name + " ping is not supported on this platform.",
            availability_reason_code(availability))
    if availability is not Availability.OBSERVED:
        return RuleEvaluation(
            rule_id, EvaluationStatus.INSUFFICIENT_DATA, target, _unusable_reason(availability, name),
            availability_reason_code(availability))
    return None


def _count_problem(value, name: str):
    """(reason, reason_code) when packet counts, loss and reachability are missing or contradict each other."""
    sent = value.packets_sent
    received = value.packets_received
    loss = value.packet_loss_percent
    prefix = "The " + name + " ping "
    if sent is None or received is None or loss is None:
        return prefix + "did not report packet counts and loss.", EvaluationReasonCode.INCOMPLETE_DATA
    if sent == 0:
        return prefix + "sent no packets.", EvaluationReasonCode.INCOMPLETE_DATA
    # Snapshot validation already rejects received > sent and a loss outside 0 to 100.
    if received == 0 and loss != 100:
        return prefix + "reported no replies without 100 % loss.", EvaluationReasonCode.INCONSISTENT_DATA
    if received > 0 and loss >= 100:
        return prefix + "reported replies together with 100 % loss.", EvaluationReasonCode.INCONSISTENT_DATA
    if received == sent and loss != 0:
        return prefix + "reported all replies together with packet loss.", EvaluationReasonCode.INCONSISTENT_DATA
    if received < sent and loss <= 0:
        return prefix + "reported missing replies without packet loss.", EvaluationReasonCode.INCONSISTENT_DATA
    if value.reachable is not None and value.reachable != (received > 0):
        return prefix + "reachability contradicts its reply count.", EvaluationReasonCode.INCONSISTENT_DATA
    return None


def _make_finding(rule_id: str, name: str, result, severity, title: str, description: str) -> DiagnosticFinding:
    return DiagnosticFinding(
        finding_id=rule_id + "." + name, rule_id=rule_id, category=CATEGORY, severity=severity,
        title=title, description=description, evidence=_finding_evidence(result), target=_operation_target(name),
    )


def _matched(rule_id: str, name: str, finding: DiagnosticFinding):
    return RuleEvaluation(rule_id, EvaluationStatus.MATCHED, _operation_target(name)), finding


# --- NET_001 and NET_005: total ICMP no response ------------------------------------

LOOPBACK_TITLE = "Loopback ICMP response not received"
LOOPBACK_DESCRIPTION = (
    "The loopback address 127.0.0.1 did not return any ICMP Echo Replies during the completed measurement. "
    "This observation alone does not establish the cause."
)
EXTERNAL_TITLE = "External ICMP response not received"
EXTERNAL_DESCRIPTION = (
    "The external ping target did not return any ICMP Echo Replies during the completed measurement. "
    "ICMP can be filtered or rate limited, so this observation alone does not show that the internet is down."
)


def _no_response_one(rule_id: str, name: str, result, title: str, description: str):
    """One (evaluation, finding or None) pair of a total no-response rule."""
    evaluation = _precheck(rule_id, name, result)
    if evaluation is not None:
        return evaluation, None
    target = _operation_target(name)
    value = result.value
    problem = _count_problem(value, name)
    if problem is not None:
        problem_text, problem_code = problem
        return RuleEvaluation(rule_id, EvaluationStatus.INSUFFICIENT_DATA, target, problem_text, problem_code), None
    if value.packets_received > 0:
        return RuleEvaluation(rule_id, EvaluationStatus.NOT_MATCHED, target), None
    finding = _make_finding(rule_id, name, result, Severity.WARNING, title, description)
    return _matched(rule_id, name, finding)


def _run_targets(context, rule_id: str, names: tuple, kind: str) -> RuleResult:
    """Evaluate every requested ping of names with the rule kind; absent pings are skipped."""
    evaluations = []
    findings = []
    for name in names:
        result = ping_result(context, name)
        if result is None:
            continue
        if kind == "loopback":
            evaluation, finding = _no_response_one(rule_id, name, result, LOOPBACK_TITLE, LOOPBACK_DESCRIPTION)
        elif kind == "external":
            evaluation, finding = _no_response_one(rule_id, name, result, EXTERNAL_TITLE, EXTERNAL_DESCRIPTION)
        elif kind == "partial_loss":
            evaluation, finding = _partial_loss_one(rule_id, name, result)
        else:
            evaluation, finding = _icmp_errors_one(rule_id, name, result)
        evaluations.append(evaluation)
        if finding is not None:
            findings.append(finding)
    if len(evaluations) == 0:
        return _not_requested_fallback(rule_id)
    return RuleResult(evaluations=tuple(evaluations), findings=tuple(findings))


def evaluate_loopback_icmp_no_response(context: AnalysisContext) -> RuleResult:
    """NET_001: the loopback ping (ping.localhost) completed with no Echo Reply at all."""
    return _run_targets(context, RULE_LOOPBACK, LOOPBACK_PING_TARGETS, "loopback")


def evaluate_external_icmp_no_response(context: AnalysisContext) -> RuleResult:
    """NET_005: a predefined external ping (internet, google.com) completed with no Echo Reply."""
    return _run_targets(context, RULE_EXTERNAL, EXTERNAL_PING_TARGETS, "external")


# --- NET_006: partial packet loss ---------------------------------------------------

PARTIAL_LOSS_TITLE = "Partial ICMP packet loss observed"
PARTIAL_LOSS_DESCRIPTION = (
    "Some ICMP Echo Requests received a reply and some did not during the completed measurement. "
    "The measurement is short and does not show where or why packets were lost."
)


def _partial_loss_one(rule_id: str, name: str, result):
    evaluation = _precheck(rule_id, name, result)
    if evaluation is not None:
        return evaluation, None
    target = _operation_target(name)
    value = result.value
    problem = _count_problem(value, name)
    if problem is not None:
        problem_text, problem_code = problem
        return RuleEvaluation(rule_id, EvaluationStatus.INSUFFICIENT_DATA, target, problem_text, problem_code), None
    if value.packets_received == 0 or value.packets_received == value.packets_sent:
        return RuleEvaluation(rule_id, EvaluationStatus.NOT_MATCHED, target), None
    # INFO: three Echo Requests are too few to weigh a partial loss (Tech Lead review, phase 16.4).
    finding = _make_finding(rule_id, name, result, Severity.INFO, PARTIAL_LOSS_TITLE, PARTIAL_LOSS_DESCRIPTION)
    return _matched(rule_id, name, finding)


def evaluate_partial_packet_loss(context: AnalysisContext) -> RuleResult:
    """NET_006: at least one reply and at least one lost packet, per requested ping target."""
    return _run_targets(context, RULE_PARTIAL_LOSS, ALL_PING_TARGETS, "partial_loss")


# --- NET_009: ICMP errors observed --------------------------------------------------

ICMP_ERRORS_TITLE = "ICMP error messages reported by ping"
ICMP_ERRORS_DESCRIPTION = (
    "The ping summary reported ICMP error messages during the completed measurement. "
    "ICMP error messages are not Echo Replies, and the summary does not identify the error type or the device."
)


def _icmp_errors_one(rule_id: str, name: str, result):
    evaluation = _precheck(rule_id, name, result)
    if evaluation is not None:
        return evaluation, None
    target = _operation_target(name)
    count = result.value.icmp_errors
    # None: the ping summary has no "+N errors" part, which is how ping reports none.
    if count is None or count <= 0:
        return RuleEvaluation(rule_id, EvaluationStatus.NOT_MATCHED, target), None
    # INFO: the error type and the reporting device are unknown (Tech Lead review, phase 16.4).
    finding = _make_finding(rule_id, name, result, Severity.INFO, ICMP_ERRORS_TITLE, ICMP_ERRORS_DESCRIPTION)
    return _matched(rule_id, name, finding)


def evaluate_icmp_errors_observed(context: AnalysisContext) -> RuleResult:
    """NET_009: the ping summary reports at least one ICMP error message, per requested target."""
    return _run_targets(context, RULE_ICMP_ERRORS, ALL_PING_TARGETS, "icmp_errors")
