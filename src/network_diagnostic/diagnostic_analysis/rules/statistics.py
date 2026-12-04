"""LINK_001 to LINK_004 – cumulative interface error and drop counters.

The rules read the kernel counters of the interface statistics section
(`ip -j -s link show`): rx.errors, tx.errors, rx.dropped and tx.dropped. A
counter above zero is reported as a historical observation: the kernel has
counted that many events since the counter was last reset (driver load,
interface creation or reboot). One snapshot does not show when the events
happened, so the value is not a current error, an active fault, a loss
percentage or a rate, and it does not identify a cause such as a failing
NIC or cable, congestion or malicious traffic. No threshold is applied and
nothing is computed from the counters.

Outcome per interface (target: the interface name):
- MATCHED: the counter is reported and greater than zero. One INFO finding.
- NOT_MATCHED: the counter is reported and zero (a measured value).
- INSUFFICIENT_DATA: the interface has no counters, or the counter is missing
  or was invalid (a field issue of a PARTIAL result). Missing is never zero.

When the section as a whole cannot be evaluated, the rule returns one
evaluation with the target "interface_statistics": INSUFFICIENT_DATA when the
collection failed, timed out, was skipped or the interface names are not
unique, NOT_APPLICABLE when the section is absent from an older snapshot, was
not requested, is unsupported or reports no interfaces. Technical collection
failures are reported only by the SYS rules.

Counters with the source "stats" are 32-bit values that can wrap around; the
finding evidence includes the statistics source of the interface.
"""

from network_diagnostic.diagnostic_analysis.context import (
    AnalysisContext, Availability, availability_reason_code, is_usable, result_availability,
)
from network_diagnostic.diagnostic_analysis.evidence import interface_statistics_evidence
from network_diagnostic.diagnostic_analysis.models import (
    DiagnosticFinding, EvaluationReasonCode, EvaluationStatus, RuleEvaluation, RuleResult, Severity,
)

CATEGORY = "link"
SECTION_TARGET = "interface_statistics"
OPERATION_ID = "interface_statistics"

RX_ERRORS_RULE_ID = "LINK_001"
TX_ERRORS_RULE_ID = "LINK_002"
RX_DROPS_RULE_ID = "LINK_003"
TX_DROPS_RULE_ID = "LINK_004"

COUNTER_NOTE = (
    "The counter is cumulative since it was last reset. It does not show when the events happened, "
    "whether they are still happening, a loss percentage or the cause."
)

UNUSABLE_REASONS = {
    Availability.TIME_BUDGET_EXHAUSTED: "Interface statistics were not collected because the time budget ran out.",
    Availability.TIMEOUT: "Interface statistics collection was stopped by a timeout.",
    Availability.SOURCE_UNAVAILABLE: "The command for interface statistics was not available.",
    Availability.PERMISSION_DENIED: "Permission to read interface statistics was denied.",
    Availability.DEPENDENCY_UNAVAILABLE: "Interface statistics depend on an observation that is not available.",
    Availability.FAILED: "Interface statistics collection did not produce usable data.",
}


def _section_evaluation(
    rule_id: str, status: EvaluationStatus, reason: str, reason_code: EvaluationReasonCode,
) -> RuleResult:
    evaluation = RuleEvaluation(rule_id, status, SECTION_TARGET, reason, reason_code)
    return RuleResult(evaluations=(evaluation,))


def _has_duplicate_names(interfaces) -> bool:
    seen = set()
    for interface in interfaces:
        if interface.interface_name in seen:
            return True
        seen.add(interface.interface_name)
    return False


def _evidence_by_name(result) -> dict:
    """The snapshot evidence of the section grouped by interface name, in evidence order."""
    grouped = {}
    for item in interface_statistics_evidence(result):
        if item.operation_id != OPERATION_ID or item.target is None:
            continue
        if item.target not in grouped:
            grouped[item.target] = []
        grouped[item.target].append(item)
    return grouped


def _finding_evidence(grouped: dict, name: str, counter_field: str) -> tuple:
    """The counter and the statistics source of one interface, taken from the snapshot evidence."""
    items = []
    for item in grouped.get(name, ()):
        if item.field == counter_field or item.field == "statistics_source":
            items.append(item)
    return tuple(items)


def _evaluate_counter(
    context: AnalysisContext, rule_id: str, direction: str, counter: str, title: str, description: str,
) -> RuleResult:
    result = context.snapshot.interface_statistics
    availability = result_availability(result)
    if availability is Availability.NOT_PRESENT:
        return _section_evaluation(
            rule_id, EvaluationStatus.NOT_APPLICABLE, "The snapshot has no interface statistics section.",
            availability_reason_code(availability),
        )
    if availability is Availability.NOT_REQUESTED:
        return _section_evaluation(
            rule_id, EvaluationStatus.NOT_APPLICABLE, "Interface statistics were not requested.",
            availability_reason_code(availability),
        )
    if availability is Availability.UNSUPPORTED:
        return _section_evaluation(
            rule_id, EvaluationStatus.NOT_APPLICABLE, "Interface statistics are not supported on this platform.",
            availability_reason_code(availability),
        )
    if not is_usable(result):
        return _section_evaluation(
            rule_id, EvaluationStatus.INSUFFICIENT_DATA, UNUSABLE_REASONS[availability],
            availability_reason_code(availability),
        )

    interfaces = result.value.interfaces
    if not interfaces:
        return _section_evaluation(
            rule_id, EvaluationStatus.NOT_APPLICABLE, "The interface statistics report no interfaces.",
            EvaluationReasonCode.NO_SUBJECT,
        )
    if _has_duplicate_names(interfaces):
        return _section_evaluation(
            rule_id, EvaluationStatus.INSUFFICIENT_DATA,
            "The interface statistics contain duplicate interface names, so counters cannot be assigned.",
            EvaluationReasonCode.INCONSISTENT_DATA,
        )

    counter_field = direction + "." + counter
    evaluations = []
    findings = []
    # Built once, and only when a finding needs it.
    evidence_by_name = None
    position = 0
    for interface in interfaces:
        position += 1
        name = interface.interface_name
        counters = interface.rx
        if direction == "tx":
            counters = interface.tx
        if counters is None:
            evaluations.append(RuleEvaluation(
                rule_id, EvaluationStatus.INSUFFICIENT_DATA, name,
                "The interface reported no " + direction + " counters.", EvaluationReasonCode.INCOMPLETE_DATA,
            ))
            continue
        value = counters.errors
        if counter == "dropped":
            value = counters.dropped
        if value is None:
            evaluations.append(RuleEvaluation(
                rule_id, EvaluationStatus.INSUFFICIENT_DATA, name,
                "The " + counter_field + " counter was not reported or was invalid.",
                EvaluationReasonCode.INCOMPLETE_DATA,
            ))
            continue
        if value == 0:
            evaluations.append(RuleEvaluation(rule_id, EvaluationStatus.NOT_MATCHED, name))
            continue

        evaluations.append(RuleEvaluation(rule_id, EvaluationStatus.MATCHED, name))
        if evidence_by_name is None:
            evidence_by_name = _evidence_by_name(result)
        text = description + " Reported value: " + str(value) + " packets. " + COUNTER_NOTE
        if interface.statistics_source == "stats":
            text = text + " The counter is a 32-bit value that can wrap around."
        findings.append(DiagnosticFinding(
            finding_id=rule_id + "." + str(position), rule_id=rule_id, category=CATEGORY,
            severity=Severity.INFO, title=title, description=text,
            evidence=_finding_evidence(evidence_by_name, name, counter_field), target=name,
        ))
    return RuleResult(evaluations=tuple(evaluations), findings=tuple(findings))


def evaluate_rx_errors_observed(context: AnalysisContext) -> RuleResult:
    """LINK_001: receive error counter greater than zero, one evaluation per interface."""
    return _evaluate_counter(
        context, RX_ERRORS_RULE_ID, "rx", "errors", "Receive errors counted on interface",
        "The kernel counted receive errors on this interface.",
    )


def evaluate_tx_errors_observed(context: AnalysisContext) -> RuleResult:
    """LINK_002: transmit error counter greater than zero, one evaluation per interface."""
    return _evaluate_counter(
        context, TX_ERRORS_RULE_ID, "tx", "errors", "Transmit errors counted on interface",
        "The kernel counted transmit errors on this interface.",
    )


def evaluate_rx_drops_observed(context: AnalysisContext) -> RuleResult:
    """LINK_003: receive drop counter greater than zero, one evaluation per interface."""
    return _evaluate_counter(
        context, RX_DROPS_RULE_ID, "rx", "dropped", "Receive drops counted on interface",
        "The kernel counted dropped received packets on this interface.",
    )


def evaluate_tx_drops_observed(context: AnalysisContext) -> RuleResult:
    """LINK_004: transmit drop counter greater than zero, one evaluation per interface."""
    return _evaluate_counter(
        context, TX_DROPS_RULE_ID, "tx", "dropped", "Transmit drops counted on interface",
        "The kernel counted dropped transmitted packets on this interface.",
    )
