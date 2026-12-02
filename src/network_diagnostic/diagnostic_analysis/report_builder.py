"""The public analysis interface: one validated snapshot in, one AnalysisReport out.

analyze_snapshot() is the entry point for the service layer, a future GUI and
other Python code. It validates the snapshot, builds the analysis context, runs
the fixed production ruleset through the rule execution engine, correlates
its validated results and assembles the AnalysisReport.

Responsibilities stay apart: the rules recognise situations, the engine runs
them and checks every result (rule ids, MATCHED evaluations with their
findings, unique finding ids, evidence taken from the snapshot, no snapshot
modification), and the correlation layer links findings by their identifiers.
The report keeps every evaluation and finding unchanged and in engine order.
Conclusions describe limited relationships between observations. An empty
conclusions tuple does not establish a healthy or secure network.

limitations describe what the analysis did not cover: first the general scope
of the analysis, then the ruleset's own scope, then what is missing in this
snapshot. The reason of a single evaluation stays in that RuleEvaluation and
is not repeated here.

Nothing here runs commands, reads files, uses the network, time, randomness or
threads, or modifies the snapshot. Invalid snapshots and rule results raise
ValueError; exceptions raised by a rule propagate, so a programming error never
becomes an empty report.
"""

from network_diagnostic.diagnostic_analysis.context import (
    AnalysisContext, Availability, build_analysis_context, operation_results, result_availability,
)
from network_diagnostic.diagnostic_analysis.correlation import correlate_findings
from network_diagnostic.diagnostic_analysis.engine import execute_rules
from network_diagnostic.diagnostic_analysis.models import AnalysisReport, EvaluationStatus
from network_diagnostic.diagnostic_analysis.rules import ANALYSIS_RULES, RULESET_LIMITATIONS, RULESET_VERSION
from network_diagnostic.snapshot.models import DiagnosticSnapshot

GENERAL_LIMITATIONS = (
    "The analysis used only the provided diagnostic snapshot and made no new measurements.",
    "The snapshot operations were collected one after another, not atomically, so the observations "
    "may come from slightly different moments.",
    "Firewall rules were not evaluated.",
    "Not every Linux routing table was inspected: routing was collected from the IPv4 main table only, "
    "without other tables, policy routing or IPv6 routes.",
    "The intended use of the network is not known, so the observations were not compared with an "
    "expected configuration.",
    "Findings describe observations. Conclusions describe supported relationships; root causes remain undetermined.",
    "An absence of findings does not mean that the network is healthy or secure.",
)

NO_RULES_LIMITATION = "No analysis rules were run, so nothing was analysed."


def _snapshot_limitations(context: AnalysisContext, execution) -> list:
    """Limitations of this snapshot and execution, as counts; empty when nothing is missing."""
    unusable = 0
    partial = 0
    not_requested = 0
    for result in operation_results(context):
        availability = result_availability(result)
        if availability is Availability.PARTIAL:
            partial += 1
        elif availability is Availability.NOT_REQUESTED:
            not_requested += 1
        elif availability is not Availability.OBSERVED:
            # operation_results() holds only results present in the snapshot.
            unusable += 1
    insufficient = 0
    for evaluation in execution.evaluations:
        if evaluation.status is EvaluationStatus.INSUFFICIENT_DATA:
            insufficient += 1

    limitations = []
    if not execution.rule_ids:
        limitations.append(NO_RULES_LIMITATION)
    if unusable:
        limitations.append(
            f"Diagnostic operations without usable data: {unusable}. Their observations could not be "
            "analysed, and missing data is not evidence of a network fault."
        )
    if partial:
        limitations.append(
            f"Diagnostic operations collected only partially: {partial}. Only their usable parts were analysed."
        )
    if not_requested:
        limitations.append(
            f"Diagnostic operations not requested: {not_requested}. They were not measured or analysed."
        )
    if insufficient:
        limitations.append(
            f"Rule evaluations without the data they need: {insufficient}. Each states its reason and "
            "is not a negative result."
        )
    return limitations


def build_analysis_report(
    context: AnalysisContext, rules: tuple, ruleset_version: str, ruleset_limitations: tuple,
) -> AnalysisReport:
    """Run the rules through the engine and assemble their results into a report.

    The report carries the snapshot_id of the analysed snapshot, the given
    ruleset_version, the engine's findings and evaluations unchanged and in
    rule order, validated conclusions, and the general, ruleset, snapshot and
    correlation limitations. Raises ValueError for an invalid context, rule tuple, rule
    result, version or limitation text.
    """
    if type(ruleset_limitations) is not tuple:
        raise ValueError("ruleset_limitations must be a tuple")
    execution = execute_rules(context, rules)
    conclusions, correlation_limitations, correlation_evaluations = correlate_findings(context, execution)
    limitations = []
    for text in GENERAL_LIMITATIONS:
        limitations.append(text)
    for text in ruleset_limitations:
        limitations.append(text)
    for text in _snapshot_limitations(context, execution):
        limitations.append(text)
    limitations.extend(correlation_limitations)
    return AnalysisReport(
        snapshot_id=context.snapshot.snapshot_id,
        ruleset_version=ruleset_version,
        findings=execution.findings,
        evaluations=execution.evaluations,
        conclusions=conclusions,
        limitations=tuple(limitations),
        correlation_evaluations=correlation_evaluations,
    )


def _check_reason_codes(report: AnalysisReport) -> None:
    """Raise ValueError when an evaluation that was not performed has no reason code."""
    for evaluation in report.evaluations:
        if evaluation.status is EvaluationStatus.NOT_APPLICABLE or evaluation.status is EvaluationStatus.INSUFFICIENT_DATA:
            if evaluation.reason_code is None:
                raise ValueError("an evaluation that was not performed needs a reason_code")


def analyze_snapshot(snapshot: DiagnosticSnapshot) -> AnalysisReport:
    """Analyse an already collected snapshot with the production ruleset.

    Collects nothing and does not modify the snapshot. The report keeps only
    immutable copies of the observed values, so later changes to the snapshot
    do not change it. The same snapshot always gives an equal report. Raises
    ValueError for anything but a valid DiagnosticSnapshot.

    Usage condition: the snapshot is analysed in place, not copied. The caller
    must not modify it, for example from another thread, until this function
    returns; a change by a rule is detected, a concurrent change by the caller
    is not.
    """
    context = build_analysis_context(snapshot)
    report = build_analysis_report(context, ANALYSIS_RULES, RULESET_VERSION, RULESET_LIMITATIONS)
    _check_reason_codes(report)
    return report
