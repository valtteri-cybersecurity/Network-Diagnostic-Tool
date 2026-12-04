"""System & Collection Analysis: SYS_001 to SYS_006.

The rules judge the diagnostics, not the network. They read only the
controlled issue codes, collection statuses and time budget fields of the
snapshot; free-form error text is never read.

Every technical issue code has exactly one owner, so one failure never gives
two findings with the same content:

- SYS_002 Diagnostic Tool Untrusted: command_untrusted.
- SYS_003 Collection Permission Denied: command_permission_denied,
  file_permission_denied and the system information code permission_denied.
- SYS_004 Diagnostic Tool Unavailable: command_not_found, command_unavailable.
- SYS_001 Technical Collection Failure: every other technical code.
- SYS_005 Collection Time Budget Exhausted: time_budget_exhausted and
  time_budget_interrupted, as one snapshot-level finding.
- SYS_006 Partial Diagnostic Collection: owns no code; it reports which parts
  of a PARTIAL result are missing, next to the finding of the cause.

Not technical failures: dns_no_response (a DNS measurement outcome),
dependency_unavailable (a consequence of an earlier missing observation that
is reported where it was observed), not_requested, unsupported_platform and
unsupported_operation (the rules do not apply). A missing optional section of
an older snapshot is not evaluated at all.

SYS_001 to SYS_004 evaluate every operation of the snapshot (SYS_001 and
SYS_003 also the system information): MATCHED with one finding per distinct
owned code; NOT_MATCHED when the operation completed or failed for a reason
owned by another rule; INSUFFICIENT_DATA when only the time budget or a
missing dependency hid the outcome; NOT_APPLICABLE when it was not requested
or is unsupported. Generic codes (command_unavailable, command_failed,
command_execution_failed, measurement_failed) are described only as precisely
as the code allows.

Severity describes the effect on the diagnostics, never the network: INFO for
an absent configuration file or optional tool (NetworkManager, resolvectl) and
for coverage notes, WARNING for a failed part of a usable result and for the
time budget, ERROR for a requested operation without usable data. CRITICAL is
not used.
"""

from network_diagnostic.diagnostic_analysis.context import (
    AnalysisContext, is_usable, operation_results,
)
from network_diagnostic.diagnostic_analysis.evidence import (
    collection_evidence, snapshot_budget_evidence, system_info_evidence,
)
from network_diagnostic.diagnostic_analysis.models import (
    DiagnosticFinding, EvaluationReasonCode, EvaluationStatus, RuleEvaluation, RuleResult, Severity,
)
from network_diagnostic.snapshot.status import CollectionStatus

CATEGORY = "collection"
SYSTEM_INFO_TARGET = "system_info"

# Technical issue codes of each rule: code -> (title, cause, note). The cause
# completes "... was not fully collected because <cause>."; a note adds what
# the code does not show.
GENERAL_FAILURES = {
    "command_start_failed": (
        "Diagnostic command could not be started", "the diagnostic command could not be started", "",
    ),
    "command_execution_failed": (
        "Diagnostic command failed", "the diagnostic command ended with an error; the cause is not identified", "",
    ),
    "command_failed": ("Diagnostic command failed", "the diagnostic command failed; the cause is not identified", ""),
    "command_incomplete_output": (
        "Diagnostic command output incomplete", "the output of the diagnostic command was incomplete", "",
    ),
    "command_output_limit_exceeded": (
        "Diagnostic command output too large", "the output of the diagnostic command exceeded the size limit", "",
    ),
    "command_timeout": (
        "Diagnostic command timed out", "the diagnostic command did not finish within its own timeout",
        "This is the timeout of the command, not the shared time budget of the snapshot.",
    ),
    "parsing_failed": (
        "Diagnostic output could not be parsed", "the diagnostic output, or part of it, could not be parsed", "",
    ),
    "invalid_result": (
        "Diagnostic result was invalid", "the diagnostic operation returned data that did not pass validation", "",
    ),
    "measurement_failed": (
        "Diagnostic measurement did not complete",
        "the diagnostic measurement did not complete; the cause is not identified", "",
    ),
    "file_missing": (
        "Configuration file missing", "the configuration file that the diagnostic reads was not found", "",
    ),
    "file_unsafe": (
        "Configuration file not read safely",
        "the configuration file was not a regular file in an accepted location", "",
    ),
    "file_too_large": ("Configuration file too large", "the configuration file exceeded the size limit", ""),
    "file_invalid_encoding": (
        "Configuration file encoding invalid", "the configuration file was not valid UTF-8", "",
    ),
    "file_read_failed": ("Configuration file could not be read", "the configuration file could not be read", ""),
}
UNTRUSTED_FAILURES = {
    "command_untrusted": (
        "Diagnostic command not accepted as trusted",
        "the diagnostic command did not pass the trust checks of the command runner (trusted location, "
        "owner and file permissions)",
        "The tool did not run it as a safety restriction; this alone does not show that the system "
        "or the command has been tampered with.",
    ),
}
PERMISSION_FAILURES = {
    "command_permission_denied": (
        "Permission denied for diagnostic command", "permission to run the diagnostic command was denied",
        "The mechanism that denied it is not identified.",
    ),
    "file_permission_denied": (
        "Permission denied for configuration file", "permission to read the configuration file was denied",
        "The mechanism that denied it is not identified.",
    ),
}
UNAVAILABLE_FAILURES = {
    "command_not_found": (
        "Diagnostic command not found",
        "the diagnostic command was not found in the trusted command locations", "",
    ),
    "command_unavailable": (
        "Diagnostic command unavailable", "the diagnostic command was reported unavailable",
        "Whether the tool is installed is not known.",
    ),
}
OPTIONAL_TOOL_NOTE = "The tool is optional, and its absence is not a network fault."

NOT_APPLICABLE_CODES = ("not_requested", "unsupported_platform", "unsupported_operation")
UNKNOWN_OUTCOME_CODES = ("time_budget_exhausted", "time_budget_interrupted", "dependency_unavailable")
TIME_BUDGET_CODES = ("time_budget_exhausted", "time_budget_interrupted")
# An absent source or optional tool limits the diagnostics least: INFO.
ABSENT_SOURCE_CODES = ("file_missing",)
MISSING_TOOL_CODES = ("command_not_found", "command_unavailable")
# (operation_id, issue field) of tools that are optional on Linux systems:
# NetworkManager (nmcli) and systemd-resolved (resolvectl).
OPTIONAL_TOOLS = (("interfaces", None), ("dns_configuration", "resolver_servers"))

# SystemInfo has its own controlled issue codes: code -> (title, cause).
SYSTEM_INFO_GENERAL_FAILURES = {
    "read_failed": ("System information source could not be read", "a system information source could not be read"),
    "invalid_encoding": (
        "System information source encoding invalid", "a system information source was not valid UTF-8",
    ),
    "invalid_format": (
        "System information source could not be parsed", "a system information source could not be parsed",
    ),
    "size_limit": ("System information source too large", "a system information source exceeded the size limit"),
    "unsafe_file": (
        "System information source not read safely",
        "a system information source was not a regular file in an accepted location",
    ),
    "invalid_value": ("System information value invalid", "a reported system information value was invalid"),
    "source_missing": ("System information source missing", "a system information source was not found"),
}
SYSTEM_INFO_PERMISSION_FAILURES = {
    "permission_denied": (
        "Permission denied for system information source",
        "permission to read a system information source was denied",
    ),
}


def _technical_codes() -> tuple:
    codes = []
    for failures in (GENERAL_FAILURES, UNTRUSTED_FAILURES, PERMISSION_FAILURES, UNAVAILABLE_FAILURES):
        for code in failures:
            codes.append(code)
    return tuple(codes)


TECHNICAL_CODES = _technical_codes()


def _is_optional_tool(operation_id, field, code) -> bool:
    return code in MISSING_TOOL_CODES and (operation_id, field) in OPTIONAL_TOOLS


def _severity(operation_id, field, code, usable) -> Severity:
    """INFO: absent source or optional tool; WARNING: usable result; ERROR: no usable data."""
    if code in ABSENT_SOURCE_CODES:
        return Severity.INFO
    if _is_optional_tool(operation_id, field, code):
        return Severity.INFO
    if usable:
        return Severity.WARNING
    return Severity.ERROR


def _operation_name(operation_id: str) -> str:
    """A short human-readable name of the operation for finding texts."""
    if operation_id.startswith("dns.addresses:"):
        return "address lookup"
    names = {
        "routing": "routing",
        "interfaces": "NetworkManager interface",
        "listening_sockets": "listening socket",
        "local_addresses": "local address",
        "dns_configuration": "DNS configuration",
        "interface_statistics": "interface statistics",
        "ping.localhost": "localhost ICMP",
        "ping.gateway": "gateway ICMP",
        "ping.internet": "internet ICMP",
        "ping.google.com": "google.com ICMP",
        "dns.query": "DNS query",
        "dns.latency": "DNS latency",
    }
    return names[operation_id]


def _issue_field(issue) -> str:
    if issue.field is None:
        return "issue_code"
    return issue.field + ".issue_code"


def _issue_evidence(evidence, issue):
    """The issue_code evidence of one issue, found by its field and code."""
    field = _issue_field(issue)
    for item in evidence:
        if item.field == field and item.value == issue.code:
            return item
    raise ValueError("issue evidence is missing")


def _reason_for_unknown(codes) -> str:
    for code in codes:
        if code in TIME_BUDGET_CODES:
            return "The time budget stopped or prevented the collection, so its technical outcome is unknown."
    return "The operation depends on an observation that was unavailable, so its own outcome is unknown."


def _code_for_unknown(codes) -> EvaluationReasonCode:
    """The reason code that matches the text chosen by _reason_for_unknown."""
    for code in codes:
        if code in TIME_BUDGET_CODES:
            return EvaluationReasonCode.TIME_BUDGET_EXHAUSTED
    return EvaluationReasonCode.DEPENDENCY_UNAVAILABLE


def _distinct_codes(issues) -> list:
    codes = []
    for issue in issues:
        if issue.code not in codes:
            codes.append(issue.code)
    return codes


def _operation_finding(rule_id, failures, result, position, code, evidence):
    """One finding for one owned code of an operation, with every issue of that code."""
    target = result.operation_id
    items = [evidence[0]]
    field = None
    for issue in result.issues:
        if issue.code == code:
            items.append(_issue_evidence(evidence, issue))
            field = issue.field
    title, cause, note = failures[code]
    description = "The " + _operation_name(target) + " diagnostic was not fully collected because " + cause + "."
    if _is_optional_tool(target, field, code):
        note = OPTIONAL_TOOL_NOTE
    if note:
        description = description + " " + note
    return DiagnosticFinding(
        finding_id=rule_id + "." + str(position) + "." + code, rule_id=rule_id, category=CATEGORY,
        severity=_severity(target, field, code, is_usable(result)), title=title, description=description,
        evidence=tuple(items), target=target, discriminator=code,
    )


def _evaluate_operation(rule_id, failures, result, position):
    """Return (evaluation, findings) of one rule for one snapshot operation."""
    target = result.operation_id
    codes = _distinct_codes(result.issues)
    owned = []
    for code in codes:
        if code in failures:
            owned.append(code)
    if owned:
        evidence = collection_evidence(result)
        findings = []
        for code in owned:
            findings.append(_operation_finding(rule_id, failures, result, position, code, evidence))
        return RuleEvaluation(rule_id, EvaluationStatus.MATCHED, target), findings

    if result.status is CollectionStatus.COMPLETED:
        return RuleEvaluation(rule_id, EvaluationStatus.NOT_MATCHED, target), []
    for code in codes:
        if code in TECHNICAL_CODES:
            # The operation failed for a reason that another rule reports.
            return RuleEvaluation(rule_id, EvaluationStatus.NOT_MATCHED, target), []
    for code in codes:
        if code in UNKNOWN_OUTCOME_CODES:
            reason = _reason_for_unknown(codes)
            reason_code = _code_for_unknown(codes)
            return RuleEvaluation(rule_id, EvaluationStatus.INSUFFICIENT_DATA, target, reason, reason_code), []
    for code in codes:
        if code in NOT_APPLICABLE_CODES:
            reason = "The operation was not requested."
            reason_code = EvaluationReasonCode.NOT_REQUESTED
            if code != "not_requested":
                reason = "The operation is not supported on this platform."
                reason_code = EvaluationReasonCode.UNSUPPORTED
            return RuleEvaluation(rule_id, EvaluationStatus.NOT_APPLICABLE, target, reason, reason_code), []
    # Only measurement outcomes such as dns_no_response remain.
    return RuleEvaluation(rule_id, EvaluationStatus.NOT_MATCHED, target), []


def _evaluate_system_info(rule_id, failures, system_info, position):
    """Return (evaluation, findings) of one rule for the optional system information."""
    target = SYSTEM_INFO_TARGET
    if system_info is None:
        reason = "System information was not collected."
        reason_code = EvaluationReasonCode.NOT_PRESENT
        return RuleEvaluation(rule_id, EvaluationStatus.NOT_APPLICABLE, target, reason, reason_code), []
    evidence = system_info_evidence(system_info)
    codes = _distinct_codes(system_info.issues)

    findings = []
    for code in codes:
        if code not in failures:
            continue
        items = []
        for issue in system_info.issues:
            if issue.code == code:
                items.append(_issue_evidence(evidence, issue))
        title, cause = failures[code]
        severity = Severity.WARNING
        if code == "source_missing":
            severity = Severity.INFO
        findings.append(DiagnosticFinding(
            finding_id=rule_id + "." + str(position) + "." + code, rule_id=rule_id, category=CATEGORY,
            severity=severity, title=title,
            description="System information was not fully collected because " + cause + ".",
            evidence=tuple(items), target=target, discriminator=code,
        ))
    if findings:
        return RuleEvaluation(rule_id, EvaluationStatus.MATCHED, target), findings
    for code in codes:
        if code in SYSTEM_INFO_GENERAL_FAILURES or code in SYSTEM_INFO_PERMISSION_FAILURES:
            return RuleEvaluation(rule_id, EvaluationStatus.NOT_MATCHED, target), []
    if "time_budget_exhausted" in codes:
        reason = "The time budget prevented the collection, so its technical outcome is unknown."
        reason_code = EvaluationReasonCode.TIME_BUDGET_EXHAUSTED
        return RuleEvaluation(rule_id, EvaluationStatus.INSUFFICIENT_DATA, target, reason, reason_code), []
    if "unsupported_platform" in codes:
        reason = "System information is not supported on this platform."
        reason_code = EvaluationReasonCode.UNSUPPORTED
        return RuleEvaluation(rule_id, EvaluationStatus.NOT_APPLICABLE, target, reason, reason_code), []
    return RuleEvaluation(rule_id, EvaluationStatus.NOT_MATCHED, target), []


def _evaluate_operations(context, rule_id, failures, system_info_failures=None) -> RuleResult:
    """One evaluation per snapshot operation and, when given, one for system information."""
    evaluations = []
    findings = []
    position = 0
    for result in operation_results(context):
        position += 1
        evaluation, operation_findings = _evaluate_operation(rule_id, failures, result, position)
        evaluations.append(evaluation)
        for finding in operation_findings:
            findings.append(finding)
    if system_info_failures is not None:
        position += 1
        evaluation, info_findings = _evaluate_system_info(
            rule_id, system_info_failures, context.snapshot.system_info, position,
        )
        evaluations.append(evaluation)
        for finding in info_findings:
            findings.append(finding)
    return RuleResult(evaluations=tuple(evaluations), findings=tuple(findings))


def evaluate_technical_collection_failure(context: AnalysisContext) -> RuleResult:
    """SYS_001: technical collection failures that no more specific rule owns."""
    return _evaluate_operations(context, "SYS_001", GENERAL_FAILURES, SYSTEM_INFO_GENERAL_FAILURES)


def evaluate_untrusted_diagnostic_tool(context: AnalysisContext) -> RuleResult:
    """SYS_002: the command runner did not accept a diagnostic command as trusted (command_untrusted)."""
    return _evaluate_operations(context, "SYS_002", UNTRUSTED_FAILURES)


def evaluate_collection_permission_denied(context: AnalysisContext) -> RuleResult:
    """SYS_003: permissions prevented running a command or reading a file."""
    return _evaluate_operations(context, "SYS_003", PERMISSION_FAILURES, SYSTEM_INFO_PERMISSION_FAILURES)


def evaluate_unavailable_diagnostic_tool(context: AnalysisContext) -> RuleResult:
    """SYS_004: a diagnostic command was not found or was reported unavailable."""
    return _evaluate_operations(context, "SYS_004", UNAVAILABLE_FAILURES)


# --- SYS_005 -------------------------------------------------------------------------

SYS_005 = "SYS_005"
BUDGET_FINDING_ID = "SYS_005.snapshot"
BUDGET_TITLE = "Collection limited by the time budget"


def evaluate_time_budget_exhausted(context: AnalysisContext) -> RuleResult:
    """SYS_005: the shared time budget stopped or prevented collection (one snapshot-level evaluation).

    MATCHED when the snapshot reports an exhausted budget or an operation or
    part has time_budget_interrupted (stopped while running) or
    time_budget_exhausted (never started); one finding cites the budget and
    every such issue. The single operations keep their own SYS_001
    INSUFFICIENT_DATA evaluations. A command's own timeout (command_timeout)
    is not the time budget. NOT_APPLICABLE without a time budget.
    """
    snapshot = context.snapshot
    budget_evidence = snapshot_budget_evidence(snapshot)
    items = [budget_evidence[0], budget_evidence[1]]
    interrupted = 0
    not_started = 0
    for result in operation_results(context):
        evidence = collection_evidence(result)
        counted = False
        for issue in result.issues:
            if issue.code in TIME_BUDGET_CODES:
                if not counted:
                    items.append(evidence[0])
                    counted = True
                items.append(_issue_evidence(evidence, issue))
                if issue.code == "time_budget_interrupted":
                    interrupted += 1
                else:
                    not_started += 1
    if snapshot.system_info is not None:
        info_evidence = system_info_evidence(snapshot.system_info)
        for issue in snapshot.system_info.issues:
            if issue.code == "time_budget_exhausted":
                items.append(_issue_evidence(info_evidence, issue))
                not_started += 1

    if not snapshot.time_budget_exhausted and interrupted == 0 and not_started == 0:
        if snapshot.time_budget_seconds is None:
            reason = "No shared time budget was set for the snapshot."
            evaluation = RuleEvaluation(
                SYS_005, EvaluationStatus.NOT_APPLICABLE, None, reason, EvaluationReasonCode.NO_SUBJECT,
            )
            return RuleResult(evaluations=(evaluation,))
        return RuleResult(evaluations=(RuleEvaluation(SYS_005, EvaluationStatus.NOT_MATCHED),))

    description = (
        "The shared time budget of the snapshot ran out. Parts stopped while running: " + str(interrupted)
        + ". Parts not started: " + str(not_started) + ". Their observations are missing; this does not "
        "show a slow or unavailable network."
    )
    finding = DiagnosticFinding(
        finding_id=BUDGET_FINDING_ID, rule_id=SYS_005, category=CATEGORY, severity=Severity.WARNING,
        title=BUDGET_TITLE, description=description, evidence=tuple(items),
    )
    return RuleResult(evaluations=(RuleEvaluation(SYS_005, EvaluationStatus.MATCHED),), findings=(finding,))


# --- SYS_006 -------------------------------------------------------------------------

SYS_006 = "SYS_006"


def _partial_finding(result, position):
    evidence = collection_evidence(result)
    fields = []
    for issue in result.issues:
        if issue.field not in fields:
            fields.append(issue.field)
    description = (
        "The " + _operation_name(result.operation_id) + " diagnostic returned usable data, but these parts "
        "are incomplete or unavailable: " + ", ".join(fields) + ". Usable observations were analysed; a partial collection "
        "does not show a partial network fault."
    )
    return DiagnosticFinding(
        finding_id=SYS_006 + "." + str(position) + ".partial", rule_id=SYS_006, category=CATEGORY,
        severity=Severity.INFO, title="Diagnostic collected only partially", description=description,
        evidence=evidence, target=result.operation_id,
    )


def evaluate_partial_collection(context: AnalysisContext) -> RuleResult:
    """SYS_006: an operation returned usable data with identified missing parts (PARTIAL).

    MATCHED for a PARTIAL result, with every missing part and its issue as
    evidence; the cause is reported by its owning rule. NOT_MATCHED for a
    completed operation and for one without any usable data (another rule
    reports why); NOT_APPLICABLE when it was not requested or is unsupported.
    """
    evaluations = []
    findings = []
    position = 0
    for result in operation_results(context):
        position += 1
        target = result.operation_id
        if result.status is CollectionStatus.PARTIAL:
            evaluations.append(RuleEvaluation(SYS_006, EvaluationStatus.MATCHED, target))
            findings.append(_partial_finding(result, position))
        elif result.status is CollectionStatus.UNSUPPORTED:
            reason = "The operation is not supported on this platform."
            evaluations.append(RuleEvaluation(
                SYS_006, EvaluationStatus.NOT_APPLICABLE, target, reason, EvaluationReasonCode.UNSUPPORTED,
            ))
        elif result.status is CollectionStatus.NOT_COLLECTED and "not_requested" in _distinct_codes(result.issues):
            reason = "The operation was not requested."
            evaluations.append(RuleEvaluation(
                SYS_006, EvaluationStatus.NOT_APPLICABLE, target, reason, EvaluationReasonCode.NOT_REQUESTED,
            ))
        else:
            evaluations.append(RuleEvaluation(SYS_006, EvaluationStatus.NOT_MATCHED, target))
    return RuleResult(evaluations=tuple(evaluations), findings=tuple(findings))
