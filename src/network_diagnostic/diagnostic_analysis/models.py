"""Immutable data models of the evidence-based analysis engine.

The models keep five things apart:

- Evidence: one measured observation taken from a snapshot operation.
- DiagnosticFinding: an observed situation that a rule matched, with its evidence.
- RuleEvaluation: the outcome of evaluating one rule for one target, also when the
  rule did not match, lacked data or did not apply.
- RuleResult: what one rule returns, its evaluations and the findings of the
  evaluations that matched.
- DiagnosticConclusion: an inference from findings, with the strength of its
  evidence, possible (unconfirmed) causes and limitations.
- AnalysisReport: everything produced for one snapshot by one ruleset version.

The models are pure data: they run no commands, read no files, use no network and
hold no callbacks or remediation actions. They make no assumptions about the
distribution or its network configuration. Every model validates itself when it
is created and raises ValueError for an invalid value.
"""

import math
from dataclasses import dataclass
from enum import Enum
from typing import Optional, Union
from uuid import UUID

from network_diagnostic.common.validation import ASCII_DIGITS, ASCII_LETTERS, has_only_characters

MAX_IDENTIFIER_LENGTH = 128
# A target can name a snapshot operation: "dns.addresses:" plus a DNS target of
# at most 254 characters.
MAX_TARGET_LENGTH = 268
MAX_UNIT_LENGTH = 32
MAX_DISCRIMINATOR_LENGTH = 64
MAX_TEXT_LENGTH = 2000
MAX_VERSION_LENGTH = 32
# Integer evidence covers signed 64-bit values and unsigned 64-bit counters.
MIN_INTEGER_VALUE = -(2**63)
MAX_INTEGER_VALUE = 2**64 - 1

IDENTIFIER_CHARACTERS = ASCII_LETTERS + ASCII_DIGITS + "._:-"
VERSION_CHARACTERS = ASCII_LETTERS + ASCII_DIGITS + ".-+"

EvidenceValue = Union[str, int, float, bool, None]


class Severity(Enum):
    """How important a finding is; says nothing about the certainty of a cause."""

    INFO = "info"
    WARNING = "warning"
    ERROR = "error"
    CRITICAL = "critical"


class EvidenceStrength(Enum):
    """How well the available evidence supports a conclusion (no percentages)."""

    CONFIRMED = "confirmed"
    SUPPORTED = "supported"
    POSSIBLE = "possible"
    INSUFFICIENT = "insufficient"


class EvaluationStatus(Enum):
    """Outcome of evaluating one rule; missing data is never a negative result."""

    MATCHED = "matched"
    NOT_MATCHED = "not_matched"
    INSUFFICIENT_DATA = "insufficient_data"
    NOT_APPLICABLE = "not_applicable"


class EvaluationReasonCode(Enum):
    """Why a rule evaluation was not performed; never a network root cause.

    NOT_APPLICABLE codes:

    - NOT_REQUESTED: the operation was not requested.
    - NOT_PRESENT: the operation or section is absent from the snapshot (for
      example an older snapshot, no system information, or a ping target that
      was not part of the request).
    - UNSUPPORTED: the platform or operation is not supported.
    - NO_SUBJECT: usable data was observed but contains nothing the rule applies
      to (no interfaces, no interface named lo, no unicast default route, a
      socket that is not listening or bound, no shared time budget, none of the
      rule's pings requested).

    INSUFFICIENT_DATA codes:

    - TIME_BUDGET_EXHAUSTED, TIMEOUT, SOURCE_UNAVAILABLE, PERMISSION_DENIED,
      DEPENDENCY_UNAVAILABLE, COLLECTION_FAILED: the observation could not be
      collected for that reason (they mirror context.Availability).
    - DNS_NO_RESPONSE: no DNS server replied; a measurement outcome, not a
      collection failure.
    - INCOMPLETE_DATA: a field, counter, family result, scope or inventory the
      evaluation needs is missing or was rejected, or only part of the data is
      usable.
    - INCONSISTENT_DATA: usable data contradicts itself or is duplicated.
    - UNRECOGNIZED_VALUE: a value is present but outside what the rule classifies.
    """

    NOT_REQUESTED = "not_requested"
    NOT_PRESENT = "not_present"
    UNSUPPORTED = "unsupported"
    NO_SUBJECT = "no_subject"
    TIME_BUDGET_EXHAUSTED = "time_budget_exhausted"
    TIMEOUT = "timeout"
    SOURCE_UNAVAILABLE = "source_unavailable"
    PERMISSION_DENIED = "permission_denied"
    DEPENDENCY_UNAVAILABLE = "dependency_unavailable"
    COLLECTION_FAILED = "collection_failed"
    DNS_NO_RESPONSE = "dns_no_response"
    INCOMPLETE_DATA = "incomplete_data"
    INCONSISTENT_DATA = "inconsistent_data"
    UNRECOGNIZED_VALUE = "unrecognized_value"


NOT_APPLICABLE_REASON_CODES = (
    EvaluationReasonCode.NOT_REQUESTED,
    EvaluationReasonCode.NOT_PRESENT,
    EvaluationReasonCode.UNSUPPORTED,
    EvaluationReasonCode.NO_SUBJECT,
)
INSUFFICIENT_DATA_REASON_CODES = (
    EvaluationReasonCode.TIME_BUDGET_EXHAUSTED,
    EvaluationReasonCode.TIMEOUT,
    EvaluationReasonCode.SOURCE_UNAVAILABLE,
    EvaluationReasonCode.PERMISSION_DENIED,
    EvaluationReasonCode.DEPENDENCY_UNAVAILABLE,
    EvaluationReasonCode.COLLECTION_FAILED,
    EvaluationReasonCode.DNS_NO_RESPONSE,
    EvaluationReasonCode.INCOMPLETE_DATA,
    EvaluationReasonCode.INCONSISTENT_DATA,
    EvaluationReasonCode.UNRECOGNIZED_VALUE,
)


class CorrelationDecision(Enum):
    """What happened to one candidate correlation.

    FORMED: a conclusion was formed. WITHHELD: a candidate correlation was blocked
    by a failed check and a limitation is reported. NOT_EVALUATED: an input
    finding was absent; absence is never negative evidence.
    """

    FORMED = "formed"
    WITHHELD = "withheld"
    NOT_EVALUATED = "not_evaluated"


class CorrelationReasonCode(Enum):
    """Why a correlation was not formed.

    INPUT_FINDINGS_ABSENT is used only for NOT_EVALUATED. The other codes are for
    WITHHELD and name the FIRST failed check in the fixed check order, not
    necessarily the only one:

    - INCOMPLETE_INVENTORY: a section or inventory needed to tie identities was
      not complete or usable.
    - AMBIGUOUS_INPUT: the input does not identify exactly one subject.
    - CONTRADICTORY_EVIDENCE: another observation contradicts a premise.
    - COUNTER_EVIDENCE: a positive observation contradicts the conclusion.
    - TARGET_MISMATCH: the inputs do not refer to the same identified target.
    - EVIDENCE_MISMATCH: a required evidence value, prerequisite evaluation
      outcome or property was not observed as required.
    """

    INPUT_FINDINGS_ABSENT = "input_findings_absent"
    INCOMPLETE_INVENTORY = "incomplete_inventory"
    AMBIGUOUS_INPUT = "ambiguous_input"
    CONTRADICTORY_EVIDENCE = "contradictory_evidence"
    COUNTER_EVIDENCE = "counter_evidence"
    TARGET_MISMATCH = "target_mismatch"
    EVIDENCE_MISMATCH = "evidence_mismatch"


WITHHELD_REASON_CODES = (
    CorrelationReasonCode.INCOMPLETE_INVENTORY,
    CorrelationReasonCode.AMBIGUOUS_INPUT,
    CorrelationReasonCode.CONTRADICTORY_EVIDENCE,
    CorrelationReasonCode.COUNTER_EVIDENCE,
    CorrelationReasonCode.TARGET_MISMATCH,
    CorrelationReasonCode.EVIDENCE_MISMATCH,
)
MAX_CORRELATION_FINDINGS = 8
MAX_CORRELATION_EVALUATIONS = 64


def _has_control_character(value: str) -> bool:
    for character in value:
        number = ord(character)
        if number <= 31 or 127 <= number <= 159:
            return True
    return False


def _check_identifier(value, name: str) -> None:
    """A non-empty, bounded ASCII identifier: letters, digits and . _ : -"""
    if type(value) is not str or not 1 <= len(value) <= MAX_IDENTIFIER_LENGTH:
        raise ValueError(f"{name} must be a non-empty identifier of at most {MAX_IDENTIFIER_LENGTH} characters")
    if not has_only_characters(value, IDENTIFIER_CHARACTERS):
        raise ValueError(f"{name} may contain only ASCII letters, digits and . _ : -")


def check_identifier(value, name: str) -> None:
    """Raise ValueError unless value is a valid analysis identifier (for example a rule_id)."""
    _check_identifier(value, name)


def _check_token(value, name: str, maximum: int) -> None:
    """A non-empty, bounded string without whitespace or control characters."""
    if type(value) is not str or not 1 <= len(value) <= maximum:
        raise ValueError(f"{name} must be a non-empty string of at most {maximum} characters")
    if _has_control_character(value) or value.split() != [value]:
        raise ValueError(f"{name} must not contain whitespace or control characters")


def _check_printable_ascii(value: str, name: str) -> None:
    """Every character must be printable ASCII 0x21..0x7E (no space, no control, no non-ASCII)."""
    for character in value:
        number = ord(character)
        if number < 0x21 or number > 0x7E:
            raise ValueError(f"{name} may contain only printable ASCII characters")


def _check_finding_target(value) -> None:
    """None, or a token of printable ASCII characters."""
    if value is None:
        return
    _check_token(value, "target", MAX_TARGET_LENGTH)
    _check_printable_ascii(value, "target")


def _check_discriminator(value) -> None:
    """None, or an identifier-safe string of at most MAX_DISCRIMINATOR_LENGTH characters."""
    if value is None:
        return
    if type(value) is not str or not 1 <= len(value) <= MAX_DISCRIMINATOR_LENGTH:
        raise ValueError(f"discriminator must be a non-empty string of at most {MAX_DISCRIMINATOR_LENGTH} characters")
    if not has_only_characters(value, IDENTIFIER_CHARACTERS):
        raise ValueError("discriminator may contain only ASCII letters, digits and . _ : -")


def _check_text(value, name: str) -> None:
    """Human-readable text: non-blank, bounded and without control characters."""
    if type(value) is not str or not value.strip() or len(value) > MAX_TEXT_LENGTH:
        raise ValueError(f"{name} must be non-blank text of at most {MAX_TEXT_LENGTH} characters")
    if _has_control_character(value):
        raise ValueError(f"{name} must not contain control characters")


def _check_enum(value, enum_type, name: str) -> None:
    if type(value) is not enum_type:
        raise ValueError(f"{name} must be a {enum_type.__name__} member")


def _check_tuple(value, name: str) -> None:
    if type(value) is not tuple:
        raise ValueError(f"{name} must be a tuple")


def _check_text_tuple(values, name: str) -> None:
    _check_tuple(values, name)
    seen = set()
    for value in values:
        _check_text(value, name)
        if value in seen:
            raise ValueError(f"{name} must not repeat an entry")
        seen.add(value)


def _check_identifier_tuple(values, name: str) -> None:
    _check_tuple(values, name)
    seen = set()
    for value in values:
        _check_identifier(value, name)
        if value in seen:
            raise ValueError(f"{name} must not repeat an identifier")
        seen.add(value)


def _check_evidence_value(value) -> None:
    """None, bool, int, finite float or text; bool is accepted as itself, never as int."""
    if value is None or type(value) is bool:
        return
    if type(value) is int:
        if not MIN_INTEGER_VALUE <= value <= MAX_INTEGER_VALUE:
            raise ValueError("evidence integer value is out of range")
        return
    if type(value) is float:
        if not math.isfinite(value):
            raise ValueError("evidence float value must be finite")
        return
    if type(value) is str:
        if len(value) > MAX_TEXT_LENGTH or _has_control_character(value):
            raise ValueError("evidence text value must be bounded and without control characters")
        return
    raise ValueError("evidence value must be None, bool, int, float or str")


@dataclass(frozen=True, eq=False)
class Evidence:
    """One observation from a snapshot operation.

    operation_id names the snapshot operation (for example "routing" or
    "ping.gateway") and field the observed value within it. target identifies an
    interface, address family or measurement target when the operation has several.
    value None means that the observation is missing; it is different from 0,
    False and "". Equality also compares the value type, so False, 0 and 0.0 are
    different evidence.
    """

    operation_id: str
    field: str
    value: EvidenceValue
    target: Optional[str] = None
    unit: Optional[str] = None

    def __post_init__(self) -> None:
        _check_identifier(self.operation_id, "operation_id")
        _check_identifier(self.field, "field")
        _check_evidence_value(self.value)
        if self.target is not None:
            _check_token(self.target, "target", MAX_TARGET_LENGTH)
        if self.unit is not None:
            _check_token(self.unit, "unit", MAX_UNIT_LENGTH)

    def _key(self) -> tuple:
        return (self.operation_id, self.field, type(self.value), self.value, self.target, self.unit)

    def __eq__(self, other) -> bool:
        if type(other) is not Evidence:
            return NotImplemented
        return self._key() == other._key()

    def __hash__(self) -> int:
        return hash(self._key())


@dataclass(frozen=True)
class FindingKey:
    """The semantic identity of a finding: (rule_id, target, discriminator).

    Keys are compared only by exact field equality: nothing is hashed to text or
    canonicalised, and target is the evaluated target text exactly as the rule
    reports it. A key is unique within one RuleResult and one AnalysisReport and
    deterministic for the same snapshot and ruleset version. It is independent of
    list positions, rule order, measured values, severity and texts.

    A key is NOT an identity of a physical device, process, socket instance,
    machine or boot. Keys are comparable across reports only for the same
    ruleset_version and the same kind of system. A key contains the same data as
    finding.target (interface names, operation ids including requested hostnames,
    socket protocol:address:port), so it is not anonymous.

    The class is hashable but not orderable.
    """

    rule_id: str
    target: Optional[str] = None
    discriminator: Optional[str] = None

    def __post_init__(self) -> None:
        _check_identifier(self.rule_id, "rule_id")
        _check_finding_target(self.target)
        _check_discriminator(self.discriminator)


@dataclass(frozen=True)
class DiagnosticFinding:
    """An observed situation matched by a rule; never an unconfirmed root cause.

    finding_id is a report-local reference (used by DiagnosticConclusion), chosen
    deterministically by the rule and unique within one report. It may contain
    positions and is NOT a semantic identity; use key for that. evidence holds at
    least one Evidence and no duplicates. target names the evaluated target of the
    MATCHED RuleEvaluation that the finding belongs to; None (the default) belongs
    to the rule's evaluation without a target. discriminator is the observation
    kind that separates several findings of one rule for one target, from a closed
    set defined by the rule (not a position, value or reason code); None when the
    rule makes at most one finding per target.
    """

    finding_id: str
    rule_id: str
    category: str
    severity: Severity
    title: str
    description: str
    evidence: tuple
    target: Optional[str] = None
    discriminator: Optional[str] = None

    def __post_init__(self) -> None:
        _check_identifier(self.finding_id, "finding_id")
        _check_identifier(self.rule_id, "rule_id")
        _check_finding_target(self.target)
        _check_discriminator(self.discriminator)
        _check_identifier(self.category, "category")
        _check_enum(self.severity, Severity, "severity")
        _check_text(self.title, "title")
        _check_text(self.description, "description")
        _check_tuple(self.evidence, "evidence")
        if not self.evidence:
            raise ValueError("a finding needs at least one evidence item")
        seen = set()
        for item in self.evidence:
            if type(item) is not Evidence:
                raise ValueError("evidence must contain only Evidence items")
            if item in seen:
                raise ValueError("evidence must not repeat an item")
            seen.add(item)

    @property
    def key(self) -> FindingKey:
        return FindingKey(self.rule_id, self.target, self.discriminator)


@dataclass(frozen=True)
class RuleEvaluation:
    """The outcome of one rule for one target (None when the rule has no target).

    A reason is required when the rule could not be evaluated (INSUFFICIENT_DATA)
    or does not apply (NOT_APPLICABLE), so that missing data stays visible.
    reason_code is the structured form of that reason: it must be None for
    MATCHED and NOT_MATCHED and, when set, a code that fits the status. The
    production analysis always sets it for evaluations that were not performed.
    """

    rule_id: str
    status: EvaluationStatus
    target: Optional[str] = None
    reason: Optional[str] = None
    reason_code: Optional[EvaluationReasonCode] = None

    def __post_init__(self) -> None:
        _check_identifier(self.rule_id, "rule_id")
        _check_enum(self.status, EvaluationStatus, "status")
        if self.target is not None:
            _check_token(self.target, "target", MAX_TARGET_LENGTH)
        if self.reason is not None:
            _check_text(self.reason, "reason")
        needs_reason = (EvaluationStatus.INSUFFICIENT_DATA, EvaluationStatus.NOT_APPLICABLE)
        if self.status in needs_reason and self.reason is None:
            raise ValueError("an evaluation that is not performed needs a reason")
        if self.reason_code is None:
            return
        _check_enum(self.reason_code, EvaluationReasonCode, "reason_code")
        if self.status is EvaluationStatus.NOT_APPLICABLE:
            if self.reason_code not in NOT_APPLICABLE_REASON_CODES:
                raise ValueError("reason_code does not fit a NOT_APPLICABLE evaluation")
        elif self.status is EvaluationStatus.INSUFFICIENT_DATA:
            if self.reason_code not in INSUFFICIENT_DATA_REASON_CODES:
                raise ValueError("reason_code does not fit an INSUFFICIENT_DATA evaluation")
        else:
            raise ValueError("a performed evaluation must not have a reason_code")


def _evaluation_statuses(evaluations) -> dict:
    """Check the evaluations and return {(rule_id, target): status}.

    A (rule_id, target) pair is evaluated at most once, and one rule
    evaluates either a single result without a target or only targets.
    """
    statuses = {}
    untargeted_rules = set()
    targeted_rules = set()
    for evaluation in evaluations:
        if type(evaluation) is not RuleEvaluation:
            raise ValueError("evaluations must contain only RuleEvaluation items")
        key = (evaluation.rule_id, evaluation.target)
        if key in statuses:
            raise ValueError("a rule can be evaluated only once per target")
        statuses[key] = evaluation.status
        if evaluation.target is None:
            untargeted_rules.add(evaluation.rule_id)
        else:
            targeted_rules.add(evaluation.rule_id)
    for rule_id in untargeted_rules:
        if rule_id in targeted_rules:
            raise ValueError("a rule cannot mix an evaluation without a target with targeted evaluations")
    return statuses


def _check_findings_match_evaluations(findings, statuses) -> None:
    """Every finding has a MATCHED evaluation of the same rule and target, and vice versa."""
    matched_with_finding = set()
    for finding in findings:
        key = (finding.rule_id, finding.target)
        if statuses.get(key) is not EvaluationStatus.MATCHED:
            raise ValueError("a finding needs a MATCHED evaluation of the same rule and target")
        matched_with_finding.add(key)
    for key, status in statuses.items():
        if status is EvaluationStatus.MATCHED and key not in matched_with_finding:
            raise ValueError("a MATCHED evaluation needs at least one finding")


@dataclass(frozen=True)
class RuleResult:
    """The evaluations and findings returned by one rule; data only, no callables.

    Every evaluation is reported, also NOT_MATCHED, INSUFFICIENT_DATA and
    NOT_APPLICABLE ones. Within the result:

    - a (rule_id, target) pair is evaluated at most once, and one rule
      evaluates either a single result without a target or only targets;
    - finding_id values are unique and so are finding keys;
    - every finding belongs to a MATCHED evaluation with the same rule_id and
      target, and every MATCHED evaluation has at least one finding.

    Whether the rule_id belongs to the rule that returned the result and
    whether the evidence comes from the analysed snapshot is checked by the
    rule execution engine.
    """

    evaluations: tuple
    findings: tuple = ()

    def __post_init__(self) -> None:
        _check_tuple(self.evaluations, "evaluations")
        _check_tuple(self.findings, "findings")
        statuses = _evaluation_statuses(self.evaluations)
        finding_ids = set()
        finding_keys = set()
        for finding in self.findings:
            if type(finding) is not DiagnosticFinding:
                raise ValueError("findings must contain only DiagnosticFinding items")
            if finding.finding_id in finding_ids:
                raise ValueError("finding_id must be unique within a rule result")
            finding_ids.add(finding.finding_id)
            if finding.key in finding_keys:
                raise ValueError("finding key must be unique within a rule result")
            finding_keys.add(finding.key)
        _check_findings_match_evaluations(self.findings, statuses)


@dataclass(frozen=True)
class DiagnosticConclusion:
    """An inference from findings, kept apart from its possible causes.

    supporting_findings and contradicting_findings are finding_id references and
    may not overlap. Every strength except INSUFFICIENT needs at least one
    supporting finding; INSUFFICIENT needs at least one limitation that explains
    what is missing. possible_causes may be empty when there is no evidence for one.
    """

    conclusion_id: str
    description: str
    evidence_strength: EvidenceStrength
    supporting_findings: tuple = ()
    contradicting_findings: tuple = ()
    possible_causes: tuple = ()
    limitations: tuple = ()

    def __post_init__(self) -> None:
        _check_identifier(self.conclusion_id, "conclusion_id")
        _check_text(self.description, "description")
        _check_enum(self.evidence_strength, EvidenceStrength, "evidence_strength")
        _check_identifier_tuple(self.supporting_findings, "supporting_findings")
        _check_identifier_tuple(self.contradicting_findings, "contradicting_findings")
        _check_text_tuple(self.possible_causes, "possible_causes")
        _check_text_tuple(self.limitations, "limitations")
        for finding_id in self.supporting_findings:
            if finding_id in self.contradicting_findings:
                raise ValueError("a finding cannot both support and contradict a conclusion")
        if self.evidence_strength is EvidenceStrength.INSUFFICIENT:
            if not self.limitations:
                raise ValueError("an insufficient conclusion needs at least one limitation")
        elif not self.supporting_findings:
            raise ValueError("a conclusion needs at least one supporting finding")


@dataclass(frozen=True)
class CorrelationEvaluation:
    """The outcome of one candidate correlation, formed or not.

    correlation_id is the id that a formed conclusion has (for example
    "CORR_001.ipv4"). finding_ids are the input findings that were present. A
    WITHHELD reason_code names the first failed check, not necessarily the only
    one.
    """

    correlation_id: str
    decision: CorrelationDecision
    reason_code: Optional[CorrelationReasonCode] = None
    finding_ids: tuple = ()

    def __post_init__(self) -> None:
        _check_identifier(self.correlation_id, "correlation_id")
        _check_enum(self.decision, CorrelationDecision, "decision")
        _check_identifier_tuple(self.finding_ids, "finding_ids")
        if len(self.finding_ids) > MAX_CORRELATION_FINDINGS:
            raise ValueError(f"finding_ids must have at most {MAX_CORRELATION_FINDINGS} entries")
        if self.reason_code is not None:
            _check_enum(self.reason_code, CorrelationReasonCode, "reason_code")
        if self.decision is CorrelationDecision.FORMED:
            if self.reason_code is not None:
                raise ValueError("a formed correlation must not have a reason_code")
            if not self.finding_ids:
                raise ValueError("a formed correlation needs finding_ids")
        elif self.decision is CorrelationDecision.NOT_EVALUATED:
            if self.reason_code is not CorrelationReasonCode.INPUT_FINDINGS_ABSENT:
                raise ValueError("a correlation that was not evaluated needs the input_findings_absent reason_code")
        else:
            if self.reason_code not in WITHHELD_REASON_CODES:
                raise ValueError("a withheld correlation needs a withheld reason_code")
            if not self.finding_ids:
                raise ValueError("a withheld correlation needs finding_ids")


def _check_snapshot_id(value) -> None:
    if type(value) is not str:
        raise ValueError("snapshot_id must be a canonical UUID4 string")
    try:
        identifier = UUID(value)
    except ValueError as error:
        raise ValueError("snapshot_id must be a canonical UUID4 string") from error
    if identifier.version != 4 or str(identifier) != value:
        raise ValueError("snapshot_id must be a canonical UUID4 string")


@dataclass(frozen=True)
class AnalysisReport:
    """Analysis of one snapshot (snapshot_id) by one ruleset version.

    ruleset_version is the version of the analysis rules, separate from the
    package version and the snapshot schema version. Empty tuples mean that
    nothing was found, evaluated or concluded; data that was missing is reported
    as RuleEvaluation with INSUFFICIENT_DATA, not as an absent finding.
    Findings (finding_id and finding key unique) and evaluations follow the same rules as in RuleResult: every
    finding belongs to a MATCHED evaluation of its rule and target, and every
    MATCHED evaluation has at least one finding. correlation_evaluations record
    the outcome of every candidate correlation; when present, each conclusion has
    a FORMED evaluation with the same id and the same supporting findings.
    """

    snapshot_id: str
    ruleset_version: str
    findings: tuple = ()
    evaluations: tuple = ()
    conclusions: tuple = ()
    limitations: tuple = ()
    correlation_evaluations: tuple = ()

    def __post_init__(self) -> None:
        _check_snapshot_id(self.snapshot_id)
        if type(self.ruleset_version) is not str or not 1 <= len(self.ruleset_version) <= MAX_VERSION_LENGTH:
            raise ValueError(f"ruleset_version must be a non-empty string of at most {MAX_VERSION_LENGTH} characters")
        if not has_only_characters(self.ruleset_version, VERSION_CHARACTERS):
            raise ValueError("ruleset_version may contain only ASCII letters, digits and . - +")
        _check_tuple(self.findings, "findings")
        _check_tuple(self.evaluations, "evaluations")
        _check_tuple(self.conclusions, "conclusions")
        _check_text_tuple(self.limitations, "limitations")
        _check_tuple(self.correlation_evaluations, "correlation_evaluations")
        finding_ids = set()
        finding_keys = set()
        for finding in self.findings:
            if type(finding) is not DiagnosticFinding:
                raise ValueError("findings must contain only DiagnosticFinding items")
            if finding.finding_id in finding_ids:
                raise ValueError("finding_id must be unique within a report")
            finding_ids.add(finding.finding_id)
            if finding.key in finding_keys:
                raise ValueError("finding key must be unique within a report")
            finding_keys.add(finding.key)
        statuses = _evaluation_statuses(self.evaluations)
        conclusion_ids = set()
        for conclusion in self.conclusions:
            if type(conclusion) is not DiagnosticConclusion:
                raise ValueError("conclusions must contain only DiagnosticConclusion items")
            if conclusion.conclusion_id in conclusion_ids:
                raise ValueError("conclusion_id must be unique within a report")
            conclusion_ids.add(conclusion.conclusion_id)
            for finding_id in conclusion.supporting_findings + conclusion.contradicting_findings:
                if finding_id not in finding_ids:
                    raise ValueError("a conclusion refers to a finding that is not in the report")
        _check_findings_match_evaluations(self.findings, statuses)
        _check_correlation_evaluations(self.correlation_evaluations, self.conclusions, finding_ids)


def _check_correlation_evaluations(correlation_evaluations, conclusions, finding_ids) -> None:
    """Check the correlation evaluations against the report's findings and conclusions."""
    if len(correlation_evaluations) > MAX_CORRELATION_EVALUATIONS:
        raise ValueError(f"correlation_evaluations must have at most {MAX_CORRELATION_EVALUATIONS} entries")
    conclusions_by_id = {}
    for conclusion in conclusions:
        conclusions_by_id[conclusion.conclusion_id] = conclusion
    formed_ids = set()
    seen_ids = set()
    for evaluation in correlation_evaluations:
        if type(evaluation) is not CorrelationEvaluation:
            raise ValueError("correlation_evaluations must contain only CorrelationEvaluation items")
        if evaluation.correlation_id in seen_ids:
            raise ValueError("correlation_id must be unique within a report")
        seen_ids.add(evaluation.correlation_id)
        for finding_id in evaluation.finding_ids:
            if finding_id not in finding_ids:
                raise ValueError("a correlation evaluation refers to a finding that is not in the report")
        conclusion = conclusions_by_id.get(evaluation.correlation_id)
        if evaluation.decision is CorrelationDecision.FORMED:
            if conclusion is None:
                raise ValueError("a formed correlation needs a conclusion with the same id")
            if conclusion.supporting_findings != evaluation.finding_ids:
                raise ValueError("a formed correlation must have the supporting findings of its conclusion")
            formed_ids.add(evaluation.correlation_id)
        elif conclusion is not None:
            raise ValueError("a correlation that was not formed must not have a conclusion")
    if not correlation_evaluations:
        return
    for conclusion_id in conclusions_by_id:
        if conclusion_id not in formed_ids:
            raise ValueError("a conclusion needs a formed correlation evaluation")
