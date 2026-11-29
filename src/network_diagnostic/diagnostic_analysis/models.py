"""Immutable data models of the evidence-based analysis engine.

The models keep five things apart:

- Evidence: one measured observation taken from a snapshot operation.
- DiagnosticFinding: an observed situation that a rule matched, with its evidence.
- RuleEvaluation: the outcome of evaluating one rule for one target, also when the
  rule did not match, lacked data or did not apply.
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
MAX_TARGET_LENGTH = 254
MAX_UNIT_LENGTH = 32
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


def _check_token(value, name: str, maximum: int) -> None:
    """A non-empty, bounded string without whitespace or control characters."""
    if type(value) is not str or not 1 <= len(value) <= maximum:
        raise ValueError(f"{name} must be a non-empty string of at most {maximum} characters")
    if _has_control_character(value) or value.split() != [value]:
        raise ValueError(f"{name} must not contain whitespace or control characters")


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
    seen = []
    for value in values:
        _check_text(value, name)
        if value in seen:
            raise ValueError(f"{name} must not repeat an entry")
        seen.append(value)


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
class DiagnosticFinding:
    """An observed situation matched by a rule; never an unconfirmed root cause.

    finding_id is unique within one report and chosen deterministically by the
    engine. evidence holds at least one Evidence and no duplicates.
    """

    finding_id: str
    rule_id: str
    category: str
    severity: Severity
    title: str
    description: str
    evidence: tuple

    def __post_init__(self) -> None:
        _check_identifier(self.finding_id, "finding_id")
        _check_identifier(self.rule_id, "rule_id")
        _check_identifier(self.category, "category")
        _check_enum(self.severity, Severity, "severity")
        _check_text(self.title, "title")
        _check_text(self.description, "description")
        _check_tuple(self.evidence, "evidence")
        if not self.evidence:
            raise ValueError("a finding needs at least one evidence item")
        seen = []
        for item in self.evidence:
            if type(item) is not Evidence:
                raise ValueError("evidence must contain only Evidence items")
            if item in seen:
                raise ValueError("evidence must not repeat an item")
            seen.append(item)


@dataclass(frozen=True)
class RuleEvaluation:
    """The outcome of one rule for one target (None when the rule has no target).

    A reason is required when the rule could not be evaluated (INSUFFICIENT_DATA)
    or does not apply (NOT_APPLICABLE), so that missing data stays visible.
    """

    rule_id: str
    status: EvaluationStatus
    target: Optional[str] = None
    reason: Optional[str] = None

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
    """

    snapshot_id: str
    ruleset_version: str
    findings: tuple = ()
    evaluations: tuple = ()
    conclusions: tuple = ()
    limitations: tuple = ()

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
        finding_ids = set()
        for finding in self.findings:
            if type(finding) is not DiagnosticFinding:
                raise ValueError("findings must contain only DiagnosticFinding items")
            if finding.finding_id in finding_ids:
                raise ValueError("finding_id must be unique within a report")
            finding_ids.add(finding.finding_id)
        evaluated = set()
        for evaluation in self.evaluations:
            if type(evaluation) is not RuleEvaluation:
                raise ValueError("evaluations must contain only RuleEvaluation items")
            key = (evaluation.rule_id, evaluation.target)
            if key in evaluated:
                raise ValueError("a rule can be evaluated only once per target")
            evaluated.add(key)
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
