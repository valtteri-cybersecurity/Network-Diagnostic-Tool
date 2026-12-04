"""Versioned JSON-compatible export of a report, without I/O or import support."""

from math import isfinite

from network_diagnostic.diagnostic_analysis.models import (
    AnalysisReport, CorrelationDecision, CorrelationEvaluation, CorrelationReasonCode, DiagnosticConclusion,
    DiagnosticFinding, EvaluationReasonCode, EvaluationStatus, Evidence, EvidenceStrength, RuleEvaluation, Severity,
)

# Export limits apply even to manually constructed reports. Evidence on an
# individual finding is also bounded before duplicate checking in the model.
_MAX_DEPTH = 12
_MAX_NODES = 1_000_000
_MAX_TEXT = 32 * 1024 * 1024
_MAX_FINDING_EVIDENCE = 512

_FIELDS = {
    id(AnalysisReport): (
        "snapshot_id", "ruleset_version", "findings", "evaluations", "conclusions",
        "limitations", "correlation_evaluations",
    ),
    id(DiagnosticFinding): (
        "finding_id", "rule_id", "category", "severity", "title", "description", "evidence", "target", "discriminator",
    ),
    id(Evidence): ("operation_id", "field", "value", "target", "unit"),
    id(RuleEvaluation): ("rule_id", "status", "target", "reason", "reason_code"),
    id(DiagnosticConclusion): (
        "conclusion_id", "description", "evidence_strength", "supporting_findings",
        "contradicting_findings", "possible_causes", "limitations",
    ),
    id(CorrelationEvaluation): ("correlation_id", "decision", "reason_code", "finding_ids"),
}
_ENUMS = {
    id(Severity), id(EvidenceStrength), id(EvaluationStatus), id(EvaluationReasonCode),
    id(CorrelationDecision), id(CorrelationReasonCode),
}
_VALUE_TYPES = {id(type(None)): "null", id(bool): "boolean", id(int): "integer", id(float): "number", id(str): "text"}


def report_to_dict(report: AnalysisReport, schema_version: int = 1) -> dict:
    """Return fresh schema 1 primitives with validated references and exact integer evidence.

    Evidence integers are decimal strings tagged with value_type=integer.
    Other evidence values retain their JSON type. Text and identifiers may
    contain sensitive data. This export is data for JSON, not HTML or logs.
    """
    if type(schema_version) is not int or schema_version != 1:
        raise ValueError("unsupported report export schema version")
    if type(report) is not AnalysisReport:
        raise ValueError("report must be an AnalysisReport")

    nodes = _MAX_NODES
    text = _MAX_TEXT

    def capture(value, depth):
        nonlocal nodes, text
        nodes -= 1
        if nodes < 0 or depth > _MAX_DEPTH:
            raise ValueError("report exceeds export structure limits")
        kind = type(value)
        if value is None or kind is bool:
            return value, value
        if kind is str:
            text -= len(value)
            if text < 0:
                raise ValueError("report exceeds export text limit")
            return value, value
        if kind is int:
            if value.bit_length() > 64:
                raise ValueError("report integer exceeds export size limit")
            return value, value
        if kind is float:
            if not isfinite(value):
                raise ValueError("report number must be finite")
            return value, value
        if id(kind) in _ENUMS:
            return value, value.value
        if kind is tuple:
            if len(value) > nodes:
                raise ValueError("report exceeds export structure limits")
            values = []
            encoded = []
            for item in value:
                item_value, item_data = capture(item, depth + 1)
                values.append(item_value)
                encoded.append(item_data)
            return tuple(values), encoded

        fields = _FIELDS.get(id(kind))
        if fields is None:
            raise ValueError("report contains an unsupported field type")
        values = {}
        encoded = {}
        for name in fields:
            item = getattr(value, name)
            if kind is DiagnosticFinding and name == "evidence" and type(item) is tuple:
                if len(item) > _MAX_FINDING_EVIDENCE:
                    raise ValueError("finding exceeds export evidence limit")
            values[name], encoded[name] = capture(item, depth + 1)
        checked = kind(**values)
        if kind is Evidence:
            encoded["value_type"] = _VALUE_TYPES[id(type(checked.value))]
            if type(checked.value) is int:
                encoded["value"] = str(checked.value)
        if kind is DiagnosticFinding:
            key = checked.key
            encoded["key"] = {"rule_id": key.rule_id, "target": key.target, "discriminator": key.discriminator}
        return checked, encoded

    try:
        _, data = capture(report, 0)
    except AttributeError as error:
        raise ValueError("report model has missing fields") from error
    return {"schema_version": schema_version, **data}
