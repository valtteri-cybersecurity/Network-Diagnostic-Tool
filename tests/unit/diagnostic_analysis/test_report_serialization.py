import json
from dataclasses import replace

import pytest

from network_diagnostic.diagnostic_service import (
    AnalysisReport, CorrelationDecision, EvaluationStatus, Evidence, EvidenceStrength, Severity, report_to_dict,
)
from network_diagnostic.diagnostic_analysis.models import (
    CorrelationEvaluation, DiagnosticConclusion, DiagnosticFinding, RuleEvaluation,
)
from network_diagnostic.diagnostic_analysis import serialization


def report_with_values(*values):
    evidence = []
    for value in values:
        evidence.append(Evidence("routing", "observation", value))
    finding = DiagnosticFinding("NET_001.localhost", "NET_001", "icmp", Severity.INFO, "Test", "Test", tuple(evidence))
    conclusion = DiagnosticConclusion("CORR_002.localhost", "Test", EvidenceStrength.SUPPORTED, (finding.finding_id,))
    correlation = CorrelationEvaluation("CORR_002.localhost", CorrelationDecision.FORMED,
                                        finding_ids=(finding.finding_id,))
    return AnalysisReport(
        "3f2b8c1e-9d4a-4b6e-8f10-2a7c5d9e1b34", "0.9.0", findings=(finding,),
        evaluations=(RuleEvaluation("NET_001", EvaluationStatus.MATCHED),),
        conclusions=(conclusion,), correlation_evaluations=(correlation,),
    )


def test_report_export_is_lossless_versioned_and_detached():
    report = report_with_values(2**64 - 1, False, 0.0, None, "<text>\u202e")
    exported = report_to_dict(report)
    assert json.loads(json.dumps(exported, allow_nan=False, ensure_ascii=True)) == exported
    assert exported["schema_version"] == 1
    finding, = exported["findings"]
    assert finding["key"] == {"rule_id": "NET_001", "target": None, "discriminator": None}
    assert finding["severity"] == "info"
    fields = []
    for item in finding["evidence"]:
        fields.append((item["value_type"], item["value"]))
    assert fields == [
        ("integer", "18446744073709551615"), ("boolean", False), ("number", 0.0),
        ("null", None), ("text", "<text>\u202e"),
    ]
    assert exported["correlation_evaluations"][0]["decision"] == "formed"
    assert exported["conclusions"][0]["supporting_findings"] == [finding["finding_id"]]
    finding["key"]["rule_id"] = "changed"
    assert report_to_dict(report)["findings"][0]["key"]["rule_id"] == "NET_001"


@pytest.mark.parametrize("version", [True, 2, "1"])
def test_report_export_refuses_other_versions(version):
    with pytest.raises(ValueError):
        report_to_dict(report_with_values(1), schema_version=version)


@pytest.mark.parametrize("name, limit", [("_MAX_DEPTH", 2), ("_MAX_TEXT", 2), ("_MAX_NODES", 3),
                                         ("_MAX_FINDING_EVIDENCE", 0)])
def test_report_export_refuses_payloads_over_limits(monkeypatch, name, limit):
    report = report_with_values(1)
    monkeypatch.setattr(serialization, name, limit)
    with pytest.raises(ValueError):
        report_to_dict(report)


@pytest.mark.parametrize("field, value", [("value", float("nan")), ("value", object()), ("value", 1 << 64)])
def test_report_export_rejects_corrupted_nested_evidence(field, value):
    report = report_with_values(1)
    object.__setattr__(report.findings[0].evidence[0], field, value)
    with pytest.raises(ValueError):
        report_to_dict(report)


def test_report_export_checks_collection_length_before_copying(monkeypatch):
    report = report_with_values(1)
    object.__setattr__(report, "findings", (report.findings[0],) * 20)
    monkeypatch.setattr(serialization, "_MAX_NODES", 10)
    with pytest.raises(ValueError) as caught:
        report_to_dict(report)
    assert "structure limits" in str(caught.value)


def test_report_export_rejects_a_broken_reference():
    report = report_with_values(1)
    conclusion = replace(report.conclusions[0], supporting_findings=("missing",))
    object.__setattr__(report, "conclusions", (conclusion,))
    with pytest.raises(ValueError):
        report_to_dict(report)


def test_report_export_rejects_missing_required_fields_and_nonreports():
    report = object.__new__(AnalysisReport)
    for value in (report, {}):
        with pytest.raises(ValueError):
            report_to_dict(value)


def test_report_export_preserves_evidence_for_full_default_route_inventory(make_context):
    from network_diagnostic.diagnostic_service import analyze_snapshot

    snapshot = make_context().snapshot
    rows = []
    for metric in range(32):
        rows.append(f"default via 192.0.2.1 dev eth0 metric {metric}")
    snapshot.routing.value.routes = rows
    exported = report_to_dict(analyze_snapshot(snapshot))

    for finding in exported["findings"]:
        if finding["rule_id"] == "ROUTE_003":
            rows_exported = 0
            for item in finding["evidence"]:
                if item["field"] == "metric":
                    rows_exported += 1
            assert rows_exported == len(rows)
            break
    else:
        pytest.fail("the multiple-default-route finding is missing")
