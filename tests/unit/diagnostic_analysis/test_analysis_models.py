"""Unit tests for the analysis data models (phase 15.1)."""

import dataclasses
import importlib
import math
import sys
from unittest.mock import Mock, patch

import pytest

from network_diagnostic.diagnostic_analysis import models
from network_diagnostic.diagnostic_analysis.models import (
    AnalysisReport, DiagnosticConclusion, DiagnosticFinding, EvaluationStatus, Evidence, EvidenceStrength,
    RuleEvaluation, RuleResult, Severity, check_identifier,
)

SNAPSHOT_ID = "6f1c2a4e-8b3d-4c5e-9f7a-1b2c3d4e5f60"


def make_evidence(**changes):
    values = {"operation_id": "ping.gateway", "field": "packet_loss", "value": 100.0, "unit": "%"}
    values.update(changes)
    return Evidence(**values)


def make_finding(**changes):
    values = {
        "finding_id": "finding-1",
        "rule_id": "icmp.gateway_unreachable",
        "category": "icmp",
        "severity": Severity.ERROR,
        "title": "Gateway does not answer ping",
        "description": "No ICMP echo reply was received from the default gateway.",
        "evidence": (make_evidence(),),
    }
    values.update(changes)
    return DiagnosticFinding(**values)


def make_conclusion(**changes):
    values = {
        "conclusion_id": "conclusion-1",
        "description": "The local network path to the gateway is not working.",
        "evidence_strength": EvidenceStrength.SUPPORTED,
        "supporting_findings": ("finding-1",),
    }
    values.update(changes)
    return DiagnosticConclusion(**values)


def assert_rejected(factory, message, **changes):
    with pytest.raises(ValueError) as caught:
        factory(**changes)
    assert message in str(caught.value)


# --- Enums ---------------------------------------------------------------------------


def test_severity_members():
    names = []
    for member in Severity:
        names.append(member.name)
    assert names == ["INFO", "WARNING", "ERROR", "CRITICAL"]


def test_evidence_strength_members():
    names = []
    for member in EvidenceStrength:
        names.append(member.name)
    assert names == ["CONFIRMED", "SUPPORTED", "POSSIBLE", "INSUFFICIENT"]


def test_evaluation_status_members():
    names = []
    for member in EvaluationStatus:
        names.append(member.name)
    assert names == ["MATCHED", "NOT_MATCHED", "INSUFFICIENT_DATA", "NOT_APPLICABLE"]


def test_severity_and_evidence_strength_are_separate_types():
    assert Severity.ERROR != EvidenceStrength.CONFIRMED
    assert_rejected(make_finding, "severity must be a Severity member", severity=EvidenceStrength.CONFIRMED)
    assert_rejected(
        make_conclusion, "evidence_strength must be a EvidenceStrength member", evidence_strength=Severity.CRITICAL,
    )


# --- Evidence ------------------------------------------------------------------------


@pytest.mark.parametrize("value", [None, False, True, 0, -1, 2**64 - 1, -(2**63), 0.0, -2.5, 1e300, "", "up"])
def test_evidence_accepts_scalar_values(value):
    evidence = make_evidence(value=value)

    assert evidence.value is value
    assert type(evidence.value) is type(value)


@pytest.mark.parametrize("value", [math.nan, math.inf, -math.inf])
def test_evidence_rejects_non_finite_floats(value):
    assert_rejected(make_evidence, "evidence float value must be finite", value=value)


@pytest.mark.parametrize("value", [2**64, -(2**63) - 1])
def test_evidence_rejects_integers_out_of_range(value):
    assert_rejected(make_evidence, "evidence integer value is out of range", value=value)


class IntSubclass(int):
    pass


class FloatSubclass(float):
    pass


class StrSubclass(str):
    pass


@pytest.mark.parametrize("value", [
    [1], (1,), {"a": 1}, {1}, b"up", IntSubclass(1), FloatSubclass(1.0), StrSubclass("up"), object(), 1j,
])
def test_evidence_rejects_other_value_types(value):
    assert_rejected(make_evidence, "evidence value must be None, bool, int, float or str", value=value)


@pytest.mark.parametrize("value", ["a\nb", "a\x1bb", "a\x7fb", "a\x85b", "x" * (models.MAX_TEXT_LENGTH + 1)])
def test_evidence_rejects_unsafe_or_long_text_values(value):
    assert_rejected(make_evidence, "evidence text value must be bounded", value=value)


def test_missing_false_and_zero_are_different_evidence():
    missing = make_evidence(value=None)
    false = make_evidence(value=False)
    zero = make_evidence(value=0)
    zero_float = make_evidence(value=0.0)
    empty = make_evidence(value="")

    items = [missing, false, zero, zero_float, empty]
    for index, first in enumerate(items):
        for second in items[index + 1:]:
            assert first != second
    assert len({missing, false, zero, zero_float, empty}) == 5
    assert make_evidence(value=0) == zero
    assert hash(make_evidence(value=0)) == hash(zero)


def test_true_and_one_are_different_evidence():
    assert make_evidence(value=True) != make_evidence(value=1)
    assert make_evidence(value=1) != make_evidence(value=1.0)


def test_evidence_is_not_equal_to_other_types():
    assert make_evidence() != ("ping.gateway", "packet_loss", 100.0, None, "%")
    assert make_evidence().__eq__(object()) is NotImplemented


@pytest.mark.parametrize("name", ["operation_id", "field"])
@pytest.mark.parametrize("value", [None, "", 5, "a b", "a/b", "ä", "a" * (models.MAX_IDENTIFIER_LENGTH + 1)])
def test_evidence_rejects_invalid_identifiers(name, value):
    changes = {name: value}
    assert_rejected(make_evidence, name, **changes)


@pytest.mark.parametrize("value", [
    "routing", "ping.gateway", "dns.addresses:example.com", "interface_statistics", "rx_bytes", "a" * 128,
])
def test_evidence_accepts_snapshot_style_identifiers(value):
    assert make_evidence(operation_id=value, field=value).operation_id == value


@pytest.mark.parametrize("target", ["eth0", "ipv6", "google.com", "fe80::1%eth0", "a" * models.MAX_TARGET_LENGTH])
def test_evidence_accepts_targets(target):
    assert make_evidence(target=target).target == target


@pytest.mark.parametrize("target", ["", " ", "a b", "eth\n0", 5, "a" * (models.MAX_TARGET_LENGTH + 1)])
def test_evidence_rejects_invalid_targets(target):
    assert_rejected(make_evidence, "target", target=target)


@pytest.mark.parametrize("unit", ["", "per second", "m\x00s", 1, "x" * (models.MAX_UNIT_LENGTH + 1)])
def test_evidence_rejects_invalid_units(unit):
    assert_rejected(make_evidence, "unit", unit=unit)


def test_evidence_target_and_unit_are_optional():
    evidence = Evidence("routing", "gateway", None)

    assert evidence.target is None
    assert evidence.unit is None


def test_evidence_is_immutable():
    evidence = make_evidence()

    with pytest.raises(dataclasses.FrozenInstanceError):
        evidence.value = 0


# --- DiagnosticFinding ---------------------------------------------------------------


def test_valid_finding_keeps_its_values():
    first = make_evidence()
    second = make_evidence(operation_id="routing", field="gateway", value="192.0.2.1", unit=None)

    finding = make_finding(evidence=(first, second))

    assert finding.evidence == (first, second)
    assert finding.severity is Severity.ERROR


@pytest.mark.parametrize("severity", list(Severity))
def test_finding_accepts_every_severity(severity):
    assert make_finding(severity=severity).severity is severity


@pytest.mark.parametrize("name", ["finding_id", "rule_id", "category"])
@pytest.mark.parametrize("value", [None, "", " ", "a b", 1, "a\nb"])
def test_finding_rejects_invalid_identifiers(name, value):
    changes = {name: value}
    assert_rejected(make_finding, name, **changes)


@pytest.mark.parametrize("name", ["title", "description"])
@pytest.mark.parametrize("value", [None, "", "   ", 1, "line\x1b[31m", "x" * (models.MAX_TEXT_LENGTH + 1)])
def test_finding_rejects_invalid_text(name, value):
    changes = {name: value}
    assert_rejected(make_finding, name, **changes)


@pytest.mark.parametrize("severity", ["error", 2, None])
def test_finding_rejects_non_enum_severity(severity):
    assert_rejected(make_finding, "severity must be a Severity member", severity=severity)


def test_finding_needs_evidence():
    assert_rejected(make_finding, "a finding needs at least one evidence item", evidence=())


def test_finding_evidence_must_be_a_tuple():
    assert_rejected(make_finding, "evidence must be a tuple", evidence=[make_evidence()])


def test_finding_evidence_must_contain_evidence_items():
    assert_rejected(make_finding, "evidence must contain only Evidence items", evidence=(("routing", "gateway"),))


def test_finding_rejects_duplicate_evidence():
    assert_rejected(make_finding, "evidence must not repeat an item", evidence=(make_evidence(), make_evidence()))


def test_finding_accepts_evidence_that_differs_only_by_value_type():
    finding = make_finding(evidence=(make_evidence(value=0), make_evidence(value=False)))

    assert len(finding.evidence) == 2


def test_finding_is_immutable():
    finding = make_finding()

    with pytest.raises(dataclasses.FrozenInstanceError):
        finding.severity = Severity.INFO


def test_finding_has_no_callable_or_command_fields():
    names = []
    for item in dataclasses.fields(DiagnosticFinding):
        names.append(item.name)
    assert names == ["finding_id", "rule_id", "category", "severity", "title", "description", "evidence", "target",
                     "discriminator"]


def test_finding_target_is_optional_and_validated():
    assert make_finding().target is None
    assert make_finding(target="eth0").target == "eth0"
    for target in ("", "a b", "eth\n0", 5, "a" * (models.MAX_TARGET_LENGTH + 1)):
        with pytest.raises(ValueError) as caught:
            make_finding(target=target)
        assert "target" in str(caught.value)


# --- RuleEvaluation ------------------------------------------------------------------


@pytest.mark.parametrize("status", [EvaluationStatus.MATCHED, EvaluationStatus.NOT_MATCHED])
def test_performed_evaluation_needs_no_reason(status):
    evaluation = RuleEvaluation("icmp.gateway_unreachable", status)

    assert evaluation.reason is None
    assert evaluation.target is None


@pytest.mark.parametrize("status", [EvaluationStatus.INSUFFICIENT_DATA, EvaluationStatus.NOT_APPLICABLE])
def test_evaluation_that_was_not_performed_needs_a_reason(status):
    assert_rejected(RuleEvaluation, "needs a reason", rule_id="rule", status=status)

    evaluation = RuleEvaluation("rule", status, reason="The gateway ping was not requested.")

    assert evaluation.status is status


def test_insufficient_data_is_not_a_negative_result():
    missing = RuleEvaluation("rule", EvaluationStatus.INSUFFICIENT_DATA, reason="No routing data.")

    assert missing.status is not EvaluationStatus.NOT_MATCHED
    assert missing != RuleEvaluation("rule", EvaluationStatus.NOT_MATCHED, reason="No routing data.")


def test_evaluation_accepts_a_target_and_a_reason_for_any_status():
    evaluation = RuleEvaluation("interfaces.errors", EvaluationStatus.MATCHED, target="eth0", reason="rx errors > 0")

    assert evaluation.target == "eth0"


@pytest.mark.parametrize("status", ["matched", 1, None, Severity.INFO])
def test_evaluation_rejects_non_enum_status(status):
    assert_rejected(RuleEvaluation, "status must be a EvaluationStatus member", rule_id="rule", status=status)


@pytest.mark.parametrize("changes, message", [
    ({"rule_id": ""}, "rule_id"),
    ({"target": ""}, "target"),
    ({"target": "eth 0"}, "target"),
    ({"reason": ""}, "reason"),
    ({"reason": "a\x00b"}, "reason"),
])
def test_evaluation_rejects_invalid_fields(changes, message):
    values = {"rule_id": "rule", "status": EvaluationStatus.MATCHED}
    values.update(changes)
    assert_rejected(RuleEvaluation, message, **values)


def test_evaluation_is_immutable():
    evaluation = RuleEvaluation("rule", EvaluationStatus.MATCHED)

    with pytest.raises(dataclasses.FrozenInstanceError):
        evaluation.status = EvaluationStatus.NOT_MATCHED


# --- DiagnosticConclusion ------------------------------------------------------------


def test_valid_conclusion_keeps_causes_apart_from_the_conclusion():
    conclusion = make_conclusion(
        contradicting_findings=("finding-2",),
        possible_causes=("Cable unplugged", "Gateway down"),
        limitations=("Only one ping series was measured.",),
    )

    assert conclusion.supporting_findings == ("finding-1",)
    assert conclusion.possible_causes == ("Cable unplugged", "Gateway down")


def test_conclusion_does_not_require_a_possible_cause():
    assert make_conclusion().possible_causes == ()


@pytest.mark.parametrize("strength", [
    EvidenceStrength.CONFIRMED, EvidenceStrength.SUPPORTED, EvidenceStrength.POSSIBLE,
])
def test_conclusion_with_evidence_needs_a_supporting_finding(strength):
    assert_rejected(
        make_conclusion, "a conclusion needs at least one supporting finding",
        evidence_strength=strength, supporting_findings=(),
    )


def test_insufficient_conclusion_needs_a_limitation_but_no_finding():
    assert_rejected(
        make_conclusion, "an insufficient conclusion needs at least one limitation",
        evidence_strength=EvidenceStrength.INSUFFICIENT, supporting_findings=(),
    )

    conclusion = make_conclusion(
        evidence_strength=EvidenceStrength.INSUFFICIENT, supporting_findings=(),
        limitations=("DNS configuration was not collected.",),
    )

    assert conclusion.supporting_findings == ()


def test_conclusion_rejects_a_finding_that_both_supports_and_contradicts():
    assert_rejected(
        make_conclusion, "cannot both support and contradict", contradicting_findings=("finding-1",),
    )


@pytest.mark.parametrize("name", ["supporting_findings", "contradicting_findings"])
def test_conclusion_finding_references_must_be_a_tuple_of_identifiers(name):
    assert_rejected(make_conclusion, name + " must be a tuple", **{name: ["finding-1"]})
    assert_rejected(make_conclusion, name, **{name: ("",)})
    assert_rejected(make_conclusion, name, **{name: (make_finding(),)})


def test_conclusion_rejects_repeated_finding_references():
    assert_rejected(
        make_conclusion, "supporting_findings must not repeat an identifier",
        supporting_findings=("finding-1", "finding-1"),
    )


@pytest.mark.parametrize("name", ["possible_causes", "limitations"])
def test_conclusion_text_lists_must_be_tuples_of_unique_text(name):
    assert_rejected(make_conclusion, name + " must be a tuple", **{name: ["cause"]})
    assert_rejected(make_conclusion, name, **{name: ("",)})
    assert_rejected(make_conclusion, name, **{name: ("a\nb",)})
    assert_rejected(make_conclusion, name + " must not repeat an entry", **{name: ("cause", "cause")})


@pytest.mark.parametrize("changes, message", [
    ({"conclusion_id": ""}, "conclusion_id"),
    ({"description": " "}, "description"),
    ({"evidence_strength": "supported"}, "evidence_strength"),
])
def test_conclusion_rejects_invalid_fields(changes, message):
    assert_rejected(make_conclusion, message, **changes)


def test_conclusion_is_immutable():
    conclusion = make_conclusion()

    with pytest.raises(dataclasses.FrozenInstanceError):
        conclusion.supporting_findings = ()


# --- AnalysisReport ------------------------------------------------------------------


def test_empty_report_is_valid_and_empty():
    report = AnalysisReport(SNAPSHOT_ID, "1.0")

    assert report.findings == ()
    assert report.evaluations == ()
    assert report.conclusions == ()
    assert report.limitations == ()


def test_report_with_several_findings_evaluations_and_conclusions():
    first = make_finding()
    second = make_finding(
        finding_id="finding-2", rule_id="dns.no_nameservers", category="dns", severity=Severity.WARNING,
        evidence=(make_evidence(operation_id="dns_configuration", field="nameservers", value=0, unit=None),),
    )
    evaluations = (
        RuleEvaluation("icmp.gateway_unreachable", EvaluationStatus.MATCHED),
        RuleEvaluation("dns.no_nameservers", EvaluationStatus.MATCHED),
        RuleEvaluation("interfaces.errors", EvaluationStatus.NOT_MATCHED, target="eth0"),
        RuleEvaluation("interfaces.errors", EvaluationStatus.NOT_MATCHED, target="wlan0"),
        RuleEvaluation("routing.no_default_route", EvaluationStatus.INSUFFICIENT_DATA, reason="Routing failed."),
    )
    conclusion = make_conclusion(contradicting_findings=("finding-2",))

    report = AnalysisReport(
        SNAPSHOT_ID, "1.0.0-beta+2", findings=(first, second), evaluations=evaluations,
        conclusions=(conclusion,), limitations=("System information was not collected.",),
    )

    assert report.findings == (first, second)
    assert len(report.evaluations) == 5


def test_report_rejects_duplicate_finding_ids():
    assert_rejected(
        AnalysisReport, "finding_id must be unique", snapshot_id=SNAPSHOT_ID, ruleset_version="1",
        findings=(make_finding(), make_finding(title="Another title")),
    )


def test_report_rejects_duplicate_conclusion_ids():
    assert_rejected(
        AnalysisReport, "conclusion_id must be unique", snapshot_id=SNAPSHOT_ID, ruleset_version="1",
        findings=(make_finding(),), conclusions=(make_conclusion(), make_conclusion()),
    )


@pytest.mark.parametrize("changes", [
    {"supporting_findings": ("missing",)},
    {"contradicting_findings": ("missing",)},
])
def test_report_rejects_conclusion_references_to_unknown_findings(changes):
    assert_rejected(
        AnalysisReport, "refers to a finding that is not in the report", snapshot_id=SNAPSHOT_ID,
        ruleset_version="1", findings=(make_finding(),), conclusions=(make_conclusion(**changes),),
    )


def test_report_rejects_a_rule_evaluated_twice_for_the_same_target():
    evaluations = (
        RuleEvaluation("rule", EvaluationStatus.MATCHED, target="eth0"),
        RuleEvaluation("rule", EvaluationStatus.NOT_MATCHED, target="eth0"),
    )
    assert_rejected(
        AnalysisReport, "evaluated only once per target", snapshot_id=SNAPSHOT_ID, ruleset_version="1",
        evaluations=evaluations,
    )


MATCHED_GATEWAY = RuleEvaluation("icmp.gateway_unreachable", EvaluationStatus.MATCHED)


@pytest.mark.parametrize(("findings", "evaluations", "message"), [
    # Phase 15.6: a report states every finding together with its MATCHED evaluation.
    ((make_finding(),), (), "a finding needs a MATCHED evaluation of the same rule and target"),
    (
        (make_finding(),), (RuleEvaluation("icmp.gateway_unreachable", EvaluationStatus.NOT_MATCHED),),
        "a finding needs a MATCHED evaluation of the same rule and target",
    ),
    (
        (make_finding(target="eth0"),), (MATCHED_GATEWAY,),
        "a finding needs a MATCHED evaluation of the same rule and target",
    ),
    ((), (MATCHED_GATEWAY,), "a MATCHED evaluation needs at least one finding"),
    (
        (make_finding(),),
        (MATCHED_GATEWAY, RuleEvaluation("icmp.gateway_unreachable", EvaluationStatus.NOT_MATCHED, target="eth0")),
        "a rule cannot mix an evaluation without a target with targeted evaluations",
    ),
])
def test_report_rejects_findings_that_contradict_its_evaluations(findings, evaluations, message):
    assert_rejected(
        AnalysisReport, message, snapshot_id=SNAPSHOT_ID, ruleset_version="1", findings=findings,
        evaluations=evaluations,
    )


def test_report_accepts_several_findings_of_one_matched_evaluation():
    second = make_finding(finding_id="finding-2", title="Another observation", discriminator="another")

    report = AnalysisReport(SNAPSHOT_ID, "1", findings=(make_finding(), second), evaluations=(MATCHED_GATEWAY,))

    assert len(report.findings) == 2


@pytest.mark.parametrize("name, item", [
    ("findings", make_evidence()),
    ("evaluations", make_evidence()),
    ("conclusions", make_evidence()),
])
def test_report_rejects_wrong_item_types(name, item):
    assert_rejected(AnalysisReport, name + " must contain only", snapshot_id=SNAPSHOT_ID, ruleset_version="1",
                    **{name: (item,)})


@pytest.mark.parametrize("name", ["findings", "evaluations", "conclusions", "limitations"])
def test_report_collections_must_be_tuples(name):
    assert_rejected(AnalysisReport, name + " must be a tuple", snapshot_id=SNAPSHOT_ID, ruleset_version="1",
                    **{name: []})


@pytest.mark.parametrize("snapshot_id", [
    None, "", "not-a-uuid", "6F1C2A4E-8B3D-4C5E-9F7A-1B2C3D4E5F60", "6f1c2a4e-8b3d-1c5e-9f7a-1b2c3d4e5f60",
    "{6f1c2a4e-8b3d-4c5e-9f7a-1b2c3d4e5f60}",
])
def test_report_requires_a_canonical_uuid4_snapshot_id(snapshot_id):
    assert_rejected(AnalysisReport, "snapshot_id must be a canonical UUID4 string", snapshot_id=snapshot_id,
                    ruleset_version="1")


@pytest.mark.parametrize("version", [None, "", 1, "1 0", "v1/2", "x" * (models.MAX_VERSION_LENGTH + 1)])
def test_report_rejects_invalid_ruleset_versions(version):
    assert_rejected(AnalysisReport, "ruleset_version", snapshot_id=SNAPSHOT_ID, ruleset_version=version)


def test_report_is_immutable():
    report = AnalysisReport(SNAPSHOT_ID, "1")

    with pytest.raises(dataclasses.FrozenInstanceError):
        report.findings = (make_finding(),)


# --- Purity --------------------------------------------------------------------------


def test_importing_the_models_has_no_side_effects(subprocess_run, system_command, monkeypatch, capsys):
    read_input = Mock(side_effect=AssertionError("Import must not request input"))
    monkeypatch.setattr("builtins.input", read_input)

    with patch.dict(sys.modules):
        for name in list(sys.modules):
            if name.startswith("network_diagnostic.diagnostic_analysis"):
                del sys.modules[name]
        importlib.import_module("network_diagnostic.diagnostic_analysis.models")

    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == ""
    read_input.assert_not_called()
    subprocess_run.assert_not_called()
    system_command.assert_not_called()


# --- RuleResult --------------------------------------------------------------------

MATCHED = EvaluationStatus.MATCHED


def evaluation(status=MATCHED, target=None, rule_id="icmp.gateway_unreachable"):
    reason = None
    if status in (EvaluationStatus.INSUFFICIENT_DATA, EvaluationStatus.NOT_APPLICABLE):
        reason = "Gateway ping was not collected."
    return RuleEvaluation(rule_id=rule_id, status=status, target=target, reason=reason)


def test_rule_result_with_matched_evaluation_and_its_finding():
    result = RuleResult(evaluations=(evaluation(),), findings=(make_finding(),))

    assert result.evaluations == (evaluation(),)
    assert result.findings == (make_finding(),)


@pytest.mark.parametrize("status", [
    EvaluationStatus.NOT_MATCHED, EvaluationStatus.INSUFFICIENT_DATA, EvaluationStatus.NOT_APPLICABLE,
])
def test_rule_result_without_findings_keeps_every_other_status(status):
    result = RuleResult(evaluations=(evaluation(status),))

    assert result.evaluations[0].status is status
    assert result.findings == ()


def test_rule_result_matches_findings_to_targeted_evaluations():
    result = RuleResult(
        evaluations=(evaluation(target="eth0"), evaluation(EvaluationStatus.NOT_MATCHED, target="wlan0")),
        findings=(make_finding(finding_id="f-eth0-1", target="eth0"), make_finding(finding_id="f-eth0-2", target="eth0", discriminator="second")),
    )

    assert len(result.findings) == 2


def test_rule_result_may_be_empty_as_data():
    assert RuleResult(evaluations=()).findings == ()


@pytest.mark.parametrize(("changes", "message"), [
    ({"evaluations": [evaluation()]}, "evaluations must be a tuple"),
    ({"evaluations": (make_evidence(),)}, "evaluations must contain only RuleEvaluation items"),
    ({"findings": [make_finding()]}, "findings must be a tuple"),
    ({"findings": (evaluation(),)}, "findings must contain only DiagnosticFinding items"),
])
def test_rule_result_rejects_other_containers_and_items(changes, message):
    values = {"evaluations": (evaluation(),), "findings": (make_finding(),)}
    values.update(changes)

    with pytest.raises(ValueError) as caught:
        RuleResult(**values)

    assert str(caught.value) == message


def test_rule_result_rejects_conflicting_evaluations_of_one_target():
    with pytest.raises(ValueError) as caught:
        RuleResult(evaluations=(evaluation(target="eth0"), evaluation(EvaluationStatus.NOT_MATCHED, target="eth0")))

    assert str(caught.value) == "a rule can be evaluated only once per target"


def test_rule_result_rejects_mixing_untargeted_and_targeted_evaluations():
    with pytest.raises(ValueError) as caught:
        RuleResult(evaluations=(
            evaluation(EvaluationStatus.NOT_MATCHED), evaluation(EvaluationStatus.NOT_MATCHED, target="eth0"),
        ))

    assert str(caught.value) == "a rule cannot mix an evaluation without a target with targeted evaluations"


def test_rule_result_rejects_duplicate_finding_ids():
    with pytest.raises(ValueError) as caught:
        RuleResult(evaluations=(evaluation(),), findings=(make_finding(), make_finding()))

    assert str(caught.value) == "finding_id must be unique within a rule result"


@pytest.mark.parametrize(("evaluations", "finding"), [
    ((evaluation(EvaluationStatus.NOT_MATCHED),), make_finding()),
    ((evaluation(EvaluationStatus.INSUFFICIENT_DATA),), make_finding()),
    ((evaluation(EvaluationStatus.NOT_APPLICABLE),), make_finding()),
    ((evaluation(target="eth0"),), make_finding()),
    ((evaluation(),), make_finding(target="eth0")),
    ((evaluation(),), make_finding(rule_id="dns.other_rule")),
])
def test_rule_result_rejects_a_finding_without_its_matched_evaluation(evaluations, finding):
    with pytest.raises(ValueError) as caught:
        RuleResult(evaluations=evaluations, findings=(finding,))

    assert str(caught.value) == "a finding needs a MATCHED evaluation of the same rule and target"


def test_rule_result_rejects_a_matched_evaluation_without_a_finding():
    with pytest.raises(ValueError) as caught:
        RuleResult(evaluations=(evaluation(target="eth0"), evaluation(target="wlan0")),
                   findings=(make_finding(target="eth0"),))

    assert str(caught.value) == "a MATCHED evaluation needs at least one finding"


def test_rule_result_is_immutable_and_holds_no_callables():
    result = RuleResult(evaluations=(evaluation(),), findings=(make_finding(),))
    names = []
    for item in dataclasses.fields(RuleResult):
        names.append(item.name)

    assert names == ["evaluations", "findings"]
    with pytest.raises(dataclasses.FrozenInstanceError):
        result.findings = ()


def test_check_identifier_is_the_shared_identifier_rule():
    check_identifier("icmp.gateway_unreachable", "rule_id")
    with pytest.raises(ValueError) as caught:
        check_identifier("bad id", "rule_id")

    assert str(caught.value) == "rule_id may contain only ASCII letters, digits and . _ : -"
