"""Deterministic execution of analysis rules over one analysis context.

A rule is a plain function defined in this project's source code:

    def evaluate(context: AnalysisContext) -> RuleResult

It reads the observations it needs from the context, returns one RuleEvaluation
per evaluated target (or one without a target) and a DiagnosticFinding for
every MATCHED evaluation. Rules are listed explicitly as RuleDefinition items
in a tuple; there is no discovery, plugin loading or global registry.

The engine contains no network analysis. It checks the definitions, runs the
rules one after another in the given order, validates each returned result
against its rule, the analysed snapshot and the results before it, and
collects evaluations and findings in rule order. Missing observations are a
normal outcome that rules report as INSUFFICIENT_DATA or NOT_APPLICABLE; an
invalid definition or result raises ValueError and an exception raised by a
rule propagates unchanged, so a programming error never becomes a result.
"""

from dataclasses import dataclass
from typing import Callable

from network_diagnostic.diagnostic_analysis.context import AnalysisContext, _owned_context
from network_diagnostic.diagnostic_analysis.evidence import snapshot_evidence
from network_diagnostic.diagnostic_analysis.models import RuleResult, check_identifier
from network_diagnostic.snapshot.models import _copy_snapshot_for_analysis


@dataclass(frozen=True)
class RuleDefinition:
    """A trusted rule: its stable rule_id and the function that evaluates it."""

    rule_id: str
    evaluate: Callable[[AnalysisContext], RuleResult]

    def __post_init__(self) -> None:
        check_identifier(self.rule_id, "rule_id")
        if not callable(self.evaluate):
            raise ValueError("evaluate must be a function")


@dataclass(frozen=True)
class RuleExecutionResult:
    """Validated output of execute_rules; built only by the engine.

    rule_ids lists the executed rules in order. evaluations and findings keep
    rule order and, within one rule, the order the rule returned them. An empty
    rule tuple gives empty results, which does not mean a healthy network.
    """

    snapshot_id: str
    rule_ids: tuple = ()
    evaluations: tuple = ()
    findings: tuple = ()


def _check_definitions(rules) -> None:
    if type(rules) is not tuple:
        raise ValueError("rules must be a tuple of RuleDefinition items")
    seen = set()
    for rule in rules:
        if type(rule) is not RuleDefinition:
            raise ValueError("rules must be a tuple of RuleDefinition items")
        if rule.rule_id in seen:
            raise ValueError(f"duplicate rule_id: {rule.rule_id}")
        seen.add(rule.rule_id)


def _check_rule_result(rule, result, known_evidence, finding_ids) -> None:
    """Check one rule's result against the rule, the snapshot and earlier rules."""
    if type(result) is not RuleResult:
        raise ValueError(f"rule {rule.rule_id} must return a RuleResult")
    if not result.evaluations:
        raise ValueError(f"rule {rule.rule_id} returned no evaluation")
    for evaluation in result.evaluations:
        if evaluation.rule_id != rule.rule_id:
            raise ValueError(f"rule {rule.rule_id} returned an evaluation of rule {evaluation.rule_id}")
    # RuleResult ties every finding to a MATCHED evaluation with the same
    # rule_id, so the findings belong to this rule as well.
    for finding in result.findings:
        if finding.finding_id in finding_ids:
            raise ValueError(f"rule {rule.rule_id} repeated finding_id {finding.finding_id}")
        for item in finding.evidence:
            if item not in known_evidence:
                raise ValueError(f"rule {rule.rule_id} returned evidence that is not from the snapshot")


def execute_rules(context: AnalysisContext, rules: tuple) -> RuleExecutionResult:
    """Run the rules in order and return their validated evaluations and findings.

    Raises ValueError for an invalid context, rule tuple or rule result, for
    evidence that the snapshot's observations do not contain (checked against
    snapshot_evidence(), field by field and value by value) and for a rule
    that modifies the snapshot. Exceptions raised by a rule are not caught.
    The engine runs no commands, reads no files and uses no network, time,
    randomness or threads.
    """
    baseline = _owned_context(context)
    _check_definitions(rules)
    snapshot = baseline.snapshot
    known_evidence = set(snapshot_evidence(baseline))

    rule_ids = []
    evaluations = []
    findings = []
    finding_ids = set()
    for rule in rules:
        working_context = AnalysisContext._for_rule(snapshot)
        result = rule.evaluate(working_context)
        try:
            after = _copy_snapshot_for_analysis(working_context.snapshot)
            after.validate()
        except ValueError as error:
            raise ValueError(f"rule {rule.rule_id} modified the snapshot") from error
        if after != snapshot:
            raise ValueError(f"rule {rule.rule_id} modified the snapshot")
        _check_rule_result(rule, result, known_evidence, finding_ids)
        rule_ids.append(rule.rule_id)
        for evaluation in result.evaluations:
            evaluations.append(evaluation)
        for finding in result.findings:
            findings.append(finding)
            finding_ids.add(finding.finding_id)
    return RuleExecutionResult(
        snapshot_id=snapshot.snapshot_id, rule_ids=tuple(rule_ids), evaluations=tuple(evaluations),
        findings=tuple(findings),
    )
