"""Routing observations and evidence through the production analysis engine."""

import copy

import pytest

from network_diagnostic.diagnostic_analysis import route_observations
from network_diagnostic.diagnostic_analysis.evidence import snapshot_evidence
from network_diagnostic.diagnostic_analysis.models import EvaluationStatus, Evidence, Severity
from network_diagnostic.diagnostic_analysis.report_builder import analyze_snapshot
from network_diagnostic.diagnostics.interfaces.models import InterfaceAddresses, LocalAddress, LocalIpConfiguration
from network_diagnostic.diagnostics.routing.models import RoutingSnapshot
from network_diagnostic.snapshot.status import CollectionStatus

S = CollectionStatus
E = EvaluationStatus
RULES = ("ROUTE_001", "ROUTE_002", "ROUTE_003", "ROUTE_004", "ROUTE_005", "ROUTE_006")
ROUTE = "default via 192.0.2.1 dev eth0 proto dhcp metric 100"


def routing(make_result, rows, interface=None, gateway=None, issues=()):
    value = RoutingSnapshot(hostname="private-host", routes=rows, interface=interface, gateway=gateway)
    if issues:
        return make_result("routing", S.PARTIAL, value, issues)
    return make_result("routing", S.COMPLETED, value)


def local(make_result, *interfaces, rejected=0, issues=()):
    value = LocalIpConfiguration(interfaces=list(interfaces), rejected_interface_count=rejected)
    if issues:
        return make_result("local_addresses", S.PARTIAL, value, issues)
    return make_result("local_addresses", S.COMPLETED, value)


def evaluate(make_context, routes, addresses=None):
    context = make_context(routing=routes, local_addresses=addresses)
    original = copy.deepcopy(context.snapshot)
    report = analyze_snapshot(context.snapshot)
    assert context.snapshot == original
    assert report == analyze_snapshot(copy.deepcopy(original))
    assert report.conclusions == ()
    known = snapshot_evidence(context)
    findings = {}
    seen = set()
    statuses = {}
    for evaluation in report.evaluations:
        if evaluation.rule_id.startswith("ROUTE_"):
            assert evaluation.target == "ipv4"
            statuses[evaluation.rule_id] = evaluation.status
    assert tuple(statuses) == RULES
    for finding in report.findings:
        assert finding.finding_id not in seen
        seen.add(finding.finding_id)
        if finding.category != "routing":
            continue
        assert finding.finding_id == finding.rule_id + ".ipv4"
        assert finding.target == "ipv4"
        assert statuses[finding.rule_id] is E.MATCHED
        assert finding.title.isascii()
        assert finding.description.isascii()
        assert "private-host" not in repr(finding)
        assert "192.0.2." not in finding.description
        for item in finding.evidence:
            assert item in known
        findings[finding.rule_id] = finding
    return statuses, findings, report


@pytest.mark.parametrize("families, has_default", [((), False), ((4,), False), ((4,), True), ((6,), False),
                                                  ((4, 6), True), ((6,), True)])
def test_default_route_observations_are_independent_of_local_families(make_context, make_result, families, has_default):
    addresses = []
    for family in families:
        if family == 4:
            addresses.append(LocalAddress(4, "192.0.2.10", 24, "global"))
        else:
            addresses.append(LocalAddress(6, "2001:db8::10", 64, "global"))
    interface = InterfaceAddresses(2, "eth0", addresses)
    section = local(make_result, InterfaceAddresses(1, "lo", []), interface)
    rows = []
    if 4 in families:
        rows.append("192.0.2.0/24 dev eth0 proto kernel scope link src 192.0.2.10")
    if has_default:
        rows.append(ROUTE)
        capture = routing(make_result, rows, "eth0", "192.0.2.1")
    else:
        capture = routing(make_result, rows)

    statuses, found, _ = evaluate(make_context, capture, section)

    if has_default:
        assert tuple(statuses.values()) == (E.MATCHED, E.NOT_MATCHED, E.NOT_MATCHED, E.NOT_MATCHED,
                                             E.NOT_MATCHED, E.NOT_MATCHED)
        assert tuple(found) == ("ROUTE_001",)
    else:
        assert tuple(statuses.values()) == (E.NOT_MATCHED, E.MATCHED, E.NOT_MATCHED, E.NOT_APPLICABLE,
                                             E.NOT_APPLICABLE, E.NOT_MATCHED)
        assert tuple(found) == ("ROUTE_002",)
        assert Evidence("routing", "recognized_unicast_default_count", 0, "ipv4") in found["ROUTE_002"].evidence
    for finding in found.values():
        assert finding.severity is Severity.INFO


@pytest.mark.parametrize("route_name, gateway, family, metric, onlink, linkdown, dead", [
    ("default dev ppp0 scope link", None, None, None, False, False, False),
    ("0.0.0.0/0 dev wg0", None, None, None, False, False, False),
    ("unicast default via 198.51.100.1 dev eth0 onlink metric 0", "198.51.100.1", 4, 0, True, False, False),
    ("default via inet 192.0.2.1 dev eth0", "192.0.2.1", 4, None, False, False, False),
    ("default via inet6 fe80:0::1 dev eth0 metric 4294967295", "fe80::1", 6, 4294967295, False, False, False),
    ("default via 192.0.2.1 dev eth0 linkdown dead", "192.0.2.1", 4, None, False, True, True),
])
def test_individual_route_evidence(
    make_context, make_result, route_name, gateway, family, metric, onlink, linkdown, dead,
):
    interface = route_name.split(" dev ")[1].split()[0]
    captured = routing(make_result, [route_name])
    _, found, _ = evaluate(make_context, captured)

    finding = found["ROUTE_001"]
    assert Evidence("routing", "collection_status", "completed") in finding.evidence
    assert Evidence("routing", "default_route_inventory_complete", True, "ipv4") in finding.evidence
    assert finding.evidence[-8:] == (
        Evidence("routing", "route_type", "unicast", "ipv4.default.1"),
        Evidence("routing", "interface", interface, "ipv4.default.1"),
        Evidence("routing", "gateway", gateway, "ipv4.default.1"),
        Evidence("routing", "gateway_family", family, "ipv4.default.1"),
        Evidence("routing", "metric", metric, "ipv4.default.1"),
        Evidence("routing", "onlink", onlink, "ipv4.default.1"),
        Evidence("routing", "linkdown", linkdown, "ipv4.default.1"),
        Evidence("routing", "dead", dead, "ipv4.default.1"),
    )


@pytest.mark.parametrize("first_metric, second_metric", [(100, 100), (100, 200), (200, 100)])
def test_multiple_default_lines_report_metrics_without_ranking(make_context, make_result, first_metric, second_metric):
    rows = [
        "default via 192.0.2.1 dev eth0 metric " + str(first_metric),
        "192.0.2.0/24 dev eth0",
        "default via 198.51.100.1 dev wlan0 metric " + str(second_metric),
    ]
    captured = routing(make_result, rows, "wlan0", "198.51.100.1")
    statuses, found, _ = evaluate(make_context, captured)

    assert tuple(found) == ("ROUTE_001", "ROUTE_003")
    assert statuses["ROUTE_004"] is E.NOT_MATCHED
    evidence = found["ROUTE_003"].evidence
    assert Evidence("routing", "recognized_unicast_default_count", 2, "ipv4") in evidence
    assert Evidence("routing", "metric", first_metric, "ipv4.default.1") in evidence
    assert Evidence("routing", "metric", second_metric, "ipv4.default.3") in evidence
    assert found["ROUTE_003"].severity is Severity.INFO


@pytest.mark.parametrize("rows, interface, gateway, outcome", [
    ([ROUTE], "wlan0", "192.0.2.1", E.MATCHED),
    ([ROUTE], "eth0", "192.0.2.2", E.MATCHED),
    ([ROUTE], "eth0", None, E.MATCHED),
    ([ROUTE], None, "192.0.2.1", E.MATCHED),
    ([], "eth0", "192.0.2.1", E.MATCHED),
    (["default dev ppp0 scope link"], "ppp0", None, E.NOT_MATCHED),
    ([ROUTE], None, None, E.INSUFFICIENT_DATA),
    ([ROUTE, "default nhid 5"], "wlan0", "192.0.2.1", E.INSUFFICIENT_DATA),
    ([ROUTE, "default nhid 5"], "eth0", "192.0.2.1", E.NOT_MATCHED),
    ([], None, None, E.NOT_APPLICABLE),
])
def test_consistency_compares_the_summary_pair_with_the_captured_rows(
    make_context, make_result, rows, interface, gateway, outcome,
):
    captured = routing(make_result, rows, interface, gateway)
    section = local(make_result, InterfaceAddresses(1, "lo", []))
    statuses, found, _ = evaluate(make_context, captured, section)

    assert statuses["ROUTE_004"] is outcome
    if outcome is E.MATCHED:
        finding = found["ROUTE_004"]
        assert finding.severity is Severity.WARNING
        assert Evidence("routing", "interface", interface, "ipv4") in finding.evidence
        assert Evidence("routing", "gateway", gateway, "ipv4") in finding.evidence
        assert "ROUTE_005" not in found


@pytest.mark.parametrize("row", [
    "default via", "default via inet6", "default via fe80::1 dev eth0",
    "default via inet6 fe80::1%eth0 dev eth0", "default via inet6 192.0.2.1 dev eth0",
    "default via 192.0.2.1", "default dev -bad", "default dev " + "x" * 16,
    "default dev eth0 dev eth1", "default dev eth0 metric -7", "default dev eth0 metric 4294967296",
    "default dev eth0 metric " + "0" * 100, "default dev eth0 metric ١",
    "default dev eth0 src 2001:db8::1", "default dev eth0 src anything",
    "default dev eth0\x1b[31m", "default dev eth0\x00", "default dev eth0\n192.0.2.0/24 dev eth1",
    "default " + "x" * 1024, "", "   ", "throw", "local default dev lo",
    "default nhid 17", "default dev eth0 table 123", "default dev eth0 encap x",
    "\tnexthop via 192.0.2.1 dev eth0 weight 1", "2001:db8::/32 dev eth0",
    "default from 2001:db8::/32 via fe80::1 dev eth0", "garbage",
])
def test_unclassified_rows_do_not_prove_route_absence(make_context, make_result, row):
    captured = routing(make_result, [row])
    section = local(make_result)
    statuses, found, report = evaluate(make_context, captured, section)

    assert tuple(statuses.values()) == (E.INSUFFICIENT_DATA,) * len(RULES)
    assert not found
    assert report.findings == ()


def test_unsupported_rows_and_duplicate_lines_preserve_a_positive_observation(make_context, make_result):
    captured = routing(make_result, [
        "\t" + ROUTE, "unicast  " + ROUTE, "default proto static",
        "\tnexthop via 198.51.100.1 dev eth1 weight 1",
    ], "eth0", "192.0.2.1")
    statuses, found, _ = evaluate(make_context, captured)

    assert statuses["ROUTE_002"] is E.NOT_MATCHED
    assert statuses["ROUTE_003"] is E.INSUFFICIENT_DATA
    assert tuple(found) == ("ROUTE_001",)
    assert Evidence("routing", "default_route_inventory_complete", False, "ipv4") in found["ROUTE_001"].evidence


def test_special_default_types_are_separate_from_unicast_and_specific_prefixes(make_context, make_result):
    captured = routing(make_result, [
        "blackhole default metric 200", "unreachable 0.0.0.0/0", "prohibit default",
        "throw default", "blackhole 198.51.100.0/24",
    ])
    statuses, found, _ = evaluate(make_context, captured)

    assert statuses["ROUTE_002"] is E.MATCHED
    assert statuses["ROUTE_006"] is E.MATCHED
    finding = found["ROUTE_006"]
    assert finding.severity is Severity.INFO
    assert Evidence("routing", "recognized_special_default_count", 4, "ipv4") in finding.evidence
    for position, kind in enumerate(("blackhole", "unreachable", "prohibit", "throw"), start=1):
        assert Evidence("routing", "route_type", kind, "ipv4.default." + str(position)) in finding.evidence
    assert Evidence("routing", "metric", 200, "ipv4.default.1") in finding.evidence


@pytest.mark.parametrize("status, issue, outcome", [
    (S.NOT_COLLECTED, "not_requested", E.NOT_APPLICABLE),
    (S.UNSUPPORTED, "unsupported_platform", E.NOT_APPLICABLE),
    (S.NOT_COLLECTED, "time_budget_exhausted", E.INSUFFICIENT_DATA),
    (S.FAILED, "command_execution_failed", E.INSUFFICIENT_DATA),
    (S.UNAVAILABLE, "command_not_found", E.INSUFFICIENT_DATA),
    (S.TIMEOUT, "command_timeout", E.INSUFFICIENT_DATA),
])
def test_unavailable_routing_does_not_repeat_collection_findings(make_context, make_result, status, issue, outcome):
    captured = make_result("routing", status, issues=((issue, None),))
    statuses, found, report = evaluate(make_context, captured, local(make_result))

    assert tuple(statuses.values()) == (outcome,) * len(RULES)
    assert not found
    for finding in report.findings:
        assert finding.rule_id.startswith("SYS_")


@pytest.mark.parametrize("field, permitted_rows, interface, gateway", [
    ("routes", None, None, None), ("gateway", [ROUTE], "eth0", None),
    ("interface", [ROUTE], None, "192.0.2.1"),
])
def test_partial_results_use_retained_rows_without_using_failed_summary_fields(
    make_context, make_result, field, permitted_rows, interface, gateway,
):
    captured = routing(make_result, permitted_rows, interface, gateway, (("parsing_failed", field),))
    statuses, found, _ = evaluate(make_context, captured, local(make_result))

    assert statuses["ROUTE_004"] is E.INSUFFICIENT_DATA
    assert statuses["ROUTE_005"] is E.INSUFFICIENT_DATA
    if permitted_rows is None:
        assert not found
    else:
        assert tuple(found) == ("ROUTE_001",)
        assert Evidence("routing", field + ".issue_code", "parsing_failed") in found["ROUTE_001"].evidence


def test_completed_nullable_route_lines_are_insufficient(make_context, make_result):
    captured = routing(make_result, None, "eth0", "192.0.2.1")
    context = make_context(routing=captured)
    statuses, found, _ = evaluate(make_context, captured, local(make_result))

    assert tuple(statuses.values()) == (E.INSUFFICIENT_DATA,) * len(RULES)
    assert not found
    for item in snapshot_evidence(context):
        assert item.operation_id != "routing" or item.field not in ("route_count", "default_route")


def test_missing_interface_in_independent_inventory_is_informational(make_context, make_result):
    captured = routing(make_result, [ROUTE], "eth0", "192.0.2.1")
    addresses = local(make_result, InterfaceAddresses(1, "lo", []), InterfaceAddresses(2, "wlan0", []))
    statuses, found, _ = evaluate(make_context, captured, addresses)

    assert statuses["ROUTE_005"] is E.MATCHED
    finding = found["ROUTE_005"]
    assert finding.severity is Severity.INFO
    assert finding.evidence[-4:] == (
        Evidence("local_addresses", "collection_status", "completed"),
        Evidence("local_addresses", "interface_count", 2),
        Evidence("local_addresses", "rejected_interface_count", 0),
        Evidence("local_addresses", "interface_present", False, "eth0"),
    )
    assert Evidence("routing", "interface", "eth0", "ipv4.default.1") in finding.evidence


@pytest.mark.parametrize("name, field, rejected, outcome", [
    ("wlan0", "interfaces", 1, E.INSUFFICIENT_DATA),
    ("eth0", "interfaces", 1, E.NOT_MATCHED),
    ("wlan0", "addresses", 0, E.MATCHED),
])
def test_partial_local_inventory_distinguishes_rejected_links_and_addresses(
    make_context, make_result, name, field, rejected, outcome,
):
    captured = routing(make_result, [ROUTE], "eth0", "192.0.2.1")
    rejected_addresses = int(field == "addresses")
    addresses = local(
        make_result, InterfaceAddresses(2, name, [], rejected_address_count=rejected_addresses), rejected=rejected,
        issues=(("parsing_failed", field),),
    )

    statuses, found, _ = evaluate(make_context, captured, addresses)

    assert statuses["ROUTE_005"] is outcome
    assert ("ROUTE_005" in found) is (outcome is E.MATCHED)


@pytest.mark.parametrize("status, issue, outcome", [
    (S.NOT_COLLECTED, "not_requested", E.NOT_APPLICABLE),
    (S.UNSUPPORTED, "unsupported_platform", E.NOT_APPLICABLE),
    (S.FAILED, "command_execution_failed", E.INSUFFICIENT_DATA),
])
def test_missing_local_collection_does_not_erase_route_evidence(make_context, make_result, status, issue, outcome):
    captured = routing(make_result, [ROUTE], "eth0", "192.0.2.1")
    section = make_result("local_addresses", status, issues=((issue, None),))
    statuses, found, _ = evaluate(make_context, captured, section)

    assert statuses["ROUTE_005"] is outcome
    assert tuple(found) == ("ROUTE_001",)


@pytest.mark.parametrize("limited, expected", [
    ("MAX_ROUTE_LINES", 1), ("MAX_DEFAULT_ROUTES", 1),
])
def test_bounded_analysis_keeps_observations_it_can_prove(make_context, make_result, monkeypatch, limited, expected):
    monkeypatch.setattr(route_observations, limited, expected)
    captured = routing(make_result, [ROUTE, "default dev eth1"], "eth0", "192.0.2.1")
    statuses, found, _ = evaluate(make_context, captured)

    assert statuses["ROUTE_003"] is E.INSUFFICIENT_DATA
    assert tuple(found) == ("ROUTE_001",)
    assert Evidence("routing", "recognized_unicast_default_count", expected, "ipv4") in found["ROUTE_001"].evidence
    assert Evidence("routing", "default_route_inventory_complete", False, "ipv4") in found["ROUTE_001"].evidence
