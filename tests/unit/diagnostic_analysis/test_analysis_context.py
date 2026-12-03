"""Unit tests for the analysis context (phase 15.2)."""

import dataclasses
from datetime import datetime, timedelta, timezone

import pytest

from network_diagnostic.common.models import ExecutionStatus
from network_diagnostic.diagnostic_analysis.context import (
    AnalysisContext, Availability, address_lookup_result, availability_of_code, build_analysis_context,
    field_availability, has_default_route, is_field_usable, is_usable, issue_codes, operation_results,
    ping_result, result_availability,
)
from network_diagnostic.diagnostics.dns.models import AddressFamilyResult, DnsAddressResult, DnsQueryResult
from network_diagnostic.diagnostics.icmp.models import PacketLossStatus, PingResult
from network_diagnostic.diagnostics.interfaces.models import InterfaceStatisticsReport, LocalIpConfiguration
from network_diagnostic.diagnostics.routing.models import RoutingSnapshot
from network_diagnostic.snapshot.models import CollectionIssue, CollectionResult, DiagnosticSnapshot
from network_diagnostic.snapshot.status import COLLECTION_ISSUE_MESSAGES, COLLECTION_SOURCES, CollectionStatus

S = CollectionStatus
A = Availability
SNAPSHOT_ID = "3f2b8c1e-9d4a-4b6e-8f10-2a7c5d9e1b34"
T0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)


def build_result(operation_id, status, value=None, issues=(), target=None):
    """A validated CollectionResult; issues are (code, field) pairs."""
    kind = operation_id
    if operation_id.startswith("ping."):
        kind = "ping"
    elif operation_id.startswith("dns.addresses:"):
        kind = "dns.addresses"
    issue_objects = []
    for code, field in issues:
        issue_objects.append(CollectionIssue(code=code, message=COLLECTION_ISSUE_MESSAGES[code], field=field))
    timing = {"started_at": T0, "finished_at": T0 + timedelta(seconds=1), "duration_seconds": 1.0}
    if status in (S.NOT_COLLECTED, S.UNSUPPORTED):
        timing = {}
    return CollectionResult(
        operation_id=operation_id, source=COLLECTION_SOURCES[kind], target=target, status=status,
        value=value, issues=tuple(issue_objects), **timing,
    )


def not_requested(operation_id, target=None):
    return build_result(operation_id, S.NOT_COLLECTED, issues=(("not_requested", None),), target=target)


def default_routing():
    value = RoutingSnapshot(
        hostname="host", interface="eth0", ip_address="192.0.2.10", gateway="192.0.2.1",
        routes=["default via 192.0.2.1 dev eth0", "192.0.2.0/24 dev eth0"],
    )
    return build_result("routing", S.COMPLETED, value)


def completed_ping(target):
    value = PingResult(
        target=target, execution_status=ExecutionStatus.COMPLETED, packets_sent=4, packets_received=4,
        packet_loss_percent=0.0, reachable=True, packet_loss_status=PacketLossStatus.NO_LOSS,
    )
    return build_result("ping." + target, S.COMPLETED, value, target=target)


def completed_addresses(hostname, ipv4, ipv6):
    value = DnsAddressResult(
        hostname=hostname, execution_status=ExecutionStatus.COMPLETED,
        ipv4_addresses=list(ipv4), ipv6_addresses=list(ipv6),
        ipv4=AddressFamilyResult(family=4, execution_status=ExecutionStatus.COMPLETED, addresses=list(ipv4)),
        ipv6=AddressFamilyResult(family=6, execution_status=ExecutionStatus.COMPLETED, addresses=list(ipv6)),
    )
    return build_result("dns.addresses:" + hostname, S.COMPLETED, value, target=hostname)


def snapshot_values(**changes):
    values = {
        "schema_version": 1,
        "snapshot_id": SNAPSHOT_ID,
        "started_at": T0,
        "finished_at": T0 + timedelta(seconds=5),
        "duration_seconds": 5.0,
        "routing": default_routing(),
        "interfaces": build_result("interfaces", S.UNAVAILABLE, issues=(("command_not_found", None),)),
        "listening_sockets": not_requested("listening_sockets"),
        "pings": (),
        "dns_query": build_result(
            "dns.query", S.COMPLETED,
            DnsQueryResult(hostname="example.com", execution_status=ExecutionStatus.COMPLETED, resolved=True,
                           ip_address="192.0.2.80"),
            target="example.com",
        ),
        "dns_latency": not_requested("dns.latency", "example.com"),
        "dns_addresses": (),
    }
    values.update(changes)
    return values


def make_snapshot(**changes):
    return DiagnosticSnapshot(**snapshot_values(**changes))


# Context creation and validation


def test_context_owns_a_detached_validated_snapshot():
    snapshot = make_snapshot()

    context = build_analysis_context(snapshot)

    assert type(context) is AnalysisContext
    view = context.snapshot
    assert view == snapshot
    assert view is not snapshot
    assert view.routing is not snapshot.routing
    assert view.routing.value.routes is not snapshot.routing.value.routes

    snapshot.routing.value.routes.clear()
    view.routing.value.routes.append("another route")
    assert context.snapshot.routing.value.routes != view.routing.value.routes
    assert context.snapshot.routing.value.routes != snapshot.routing.value.routes


def test_partial_and_failed_sections_are_a_valid_context():
    snapshot = make_snapshot(
        dns_query=build_result("dns.query", S.TIMEOUT, issues=(("command_timeout", None),), target="example.com"),
    )

    context = build_analysis_context(snapshot)

    assert result_availability(context.snapshot.dns_query) is A.TIMEOUT
    assert result_availability(context.snapshot.interfaces) is A.SOURCE_UNAVAILABLE


@pytest.mark.parametrize("value", [None, {}, "snapshot", 1])
def test_build_analysis_context_rejects_other_objects(value):
    with pytest.raises(ValueError) as caught:
        build_analysis_context(value)

    assert str(caught.value) == "snapshot must be a DiagnosticSnapshot"


def test_build_analysis_context_rejects_a_snapshot_subclass():
    class OtherSnapshot(DiagnosticSnapshot):
        pass

    snapshot = OtherSnapshot(**snapshot_values())
    with pytest.raises(ValueError) as caught:
        build_analysis_context(snapshot)

    assert str(caught.value) == "snapshot must be a DiagnosticSnapshot"


def test_snapshot_modified_into_an_invalid_state_is_rejected_by_its_own_validation():
    snapshot = make_snapshot()
    snapshot.schema_version = 2

    with pytest.raises(ValueError) as caught:
        build_analysis_context(snapshot)

    assert str(caught.value) == "snapshot schema_version must be 1"


def test_invalid_nested_result_is_not_accepted_as_missing_data():
    snapshot = make_snapshot()
    snapshot.routing.status = S.COMPLETED
    snapshot.routing.value = None

    with pytest.raises(ValueError) as caught:
        build_analysis_context(snapshot)

    assert str(caught.value) == "completed results require a value and no issues"


def test_direct_construction_validates_and_the_context_is_frozen():
    snapshot = make_snapshot()
    snapshot.snapshot_id = "not-a-uuid"
    with pytest.raises(ValueError):
        AnalysisContext(snapshot=snapshot)

    context = AnalysisContext(snapshot=make_snapshot())
    with pytest.raises(dataclasses.FrozenInstanceError):
        context.snapshot = make_snapshot()


@pytest.mark.parametrize(("field", "value", "error"), [
    ("routes", ["route"] * 250_001, "structure limits"),
    ("routes", ["x" * (1024 * 1024)] * 17, "text limit"),
    ("routes", 1 << 64, "integer exceeds"),
    ("errors", {0: "unexpected"}, "mapping keys"),
])
def test_capture_rejects_resource_excess_and_invalid_shapes(field, value, error):
    snapshot = make_snapshot()
    setattr(snapshot.routing.value, field, value)

    with pytest.raises(ValueError) as caught:
        build_analysis_context(snapshot)

    assert error in str(caught.value)


def test_capture_rejects_cycles_before_model_validation():
    snapshot = make_snapshot()
    routes = snapshot.routing.value.routes
    routes.append(routes)

    with pytest.raises(ValueError) as caught:
        build_analysis_context(snapshot)

    assert "structure limits" in str(caught.value)


def test_capture_rejects_untrusted_model_subclasses_without_running_hooks():
    class UnexpectedResult(CollectionResult):
        def validate(self):
            pytest.fail("untrusted validation hook was called")

        def __deepcopy__(self, _memo):
            pytest.fail("untrusted copy hook was called")

    snapshot = make_snapshot()
    snapshot.routing = object.__new__(UnexpectedResult)

    with pytest.raises(ValueError) as caught:
        build_analysis_context(snapshot)

    assert "unsupported field type" in str(caught.value)


# Availability of issue codes and results

CODE_AVAILABILITY = {
    "not_requested": A.NOT_REQUESTED,
    "unsupported_platform": A.UNSUPPORTED,
    "command_unavailable": A.SOURCE_UNAVAILABLE,
    "command_timeout": A.TIMEOUT,
    "command_failed": A.FAILED,
    "parsing_failed": A.FAILED,
    "measurement_failed": A.FAILED,
    "dependency_unavailable": A.DEPENDENCY_UNAVAILABLE,
    "invalid_result": A.FAILED,
    "command_not_found": A.SOURCE_UNAVAILABLE,
    "command_untrusted": A.SOURCE_UNAVAILABLE,
    "command_permission_denied": A.PERMISSION_DENIED,
    "command_start_failed": A.FAILED,
    "command_incomplete_output": A.FAILED,
    "command_output_limit_exceeded": A.FAILED,
    "command_execution_failed": A.FAILED,
    "dns_no_response": A.FAILED,
    "unsupported_operation": A.UNSUPPORTED,
    "file_missing": A.SOURCE_UNAVAILABLE,
    "file_permission_denied": A.PERMISSION_DENIED,
    "file_unsafe": A.FAILED,
    "file_too_large": A.FAILED,
    "file_invalid_encoding": A.FAILED,
    "file_read_failed": A.FAILED,
    "time_budget_exhausted": A.TIME_BUDGET_EXHAUSTED,
    "time_budget_interrupted": A.TIMEOUT,
}


def test_every_controlled_issue_code_has_an_explicit_availability():
    assert sorted(CODE_AVAILABILITY) == sorted(COLLECTION_ISSUE_MESSAGES)
    for code, expected in CODE_AVAILABILITY.items():
        assert availability_of_code(code) is expected, code


@pytest.mark.parametrize("code", ["unknown", "", "Command_Failed", None])
def test_unknown_issue_code_is_a_programming_error(code):
    with pytest.raises(ValueError) as caught:
        availability_of_code(code)

    assert str(caught.value) == "unknown collection issue code"


def failed_family(family, code):
    status = ExecutionStatus.FAILED
    if code in ("command_timeout", "time_budget_interrupted"):
        status = ExecutionStatus.TIMEOUT
    if code == "time_budget_exhausted":
        status = ExecutionStatus.SKIPPED
    return AddressFamilyResult(family=family, execution_status=status, error_code=code)


def lookup_with_failures(status, ipv4_code, ipv6_code):
    issues = ((ipv4_code, "ipv4"), (ipv6_code, "ipv6"))
    return build_result("dns.addresses:example.com", status, issues=issues, target="example.com")


@pytest.mark.parametrize(("status", "issues", "expected"), [
    (S.COMPLETED, None, A.OBSERVED),
    (S.UNSUPPORTED, (("unsupported_platform", None),), A.UNSUPPORTED),
    (S.TIMEOUT, (("command_timeout", None),), A.TIMEOUT),
    (S.TIMEOUT, (("time_budget_interrupted", None),), A.TIMEOUT),
    (S.NOT_COLLECTED, (("not_requested", None),), A.NOT_REQUESTED),
    (S.NOT_COLLECTED, (("time_budget_exhausted", None),), A.TIME_BUDGET_EXHAUSTED),
    (S.UNAVAILABLE, (("command_not_found", None),), A.SOURCE_UNAVAILABLE),
    (S.UNAVAILABLE, (("command_untrusted", None),), A.SOURCE_UNAVAILABLE),
    (S.UNAVAILABLE, (("dependency_unavailable", None),), A.DEPENDENCY_UNAVAILABLE),
    (S.FAILED, (("command_permission_denied", None),), A.PERMISSION_DENIED),
    (S.FAILED, (("parsing_failed", None),), A.FAILED),
    (S.FAILED, (("invalid_result", None),), A.FAILED),
    (S.FAILED, (("dns_no_response", None),), A.FAILED),
])
def test_result_availability_of_a_dns_query(status, issues, expected):
    value = None
    if status is S.COMPLETED:
        value = DnsQueryResult(hostname="example.com", execution_status=ExecutionStatus.COMPLETED, resolved=False)
        issues = ()
    result = build_result("dns.query", status, value, issues, target="example.com")

    assert result_availability(result) is expected
    assert is_usable(result) is (expected is A.OBSERVED)


@pytest.mark.parametrize(("status", "ipv4_code", "ipv6_code", "expected"), [
    (S.UNAVAILABLE, "command_not_found", "time_budget_exhausted", A.SOURCE_UNAVAILABLE),
    (S.UNAVAILABLE, "dependency_unavailable", "command_not_found", A.SOURCE_UNAVAILABLE),
    (S.UNAVAILABLE, "dependency_unavailable", "time_budget_exhausted", A.DEPENDENCY_UNAVAILABLE),
    (S.FAILED, "command_permission_denied", "time_budget_exhausted", A.PERMISSION_DENIED),
    (S.FAILED, "command_permission_denied", "command_permission_denied", A.PERMISSION_DENIED),
    (S.FAILED, "command_permission_denied", "command_timeout", A.FAILED),
    (S.FAILED, "command_timeout", "command_not_found", A.FAILED),
    (S.TIMEOUT, "command_timeout", "time_budget_exhausted", A.TIMEOUT),
    (S.NOT_COLLECTED, "time_budget_exhausted", "time_budget_exhausted", A.TIME_BUDGET_EXHAUSTED),
])
def test_result_availability_combines_the_attempted_family_causes(status, ipv4_code, ipv6_code, expected):
    result = lookup_with_failures(status, ipv4_code, ipv6_code)

    assert result_availability(result) is expected
    assert field_availability(result, "ipv4") is availability_of_code(ipv4_code)
    assert field_availability(result, "ipv6") is availability_of_code(ipv6_code)
    assert is_field_usable(result, "ipv4") is False


def test_operation_missing_from_the_snapshot_is_not_present():
    assert result_availability(None) is A.NOT_PRESENT
    assert field_availability(None, "gateway") is A.NOT_PRESENT
    assert is_usable(None) is False
    assert is_field_usable(None, "gateway") is False
    assert issue_codes(None) == ()


def test_partial_address_lookup_keeps_the_family_that_completed():
    value = DnsAddressResult(
        hostname="example.com", execution_status=ExecutionStatus.TIMEOUT,
        ipv4_addresses=["192.0.2.80"], ipv6_addresses=[],
        ipv4=AddressFamilyResult(family=4, execution_status=ExecutionStatus.COMPLETED, addresses=["192.0.2.80"]),
        ipv6=failed_family(6, "command_timeout"),
    )
    result = build_result(
        "dns.addresses:example.com", S.PARTIAL, value, (("command_timeout", "ipv6"),), target="example.com",
    )

    assert result_availability(result) is A.PARTIAL
    assert is_usable(result) is True
    assert field_availability(result, "ipv4") is A.OBSERVED
    assert is_field_usable(result, "ipv4") is True
    assert field_availability(result, "ipv6") is A.TIMEOUT
    assert is_field_usable(result, "ipv6") is False
    assert issue_codes(result) == ("command_timeout",)


def routing_without_table():
    value = RoutingSnapshot(hostname="host")
    issues = (
        ("command_not_found", "routes"), ("dependency_unavailable", "interface"),
        ("dependency_unavailable", "ip_address"), ("dependency_unavailable", "gateway"),
    )
    return build_result("routing", S.PARTIAL, value, issues)


def test_partial_routing_separates_failed_dependent_and_collected_fields():
    result = routing_without_table()

    assert field_availability(result, "routes") is A.SOURCE_UNAVAILABLE
    assert field_availability(result, "gateway") is A.DEPENDENCY_UNAVAILABLE
    assert field_availability(result, "hostname") is A.OBSERVED
    assert issue_codes(result) == (
        "command_not_found", "dependency_unavailable", "dependency_unavailable", "dependency_unavailable",
    )


def test_field_without_its_own_issue_shares_the_failure_of_the_whole_result():
    result = build_result("routing", S.FAILED, issues=(("command_failed", "routes"), ("command_failed", "hostname")))

    assert field_availability(result, "routes") is A.FAILED
    assert field_availability(result, "gateway") is A.FAILED
    assert is_field_usable(result, "gateway") is False


def test_completed_result_has_every_field_observed():
    result = default_routing()

    for field in ("hostname", "interface", "ip_address", "gateway", "routes"):
        assert field_availability(result, field) is A.OBSERVED
        assert is_field_usable(result, field) is True


# Targets and operations


def test_ping_result_is_found_by_target_and_missing_targets_are_none():
    gateway = completed_ping("gateway")
    internet = build_result("ping.internet", S.UNAVAILABLE, issues=(("command_not_found", None),), target="internet")
    context = build_analysis_context(make_snapshot(pings=(internet, gateway)))

    assert ping_result(context, "gateway") == gateway
    assert ping_result(context, "gateway") is not gateway
    assert ping_result(context, "internet") == internet
    assert ping_result(context, "internet") is not internet
    assert ping_result(context, "localhost") is None
    assert result_availability(ping_result(context, "localhost")) is A.NOT_PRESENT


def test_address_lookups_are_kept_per_hostname():
    first = completed_addresses("example.com", ["192.0.2.80"], [])
    second = completed_addresses("example.org", [], ["2001:db8::80"])
    context = build_analysis_context(make_snapshot(dns_addresses=(first, second)))

    assert address_lookup_result(context, "example.com") == first
    assert address_lookup_result(context, "example.com") is not first
    assert address_lookup_result(context, "example.org") == second
    assert address_lookup_result(context, "example.org") is not second
    assert address_lookup_result(context, "example.net") is None


def test_operation_results_follow_collection_order_and_leave_out_missing_sections():
    ping = completed_ping("localhost")
    lookup = completed_addresses("example.com", ["192.0.2.80"], [])
    snapshot = make_snapshot(pings=(ping,), dns_addresses=(lookup,))
    context = build_analysis_context(snapshot)

    assert operation_results(context) == (
        snapshot.routing, snapshot.interfaces, snapshot.listening_sockets, ping,
        snapshot.dns_query, snapshot.dns_latency, lookup,
    )


def test_operation_results_include_the_optional_local_sections():
    local = build_result("local_addresses", S.COMPLETED, LocalIpConfiguration())
    configuration = build_result("dns_configuration", S.FAILED, issues=(("file_permission_denied", None),))
    statistics = build_result("interface_statistics", S.COMPLETED, InterfaceStatisticsReport())
    snapshot = make_snapshot(local_addresses=local, dns_configuration=configuration, interface_statistics=statistics)

    results = operation_results(build_analysis_context(snapshot))

    assert results[3:6] == (local, configuration, statistics)
    assert result_availability(configuration) is A.PERMISSION_DENIED


# Default route


def routing_result(**fields):
    return build_result("routing", S.COMPLETED, RoutingSnapshot(**fields))


def test_default_route_with_interface_is_present():
    assert has_default_route(default_routing()) is True


def test_default_route_without_gateway_is_still_a_default_route():
    result = routing_result(hostname="host", interface="wg0", routes=["default dev wg0 scope link"])

    assert has_default_route(result) is True
    assert result.value.gateway is None


def test_empty_routing_table_that_was_read_has_no_default_route():
    assert has_default_route(routing_result(hostname="host", routes=[])) is False


def test_routing_table_without_default_route_has_no_default_route():
    assert has_default_route(routing_result(routes=["192.0.2.0/24 dev eth0"])) is False


def test_unreadable_routing_table_leaves_the_default_route_unknown():
    assert has_default_route(routing_without_table()) is None


def test_unparsable_default_route_leaves_it_unknown():
    value = RoutingSnapshot(hostname="host", routes=["default nexthop via 192.0.2.1 dev eth0"])
    result = build_result("routing", S.PARTIAL, value, (("parsing_failed", "interface"),))

    assert has_default_route(result) is None


@pytest.mark.parametrize(("status", "code"), [
    (S.NOT_COLLECTED, "not_requested"),
    (S.FAILED, "command_failed"),
    (S.UNSUPPORTED, "unsupported_platform"),
])
def test_routing_without_a_value_leaves_the_default_route_unknown(status, code):
    assert has_default_route(build_result("routing", status, issues=((code, None),))) is None
