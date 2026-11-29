"""Phase 14C.2 regression tests: structured diagnostic errors and partial results."""

from dataclasses import replace
from datetime import datetime, timezone

import pytest

from network_diagnostic import diagnostic_service
from network_diagnostic.common.exceptions import (
    CommandError, CommandIncompleteOutputError, CommandNotFoundError, CommandOutputLimitError,
    CommandPermissionError, CommandStartError, CommandTimeoutError, CommandUntrustedError,
    DependencyUnavailableError, ParsingError, ValidationError, diagnostic_error_code,
)
from network_diagnostic.common.models import ExecutionStatus
from network_diagnostic.diagnostics.dns.models import (
    AddressFamilyResult, DnsAddressResult, DnsLatencyResult, DnsQueryResult,
)
from network_diagnostic.diagnostics.icmp.models import PingResult
from network_diagnostic.diagnostics.routing.models import RoutingSnapshot
from network_diagnostic.snapshot import interpretation
from network_diagnostic.snapshot.models import CollectionIssue, CollectionResult
from network_diagnostic.snapshot.serialization import V1_ISSUE_CODES, snapshot_to_dict
from network_diagnostic.snapshot.status import COLLECTION_ISSUE_MESSAGES, CollectionStatus


COMPLETE = ExecutionStatus.COMPLETED


FAILED = ExecutionStatus.FAILED


TIMEOUT = ExecutionStatus.TIMEOUT


S = CollectionStatus


T0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)


ORIGINAL_CODES = (
    "not_requested", "unsupported_platform", "command_unavailable", "command_timeout", "command_failed",
    "parsing_failed", "measurement_failed", "dependency_unavailable", "invalid_result",
)


LOCAL_OFF = {
    "ping_targets": (), "address_hostnames": (), "include_routing": False, "include_interfaces": False,
    "include_listening_sockets": False, "include_dns_query": False, "include_dns_latency": False,
}


def test_diagnostic_error_codes_are_controlled_issue_codes():
    errors = [
        CommandUntrustedError("x"), CommandNotFoundError("x"), CommandTimeoutError("x"),
        CommandPermissionError("x"), CommandStartError("x"), CommandIncompleteOutputError("x"),
        CommandOutputLimitError("x"), CommandError("x"), ParsingError("x"),
        DependencyUnavailableError("x"), ValidationError("x"),
    ]

    for error in errors:
        assert diagnostic_error_code(error) in COLLECTION_ISSUE_MESSAGES


@pytest.mark.parametrize("codes, status", [
    (["command_timeout"], S.TIMEOUT),
    (["command_timeout", "command_timeout"], S.TIMEOUT),
    (["command_not_found"], S.UNAVAILABLE),
    (["command_unavailable", "command_not_found", "command_untrusted", "dependency_unavailable"], S.UNAVAILABLE),
    (["command_timeout", "command_not_found"], S.FAILED),
    (["parsing_failed", "parsing_failed"], S.FAILED),
    (["command_timeout", "parsing_failed"], S.FAILED),
    (["command_not_found", "command_start_failed"], S.FAILED),
])
def test_failure_status_combines_the_codes_of_failed_parts(codes, status):
    assert interpretation.failure_status_of(codes) is status


def ok_family(version, *addresses):
    return AddressFamilyResult(family=version, execution_status=COMPLETE, addresses=list(addresses))


def bad_family(version, code, error=None):
    status = FAILED
    if code == "command_timeout":
        status = TIMEOUT
    return AddressFamilyResult(family=version, execution_status=status, error_code=code, error=error)


@pytest.mark.parametrize("legacy", [None, "text", DnsQueryResult(hostname="example.com")])
def test_interpret_dns_addresses_rejects_other_types(legacy):
    assert interpretation.interpret_dns_addresses(legacy) is None


@pytest.mark.parametrize("ipv4, ipv6", [
    (None, ok_family(6)),
    (ok_family(4), None),
    ("text", ok_family(6)),
    (bad_family(4, "bogus"), ok_family(6)),
    (bad_family(4, None), ok_family(6)),
])
def test_interpret_dns_addresses_rejects_inconsistent_family_results(ipv4, ipv6):
    legacy = DnsAddressResult(hostname="example.com", execution_status=COMPLETE, ipv4=ipv4, ipv6=ipv6)

    assert interpretation.interpret_dns_addresses(legacy) is None


def issue(code, field=None):
    return CollectionIssue(code=code, message=COLLECTION_ISSUE_MESSAGES[code], field=field)


def collection(operation_id, source, target, status, value=None, issues=()):
    return CollectionResult(
        operation_id=operation_id, source=source, target=target, status=status, value=value,
        issues=tuple(issues), started_at=T0, finished_at=T0, duration_seconds=0.5,
    )


@pytest.mark.parametrize("field", ["ipv4", "ipv6"])
def test_collection_issue_accepts_address_family_fields(field):
    assert issue("command_timeout", field).field == field


@pytest.mark.parametrize("operation_id, source, target, status", [
    ("ping.internet", "icmp_echo", "internet", S.UNAVAILABLE),
    ("dns.query", "system_resolver", "example.com", S.UNAVAILABLE),
    ("dns.latency", "dns_response", "example.com", S.UNAVAILABLE),
    ("routing", "linux_routing", None, S.UNAVAILABLE),
    ("interfaces", "network_manager", None, S.UNAVAILABLE),
])
def test_address_family_field_is_rejected_outside_dns_addresses(operation_id, source, target, status):
    with pytest.raises(ValueError):
        collection(operation_id, source, target, status, issues=[issue("command_not_found", "ipv4")])


def test_routing_field_is_rejected_for_dns_addresses():
    with pytest.raises(ValueError):
        collection(
            "dns.addresses:example.com", "system_resolver", "example.com", S.UNAVAILABLE,
            issues=[issue("command_not_found", "hostname")],
        )


def test_completed_ping_value_with_an_error_code_is_rejected():
    value = PingResult(target="internet", execution_status=COMPLETE, error_code="measurement_failed")

    with pytest.raises(ValueError):
        collection("ping.internet", "icmp_echo", "internet", S.COMPLETED, value)


def test_completed_dns_query_value_with_an_error_code_is_rejected():
    value = DnsQueryResult(hostname="example.com", execution_status=COMPLETE, error_code="parsing_failed")

    with pytest.raises(ValueError):
        collection("dns.query", "system_resolver", "example.com", S.COMPLETED, value)


def test_completed_dns_latency_value_with_an_error_code_is_rejected():
    value = DnsLatencyResult(hostname="example.com", execution_status=COMPLETE, error_code="dns_no_response")

    with pytest.raises(ValueError):
        collection("dns.latency", "dns_response", "example.com", S.COMPLETED, value)


@pytest.mark.parametrize("error_codes", [
    {"unknown": "command_timeout"},
    {"hostname": "bogus"},
    {"hostname": None},
    {5: "command_timeout"},
    ["hostname"],
])
def test_routing_value_rejects_invalid_error_codes(error_codes):
    value = RoutingSnapshot(hostname="host", routes=[], error_codes=error_codes)

    with pytest.raises(ValueError):
        collection("routing", "linux_routing", None, S.COMPLETED, value)


def test_completed_routing_value_must_have_no_error_codes():
    value = RoutingSnapshot(hostname="host", routes=[], error_codes={"hostname": "command_timeout"})

    with pytest.raises(ValueError):
        collection("routing", "linux_routing", None, S.COMPLETED, value)


@pytest.mark.parametrize("code", ["command_timeout", "command_not_found", "dns_no_response"])
def test_failed_status_accepts_every_failure_code(code):
    result = collection("dns.query", "system_resolver", "example.com", S.FAILED, issues=[issue(code)])

    assert result.issues[0].code == code


@pytest.mark.parametrize("code", ["command_not_found", "dns_no_response", "command_timeout"])
def test_partial_status_accepts_every_failure_code(code):
    value = RoutingSnapshot(hostname="host")

    result = collection("routing", "linux_routing", None, S.PARTIAL, value, [issue(code, "interface")])

    assert result.issues[0].code == code


@pytest.mark.parametrize("code, status", [
    ("command_not_found", S.TIMEOUT),
    ("command_timeout", S.UNAVAILABLE),
    ("dns_no_response", S.UNAVAILABLE),
    ("command_untrusted", S.TIMEOUT),
])
def test_timeout_and_unavailable_statuses_reject_other_codes(code, status):
    with pytest.raises(ValueError):
        collection("dns.query", "system_resolver", "example.com", status, issues=[issue(code)])


def snapshot_with(**sections):
    base = diagnostic_service.collect_diagnostic_snapshot(**LOCAL_OFF)
    return replace(base, **sections)


def exported_pairs(result):
    pairs = []
    for item in result["issues"]:
        pairs.append((item["code"], item["field"]))
    return pairs


@pytest.mark.parametrize("structured, original", [
    ("command_not_found", "command_unavailable"),
    ("command_untrusted", "command_unavailable"),
    ("command_permission_denied", "command_failed"),
    ("command_start_failed", "command_failed"),
    ("command_incomplete_output", "command_failed"),
    ("command_output_limit_exceeded", "command_failed"),
    ("command_execution_failed", "command_failed"),
    ("dns_no_response", "measurement_failed"),
])
def test_v1_issue_codes_map_structured_codes_to_original_codes(structured, original):
    assert V1_ISSUE_CODES[structured] == original


def test_v1_issue_codes_map_every_message_code_to_an_original_code():
    for code in COLLECTION_ISSUE_MESSAGES:
        assert V1_ISSUE_CODES[code] in ORIGINAL_CODES


def test_schema_1_replaces_a_code_that_the_status_does_not_allow_with_measurement_failed():
    routing = collection(
        "routing", "linux_routing", None, S.FAILED,
        issues=[issue("command_timeout", "hostname"), issue("command_not_found", "routes")],
    )

    data = snapshot_to_dict(snapshot_with(routing=routing))

    assert data["routing"]["status"] == "failed"
    assert exported_pairs(data["routing"]) == [
        ("measurement_failed", "hostname"), ("measurement_failed", "routes"),
    ]


def test_schema_1_merges_duplicate_projected_issues():
    routing = collection(
        "routing", "linux_routing", None, S.FAILED,
        issues=[issue("command_timeout", "hostname"), issue("command_timeout", "routes")],
    )

    data = snapshot_to_dict(snapshot_with(routing=routing))

    assert exported_pairs(data["routing"]) == [("measurement_failed", "hostname"), ("measurement_failed", "routes")]


def test_schema_2_legacy_value_without_family_objects_exports_completed_families():
    legacy = DnsAddressResult(
        hostname="example.com", execution_status=COMPLETE, ipv4_addresses=["192.0.2.1"], ipv6_addresses=[],
    )
    result = collection(
        "dns.addresses:example.com", "system_resolver", "example.com", S.COMPLETED, legacy,
    )

    value = snapshot_to_dict(snapshot_with(dns_addresses=(result,)), schema_version=2)["dns_addresses"][0]["value"]

    assert value == {
        "hostname": "example.com",
        "ipv4": {"status": "completed", "addresses": ["192.0.2.1"], "error_code": None},
        "ipv6": {"status": "completed", "addresses": [], "error_code": None},
    }


def test_unsupported_status_rejects_unsupported_operation():
    with pytest.raises(ValueError):
        CollectionResult(
            operation_id="dns.query", source="system_resolver", target="example.com",
            status=S.UNSUPPORTED, issues=(issue("unsupported_operation"),),
        )


def test_unsupported_status_still_accepts_unsupported_platform():
    result = CollectionResult(
        operation_id="dns.query", source="system_resolver", target="example.com",
        status=S.UNSUPPORTED, issues=(issue("unsupported_platform"),),
    )

    assert result.status is S.UNSUPPORTED


def test_v1_issue_codes_cover_exactly_the_controlled_codes():
    assert set(V1_ISSUE_CODES) == set(COLLECTION_ISSUE_MESSAGES)
    for code in V1_ISSUE_CODES.values():
        assert code in ORIGINAL_CODES


def allowed_status_code_pairs():
    pairs = []
    for status, codes in models_status_codes().items():
        for code in codes:
            pairs.append((status, code))
    return pairs


def models_status_codes():
    from network_diagnostic.snapshot import status
    return status.STATUS_ISSUE_CODES


@pytest.mark.parametrize("status, code", allowed_status_code_pairs())
def test_every_code_allowed_for_a_status_exports_a_schema_1_allowed_code(status, code):
    if status is S.PARTIAL:
        result = collection(
            "routing", "linux_routing", None, status, RoutingSnapshot(hostname="host"), [issue(code, "interface")],
        )
        snapshot = snapshot_with(routing=result)
        section = "routing"
    else:
        if status in (S.UNSUPPORTED, S.NOT_COLLECTED):
            result = CollectionResult(
                operation_id="dns.query", source="system_resolver", target="example.com", status=status,
                issues=(issue(code),),
            )
        else:
            result = collection("dns.query", "system_resolver", "example.com", status, issues=[issue(code)])
        snapshot = snapshot_with(dns_query=result)
        section = "dns_query"

    exported = snapshot_to_dict(snapshot, schema_version=1)[section]

    assert exported["issues"][0]["code"] in ORIGINAL_CODES
    # Schema 1 has no status for "requested but not started" (phase 14C.3):
    # it becomes UNAVAILABLE, or FAILED when it would contradict TIMEOUT.
    expected_status = status.value
    if code == "time_budget_exhausted" and status is S.NOT_COLLECTED:
        expected_status = "unavailable"
    elif code == "time_budget_exhausted" and status is S.TIMEOUT:
        expected_status = "failed"
    assert exported["status"] == expected_status
    assert exported["issues"][0]["message"] == COLLECTION_ISSUE_MESSAGES[exported["issues"][0]["code"]]


def test_interpret_dns_addresses_without_families_and_an_unknown_execution_status_is_invalid():
    legacy = DnsAddressResult(hostname="example.com", execution_status="unknown")

    assert interpretation.interpret_dns_addresses(legacy) is None
