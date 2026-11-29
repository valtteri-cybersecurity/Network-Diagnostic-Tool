"""Phase 14C.2 regression tests: structured diagnostic errors and partial results.

Sections: error codes, ping, DNS, address families, service layer, routing,
snapshot status mapping, model validation, schema 1 and 2 export, CLI output.
Every test is offline: commands are replaced at the command runner seam or at
the run_command attribute of the module under test.
"""

import json
import subprocess
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import Mock

import pytest

from network_diagnostic import diagnostic_service
from network_diagnostic.cli import output
from network_diagnostic.core import dns, ping, snapshot_serialization
from network_diagnostic.core.parsers import parse_getent_family_addresses
from network_diagnostic.core.exceptions import (
    CommandError, CommandExecutionError, CommandIncompleteOutputError, CommandNotFoundError,
    CommandOutputLimitError, CommandPermissionError, CommandStartError, CommandTimeoutError,
    CommandUntrustedError, DependencyUnavailableError, DiagnosticError, ParsingError, ValidationError,
    diagnostic_error_code,
)
from network_diagnostic.core.models import (
    COLLECTION_ISSUE_MESSAGES, AddressFamilyResult, CollectionIssue, CollectionResult, CollectionStatus,
    CommandResult, DnsAddressResult, DnsLatencyResult, DnsQueryResult, ExecutionStatus, PingResult,
    RoutingSnapshot, SystemInfo,
)
from network_diagnostic.core.snapshot_serialization import V1_ISSUE_CODES, snapshot_to_dict


FIXTURES = Path(__file__).parent / "fixtures"
COMPLETE = ExecutionStatus.COMPLETED
FAILED = ExecutionStatus.FAILED
TIMEOUT = ExecutionStatus.TIMEOUT
S = CollectionStatus
T0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)

SECRET = "SECRET-RAW-OUTPUT-9f3a"
SECRET_ESCAPE = "\x1b[31mSECRET-ESCAPE-7c1d"

ORIGINAL_CODES = (
    "not_requested", "unsupported_platform", "command_unavailable", "command_timeout", "command_failed",
    "parsing_failed", "measurement_failed", "dependency_unavailable", "invalid_result",
)
FAILURE_CODES = (
    "command_failed", "parsing_failed", "measurement_failed", "invalid_result",
    "command_permission_denied", "command_start_failed", "command_incomplete_output",
    "command_output_limit_exceeded", "command_execution_failed", "dns_no_response",
)
UNAVAILABLE_CODES = ("command_unavailable", "command_not_found", "command_untrusted", "dependency_unavailable")

V4_OUTPUT = "192.0.2.10    STREAM example.com\n192.0.2.10    DGRAM\n192.0.2.20    STREAM\n"
V6_OUTPUT = "2001:db8::10    STREAM example.com\n2001:db8::10    DGRAM\n2001:db8::20    STREAM\n"
V4_ADDRESSES = ["192.0.2.10", "192.0.2.20"]
V6_ADDRESSES = ["2001:db8::10", "2001:db8::20"]
GARBAGE_OUTPUT = "not-an-address    STREAM example.com\n"


def completed(stdout, code=0, stderr=""):
    return subprocess.CompletedProcess([], code, stdout, stderr)


def fixture_text(*parts):
    return FIXTURES.joinpath(*parts).read_text(encoding="utf-8")


def found(stdout):
    return CommandResult([], stdout, "", 0, 0.0)


NOT_FOUND = CommandResult([], "", "", 2, 0.0)


def install_getent(monkeypatch, ipv4=None, ipv6=None, per_host=None):
    """Replace dns.run_command; outcomes are CommandResult objects or exceptions."""
    overrides = {}
    if per_host is not None:
        overrides = per_host
    defaults = {"ahostsv4": ipv4, "ahostsv6": ipv6}
    calls = []

    def run(arguments, **options):
        calls.append((list(arguments), options))
        outcome = overrides.get((arguments[2], arguments[1]), defaults[arguments[1]])
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    monkeypatch.setattr(dns, "run_command", run)
    return calls


LOCAL_OFF = {
    "ping_targets": (), "address_hostnames": (), "include_routing": False, "include_interfaces": False,
    "include_listening_sockets": False, "include_dns_query": False, "include_dns_latency": False,
}


def collect(monkeypatch, **options):
    """Collect a snapshot on Linux where only the options given are requested."""
    monkeypatch.setattr(diagnostic_service, "_is_linux", Mock(return_value=True))
    request = dict(LOCAL_OFF)
    request.update(options)
    return diagnostic_service.collect_diagnostic_snapshot(**request)


def issue_pairs(result):
    pairs = []
    for item in result.issues:
        pairs.append((item.code, item.field))
    return pairs


# --- Error code per exception class -----------------------------------------------


@pytest.mark.parametrize("error, code", [
    (CommandUntrustedError("x"), "command_untrusted"),
    (CommandNotFoundError("x"), "command_not_found"),
    (CommandTimeoutError("x"), "command_timeout"),
    (CommandPermissionError("x"), "command_permission_denied"),
    (CommandStartError("x"), "command_start_failed"),
    (CommandIncompleteOutputError("x"), "command_incomplete_output"),
    (CommandOutputLimitError("x"), "command_output_limit_exceeded"),
    (CommandExecutionError("x"), "command_execution_failed"),
    (CommandError("x"), "command_execution_failed"),
    (ParsingError("x"), "parsing_failed"),
    (DependencyUnavailableError("x"), "dependency_unavailable"),
    (ValidationError("x"), "measurement_failed"),
    (DiagnosticError("x"), "measurement_failed"),
])
def test_diagnostic_error_code_depends_on_the_exception_class(error, code):
    assert diagnostic_error_code(error) == code


@pytest.mark.parametrize("error_type, code", [
    (CommandStartError, "command_start_failed"),
    (CommandPermissionError, "command_permission_denied"),
    (CommandTimeoutError, "command_timeout"),
    (ParsingError, "parsing_failed"),
])
def test_diagnostic_error_code_ignores_the_message_text(error_type, code):
    error = error_type("timed out, not found, permission denied, untrusted")

    assert diagnostic_error_code(error) == code


def test_diagnostic_error_codes_are_controlled_issue_codes():
    errors = [
        CommandUntrustedError("x"), CommandNotFoundError("x"), CommandTimeoutError("x"),
        CommandPermissionError("x"), CommandStartError("x"), CommandIncompleteOutputError("x"),
        CommandOutputLimitError("x"), CommandError("x"), ParsingError("x"),
        DependencyUnavailableError("x"), ValidationError("x"),
    ]

    for error in errors:
        assert diagnostic_error_code(error) in COLLECTION_ISSUE_MESSAGES


# --- Ping -------------------------------------------------------------------------


@pytest.mark.parametrize("side_effect, status, code", [
    (FileNotFoundError("missing"), FAILED, "command_not_found"),
    (PermissionError("denied"), FAILED, "command_permission_denied"),
    (OSError("Too many open files"), FAILED, "command_start_failed"),
    (subprocess.TimeoutExpired(["ping"], 10), TIMEOUT, "command_timeout"),
    (CommandIncompleteOutputError("incomplete"), FAILED, "command_incomplete_output"),
    (CommandOutputLimitError("too much"), FAILED, "command_output_limit_exceeded"),
    (CommandUntrustedError("untrusted"), FAILED, "command_untrusted"),
])
def test_ping_target_reports_runner_failures_with_their_error_code(side_effect, status, code, subprocess_run):
    subprocess_run.side_effect = side_effect

    result = ping.ping_target("internet")

    assert result.execution_status is status
    assert result.error_code == code
    assert result.reachable is None
    assert result.packets_received is None


def test_ping_target_reports_unexpected_exit_code_as_command_execution_failed(subprocess_run):
    subprocess_run.side_effect = None
    subprocess_run.return_value = completed("", code=2, stderr="boom")

    result = ping.ping_target("internet")

    assert result.execution_status is FAILED
    assert result.error_code == "command_execution_failed"


def test_ping_target_reports_unparsable_output_as_parsing_failed(subprocess_run):
    subprocess_run.side_effect = None
    subprocess_run.return_value = completed("this is not ping output\n")

    result = ping.ping_target("internet")

    assert result.execution_status is FAILED
    assert result.error_code == "parsing_failed"


def test_ping_target_reports_stderr_only_output_as_measurement_failed(subprocess_run):
    subprocess_run.side_effect = None
    subprocess_run.return_value = completed("", code=1, stderr="ping: connect: Network is unreachable\n")

    result = ping.ping_target("internet")

    assert result.execution_status is FAILED
    assert result.error_code == "measurement_failed"
    assert result.error == "ping: connect: Network is unreachable"


@pytest.mark.parametrize("routes, message", [
    ([], "No IPv4 default route found."),
    (["default dev ppp0 scope link"], "The IPv4 default route has no gateway address."),
])
def test_ping_gateway_without_route_or_gateway_is_dependency_unavailable(routes, message, monkeypatch, subprocess_run):
    monkeypatch.setattr(ping, "get_ip_route", Mock(return_value=routes))

    result = ping.ping_target("gateway")

    assert result.execution_status is FAILED
    assert result.error_code == "dependency_unavailable"
    assert result.error == message
    subprocess_run.assert_not_called()


def test_ping_gateway_reports_missing_ip_command_as_command_not_found(monkeypatch):
    def missing(deadline=None):
        raise CommandNotFoundError("Required command not found: ip")

    monkeypatch.setattr(ping, "get_ip_route", missing)

    result = ping.ping_target("gateway")

    assert result.error_code == "command_not_found"


@pytest.mark.parametrize("target", ["router", "", "Localhost"])
def test_ping_target_unknown_target_is_unsupported_operation(target, subprocess_run):
    result = ping.ping_target(target)

    assert result.execution_status is FAILED
    assert result.error_code == "unsupported_operation"
    subprocess_run.assert_not_called()


@pytest.mark.parametrize("target", [None, 5, ["internet"]])
def test_ping_target_non_string_target_is_unsupported_operation(target, subprocess_run):
    result = ping.ping_target(target)

    assert result.error_code == "unsupported_operation"
    subprocess_run.assert_not_called()


@pytest.mark.parametrize("fixture_name, code, loss", [
    ("success.txt", 0, 0.0),
    ("partial_loss.txt", 1, 33.3333),
    ("total_loss.txt", 1, 100.0),
])
def test_ping_target_measurements_are_completed_without_error_code(fixture_name, code, loss, subprocess_run):
    subprocess_run.side_effect = None
    subprocess_run.return_value = completed(fixture_text("ping", fixture_name), code=code)

    result = ping.ping_target("internet")

    assert result.execution_status is COMPLETE
    assert result.error_code is None
    assert result.error is None
    assert result.packet_loss_percent == pytest.approx(loss)


@pytest.mark.parametrize("error_type", [TypeError, RuntimeError, ValueError])
def test_ping_target_lets_programming_errors_propagate(error_type, subprocess_run):
    subprocess_run.side_effect = error_type("bug")

    with pytest.raises(error_type):
        ping.ping_target("internet")


def test_ping_target_maps_other_diagnostic_errors_to_measurement_failed(monkeypatch):
    def invalid():
        raise ValidationError("bad")

    monkeypatch.setattr(ping, "ping_localhost", invalid)

    result = ping.ping_target("localhost")

    assert result.error_code == "measurement_failed"


# --- DNS query and latency --------------------------------------------------------


def test_dns_latency_exit_code_9_is_dns_no_response_not_command_timeout(subprocess_run):
    subprocess_run.side_effect = None
    subprocess_run.return_value = completed("", code=9, stderr="no servers could be reached\n")

    result = dns.dns_latency("example.com")

    assert result.execution_status is FAILED
    assert result.error_code == "dns_no_response"
    assert result.dns_status is None
    assert result.resolved is None


@pytest.mark.parametrize("stdout, stderr", [
    (";; communications error: timed out\n", ""),
    ("", ";; connection timed out; no servers could be reached\n"),
])
def test_dns_latency_exit_code_9_with_timed_out_text_keeps_legacy_timeout_status(stdout, stderr, subprocess_run):
    subprocess_run.side_effect = None
    subprocess_run.return_value = completed(stdout, code=9, stderr=stderr)

    result = dns.dns_latency("example.com")

    assert result.execution_status is TIMEOUT
    assert result.error_code == "dns_no_response"


@pytest.mark.parametrize("fixture_name, status", [("dig_nxdomain.txt", "NXDOMAIN"), ("dig_servfail.txt", "SERVFAIL")])
def test_dns_latency_negative_dns_responses_are_completed_measurements(fixture_name, status, subprocess_run):
    subprocess_run.side_effect = None
    subprocess_run.return_value = completed(fixture_text("dns", fixture_name))

    result = dns.dns_latency("example.com")

    assert result.execution_status is COMPLETE
    assert result.dns_status == status
    assert result.resolved is False
    assert result.error_code is None


def test_dns_latency_noerror_with_answers_is_resolved(subprocess_run):
    subprocess_run.side_effect = None
    subprocess_run.return_value = completed(fixture_text("dns", "dig_noerror.txt"))

    result = dns.dns_latency("example.com")

    assert result.execution_status is COMPLETE
    assert result.resolved is True
    assert result.answer_count == 2
    assert result.error_code is None


def test_dns_latency_noerror_without_answers_is_not_resolved(subprocess_run):
    text = ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n;; flags: qr; ANSWER: 0, AUTHORITY: 0\n"
    subprocess_run.side_effect = None
    subprocess_run.return_value = completed(text + ";; Query time: 3 msec\n")

    result = dns.dns_latency("example.com")

    assert result.resolved is False
    assert result.answer_count == 0


def test_dns_latency_noerror_without_answer_count_leaves_resolution_unknown(subprocess_run):
    text = ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n;; Query time: 3 msec\n"
    subprocess_run.side_effect = None
    subprocess_run.return_value = completed(text)

    result = dns.dns_latency("example.com")

    assert result.execution_status is COMPLETE
    assert result.resolved is None
    assert result.answer_count is None


def test_dns_latency_unparsable_output_is_parsing_failed(subprocess_run):
    subprocess_run.side_effect = None
    subprocess_run.return_value = completed("garbage\n")

    result = dns.dns_latency("example.com")

    assert result.execution_status is FAILED
    assert result.error_code == "parsing_failed"


def test_dns_latency_lets_missing_dig_propagate_as_command_not_found(subprocess_run):
    subprocess_run.side_effect = FileNotFoundError("dig")

    with pytest.raises(CommandNotFoundError):
        dns.dns_latency("example.com")


def test_dns_query_name_not_found_is_a_completed_negative_result(subprocess_run):
    subprocess_run.side_effect = None
    subprocess_run.return_value = completed("", code=2)

    result = dns.dns_query("missing.example.com")

    assert result.execution_status is COMPLETE
    assert result.resolved is False
    assert result.error_code is None


def test_dns_query_unparsable_output_is_parsing_failed(subprocess_run):
    subprocess_run.side_effect = None
    subprocess_run.return_value = completed("not-an-address example.com\n")

    result = dns.dns_query("example.com")

    assert result.execution_status is FAILED
    assert result.error_code == "parsing_failed"


# --- Address family lookups -------------------------------------------------------

LOOKUP_SCENARIOS = [
    pytest.param(
        found(V4_OUTPUT), found(V6_OUTPUT), COMPLETE, V4_ADDRESSES, V6_ADDRESSES, None, None,
        id="v4-ok-v6-ok",
    ),
    pytest.param(
        found(V4_OUTPUT), CommandTimeoutError("t"), TIMEOUT, V4_ADDRESSES, None, None, "command_timeout",
        id="v4-ok-v6-timeout",
    ),
    pytest.param(
        found(V4_OUTPUT), CommandStartError("s"), FAILED, V4_ADDRESSES, None, None, "command_start_failed",
        id="v4-ok-v6-fail",
    ),
    pytest.param(
        CommandPermissionError("p"), found(V6_OUTPUT), FAILED, None, V6_ADDRESSES, "command_permission_denied", None,
        id="v4-fail-v6-ok",
    ),
    pytest.param(
        CommandNotFoundError("n"), CommandIncompleteOutputError("i"), FAILED, None, None,
        "command_not_found", "command_incomplete_output", id="both-fail",
    ),
    pytest.param(
        CommandTimeoutError("t"), CommandTimeoutError("t"), TIMEOUT, None, None,
        "command_timeout", "command_timeout", id="both-timeout",
    ),
    pytest.param(
        CommandTimeoutError("t"), CommandOutputLimitError("o"), FAILED, None, None,
        "command_timeout", "command_output_limit_exceeded", id="timeout-and-failure",
    ),
    pytest.param(
        NOT_FOUND, found(V6_OUTPUT), COMPLETE, [], V6_ADDRESSES, None, None, id="v4-ok-empty",
    ),
    pytest.param(
        found(V4_OUTPUT), NOT_FOUND, COMPLETE, V4_ADDRESSES, [], None, None, id="v6-ok-empty",
    ),
    pytest.param(
        found(GARBAGE_OUTPUT), found(V6_OUTPUT), FAILED, None, V6_ADDRESSES, "parsing_failed", None,
        id="v4-parsing-error",
    ),
    pytest.param(
        found(V4_OUTPUT), CommandIncompleteOutputError("i"), FAILED, V4_ADDRESSES, None,
        None, "command_incomplete_output", id="v6-incomplete-output",
    ),
]


@pytest.mark.parametrize("v4, v6, status, v4_list, v6_list, v4_code, v6_code", LOOKUP_SCENARIOS)
def test_lookup_addresses_keeps_each_family_independent(v4, v6, status, v4_list, v6_list, v4_code, v6_code, monkeypatch):
    install_getent(monkeypatch, ipv4=v4, ipv6=v6)

    result = dns.lookup_addresses("example.com")

    assert result.hostname == "example.com"
    assert result.execution_status is status
    assert result.ipv4.family == 4 and result.ipv6.family == 6
    assert result.ipv4.addresses == v4_list
    assert result.ipv6.addresses == v6_list
    assert result.ipv4.error_code == v4_code
    assert result.ipv6.error_code == v6_code


@pytest.mark.parametrize("v4, v6, status, v4_list, v6_list, v4_code, v6_code", LOOKUP_SCENARIOS)
def test_lookup_addresses_legacy_lists_hold_the_completed_families(v4, v6, status, v4_list, v6_list, v4_code, v6_code, monkeypatch):
    install_getent(monkeypatch, ipv4=v4, ipv6=v6)

    result = dns.lookup_addresses("example.com")

    expected_v4 = []
    if v4_list is not None:
        expected_v4 = v4_list
    expected_v6 = []
    if v6_list is not None:
        expected_v6 = v6_list
    assert result.ipv4_addresses == expected_v4
    assert result.ipv6_addresses == expected_v6


@pytest.mark.parametrize("v4, v6, status, v4_list, v6_list, v4_code, v6_code", LOOKUP_SCENARIOS)
def test_lookup_addresses_error_describes_the_first_failed_family(v4, v6, status, v4_list, v6_list, v4_code, v6_code, monkeypatch):
    install_getent(monkeypatch, ipv4=v4, ipv6=v6)

    result = dns.lookup_addresses("example.com")

    first_code = v4_code
    if first_code is None:
        first_code = v6_code
    assert result.error_code == first_code
    if first_code is None:
        assert result.error is None
    else:
        assert result.error is not None


@pytest.mark.parametrize("error, status, code", [
    (CommandTimeoutError("x"), TIMEOUT, "command_timeout"),
    (CommandNotFoundError("x"), FAILED, "command_not_found"),
    (CommandUntrustedError("x"), FAILED, "command_untrusted"),
    (CommandPermissionError("x"), FAILED, "command_permission_denied"),
    (CommandStartError("x"), FAILED, "command_start_failed"),
    (CommandIncompleteOutputError("x"), FAILED, "command_incomplete_output"),
    (CommandOutputLimitError("x"), FAILED, "command_output_limit_exceeded"),
    (CommandExecutionError("x"), FAILED, "command_execution_failed"),
    (ParsingError("x"), FAILED, "parsing_failed"),
])
@pytest.mark.parametrize("version", [4, 6])
def test_lookup_address_family_maps_expected_errors_to_a_failed_result(error, status, code, version, monkeypatch):
    install_getent(monkeypatch, ipv4=error, ipv6=error)

    result = dns.lookup_address_family("example.com", version)

    assert result.family == version
    assert result.execution_status is status
    assert result.error_code == code
    assert result.addresses is None
    assert result.error == "x"


@pytest.mark.parametrize("error_type", [TypeError, RuntimeError, ValueError])
def test_lookup_address_family_lets_programming_errors_propagate(error_type, monkeypatch):
    install_getent(monkeypatch, ipv4=error_type("bug"), ipv6=error_type("bug"))

    with pytest.raises(error_type):
        dns.lookup_address_family("example.com", 4)
    with pytest.raises(error_type):
        dns.lookup_addresses("example.com")


@pytest.mark.parametrize("result", [NOT_FOUND, found("")])
def test_lookup_address_family_empty_answer_is_a_completed_empty_list(result, monkeypatch):
    install_getent(monkeypatch, ipv4=result, ipv6=result)

    for version in (4, 6):
        family = dns.lookup_address_family("example.com", version)
        assert family.execution_status is COMPLETE
        assert family.addresses == []
        assert family.error_code is None


def test_lookup_address_family_does_not_parse_the_output_of_a_not_found_answer(monkeypatch):
    install_getent(monkeypatch, ipv4=CommandResult([], GARBAGE_OUTPUT, "", 2, 0.0))

    family = dns.lookup_address_family("example.com", 4)

    assert family.execution_status is COMPLETE
    assert family.addresses == []


def test_lookup_address_family_invalid_line_fails_even_when_other_lines_are_valid(monkeypatch):
    output = "192.0.2.10    STREAM\n" + GARBAGE_OUTPUT + "192.0.2.20    STREAM\n"
    install_getent(monkeypatch, ipv4=found(output))

    family = dns.lookup_address_family("example.com", 4)

    assert family.execution_status is FAILED
    assert family.error_code == "parsing_failed"
    assert family.addresses is None


@pytest.mark.parametrize("version, output", [
    (4, "2001:db8::10    STREAM\n"),
    (6, "192.0.2.10    STREAM\n"),
    (6, "2001:db8::10    STREAM\n192.0.2.10    STREAM\n"),
])
def test_lookup_address_family_wrong_version_address_is_parsing_failed(version, output, monkeypatch):
    install_getent(monkeypatch, ipv4=found(output), ipv6=found(output))

    family = dns.lookup_address_family("example.com", version)

    assert family.execution_status is FAILED
    assert family.error_code == "parsing_failed"


def test_lookup_address_family_skips_ipv4_mapped_addresses_in_ipv6_output(monkeypatch):
    output = "::ffff:192.0.2.10    STREAM\n2001:db8::10    STREAM\n::ffff:192.0.2.20    DGRAM\n"
    install_getent(monkeypatch, ipv6=found(output))

    family = dns.lookup_address_family("example.com", 6)

    assert family.execution_status is COMPLETE
    assert family.addresses == ["2001:db8::10"]


def test_lookup_address_family_ipv4_only_name_gives_an_empty_ipv6_list(monkeypatch):
    install_getent(monkeypatch, ipv6=found("::ffff:192.0.2.10    STREAM\n"))

    family = dns.lookup_address_family("example.com", 6)

    assert family.execution_status is COMPLETE
    assert family.addresses == []


def test_lookup_address_family_removes_duplicates_and_blank_lines(monkeypatch):
    install_getent(monkeypatch, ipv4=found("\n" + V4_OUTPUT + "\n   \n"))

    family = dns.lookup_address_family("example.com", 4)

    assert family.addresses == V4_ADDRESSES


def test_lookup_addresses_runs_getent_for_both_databases_in_order(monkeypatch):
    calls = install_getent(monkeypatch, ipv4=found(V4_OUTPUT), ipv6=found(V6_OUTPUT))

    dns.lookup_addresses("example.com")

    values = []
    for call in calls:
        values.append(call[0])
    assert values == [
        ["getent", "ahostsv4", "example.com"], ["getent", "ahostsv6", "example.com"],
    ]
    for call in calls:
        assert call[1] == {"allowed_codes": (0, 2), "deadline": None}


@pytest.mark.parametrize("hostname", ["bad host", "-bad", "", "a" * 300])
def test_lookup_addresses_rejects_invalid_hostnames_before_running_commands(hostname, monkeypatch):
    calls = install_getent(monkeypatch, ipv4=found(V4_OUTPUT), ipv6=found(V6_OUTPUT))

    with pytest.raises(ValidationError):
        dns.lookup_addresses(hostname)

    assert calls == []


def test_legacy_ipv_check_still_skips_invalid_lines_and_has_no_family_details(monkeypatch):
    install_getent(monkeypatch, ipv4=found(GARBAGE_OUTPUT + V4_OUTPUT), ipv6=found(V6_OUTPUT))

    result = dns.ipv_check("example.com")

    assert result.execution_status is COMPLETE
    assert result.ipv4_addresses == V4_ADDRESSES
    assert result.ipv6_addresses == V6_ADDRESSES
    assert result.ipv4 is None and result.ipv6 is None


def test_legacy_ipv_check_still_raises_when_either_family_fails(monkeypatch):
    install_getent(monkeypatch, ipv4=found(V4_OUTPUT), ipv6=CommandTimeoutError("t"))

    with pytest.raises(CommandTimeoutError):
        dns.ipv_check("example.com")


# --- Service layer address lookups ------------------------------------------------


def test_lookup_ip_addresses_keeps_going_when_some_hostnames_fail(monkeypatch):
    per_host = {
        ("slow.example", "ahostsv6"): CommandTimeoutError("t"),
        ("down.example", "ahostsv4"): CommandNotFoundError("n"),
        ("down.example", "ahostsv6"): CommandNotFoundError("n"),
    }
    install_getent(monkeypatch, ipv4=found(V4_OUTPUT), ipv6=found(V6_OUTPUT), per_host=per_host)

    results = diagnostic_service.lookup_ip_addresses(["good.example", "slow.example", "down.example", "last.example"])

    hostnames = []
    for r in results:
        hostnames.append(r.hostname)
    assert hostnames == ["good.example", "slow.example", "down.example", "last.example"]
    execution_statuses = []
    for r in results:
        execution_statuses.append(r.execution_status)
    assert execution_statuses == [COMPLETE, TIMEOUT, FAILED, COMPLETE]
    assert results[1].ipv4_addresses == V4_ADDRESSES
    assert results[1].ipv6.error_code == "command_timeout"
    assert results[2].ipv4_addresses == [] and results[2].ipv6_addresses == []
    assert results[2].error_code == "command_not_found"
    assert results[3].ipv6_addresses == V6_ADDRESSES


def test_lookup_ip_addresses_validates_all_hostnames_before_any_lookup(monkeypatch):
    calls = install_getent(monkeypatch, ipv4=found(V4_OUTPUT), ipv6=found(V6_OUTPUT))

    with pytest.raises(ValidationError):
        diagnostic_service.lookup_ip_addresses(["example.com", "bad host"])

    assert calls == []


# --- Snapshot dns.addresses -------------------------------------------------------

SNAPSHOT_SCENARIOS = [
    pytest.param(found(V4_OUTPUT), found(V6_OUTPUT), S.COMPLETED, [], id="both-ok"),
    pytest.param(found(V4_OUTPUT), CommandTimeoutError("t"), S.PARTIAL, [("command_timeout", "ipv6")], id="v6-timeout"),
    pytest.param(
        CommandStartError("s"), found(V6_OUTPUT), S.PARTIAL, [("command_start_failed", "ipv4")], id="v4-fail",
    ),
    pytest.param(NOT_FOUND, found(V6_OUTPUT), S.COMPLETED, [], id="v4-empty"),
    pytest.param(found(V4_OUTPUT), NOT_FOUND, S.COMPLETED, [], id="v6-empty"),
    pytest.param(NOT_FOUND, CommandTimeoutError("t"), S.PARTIAL, [("command_timeout", "ipv6")], id="v4-empty-v6-timeout"),
    pytest.param(
        found(GARBAGE_OUTPUT), found(V6_OUTPUT), S.PARTIAL, [("parsing_failed", "ipv4")], id="v4-parsing",
    ),
    pytest.param(
        found(V4_OUTPUT), CommandIncompleteOutputError("i"), S.PARTIAL,
        [("command_incomplete_output", "ipv6")], id="v6-incomplete",
    ),
    pytest.param(
        CommandTimeoutError("t"), CommandTimeoutError("t"), S.TIMEOUT,
        [("command_timeout", "ipv4"), ("command_timeout", "ipv6")], id="both-timeout",
    ),
    pytest.param(
        CommandNotFoundError("n"), CommandUntrustedError("u"), S.UNAVAILABLE,
        [("command_not_found", "ipv4"), ("command_untrusted", "ipv6")], id="both-unavailable",
    ),
    pytest.param(
        CommandTimeoutError("t"), CommandNotFoundError("n"), S.FAILED,
        [("command_timeout", "ipv4"), ("command_not_found", "ipv6")], id="timeout-and-unavailable",
    ),
    pytest.param(
        CommandPermissionError("p"), found(GARBAGE_OUTPUT), S.FAILED,
        [("command_permission_denied", "ipv4"), ("parsing_failed", "ipv6")], id="both-failed",
    ),
]


@pytest.mark.parametrize("v4, v6, status, issues", SNAPSHOT_SCENARIOS)
def test_snapshot_dns_addresses_status_and_family_issues(v4, v6, status, issues, monkeypatch):
    install_getent(monkeypatch, ipv4=v4, ipv6=v6)

    snapshot = collect(monkeypatch, address_hostnames=("example.com",))

    result = snapshot.dns_addresses[0]
    assert result.status is status
    assert issue_pairs(result) == issues
    for item in result.issues:
        assert item.message == COLLECTION_ISSUE_MESSAGES[item.code]


@pytest.mark.parametrize("v4, v6, status, issues", SNAPSHOT_SCENARIOS)
def test_snapshot_dns_addresses_value_is_kept_unless_every_family_failed(v4, v6, status, issues, monkeypatch):
    install_getent(monkeypatch, ipv4=v4, ipv6=v6)

    snapshot = collect(monkeypatch, address_hostnames=("example.com",))

    result = snapshot.dns_addresses[0]
    if status in (S.COMPLETED, S.PARTIAL):
        assert result.value is not None
    else:
        assert result.value is None


def test_snapshot_partial_keeps_the_successful_family_even_when_it_is_empty(monkeypatch):
    install_getent(monkeypatch, ipv4=NOT_FOUND, ipv6=CommandTimeoutError("t"))

    result = collect(monkeypatch, address_hostnames=("example.com",)).dns_addresses[0]

    assert result.status is S.PARTIAL
    assert result.value.ipv4.execution_status is COMPLETE
    assert result.value.ipv4.addresses == []
    assert result.value.ipv6.addresses is None
    assert result.value.ipv6.error_code == "command_timeout"


def test_snapshot_dns_addresses_value_has_no_error_text(monkeypatch):
    install_getent(monkeypatch, ipv4=found(V4_OUTPUT), ipv6=CommandStartError(SECRET))

    result = collect(monkeypatch, address_hostnames=("example.com",)).dns_addresses[0]

    assert result.value.error is None
    assert result.value.ipv6.error is None


def test_snapshot_with_multiple_hostnames_reports_each_independently(monkeypatch):
    per_host = {
        ("slow.example", "ahostsv6"): CommandTimeoutError("t"),
        ("down.example", "ahostsv4"): CommandTimeoutError("t"),
        ("down.example", "ahostsv6"): CommandTimeoutError("t"),
    }
    install_getent(monkeypatch, ipv4=found(V4_OUTPUT), ipv6=found(V6_OUTPUT), per_host=per_host)

    snapshot = collect(monkeypatch, address_hostnames=("good.example", "slow.example", "down.example"))

    statuses = []
    for r in snapshot.dns_addresses:
        statuses.append(r.status)
    assert statuses == [S.COMPLETED, S.PARTIAL, S.TIMEOUT]
    assert issue_pairs(snapshot.dns_addresses[1]) == [("command_timeout", "ipv6")]
    assert issue_pairs(snapshot.dns_addresses[2]) == [("command_timeout", "ipv4"), ("command_timeout", "ipv6")]
    assert snapshot.dns_addresses[0].value.ipv6.addresses == V6_ADDRESSES


def test_snapshot_lets_programming_errors_of_the_address_lookup_propagate(monkeypatch):
    install_getent(monkeypatch, ipv4=RuntimeError("bug"), ipv6=found(V6_OUTPUT))

    with pytest.raises(RuntimeError):
        collect(monkeypatch, address_hostnames=("example.com",))


# --- Snapshot ping ----------------------------------------------------------------


@pytest.mark.parametrize("side_effect, status, code", [
    (FileNotFoundError("missing"), S.UNAVAILABLE, "command_not_found"),
    (CommandUntrustedError("u"), S.UNAVAILABLE, "command_untrusted"),
    (PermissionError("denied"), S.FAILED, "command_permission_denied"),
    (OSError("fork failed"), S.FAILED, "command_start_failed"),
    (subprocess.TimeoutExpired(["ping"], 10), S.TIMEOUT, "command_timeout"),
    (CommandIncompleteOutputError("i"), S.FAILED, "command_incomplete_output"),
    (CommandOutputLimitError("o"), S.FAILED, "command_output_limit_exceeded"),
])
def test_snapshot_ping_failure_carries_the_precise_code_and_status(side_effect, status, code, monkeypatch, subprocess_run):
    subprocess_run.side_effect = side_effect

    result = collect(monkeypatch, ping_targets=("internet",)).pings[0]

    assert result.status is status
    assert result.value is None
    assert issue_pairs(result) == [(code, None)]


def test_snapshot_ping_unparsable_output_is_parsing_failed(monkeypatch, subprocess_run):
    subprocess_run.side_effect = None
    subprocess_run.return_value = completed("nonsense\n")

    result = collect(monkeypatch, ping_targets=("internet",)).pings[0]

    assert result.status is S.FAILED
    assert issue_pairs(result) == [("parsing_failed", None)]


def test_snapshot_ping_stderr_only_output_is_measurement_failed(monkeypatch, subprocess_run):
    subprocess_run.side_effect = None
    subprocess_run.return_value = completed("", code=1, stderr="ping: unknown error\n")

    result = collect(monkeypatch, ping_targets=("internet",)).pings[0]

    assert result.status is S.FAILED
    assert issue_pairs(result) == [("measurement_failed", None)]


def test_snapshot_gateway_ping_without_default_route_is_unavailable(monkeypatch, subprocess_run):
    monkeypatch.setattr(ping, "get_ip_route", Mock(return_value=["10.0.0.0/24 dev eth0 scope link"]))

    result = collect(monkeypatch, ping_targets=("gateway",)).pings[0]

    assert result.status is S.UNAVAILABLE
    assert issue_pairs(result) == [("dependency_unavailable", None)]
    subprocess_run.assert_not_called()


def test_snapshot_ping_with_total_loss_is_a_completed_measurement(monkeypatch, subprocess_run):
    subprocess_run.side_effect = None
    subprocess_run.return_value = completed(fixture_text("ping", "total_loss.txt"), code=1)

    result = collect(monkeypatch, ping_targets=("internet",)).pings[0]

    assert result.status is S.COMPLETED
    assert result.issues == ()
    assert result.value.packet_loss_percent == 100.0
    assert result.value.reachable is False
    assert result.value.error_code is None


def test_snapshot_ping_lets_programming_errors_propagate(monkeypatch, subprocess_run):
    subprocess_run.side_effect = TypeError("bug")

    with pytest.raises(TypeError):
        collect(monkeypatch, ping_targets=("internet",))


# --- Snapshot DNS query and latency -----------------------------------------------


def test_snapshot_dns_latency_without_reply_is_failed_with_dns_no_response(monkeypatch, subprocess_run):
    subprocess_run.side_effect = None
    subprocess_run.return_value = completed(";; communications error: timed out\n", code=9)

    result = collect(monkeypatch, include_dns_latency=True).dns_latency

    assert result.status is S.FAILED
    assert issue_pairs(result) == [("dns_no_response", None)]


def test_snapshot_dns_latency_runner_timeout_is_command_timeout(monkeypatch, subprocess_run):
    subprocess_run.side_effect = subprocess.TimeoutExpired(["dig"], 10)

    result = collect(monkeypatch, include_dns_latency=True).dns_latency

    assert result.status is S.TIMEOUT
    assert issue_pairs(result) == [("command_timeout", None)]


def test_snapshot_dns_latency_missing_dig_is_unavailable_command_not_found(monkeypatch, subprocess_run):
    subprocess_run.side_effect = FileNotFoundError("dig")

    result = collect(monkeypatch, include_dns_latency=True).dns_latency

    assert result.status is S.UNAVAILABLE
    assert issue_pairs(result) == [("command_not_found", None)]


def test_snapshot_dns_latency_parse_failure_is_parsing_failed(monkeypatch, subprocess_run):
    subprocess_run.side_effect = None
    subprocess_run.return_value = completed("garbage\n")

    result = collect(monkeypatch, include_dns_latency=True).dns_latency

    assert result.status is S.FAILED
    assert issue_pairs(result) == [("parsing_failed", None)]


@pytest.mark.parametrize("fixture_name", ["dig_nxdomain.txt", "dig_servfail.txt"])
def test_snapshot_dns_latency_negative_dns_status_is_completed(fixture_name, monkeypatch, subprocess_run):
    subprocess_run.side_effect = None
    subprocess_run.return_value = completed(fixture_text("dns", fixture_name))

    result = collect(monkeypatch, include_dns_latency=True).dns_latency

    assert result.status is S.COMPLETED
    assert result.value.resolved is False
    assert result.value.error_code is None


def test_snapshot_dns_query_parse_failure_is_parsing_failed(monkeypatch, subprocess_run):
    subprocess_run.side_effect = None
    subprocess_run.return_value = completed("not-an-address example.com\n")

    result = collect(monkeypatch, include_dns_query=True).dns_query

    assert result.status is S.FAILED
    assert issue_pairs(result) == [("parsing_failed", None)]


def test_snapshot_dns_query_name_not_found_is_completed(monkeypatch, subprocess_run):
    subprocess_run.side_effect = None
    subprocess_run.return_value = completed("", code=2)

    result = collect(monkeypatch, include_dns_query=True).dns_query

    assert result.status is S.COMPLETED
    assert result.value.resolved is False


def test_snapshot_dns_latency_lets_programming_errors_propagate(monkeypatch, subprocess_run):
    subprocess_run.side_effect = ValueError("bug")

    with pytest.raises(ValueError):
        collect(monkeypatch, include_dns_latency=True)


# --- Snapshot status per issue code -----------------------------------------------


def snapshot_status_for_legacy_code(monkeypatch, execution_status, code):
    legacy = DnsQueryResult(hostname="example.com", execution_status=execution_status, error_code=code)
    monkeypatch.setattr(diagnostic_service.dns, "dns_query", Mock(return_value=legacy))
    return collect(monkeypatch, include_dns_query=True).dns_query


@pytest.mark.parametrize("code", FAILURE_CODES)
def test_snapshot_status_of_a_failure_code_is_failed(code, monkeypatch):
    result = snapshot_status_for_legacy_code(monkeypatch, FAILED, code)

    assert result.status is S.FAILED
    assert issue_pairs(result) == [(code, None)]


@pytest.mark.parametrize("code", UNAVAILABLE_CODES)
def test_snapshot_status_of_an_unavailable_code_is_unavailable(code, monkeypatch):
    result = snapshot_status_for_legacy_code(monkeypatch, FAILED, code)

    assert result.status is S.UNAVAILABLE
    assert issue_pairs(result) == [(code, None)]


def test_snapshot_status_of_command_timeout_is_timeout(monkeypatch):
    result = snapshot_status_for_legacy_code(monkeypatch, FAILED, "command_timeout")

    assert result.status is S.TIMEOUT
    assert issue_pairs(result) == [("command_timeout", None)]


@pytest.mark.parametrize("execution_status, status, code", [
    (FAILED, S.FAILED, "measurement_failed"),
    (TIMEOUT, S.TIMEOUT, "command_timeout"),
])
def test_snapshot_status_without_a_legacy_code_uses_the_generic_code(execution_status, status, code, monkeypatch):
    result = snapshot_status_for_legacy_code(monkeypatch, execution_status, None)

    assert result.status is status
    assert issue_pairs(result) == [(code, None)]


@pytest.mark.parametrize("code", ["bogus", "unsupported_operation", 5])
def test_snapshot_status_of_an_uncontrolled_legacy_code_is_invalid_result(code, monkeypatch):
    result = snapshot_status_for_legacy_code(monkeypatch, FAILED, code)

    assert result.status is S.FAILED
    assert issue_pairs(result) == [("invalid_result", None)]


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
    assert diagnostic_service._failure_status(codes) is status


# --- _interpret_dns_addresses -----------------------------------------------------


def legacy_addresses(ipv4, ipv6, **fields):
    v4_list = []
    if ipv4 is not None and ipv4.addresses is not None:
        v4_list = list(ipv4.addresses)
    v6_list = []
    if ipv6 is not None and ipv6.addresses is not None:
        v6_list = list(ipv6.addresses)
    values = {
        "hostname": "example.com", "execution_status": COMPLETE,
        "ipv4_addresses": v4_list, "ipv6_addresses": v6_list, "ipv4": ipv4, "ipv6": ipv6,
    }
    values.update(fields)
    return DnsAddressResult(**values)


def ok_family(version, *addresses):
    return AddressFamilyResult(family=version, execution_status=COMPLETE, addresses=list(addresses))


def bad_family(version, code, error=None):
    status = FAILED
    if code == "command_timeout":
        status = TIMEOUT
    return AddressFamilyResult(family=version, execution_status=status, error_code=code, error=error)


@pytest.mark.parametrize("legacy", [None, "text", DnsQueryResult(hostname="example.com")])
def test_interpret_dns_addresses_rejects_other_types(legacy):
    assert diagnostic_service._interpret_dns_addresses(legacy) is None


def test_interpret_dns_addresses_without_family_details_completed():
    legacy = legacy_addresses(None, None, ipv4_addresses=["192.0.2.1"])

    status, value, issues = diagnostic_service._interpret_dns_addresses(legacy)

    assert status is S.COMPLETED
    assert value.ipv4_addresses == ["192.0.2.1"]
    assert issues == ()


@pytest.mark.parametrize("execution_status, error_code, status, code", [
    (FAILED, None, S.FAILED, "measurement_failed"),
    (TIMEOUT, None, S.TIMEOUT, "command_timeout"),
    (FAILED, "command_not_found", S.UNAVAILABLE, "command_not_found"),
])
def test_interpret_dns_addresses_without_family_details_failed(execution_status, error_code, status, code):
    legacy = legacy_addresses(None, None, execution_status=execution_status, error_code=error_code)

    outcome_status, value, issues = diagnostic_service._interpret_dns_addresses(legacy)

    assert outcome_status is status
    assert value is None
    pairs = []
    for item in issues:
        pairs.append((item.code, item.field))
    assert pairs == [(code, None)]


def test_interpret_dns_addresses_without_family_details_and_invalid_lists_is_invalid():
    legacy = legacy_addresses(None, None, ipv4_addresses=None)

    assert diagnostic_service._interpret_dns_addresses(legacy) is None


@pytest.mark.parametrize("ipv4, ipv6", [
    (None, ok_family(6)),
    (ok_family(4), None),
    ("text", ok_family(6)),
    (bad_family(4, "bogus"), ok_family(6)),
    (bad_family(4, None), ok_family(6)),
])
def test_interpret_dns_addresses_rejects_inconsistent_family_results(ipv4, ipv6):
    legacy = DnsAddressResult(hostname="example.com", execution_status=COMPLETE, ipv4=ipv4, ipv6=ipv6)

    assert diagnostic_service._interpret_dns_addresses(legacy) is None


def test_interpret_dns_addresses_with_one_failed_family_is_partial_with_a_fielded_issue():
    legacy = legacy_addresses(
        ok_family(4), bad_family(6, "command_timeout"), execution_status=TIMEOUT, error_code="command_timeout",
    )

    status, value, issues = diagnostic_service._interpret_dns_addresses(legacy)

    assert status is S.PARTIAL
    assert value.ipv4.addresses == []
    assert value.ipv6.addresses is None
    pairs = []
    for item in issues:
        pairs.append((item.code, item.field))
    assert pairs == [("command_timeout", "ipv6")]


def test_interpret_dns_addresses_detaches_error_text():
    legacy = legacy_addresses(
        ok_family(4, "192.0.2.1"), bad_family(6, "parsing_failed", error=SECRET),
        execution_status=FAILED, error=SECRET, error_code="parsing_failed",
    )

    status, value, issues = diagnostic_service._interpret_dns_addresses(legacy)

    assert value.error is None
    assert value.ipv6.error is None
    assert value.ipv4_addresses is not legacy.ipv4_addresses


# --- Routing ----------------------------------------------------------------------


def patch_network(monkeypatch, routes=None, hostname="host", nic="eth0", ip="192.168.1.5", gateway="192.168.1.1"):
    """Replace the network functions; a value that is an exception is raised."""
    if routes is None:
        routes = ["default via 192.168.1.1 dev eth0"]
    values = {
        "get_ip_route": routes,
        "get_hostname": hostname, "get_nic": nic, "get_ip": ip, "get_gateway": gateway,
    }
    for name, value in values.items():
        monkeypatch.setattr(diagnostic_service.network, name, make_source(value))


def make_source(value):
    def read(*arguments):
        if isinstance(value, BaseException):
            raise value
        return value
    return read


def test_get_routing_snapshot_without_errors_has_no_error_codes(monkeypatch):
    patch_network(monkeypatch)

    snapshot = diagnostic_service.get_routing_snapshot()

    assert snapshot.errors == {}
    assert snapshot.error_codes == {}
    assert snapshot.hostname == "host" and snapshot.gateway == "192.168.1.1"


@pytest.mark.parametrize("field, replacements, code", [
    ("routes", {"routes": CommandNotFoundError("ip missing")}, "command_not_found"),
    ("hostname", {"hostname": CommandTimeoutError("slow")}, "command_timeout"),
    ("interface", {"nic": ParsingError("bad route")}, "parsing_failed"),
    ("ip_address", {"ip": CommandStartError("no fork")}, "command_start_failed"),
    ("gateway", {"gateway": CommandPermissionError("denied")}, "command_permission_denied"),
    ("hostname", {"hostname": CommandIncompleteOutputError("pipe")}, "command_incomplete_output"),
    ("routes", {"routes": CommandUntrustedError("untrusted")}, "command_untrusted"),
])
def test_get_routing_snapshot_records_a_precise_code_per_failed_field(field, replacements, code, monkeypatch):
    patch_network(monkeypatch, **replacements)

    snapshot = diagnostic_service.get_routing_snapshot()

    assert snapshot.error_codes[field] == code
    assert field in snapshot.errors
    assert sorted(snapshot.error_codes) == sorted(snapshot.errors)


@pytest.mark.parametrize("error_type", [TypeError, RuntimeError, ValueError])
def test_get_routing_snapshot_lets_programming_errors_propagate(error_type, monkeypatch):
    patch_network(monkeypatch, nic=error_type("bug"))

    with pytest.raises(error_type):
        diagnostic_service.get_routing_snapshot()


def test_snapshot_routing_without_routes_marks_dependent_fields_as_dependency_unavailable(monkeypatch):
    patch_network(monkeypatch, routes=CommandNotFoundError("ip missing"))

    result = collect(monkeypatch, include_routing=True).routing

    assert result.status is S.PARTIAL
    assert result.value.hostname == "host"
    assert issue_pairs(result) == [
        ("command_not_found", "routes"), ("dependency_unavailable", "interface"),
        ("dependency_unavailable", "ip_address"), ("dependency_unavailable", "gateway"),
    ]


def test_snapshot_routing_keeps_precise_codes_of_independent_fields(monkeypatch):
    patch_network(monkeypatch, hostname=CommandTimeoutError("slow"), gateway=ParsingError("bad"))

    result = collect(monkeypatch, include_routing=True).routing

    assert result.status is S.PARTIAL
    assert issue_pairs(result) == [("command_timeout", "hostname"), ("parsing_failed", "gateway")]


@pytest.mark.parametrize("routes_error, hostname_error, status", [
    (CommandTimeoutError("t"), CommandTimeoutError("t"), S.TIMEOUT),
    (CommandNotFoundError("n"), CommandUntrustedError("u"), S.UNAVAILABLE),
    (CommandTimeoutError("t"), CommandNotFoundError("n"), S.FAILED),
    (ParsingError("p"), CommandStartError("s"), S.FAILED),
])
def test_snapshot_routing_without_any_usable_field_combines_the_causes(routes_error, hostname_error, status, monkeypatch):
    patch_network(monkeypatch, routes=routes_error, hostname=hostname_error)

    result = collect(monkeypatch, include_routing=True).routing

    assert result.status is status
    assert result.value is None
    fields = []
    for item in result.issues:
        fields.append(item.field)
    assert fields == ["hostname", "routes"]
    assert issue_pairs(result)[0][0] == diagnostic_error_code(hostname_error)
    assert issue_pairs(result)[1][0] == diagnostic_error_code(routes_error)


def test_snapshot_routing_value_has_no_error_text_or_codes(monkeypatch):
    patch_network(monkeypatch, hostname=CommandStartError(SECRET))

    result = collect(monkeypatch, include_routing=True).routing

    assert result.value.errors == {}
    assert result.value.error_codes == {}


# --- Model validation -------------------------------------------------------------


def issue(code, field=None):
    return CollectionIssue(code=code, message=COLLECTION_ISSUE_MESSAGES[code], field=field)


def collection(operation_id, source, target, status, value=None, issues=()):
    return CollectionResult(
        operation_id=operation_id, source=source, target=target, status=status, value=value,
        issues=tuple(issues), started_at=T0, finished_at=T0, duration_seconds=0.5,
    )


def address_value(hostname, ipv4, ipv6, error=None):
    status = COMPLETE
    if ipv4.execution_status is not COMPLETE or ipv6.execution_status is not COMPLETE:
        status = FAILED
    return legacy_addresses(ipv4, ipv6, hostname=hostname, execution_status=status, error=error)


def address_collection(hostname, ipv4, ipv6, status, issues=(), error=None):
    value = address_value(hostname, ipv4, ipv6, error)
    if status not in (S.COMPLETED, S.PARTIAL):
        value = None
    return collection(f"dns.addresses:{hostname}", "system_resolver", hostname, status, value, issues)


def partial_value():
    return address_value("example.com", ok_family(4, "192.0.2.1"), bad_family(6, "command_timeout"))


def build_partial(value=None, issues=None):
    if value is None:
        value = partial_value()
    if issues is None:
        issues = (issue("command_timeout", "ipv6"),)
    return collection("dns.addresses:example.com", "system_resolver", "example.com", S.PARTIAL, value, issues)


def test_model_accepts_a_partial_address_result_with_a_matching_issue():
    result = build_partial()

    assert result.status is S.PARTIAL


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


def test_partial_address_result_requires_an_issue_for_every_failed_family():
    with pytest.raises(ValueError):
        build_partial(issues=(issue("command_timeout", "ipv6"), issue("command_timeout", "ipv4")))
    with pytest.raises(ValueError):
        build_partial(issues=())


@pytest.mark.parametrize("issues", [
    (issue("command_timeout", "ipv4"),),
    (issue("parsing_failed", "ipv6"),),
    (issue("command_not_found", "ipv6"),),
])
def test_partial_address_issues_must_match_the_failed_family_field_and_code(issues):
    with pytest.raises(ValueError):
        build_partial(issues=issues)


def test_partial_address_result_without_any_failed_family_is_rejected():
    value = address_value("example.com", ok_family(4), ok_family(6))

    with pytest.raises(ValueError):
        build_partial(value=value)


def test_completed_address_result_with_a_failed_family_is_rejected():
    value = partial_value()
    value.execution_status = COMPLETE

    with pytest.raises(ValueError):
        collection("dns.addresses:example.com", "system_resolver", "example.com", S.COMPLETED, value)


def test_completed_family_addresses_must_equal_the_legacy_list():
    value = address_value("example.com", ok_family(4, "192.0.2.1"), ok_family(6))
    value.ipv4_addresses = ["192.0.2.2"]

    with pytest.raises(ValueError):
        collection("dns.addresses:example.com", "system_resolver", "example.com", S.COMPLETED, value)


@pytest.mark.parametrize("field, changed", [
    ("addresses", None),
    ("error_code", "command_timeout"),
])
def test_completed_family_needs_addresses_and_no_error_code(field, changed):
    value = address_value("example.com", ok_family(4, "192.0.2.1"), ok_family(6))
    setattr(value.ipv4, field, changed)

    with pytest.raises(ValueError):
        collection("dns.addresses:example.com", "system_resolver", "example.com", S.COMPLETED, value)


@pytest.mark.parametrize("field, changed", [
    ("addresses", []),
    ("error_code", None),
])
def test_failed_family_has_no_addresses_and_needs_an_error_code(field, changed):
    value = partial_value()
    setattr(value.ipv6, field, changed)

    with pytest.raises(ValueError):
        build_partial(value=value)


def test_failed_family_requires_an_empty_legacy_list():
    value = partial_value()
    value.ipv6_addresses = ["2001:db8::1"]

    with pytest.raises(ValueError):
        build_partial(value=value)


@pytest.mark.parametrize("family", [
    AddressFamilyResult(family=6, execution_status=COMPLETE, addresses=[]),
    AddressFamilyResult(family=4, execution_status=COMPLETE, addresses=["2001:db8::1"]),
    AddressFamilyResult(family=4, execution_status=COMPLETE, addresses=["192.0.2.1\x1b"]),
    AddressFamilyResult(family=4, execution_status=COMPLETE, addresses=[None]),
    AddressFamilyResult(family=4, execution_status=FAILED, error_code="bogus"),
    "not a family",
])
def test_invalid_family_results_are_rejected(family):
    value = address_value("example.com", ok_family(4), ok_family(6))
    value.ipv4 = family
    value.ipv4_addresses = []

    with pytest.raises(ValueError):
        collection("dns.addresses:example.com", "system_resolver", "example.com", S.COMPLETED, value)


def test_control_characters_in_legacy_addresses_are_rejected():
    value = address_value("example.com", ok_family(4), ok_family(6))
    value.ipv4_addresses = ["192.0.2.1\x1b[31m"]
    value.ipv4 = None

    with pytest.raises(ValueError):
        collection("dns.addresses:example.com", "system_resolver", "example.com", S.COMPLETED, value)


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


def test_completed_dns_addresses_value_with_an_error_code_is_rejected():
    value = address_value("example.com", ok_family(4), ok_family(6))
    value.error_code = "parsing_failed"

    with pytest.raises(ValueError):
        collection("dns.addresses:example.com", "system_resolver", "example.com", S.COMPLETED, value)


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


# --- Export -----------------------------------------------------------------------


def snapshot_with(**sections):
    base = diagnostic_service.collect_diagnostic_snapshot(**LOCAL_OFF)
    return replace(base, **sections)


def failure_snapshot():
    """One snapshot that holds most structured codes and every family combination."""
    pings = (
        collection("ping.localhost", "icmp_echo", "localhost", S.UNAVAILABLE, issues=[issue("command_not_found")]),
        collection(
            "ping.gateway", "icmp_echo", "gateway", S.FAILED, issues=[issue("command_permission_denied")],
        ),
        collection(
            "ping.internet", "icmp_echo", "internet", S.FAILED, issues=[issue("command_incomplete_output")],
        ),
        collection(
            "ping.google.com", "icmp_echo", "google.com", S.FAILED,
            issues=[issue("command_output_limit_exceeded")],
        ),
    )
    routing_value = RoutingSnapshot(hostname="host")
    routing = collection(
        "routing", "linux_routing", None, S.PARTIAL, routing_value,
        [
            issue("command_not_found", "routes"), issue("dependency_unavailable", "interface"),
            issue("dependency_unavailable", "ip_address"), issue("dependency_unavailable", "gateway"),
        ],
    )
    addresses = (
        address_collection(
            "partial.example", ok_family(4, "192.0.2.1"), bad_family(6, "command_timeout", SECRET),
            S.PARTIAL, [issue("command_timeout", "ipv6")], SECRET,
        ),
        address_collection(
            "failed.example", bad_family(4, "command_permission_denied", SECRET),
            bad_family(6, "command_not_found", SECRET), S.FAILED,
            [issue("command_permission_denied", "ipv4"), issue("command_not_found", "ipv6")], SECRET,
        ),
        address_collection("empty.example", ok_family(4, "192.0.2.1"), ok_family(6), S.COMPLETED),
    )
    return snapshot_with(
        routing=routing,
        interfaces=collection(
            "interfaces", "network_manager", None, S.FAILED, issues=[issue("command_execution_failed")],
        ),
        listening_sockets=collection(
            "listening_sockets", "socket_table", None, S.FAILED, issues=[issue("command_start_failed")],
        ),
        pings=pings,
        dns_query=collection(
            "dns.query", "system_resolver", "google.com", S.UNAVAILABLE, issues=[issue("command_untrusted")],
        ),
        dns_latency=collection(
            "dns.latency", "dns_response", "google.com", S.FAILED, issues=[issue("dns_no_response")],
        ),
        dns_addresses=addresses,
    )


def secret_snapshot():
    """Completed values that carry secret legacy text, plus the failures above."""
    ping_value = PingResult(
        target="localhost", execution_status=COMPLETE, packets_sent=3, packets_received=3,
        packet_loss_percent=0.0, reachable=True, error=SECRET, raw_output=SECRET + SECRET_ESCAPE,
        latency_analysis=SECRET, rtt_range_analysis=SECRET,
    )
    query_value = DnsQueryResult(
        hostname="example.com", execution_status=COMPLETE, resolved=True, ip_address="192.0.2.1",
        error=SECRET_ESCAPE,
    )
    latency_value = DnsLatencyResult(
        hostname="example.com", execution_status=COMPLETE, dns_status="NOERROR", resolved=True,
        dns_latency_ms=1.0, answer_count=1, error=SECRET,
    )
    base = failure_snapshot()
    pings = (collection("ping.localhost", "icmp_echo", "localhost", S.COMPLETED, ping_value),) + base.pings[1:]
    return replace(
        base, pings=pings,
        dns_query=collection("dns.query", "system_resolver", "example.com", S.COMPLETED, query_value),
        dns_latency=collection("dns.latency", "dns_response", "example.com", S.COMPLETED, latency_value),
        system_info=SystemInfo(hostname="secret-host-name", operating_system="Linux"),
    )


def dump(data):
    return json.dumps(data, allow_nan=False)


def all_results(data):
    results = [data["routing"], data["interfaces"], data["listening_sockets"]]
    results.extend(data["pings"])
    results.append(data["dns_query"])
    results.append(data["dns_latency"])
    results.extend(data["dns_addresses"])
    return results


def all_issues(data):
    issues = []
    for result in all_results(data):
        issues.extend(result["issues"])
    return issues


def exported_pairs(result):
    pairs = []
    for item in result["issues"]:
        pairs.append((item["code"], item["field"]))
    return pairs


# Schema 1 (default)


@pytest.mark.parametrize("arguments", [{}, {"schema_version": 1}])
def test_default_export_is_schema_1(arguments):
    data = snapshot_to_dict(failure_snapshot(), **arguments)

    assert data["schema_version"] == 1


def test_default_export_equals_explicit_schema_1():
    snapshot = failure_snapshot()

    assert snapshot_to_dict(snapshot) == snapshot_to_dict(snapshot, schema_version=1)


def test_schema_1_keeps_the_original_keys():
    data = snapshot_to_dict(failure_snapshot())

    assert set(data) == {
        "schema_version", "snapshot_id", "started_at", "finished_at", "duration_seconds", "routing",
        "interfaces", "listening_sockets", "pings", "dns_query", "dns_latency", "dns_addresses",
    }
    for result in all_results(data):
        assert set(result) == {
            "operation_id", "source", "target", "status", "value", "issues", "started_at", "finished_at",
            "duration_seconds",
        }
    for item in all_issues(data):
        assert set(item) == {"code", "message", "field"}
    assert set(data["routing"]["value"]) == {"hostname", "interface", "ip_address", "gateway"}


def test_schema_1_dns_addresses_value_keeps_the_original_keys():
    snapshot = snapshot_with(dns_addresses=(
        address_collection("example.com", ok_family(4, "192.0.2.1"), ok_family(6), S.COMPLETED),
    ))

    value = snapshot_to_dict(snapshot)["dns_addresses"][0]["value"]

    assert value == {
        "hostname": "example.com", "execution_status": "completed",
        "ipv4_addresses": ["192.0.2.1"], "ipv6_addresses": [],
    }


def test_schema_1_uses_only_the_original_issue_codes():
    data = snapshot_to_dict(failure_snapshot())

    codes = set()
    for item in all_issues(data):
        codes.add(item["code"])
    assert codes
    assert codes <= set(ORIGINAL_CODES)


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


def test_schema_1_exports_precise_pings_with_original_codes():
    data = snapshot_to_dict(failure_snapshot())

    pairs = []
    for p in data["pings"]:
        pairs.append((p["status"], exported_pairs(p)))
    assert pairs == [
        ("unavailable", [("command_unavailable", None)]),
        ("failed", [("command_failed", None)]),
        ("failed", [("command_failed", None)]),
        ("failed", [("command_failed", None)]),
    ]
    assert exported_pairs(data["dns_query"]) == [("command_unavailable", None)]
    assert exported_pairs(data["dns_latency"]) == [("measurement_failed", None)]
    assert exported_pairs(data["interfaces"]) == [("command_failed", None)]


def test_schema_1_keeps_partial_routing_with_original_codes():
    result = snapshot_to_dict(failure_snapshot())["routing"]

    assert result["status"] == "partial"
    assert result["value"]["hostname"] == "host"
    assert exported_pairs(result) == [
        ("command_unavailable", "routes"), ("dependency_unavailable", "interface"),
        ("dependency_unavailable", "ip_address"), ("dependency_unavailable", "gateway"),
    ]


def test_schema_1_exports_a_partial_address_result_as_a_failure_of_the_first_failed_family():
    result = snapshot_to_dict(failure_snapshot())["dns_addresses"][0]

    assert result["status"] == "timeout"
    assert result["value"] is None
    assert exported_pairs(result) == [("command_timeout", None)]


def test_schema_1_exports_failed_address_families_with_the_first_family_code():
    result = snapshot_to_dict(failure_snapshot())["dns_addresses"][1]

    assert result["status"] == "failed"
    assert result["value"] is None
    assert exported_pairs(result) == [("command_failed", None)]


@pytest.mark.parametrize("first_code, status, code", [
    ("command_not_found", "unavailable", "command_unavailable"),
    ("command_untrusted", "unavailable", "command_unavailable"),
    ("dependency_unavailable", "unavailable", "dependency_unavailable"),
    ("command_timeout", "timeout", "command_timeout"),
    ("parsing_failed", "failed", "parsing_failed"),
    ("command_incomplete_output", "failed", "command_failed"),
    ("command_output_limit_exceeded", "failed", "command_failed"),
    ("command_start_failed", "failed", "command_failed"),
    ("command_execution_failed", "failed", "command_failed"),
    ("dns_no_response", "failed", "measurement_failed"),
])
def test_schema_1_status_of_a_partial_address_result_follows_the_mapped_first_family_code(first_code, status, code):
    snapshot = snapshot_with(dns_addresses=(
        address_collection(
            "example.com", bad_family(4, first_code), ok_family(6, "2001:db8::1"), S.PARTIAL,
            [issue(first_code, "ipv4")],
        ),
    ))

    result = snapshot_to_dict(snapshot)["dns_addresses"][0]

    assert result["status"] == status
    assert result["value"] is None
    assert exported_pairs(result) == [(code, None)]


def test_schema_1_uses_the_first_issue_of_a_failed_address_result_even_when_the_second_differs():
    snapshot = snapshot_with(dns_addresses=(
        address_collection(
            "example.com", bad_family(4, "command_timeout"), bad_family(6, "parsing_failed"), S.FAILED,
            [issue("command_timeout", "ipv4"), issue("parsing_failed", "ipv6")],
        ),
    ))

    result = snapshot_to_dict(snapshot)["dns_addresses"][0]

    assert result["status"] == "timeout"
    assert exported_pairs(result) == [("command_timeout", None)]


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


def test_schema_1_completed_address_result_with_empty_family_exports_both_lists():
    data = snapshot_to_dict(failure_snapshot())["dns_addresses"][2]

    assert data["status"] == "completed"
    assert data["value"]["ipv4_addresses"] == ["192.0.2.1"]
    assert data["value"]["ipv6_addresses"] == []


# Schema 2


def test_schema_2_reports_its_version_and_precise_codes():
    data = snapshot_to_dict(failure_snapshot(), schema_version=2)

    assert data["schema_version"] == 2
    values = []
    for p in data["pings"]:
        values.append(exported_pairs(p))
    assert values == [
        [("command_not_found", None)], [("command_permission_denied", None)],
        [("command_incomplete_output", None)], [("command_output_limit_exceeded", None)],
    ]
    assert exported_pairs(data["dns_query"]) == [("command_untrusted", None)]
    assert exported_pairs(data["dns_latency"]) == [("dns_no_response", None)]
    assert exported_pairs(data["interfaces"]) == [("command_execution_failed", None)]
    assert exported_pairs(data["listening_sockets"]) == [("command_start_failed", None)]
    assert exported_pairs(data["routing"])[0] == ("command_not_found", "routes")


def test_schema_2_keeps_the_top_level_and_result_keys_of_schema_1():
    data = snapshot_to_dict(failure_snapshot(), schema_version=2)

    # Schema 2 adds only the top-level time_budget (14C.3), local_addresses (14C.4)
    # and dns_configuration (14C.5) keys.
    assert set(data) == set(snapshot_to_dict(failure_snapshot())) | {
        "time_budget", "local_addresses", "dns_configuration", "interface_statistics",
    }
    for result in all_results(data):
        assert set(result) == {
            "operation_id", "source", "target", "status", "value", "issues", "started_at", "finished_at",
            "duration_seconds",
        }


def test_schema_2_partial_address_result_keeps_the_successful_family():
    result = snapshot_to_dict(failure_snapshot(), schema_version=2)["dns_addresses"][0]

    assert result["status"] == "partial"
    assert exported_pairs(result) == [("command_timeout", "ipv6")]
    assert result["value"] == {
        "hostname": "partial.example",
        "ipv4": {"status": "completed", "addresses": ["192.0.2.1"], "error_code": None},
        "ipv6": {"status": "timeout", "addresses": None, "error_code": "command_timeout"},
    }


def test_schema_2_failed_address_result_exports_family_issues_and_no_value():
    result = snapshot_to_dict(failure_snapshot(), schema_version=2)["dns_addresses"][1]

    assert result["status"] == "failed"
    assert result["value"] is None
    assert exported_pairs(result) == [("command_permission_denied", "ipv4"), ("command_not_found", "ipv6")]


def test_schema_2_completed_empty_family_has_an_empty_list():
    result = snapshot_to_dict(failure_snapshot(), schema_version=2)["dns_addresses"][2]

    assert result["status"] == "completed"
    assert result["value"]["ipv4"]["addresses"] == ["192.0.2.1"]
    assert result["value"]["ipv6"] == {"status": "completed", "addresses": [], "error_code": None}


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


def test_schema_2_partial_routing_keeps_dependent_field_codes():
    result = snapshot_to_dict(failure_snapshot(), schema_version=2)["routing"]

    assert exported_pairs(result) == [
        ("command_not_found", "routes"), ("dependency_unavailable", "interface"),
        ("dependency_unavailable", "ip_address"), ("dependency_unavailable", "gateway"),
    ]


@pytest.mark.parametrize("version", [0, 3, "2", "1", True, False, None, 2.0, 1.0, -1, [2]])
def test_export_rejects_unknown_schema_versions(version):
    with pytest.raises(ValueError):
        snapshot_to_dict(failure_snapshot(), schema_version=version)


@pytest.mark.parametrize("version", [1, 2])
@pytest.mark.parametrize("builder", [failure_snapshot, secret_snapshot])
def test_exports_are_strict_json(version, builder):
    data = snapshot_to_dict(builder(), schema_version=version)

    assert json.loads(dump(data)) == data


@pytest.mark.parametrize("version", [1, 2])
def test_export_messages_always_come_from_the_controlled_table(version):
    data = snapshot_to_dict(failure_snapshot(), schema_version=version)

    assert all_issues(data)
    for item in all_issues(data):
        assert item["message"] == COLLECTION_ISSUE_MESSAGES[item["code"]]


@pytest.mark.parametrize("version", [1, 2])
def test_exports_contain_no_error_text_raw_output_or_system_hostname(version):
    text = dump(snapshot_to_dict(secret_snapshot(), schema_version=version))

    assert "SECRET" not in text
    assert "secret-host-name" not in text
    assert "\x1b" not in text
    assert "\\u001b" not in text
    assert "system_info" not in text
    assert "raw_output" not in text
    assert '"error"' not in text


@pytest.mark.parametrize("version", [1, 2])
def test_exports_hide_exception_text_and_partial_output_from_a_real_collection(version, monkeypatch, subprocess_run):
    subprocess_run.side_effect = subprocess.TimeoutExpired(["ping"], 10, output=b"SECRET-PARTIAL-OUTPUT")
    install_getent(
        monkeypatch, ipv4=CommandStartError("SECRET-EXCEPTION \x1b[31m"), ipv6=found(V6_OUTPUT),
    )

    snapshot = collect(monkeypatch, ping_targets=("internet",), address_hostnames=("example.com",))
    text = dump(snapshot_to_dict(snapshot, schema_version=version))

    assert "SECRET" not in text
    assert "\\u001b" not in text


def test_error_text_with_control_characters_stays_in_the_legacy_result_only(monkeypatch):
    install_getent(monkeypatch, ipv4=CommandStartError("\x1b[31mevil"), ipv6=found(V6_OUTPUT))

    legacy = dns.lookup_addresses("example.com")
    snapshot = collect(monkeypatch, address_hostnames=("example.com",))

    assert "\x1b" in legacy.error
    assert snapshot.dns_addresses[0].value.ipv4.error is None
    assert "evil" not in dump(snapshot_to_dict(snapshot, schema_version=2))


@pytest.mark.parametrize("version", [1, 2])
def test_snapshot_from_a_real_partial_collection_exports_in_both_schemas(version, monkeypatch):
    install_getent(monkeypatch, ipv4=found(V4_OUTPUT), ipv6=CommandTimeoutError("t"))

    snapshot = collect(monkeypatch, address_hostnames=("example.com",))
    result = snapshot_to_dict(snapshot, schema_version=version)["dns_addresses"][0]

    if version == 1:
        assert result["status"] == "timeout"
        assert result["value"] is None
        assert exported_pairs(result) == [("command_timeout", None)]
    else:
        assert result["status"] == "partial"
        assert result["value"]["ipv4"]["addresses"] == V4_ADDRESSES
        assert exported_pairs(result) == [("command_timeout", "ipv6")]


def test_export_does_not_change_the_snapshot_between_schemas():
    snapshot = failure_snapshot()

    first = snapshot_to_dict(snapshot, schema_version=1)
    snapshot_to_dict(snapshot, schema_version=2)

    assert snapshot_to_dict(snapshot, schema_version=1) == first
    assert snapshot.dns_addresses[0].status is S.PARTIAL


# --- CLI output -------------------------------------------------------------------


def show_addresses(capsys, result):
    output.ipv_check_output(result)
    return capsys.readouterr().out


def test_cli_shows_ipv4_addresses_when_ipv6_failed(capsys):
    result = legacy_addresses(
        ok_family(4, "192.0.2.1"), bad_family(6, "command_timeout"), execution_status=TIMEOUT,
        error_code="command_timeout",
    )

    text = show_addresses(capsys, result)

    assert "IPv4 addresses:\n  - 192.0.2.1\n" in text
    assert "IPv6 addresses: Unavailable (timeout)" in text
    assert "  Cause : Diagnostic command timed out." in text
    assert "Result   : Partial" in text


def test_cli_shows_ipv6_addresses_when_ipv4_failed(capsys):
    result = legacy_addresses(
        bad_family(4, "parsing_failed"), ok_family(6, "2001:db8::1"), execution_status=FAILED,
        error_code="parsing_failed",
    )

    text = show_addresses(capsys, result)

    assert "IPv4 addresses: Unavailable (failed)" in text
    assert "  Cause : Diagnostic output could not be parsed." in text
    assert "IPv6 addresses:\n  - 2001:db8::1\n" in text
    assert "Result   : Partial" in text


def test_cli_shows_a_completed_empty_family_as_none_found(capsys):
    result = legacy_addresses(ok_family(4, "192.0.2.1"), ok_family(6))

    text = show_addresses(capsys, result)

    assert "IPv6 addresses: None found" in text
    assert "Unavailable" not in text
    assert "Partial" not in text


def test_cli_does_not_call_a_result_partial_when_both_families_failed(capsys):
    result = legacy_addresses(
        bad_family(4, "command_not_found"), bad_family(6, "command_not_found"), execution_status=FAILED,
        error_code="command_not_found",
    )

    text = show_addresses(capsys, result)

    assert text.count("Unavailable (failed)") == 2
    assert "Required diagnostic command was not found." in text
    assert "Partial" not in text


def test_cli_escapes_control_characters_in_family_error_text(capsys):
    result = legacy_addresses(
        ok_family(4), bad_family(6, "command_start_failed", error="bad \x1b[31mred"), execution_status=FAILED,
    )

    text = show_addresses(capsys, result)

    assert "\x1b" not in text
    assert "  Error : bad \\x1b[31mred" in text
    assert "  Cause : Diagnostic command could not be started." in text


def test_cli_legacy_result_without_families_keeps_the_old_output(capsys):
    result = DnsAddressResult(
        hostname="example.com", execution_status=COMPLETE, ipv4_addresses=["192.0.2.1"],
    )

    text = show_addresses(capsys, result)

    assert text == (
        "Hostname : example.com\nExecution: completed\nIPv4 addresses:\n  - 192.0.2.1\n"
        "IPv6 addresses: None found\n\n"
    )


def test_cli_legacy_failed_result_without_families_shows_unavailable_and_error(capsys):
    result = DnsAddressResult(hostname="example.com", execution_status=FAILED, error="boom \x1b")

    text = show_addresses(capsys, result)

    assert "IPv4 addresses: Unavailable\n" in text
    assert "Error    : boom \\x1b" in text
    assert "Cause" not in text


@pytest.mark.parametrize("code", sorted(COLLECTION_ISSUE_MESSAGES))
def test_error_cause_returns_the_controlled_message(code):
    assert output.error_cause(code) == COLLECTION_ISSUE_MESSAGES[code]


@pytest.mark.parametrize("code", [None, "bogus", "", 5, ["command_timeout"], b"command_timeout"])
def test_error_cause_ignores_unknown_or_non_string_codes(code):
    assert output.error_cause(code) is None


def test_error_cause_distinguishes_a_missing_command_from_a_failed_command():
    assert output.error_cause("command_not_found") == "Required diagnostic command was not found."
    assert output.error_cause("command_execution_failed") == "Diagnostic command failed."
    assert output.error_cause("command_not_found") != output.error_cause("command_execution_failed")


@pytest.mark.parametrize("code, message", [
    ("command_not_found", "Required diagnostic command was not found."),
    ("command_execution_failed", "Diagnostic command failed."),
    ("command_timeout", "Diagnostic command timed out."),
])
def test_ping_report_shows_a_cause_line_for_the_error_code(code, message, capsys):
    result = PingResult(target="internet", error="detail \x1b", error_code=code)

    output.display_ping_report(result)
    text = capsys.readouterr().out

    assert f"{'cause':<20}: {message}" in text
    assert "\x1b" not in text


def test_ping_report_without_an_error_code_has_no_cause_line(capsys):
    result = PingResult(target="internet", execution_status=COMPLETE)

    output.display_ping_report(result)

    assert "cause" not in capsys.readouterr().out


def test_dns_query_output_shows_a_cause_line_for_the_error_code(capsys):
    result = DnsQueryResult(hostname="example.com", error="bad \x1b", error_code="parsing_failed")

    output.dns_query_output(result)
    text = capsys.readouterr().out

    assert "Cause     : Diagnostic output could not be parsed." in text
    assert "Error     : bad \\x1b" in text
    assert "\x1b" not in text


def test_dns_query_output_without_an_error_code_has_no_cause_line(capsys):
    output.dns_query_output(DnsQueryResult(hostname="example.com", execution_status=COMPLETE, resolved=True))

    assert "Cause" not in capsys.readouterr().out


def test_dns_latency_output_shows_a_cause_line_for_no_dns_response(capsys):
    result = DnsLatencyResult(hostname="example.com", error="No reply from DNS server", error_code="dns_no_response")

    output.dns_latency_output(result)
    text = capsys.readouterr().out

    assert "Cause     : No DNS server replied." in text
    assert "Latency   : Measurement unavailable" in text


def test_dns_latency_output_without_an_error_code_has_no_cause_line(capsys):
    result = DnsLatencyResult(hostname="example.com", execution_status=COMPLETE, dns_status="NXDOMAIN", resolved=False)

    output.dns_latency_output(result)

    assert "Cause" not in capsys.readouterr().out


# --- Contract update: security review fixes --------------------------------------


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


def test_legacy_ping_with_unsupported_operation_becomes_failed_invalid_result(monkeypatch):
    legacy = PingResult(target="internet", error="Unknown ping target", error_code="unsupported_operation")
    monkeypatch.setattr(diagnostic_service, "run_ping_diagnostic", Mock(return_value=legacy))

    result = collect(monkeypatch, ping_targets=("internet",)).pings[0]

    assert result.status is S.FAILED
    assert result.value is None
    assert issue_pairs(result) == [("invalid_result", None)]


def test_address_result_with_only_one_family_result_is_rejected():
    value = address_value("example.com", ok_family(4, "192.0.2.1"), ok_family(6))
    value.ipv6 = None

    with pytest.raises(ValueError):
        collection("dns.addresses:example.com", "system_resolver", "example.com", S.COMPLETED, value)


def test_address_result_with_only_an_ipv6_family_result_is_rejected():
    value = address_value("example.com", ok_family(4), ok_family(6, "2001:db8::1"))
    value.ipv4 = None

    with pytest.raises(ValueError):
        collection("dns.addresses:example.com", "system_resolver", "example.com", S.COMPLETED, value)


def test_partial_address_result_with_two_failed_families_is_rejected():
    value = address_value("example.com", bad_family(4, "command_timeout"), bad_family(6, "command_timeout"))

    with pytest.raises(ValueError):
        build_partial(value=value, issues=(issue("command_timeout", "ipv4"), issue("command_timeout", "ipv6")))


def test_partial_address_result_with_a_completed_execution_status_is_rejected():
    value = partial_value()
    value.execution_status = COMPLETE

    with pytest.raises(ValueError):
        build_partial(value=value)


def test_v1_export_rejects_an_issue_code_without_a_mapping(monkeypatch):
    snapshot = failure_snapshot()
    monkeypatch.delitem(snapshot_serialization.V1_ISSUE_CODES, "command_untrusted")

    with pytest.raises(ValueError):
        snapshot_to_dict(snapshot, schema_version=1)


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
    from network_diagnostic.core import models
    return models._STATUS_ISSUE_CODES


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


def test_dependency_unavailable_error_in_a_routing_part_is_recorded(monkeypatch):
    patch_network(monkeypatch, nic=DependencyUnavailableError("no route"), hostname=DependencyUnavailableError("x"))

    snapshot = diagnostic_service.get_routing_snapshot()

    assert snapshot.error_codes == {"hostname": "dependency_unavailable", "interface": "dependency_unavailable"}


def test_snapshot_routing_part_with_dependency_unavailable_error_is_partial(monkeypatch):
    patch_network(monkeypatch, gateway=DependencyUnavailableError("no gateway"))

    result = collect(monkeypatch, include_routing=True).routing

    assert result.status is S.PARTIAL
    assert issue_pairs(result) == [("dependency_unavailable", "gateway")]


@pytest.mark.parametrize("option, attribute, owner, section", [
    ("include_dns_query", "dns_query", diagnostic_service.dns, "dns_query"),
    ("include_dns_latency", "dns_latency", diagnostic_service.dns, "dns_latency"),
    ("include_interfaces", "get_network_interfaces", diagnostic_service, "interfaces"),
    ("include_listening_sockets", "get_listening_ports", diagnostic_service, "listening_sockets"),
])
def test_snapshot_operation_with_dependency_unavailable_error_is_unavailable(option, attribute, owner, section, monkeypatch):
    def unavailable(*arguments):
        raise DependencyUnavailableError("missing observation")

    monkeypatch.setattr(owner, attribute, unavailable)

    result = getattr(collect(monkeypatch, **{option: True}), section)

    assert result.status is S.UNAVAILABLE
    assert issue_pairs(result) == [("dependency_unavailable", None)]


def test_snapshot_address_lookup_with_dependency_unavailable_error_is_unavailable(monkeypatch):
    def unavailable(hostname):
        raise DependencyUnavailableError("missing observation")

    monkeypatch.setattr(diagnostic_service.dns, "lookup_addresses", unavailable)

    result = collect(monkeypatch, address_hostnames=("example.com",)).dns_addresses[0]

    assert result.status is S.UNAVAILABLE
    assert issue_pairs(result) == [("dependency_unavailable", None)]


# --- parse_getent_family_addresses ------------------------------------------------


@pytest.mark.parametrize("output", ["not-an-address STREAM\n", "192.0.2.1 STREAM\nbogus\n", "192.0.2.1\x1b STREAM\n"])
def test_strict_family_parser_rejects_a_malformed_line(output):
    with pytest.raises(ParsingError):
        parse_getent_family_addresses(output, 4)


@pytest.mark.parametrize("version, output", [(4, "2001:db8::1 STREAM\n"), (6, "192.0.2.1 STREAM\n")])
def test_strict_family_parser_rejects_the_wrong_family(version, output):
    with pytest.raises(ParsingError):
        parse_getent_family_addresses(output, version)


def test_strict_family_parser_skips_ipv4_mapped_addresses_only_for_ipv6():
    assert parse_getent_family_addresses("::ffff:192.0.2.1 STREAM\n2001:db8::1 STREAM\n", 6) == ["2001:db8::1"]
    with pytest.raises(ParsingError):
        parse_getent_family_addresses("::ffff:192.0.2.1 STREAM\n", 4)


def test_strict_family_parser_removes_duplicates_and_keeps_order():
    output = "192.0.2.2 STREAM\n192.0.2.1 STREAM\n192.0.2.2 DGRAM\n"

    assert parse_getent_family_addresses(output, 4) == ["192.0.2.2", "192.0.2.1"]


@pytest.mark.parametrize("output", ["", "\n", "  \n\t\n"])
def test_strict_family_parser_returns_an_empty_list_for_empty_output(output):
    assert parse_getent_family_addresses(output, 4) == []
    assert parse_getent_family_addresses(output, 6) == []


def test_diagnostic_error_code_most_specific_class_wins_over_base_classes():
    assert issubclass(CommandUntrustedError, CommandNotFoundError)
    assert diagnostic_error_code(CommandUntrustedError("x")) == "command_untrusted"
    for error_type in (CommandPermissionError, CommandStartError, CommandOutputLimitError, CommandIncompleteOutputError):
        assert issubclass(error_type, CommandExecutionError)
        assert diagnostic_error_code(error_type("x")) != "command_execution_failed"


# --- Invalid legacy results are reported as invalid_result ------------------------


def test_interpret_dns_addresses_without_families_and_an_unknown_execution_status_is_invalid():
    legacy = DnsAddressResult(hostname="example.com", execution_status="unknown")

    assert diagnostic_service._interpret_dns_addresses(legacy) is None


def test_interpret_dns_addresses_with_families_and_invalid_legacy_lists_is_invalid():
    legacy = legacy_addresses(ok_family(4), ok_family(6), ipv4_addresses=None)

    assert diagnostic_service._interpret_dns_addresses(legacy) is None


def test_snapshot_address_lookup_returning_an_invalid_result_is_failed_invalid_result(monkeypatch):
    legacy = DnsAddressResult(hostname="example.com", execution_status="unknown")
    monkeypatch.setattr(diagnostic_service.dns, "lookup_addresses", Mock(return_value=legacy))

    result = collect(monkeypatch, address_hostnames=("example.com",)).dns_addresses[0]

    assert result.status is S.FAILED
    assert issue_pairs(result) == [("invalid_result", None)]


@pytest.mark.parametrize("legacy", [
    RoutingSnapshot(hostname="host", routes="not a list"),
    RoutingSnapshot(hostname="host", routes=[], errors={"hostname": "x"}, error_codes={"hostname": "bogus"}),
    RoutingSnapshot(hostname="host", routes=[], error_codes=["hostname"]),
])
def test_snapshot_routing_with_an_invalid_legacy_result_is_invalid_result(legacy, monkeypatch):
    monkeypatch.setattr(diagnostic_service, "get_routing_snapshot", Mock(return_value=legacy))

    result = collect(monkeypatch, include_routing=True).routing

    assert result.status is S.FAILED
    assert issue_pairs(result) == [("invalid_result", None)]


def test_cli_failed_family_without_a_known_code_shows_no_cause_line(capsys):
    family = AddressFamilyResult(family=6, execution_status=FAILED, error_code=None)
    result = DnsAddressResult(
        hostname="example.com", execution_status=FAILED, ipv4=ok_family(4), ipv6=family,
    )

    text = show_addresses(capsys, result)

    assert "IPv6 addresses: Unavailable (failed)" in text
    assert "Cause" not in text


def test_cli_result_with_only_one_family_object_shows_the_other_from_the_legacy_list(capsys):
    result = DnsAddressResult(
        hostname="example.com", execution_status=COMPLETE, ipv4_addresses=["192.0.2.1"], ipv4=None,
        ipv6=ok_family(6),
    )

    text = show_addresses(capsys, result)

    assert "IPv4 addresses:\n  - 192.0.2.1\n" in text
    assert "IPv6 addresses: None found" in text


def test_schema_1_merges_causes_of_one_field_that_project_to_the_same_code():
    # A FAILED routing result may combine causes of different kinds. Schema 1
    # allows neither command_timeout nor command_unavailable for FAILED, so both
    # become measurement_failed, and the duplicate (code, field) pair is exported once.
    snapshot = failure_snapshot()
    snapshot.routing = collection(
        "routing", "linux_routing", None, S.FAILED, None,
        [issue("command_timeout", "routes"), issue("command_not_found", "routes"), issue("parsing_failed", "hostname")],
    )

    v1 = snapshot_to_dict(snapshot)["routing"]
    v2 = snapshot_to_dict(snapshot, schema_version=2)["routing"]

    assert v1["status"] == "failed"
    assert exported_pairs(v1) == [("measurement_failed", "routes"), ("parsing_failed", "hostname")]
    assert exported_pairs(v2) == [
        ("command_timeout", "routes"), ("command_not_found", "routes"), ("parsing_failed", "hostname"),
    ]
