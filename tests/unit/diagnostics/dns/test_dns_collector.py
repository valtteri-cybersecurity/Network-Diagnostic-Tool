import subprocess
from pathlib import Path
from unittest.mock import Mock, call

import pytest

from network_diagnostic.common.exceptions import CommandError, CommandNotFoundError, ValidationError
from network_diagnostic.common.models import ExecutionStatus
from network_diagnostic.diagnostics.dns import collector as dns_collector
from network_diagnostic.diagnostics.dns.models import (
    DnsAddressResult, DnsLatencyResult, DnsQueryResult,
)
from network_diagnostic.infrastructure.command_runner import CommandResult


FIXTURE_DIRECTORY = Path(__file__).parents[3] / "fixtures" / "dns"


@pytest.mark.parametrize("returncode", [0, 2])
def test_dns_run_uses_getent_and_allows_not_found(returncode, monkeypatch):
    output = (FIXTURE_DIRECTORY / "getent_hosts.txt").read_text(encoding="utf-8")
    completed = CommandResult([], output, "", returncode, 0.0)
    command = Mock(return_value=completed)
    monkeypatch.setattr(dns_collector, "run_command", command)

    result = dns_collector.dns_run("example.com")

    assert result is completed
    command.assert_called_once_with(
        ["getent", "hosts", "example.com"], allowed_codes=(0, 2), deadline=None,
    )


def test_ipv_check_collects_both_address_families_and_removes_duplicates(monkeypatch):
    ipv4_output = (FIXTURE_DIRECTORY / "getent_ahostsv4.txt").read_text(encoding="utf-8")
    ipv6_output = (FIXTURE_DIRECTORY / "getent_ahostsv6.txt").read_text(encoding="utf-8")
    command = Mock(side_effect=[
        CommandResult([], ipv4_output, "", 0, 0.0),
        CommandResult([], ipv6_output, "", 0, 0.0),
    ])
    monkeypatch.setattr(dns_collector, "run_command", command)

    result = dns_collector.ipv_check("example.com")

    assert result == DnsAddressResult(
        hostname="example.com",
        ipv4_addresses=["192.0.2.10", "192.0.2.20"],
        ipv6_addresses=["2001:db8::10", "2001:db8::20"],
        execution_status=ExecutionStatus.COMPLETED,
    )
    assert command.call_args_list == [
        call(["getent", "ahostsv4", "example.com"], allowed_codes=(0, 2)),
        call(["getent", "ahostsv6", "example.com"], allowed_codes=(0, 2)),
    ]


def test_ipv_check_skips_invalid_addresses_and_unexpected_address_families(monkeypatch):
    ipv4_output = (
        "\ninvalid STREAM example.com\n999.1.2.3 DGRAM\n"
        "2001:db8::10 STREAM\n192.0.2.10 STREAM\n"
    )
    ipv6_output = (
        " \n2001:db8::invalid STREAM\n192.0.2.10 STREAM\n"
        "2001:0db8:0:0:0:0:0:10 STREAM\n2001:db8::10 DGRAM\n"
    )
    monkeypatch.setattr(dns_collector, "run_command", Mock(side_effect=[
        CommandResult([], ipv4_output, "", 0, 0.0),
        CommandResult([], ipv6_output, "", 0, 0.0),
    ]))

    result = dns_collector.ipv_check("example.com")

    assert result == DnsAddressResult(
        hostname="example.com",
        ipv4_addresses=["192.0.2.10"],
        ipv6_addresses=["2001:db8::10"],
        execution_status=ExecutionStatus.COMPLETED,
    )


@pytest.mark.parametrize("output", ["", " \n\t"])
def test_ipv_check_returns_empty_lists_for_empty_output(output, monkeypatch):
    command = Mock(return_value=CommandResult([], output, "", 0, 0.0))
    monkeypatch.setattr(dns_collector, "run_command", command)

    result = dns_collector.ipv_check("example.com")

    assert result == DnsAddressResult(
        hostname="example.com",
        ipv4_addresses=[],
        ipv6_addresses=[],
        execution_status=ExecutionStatus.COMPLETED,
    )
    assert command.call_count == 2


@pytest.mark.parametrize("ipv4_code, ipv6_code, expected_ipv4, expected_ipv6", [
    (2, 0, [], ["2001:db8::10", "2001:db8::20"]),
    (0, 2, ["192.0.2.10", "192.0.2.20"], []),
    (2, 2, [], []),
])
def test_ipv_check_skips_failed_family_and_continues_other_lookup(
    ipv4_code, ipv6_code, expected_ipv4, expected_ipv6, monkeypatch,
):
    ipv4_output = (FIXTURE_DIRECTORY / "getent_ahostsv4.txt").read_text(encoding="utf-8")
    ipv6_output = (FIXTURE_DIRECTORY / "getent_ahostsv6.txt").read_text(encoding="utf-8")
    command = Mock(side_effect=[
        CommandResult([], ipv4_output, "", ipv4_code, 0.0),
        CommandResult([], ipv6_output, "", ipv6_code, 0.0),
    ])
    monkeypatch.setattr(dns_collector, "run_command", command)

    result = dns_collector.ipv_check("example.com")

    assert result == DnsAddressResult(
        hostname="example.com",
        ipv4_addresses=expected_ipv4,
        ipv6_addresses=expected_ipv6,
        execution_status=ExecutionStatus.COMPLETED,
    )
    assert command.call_count == 2


def test_dns_query_uses_first_resolved_address(monkeypatch):
    output = (FIXTURE_DIRECTORY / "getent_hosts.txt").read_text(encoding="utf-8")
    lookup = Mock(return_value=CommandResult([], "\n" + output, "", 0, 0.0))
    monkeypatch.setattr(dns_collector, "dns_run", lookup)

    result = dns_collector.dns_query("example.com")

    assert result == DnsQueryResult(
        resolved=True,
        hostname="example.com",
        ip_address="2001:db8::10",
        execution_status=ExecutionStatus.COMPLETED,
    )
    lookup.assert_called_once_with("example.com", None)


def test_dns_query_resolves_ipv4_address(monkeypatch):
    monkeypatch.setattr(dns_collector, "dns_run", Mock(return_value=CommandResult([], "192.0.2.10 example.com\n", "", 0, 0.0)))

    result = dns_collector.dns_query("example.com")

    assert result == DnsQueryResult(
        resolved=True,
        hostname="example.com",
        ip_address="192.0.2.10",
        execution_status=ExecutionStatus.COMPLETED,
    )


@pytest.mark.parametrize("returncode, output", [
    (2, ""),
    (2, "192.0.2.10 example.com\n"),
    (0, ""),
    (0, " \n\t"),
])
def test_dns_query_reports_failed_or_empty_lookup(returncode, output, monkeypatch):
    monkeypatch.setattr(dns_collector, "dns_run", Mock(return_value=CommandResult([], output, "", returncode, 0.0)))

    result = dns_collector.dns_query("example.com")

    assert result == DnsQueryResult(
        resolved=False,
        hostname="example.com",
        ip_address=None,
        execution_status=ExecutionStatus.COMPLETED,
    )


@pytest.mark.parametrize("fixture_name, site, status, latency, resolved", [
    ("dig_noerror.txt", "example.com", "NOERROR", 12.0, True),
    ("dig_nxdomain.txt", "missing.example.com", "NXDOMAIN", 4.0, False),
    ("dig_servfail.txt", "example.com", "SERVFAIL", 8.0, False),
])
def test_dns_latency_parses_response_and_uses_bounded_dig_query(
    fixture_name, site, status, latency, resolved, monkeypatch,
):
    output = (FIXTURE_DIRECTORY / fixture_name).read_text(encoding="utf-8")
    command = Mock(return_value=CommandResult([], output, "", 0, 0.0))
    monkeypatch.setattr(dns_collector, "run_command", command)

    result = dns_collector.dns_latency(site)

    expected_answers = 0
    if status == "NOERROR":
        expected_answers = 2
    assert result == DnsLatencyResult(
        dns_latency_ms=latency,
        dns_status=status,
        resolved=resolved,
        hostname=site,
        execution_status=ExecutionStatus.COMPLETED,
        answer_count=expected_answers,
    )
    command.assert_called_once_with(["dig", "-r", "+time=3", "+tries=1", "+stats", "-q", site], allowed_codes=(0, 9), deadline=None)


@pytest.mark.parametrize("old_text, new_text, status, latency, answers, resolved", [
    # A failed parse carries no partial measurement values.
    ("status: NOERROR", "response: NOERROR", None, None, None, None),
    (";; Query time: 12 msec", "", "NOERROR", None, 2, True),
    ("ANSWER: 2", "RECORDS: 2", "NOERROR", 12.0, None, None),
    ("ANSWER: 2", "ANSWER: 0", "NOERROR", 12.0, 0, False),
    ("Query time: 12 msec", "Query time: 0 msec", "NOERROR", 0.0, 2, True),
    ("Query time: 12 msec", "Query time: 0.125 msec", "NOERROR", 0.125, 2, True),
])
def test_dns_latency_handles_missing_fields_and_measurement_values(
    old_text, new_text, status, latency, answers, resolved, monkeypatch,
):
    output = (FIXTURE_DIRECTORY / "dig_noerror.txt").read_text(encoding="utf-8")
    output = output.replace(old_text, new_text)
    monkeypatch.setattr(dns_collector, "run_command", Mock(return_value=CommandResult([], output, "", 0, 0.0)))

    result = dns_collector.dns_latency("example.com")

    execution_status = ExecutionStatus.FAILED
    error = "Unable to parse DNS response status"
    error_code = "parsing_failed"
    if status is not None:
        execution_status = ExecutionStatus.COMPLETED
        error = None
        error_code = None
    assert result == DnsLatencyResult(
        hostname="example.com",
        execution_status=execution_status,
        dns_status=status,
        resolved=resolved,
        dns_latency_ms=latency,
        answer_count=answers,
        error=error,
        error_code=error_code,
    )


@pytest.mark.parametrize("output", ["", " \n", "unrecognized dig output\n"])
def test_dns_latency_handles_empty_or_unrecognized_output(output, monkeypatch):
    monkeypatch.setattr(dns_collector, "run_command", Mock(return_value=CommandResult([], output, "", 0, 0.0)))

    result = dns_collector.dns_latency("example.com")

    assert result == DnsLatencyResult(
        dns_latency_ms=None,
        dns_status=None,
        resolved=None,
        hostname="example.com",
        error='Unable to parse DNS response status',
        error_code="parsing_failed",
    )


@pytest.mark.parametrize("function, command_name", [
    (dns_collector.dns_run, "getent"),
    (dns_collector.ipv_check, "getent"),
    (dns_collector.dns_query, "getent"),
    (dns_collector.dns_latency, "dig"),
])
@pytest.mark.parametrize("error, message", [
    (FileNotFoundError("missing"), "Required command not found: {command}"),
    (subprocess.TimeoutExpired([], 10), "{command} timed out after 10 seconds."),
    (OSError("Permission denied"), "Could not execute {command}: Permission denied"),
])
def test_dns_functions_propagate_command_execution_errors(
    function, command_name, error, message, subprocess_run,
):
    # Keep the real run_command to check that execution errors reach the caller.
    subprocess_run.side_effect = error

    with pytest.raises(CommandError) as caught:
        function("example.com")

    assert str(caught.value) == message.format(command=command_name)
    assert caught.value.__cause__ is error
    subprocess_run.assert_called_once()


@pytest.mark.parametrize("function, command_name", [
    (dns_collector.dns_run, "getent"),
    (dns_collector.ipv_check, "getent"),
    (dns_collector.dns_query, "getent"),
    (dns_collector.dns_latency, "dig"),
])
def test_dns_functions_propagate_unexpected_returncode(function, command_name, subprocess_run):
    subprocess_run.side_effect = None
    subprocess_run.return_value = subprocess.CompletedProcess(
        [], 1, "", "  command failed\n",
    )

    with pytest.raises(CommandError) as caught:
        function("example.com")

    assert str(caught.value) == f"{command_name} failed: command failed"


def test_ipv_check_propagates_error_from_second_address_family(monkeypatch):
    output = (FIXTURE_DIRECTORY / "getent_ahostsv4.txt").read_text(encoding="utf-8")
    error = CommandError("getent timed out after 10 seconds.")
    command = Mock(side_effect=[CommandResult([], output, "", 0, 0.0), error])
    monkeypatch.setattr(dns_collector, "run_command", command)

    with pytest.raises(CommandError) as caught:
        dns_collector.ipv_check("example.com")

    assert caught.value is error
    assert command.call_args_list == [
        call(["getent", "ahostsv4", "example.com"], allowed_codes=(0, 2)),
        call(["getent", "ahostsv6", "example.com"], allowed_codes=(0, 2)),
    ]


@pytest.mark.parametrize("code, expected_status, resolved, address", [
    (0, "OK", True, "2001:db8::10"),
    (2, "FAILED", False, None),
])
def test_dns_query_integrates_shared_runner_and_accepts_not_found(
    code, expected_status, resolved, address, subprocess_run,
):
    raw = (FIXTURE_DIRECTORY / "getent_hosts.txt").read_text(encoding="utf-8")
    subprocess_run.side_effect = None
    subprocess_run.return_value = subprocess.CompletedProcess([], code, raw, "")

    result = dns_collector.dns_query("example.com")

    assert result == DnsQueryResult(
        resolved=resolved,
        hostname="example.com",
        ip_address=address,
        execution_status=ExecutionStatus.COMPLETED,
    )
    subprocess_run.assert_called_once()
    assert subprocess_run.call_args.args[0] == ["getent", "hosts", "example.com"]


def test_ipv_check_integrates_both_families_with_shared_runner(subprocess_run):
    ipv4 = (FIXTURE_DIRECTORY / "getent_ahostsv4.txt").read_text(encoding="utf-8")
    ipv6 = (FIXTURE_DIRECTORY / "getent_ahostsv6.txt").read_text(encoding="utf-8")
    subprocess_run.side_effect = [
        subprocess.CompletedProcess([], 0, ipv4, ""),
        subprocess.CompletedProcess([], 0, ipv6, ""),
    ]

    result = dns_collector.ipv_check("example.com")

    assert result == DnsAddressResult(
        hostname="example.com",
        ipv4_addresses=["192.0.2.10", "192.0.2.20"],
        ipv6_addresses=["2001:db8::10", "2001:db8::20"],
        execution_status=ExecutionStatus.COMPLETED,
    )
    commands = []
    for item in subprocess_run.call_args_list:
        commands.append(item.args[0])
    assert commands == [
        ["getent", "ahostsv4", "example.com"], ["getent", "ahostsv6", "example.com"],
    ]


@pytest.mark.parametrize("fixture_name, status, latency, resolved", [
    ("dig_noerror.txt", "NOERROR", 12.0, True),
    ("dig_nxdomain.txt", "NXDOMAIN", 4.0, False),
    ("dig_servfail.txt", "SERVFAIL", 8.0, False),
])
def test_dns_latency_integrates_shared_runner(
    fixture_name, status, latency, resolved, subprocess_run,
):
    raw = (FIXTURE_DIRECTORY / fixture_name).read_text(encoding="utf-8")
    subprocess_run.side_effect = None
    subprocess_run.return_value = subprocess.CompletedProcess([], 0, raw, "")

    result = dns_collector.dns_latency("example.com")

    expected_answers = 0
    if status == "NOERROR":
        expected_answers = 2
    assert result == DnsLatencyResult(
        dns_latency_ms=latency,
        dns_status=status,
        resolved=resolved,
        hostname="example.com",
        execution_status=ExecutionStatus.COMPLETED,
        answer_count=expected_answers,
    )
    subprocess_run.assert_called_once()
    assert subprocess_run.call_args.args[0] == ["dig", "-r", "+time=3", "+tries=1", "+stats", "-q", "example.com"]
    assert subprocess_run.call_args.kwargs["timeout"] == 10


INVALID_DNS_TARGETS = [
    "", "-f", "--help", "+trace", "+time=999", "@192.0.2.1", "999.1.2.3",
    "fe80::1%eth0", "example.com;id", "example.com\nid", "example.com\0", None,
]


@pytest.mark.parametrize("function", [dns_collector.dns_run, dns_collector.dns_query, dns_collector.ipv_check, dns_collector.dns_latency])
@pytest.mark.parametrize("site", INVALID_DNS_TARGETS)
def test_dns_functions_reject_invalid_targets_before_running_commands(function, site, subprocess_run):
    with pytest.raises(ValidationError):
        function(site)

    subprocess_run.assert_not_called()


@pytest.mark.parametrize("site", ["IN", "CH", "A", "localhost", "example.com.", "192.0.2.1", "2001:db8::1"])
def test_dns_latency_passes_valid_single_label_and_literal_names_as_query_name(site, subprocess_run):
    raw = (FIXTURE_DIRECTORY / "dig_noerror.txt").read_text(encoding="utf-8")
    subprocess_run.side_effect = None
    subprocess_run.return_value = subprocess.CompletedProcess([], 0, raw, "")

    result = dns_collector.dns_latency(site)

    assert result.hostname == site
    assert result.execution_status is ExecutionStatus.COMPLETED
    subprocess_run.assert_called_once()
    assert subprocess_run.call_args.args[0] == ["dig", "-r", "+time=3", "+tries=1", "+stats", "-q", site]


@pytest.mark.parametrize("site", ["IN", "localhost", "example.com."])
def test_dns_run_and_ipv_check_accept_valid_single_label_and_trailing_dot_names(site, subprocess_run):
    subprocess_run.side_effect = None
    subprocess_run.return_value = subprocess.CompletedProcess([], 2, "", "")

    query = dns_collector.dns_query(site)
    addresses = dns_collector.ipv_check(site)

    assert query.hostname == site
    assert addresses.hostname == site
    commands = []
    for item in subprocess_run.call_args_list:
        commands.append(item.args[0])
    assert commands == [
        ["getent", "hosts", site], ["getent", "ahostsv4", site], ["getent", "ahostsv6", site],
    ]


@pytest.mark.parametrize("output", [
    "not-an-address example.com\n",
    "192.0.2.10 example.com\n999.1.2.3 example.com\n",
    "-f example.com\n",
])
def test_dns_query_reports_invalid_getent_address_as_failed_result(output, monkeypatch):
    monkeypatch.setattr(dns_collector, "dns_run", Mock(return_value=CommandResult([], output, "", 0, 0.0)))

    result = dns_collector.dns_query("example.com")

    assert result == DnsQueryResult(
        hostname="example.com", execution_status=ExecutionStatus.FAILED,
        resolved=None, ip_address=None, error="Invalid address in getent output",
        error_code="parsing_failed",
    )


@pytest.mark.parametrize("old_text, new_text, error", [
    ("Query time: 12 msec", "Query time: -5 msec", "Invalid DNS query time"),
    ("Query time: 12 msec", "Query time: nan msec", "Invalid DNS query time"),
    ("Query time: 12 msec", "Query time: inf msec", "Invalid DNS query time"),
    ("Query time: 12 msec", "Query time: invalid msec", "Invalid DNS query time"),
    ("Query time: 12 msec", "Query time: 12", "Invalid DNS query time"),
    ("ANSWER: 2", "ANSWER: invalid", "Invalid DNS answer count"),
    ("ANSWER: 2", "ANSWER: -1", "Invalid DNS answer count"),
    ("status: NOERROR", "status: noerror", "Invalid DNS response status"),
])
def test_dns_latency_reports_invalid_field_values_as_failed_result(old_text, new_text, error, monkeypatch):
    output = (FIXTURE_DIRECTORY / "dig_noerror.txt").read_text(encoding="utf-8").replace(old_text, new_text)
    monkeypatch.setattr(dns_collector, "run_command", Mock(return_value=CommandResult([], output, "", 0, 0.0)))

    result = dns_collector.dns_latency("example.com")

    assert result == DnsLatencyResult(
        hostname="example.com", execution_status=ExecutionStatus.FAILED, error=error,
        error_code="parsing_failed",
    )


def test_dns_latency_reports_conflicting_status_values_as_failed_result(monkeypatch):
    output = (FIXTURE_DIRECTORY / "dig_noerror.txt").read_text(encoding="utf-8")
    output += ";; ->>HEADER<<- opcode: QUERY, status: NXDOMAIN, id: 2\n"
    monkeypatch.setattr(dns_collector, "run_command", Mock(return_value=CommandResult([], output, "", 0, 0.0)))

    result = dns_collector.dns_latency("example.com")

    assert result == DnsLatencyResult(
        hostname="example.com", execution_status=ExecutionStatus.FAILED,
        error="Conflicting DNS response status values", error_code="parsing_failed",
    )


@pytest.mark.parametrize("stdout, status", [
    (";; communications error to 127.0.0.53#53: timed out\n;; no servers could be reached\n",
     ExecutionStatus.TIMEOUT),
    (";; communications error to 127.0.0.53#53: connection refused\n", ExecutionStatus.FAILED),
])
def test_dns_latency_reports_no_reply_from_server_as_result(stdout, status, subprocess_run):
    subprocess_run.side_effect = None
    subprocess_run.return_value = subprocess.CompletedProcess([], 9, stdout, "")

    result = dns_collector.dns_latency("example.com")

    assert result == DnsLatencyResult(
        hostname="example.com", execution_status=status, error="No reply from DNS server",
        error_code="dns_no_response",
    )
    assert result.resolved is None
    assert result.dns_latency_ms is None


@pytest.mark.parametrize("returncode", [1, 10])
def test_dns_latency_still_raises_for_dig_usage_or_internal_error(returncode, subprocess_run):
    subprocess_run.side_effect = None
    subprocess_run.return_value = subprocess.CompletedProcess([], returncode, "", "dig: error")

    with pytest.raises(CommandError) as caught:
        dns_collector.dns_latency("example.com")
    assert "dig failed: dig: error" in str(caught.value)


def test_ipv_check_does_not_report_ipv4_mapped_addresses_as_ipv6(subprocess_run):
    ipv4 = "192.0.2.10 STREAM example.com\n192.0.2.10 DGRAM\n"
    ipv6 = "::ffff:192.0.2.10 STREAM example.com\n::ffff:192.0.2.10 DGRAM\n"
    subprocess_run.side_effect = [
        subprocess.CompletedProcess([], 0, ipv4, ""), subprocess.CompletedProcess([], 0, ipv6, ""),
    ]

    result = dns_collector.ipv_check("example.com")

    assert result.ipv4_addresses == ["192.0.2.10"]
    assert result.ipv6_addresses == []


def test_dns_latency_detects_no_reply_timeout_reported_on_stderr(subprocess_run):
    subprocess_run.side_effect = None
    subprocess_run.return_value = subprocess.CompletedProcess(
        [], 9, "", ";; connection timed out; no servers could be reached\n",
    )

    result = dns_collector.dns_latency("example.com")

    assert result.execution_status is ExecutionStatus.TIMEOUT
    assert result.error == "No reply from DNS server"


FIXTURES = Path(__file__).parents[3] / "fixtures"


COMPLETE = ExecutionStatus.COMPLETED


FAILED = ExecutionStatus.FAILED


TIMEOUT = ExecutionStatus.TIMEOUT


def completed(stdout, code=0, stderr=""):
    return subprocess.CompletedProcess([], code, stdout, stderr)


def fixture_text(*parts):
    return FIXTURES.joinpath(*parts).read_text(encoding="utf-8")


def test_dns_latency_exit_code_9_is_dns_no_response_not_command_timeout(subprocess_run):
    subprocess_run.side_effect = None
    subprocess_run.return_value = completed("", code=9, stderr="no servers could be reached\n")

    result = dns_collector.dns_latency("example.com")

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

    result = dns_collector.dns_latency("example.com")

    assert result.execution_status is TIMEOUT
    assert result.error_code == "dns_no_response"


@pytest.mark.parametrize("fixture_name, status", [("dig_nxdomain.txt", "NXDOMAIN"), ("dig_servfail.txt", "SERVFAIL")])
def test_dns_latency_negative_dns_responses_are_completed_measurements(fixture_name, status, subprocess_run):
    subprocess_run.side_effect = None
    subprocess_run.return_value = completed(fixture_text("dns", fixture_name))

    result = dns_collector.dns_latency("example.com")

    assert result.execution_status is COMPLETE
    assert result.dns_status == status
    assert result.resolved is False
    assert result.error_code is None


def test_dns_latency_noerror_with_answers_is_resolved(subprocess_run):
    subprocess_run.side_effect = None
    subprocess_run.return_value = completed(fixture_text("dns", "dig_noerror.txt"))

    result = dns_collector.dns_latency("example.com")

    assert result.execution_status is COMPLETE
    assert result.resolved is True
    assert result.answer_count == 2
    assert result.error_code is None


def test_dns_latency_noerror_without_answers_is_not_resolved(subprocess_run):
    text = ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n;; flags: qr; ANSWER: 0, AUTHORITY: 0\n"
    subprocess_run.side_effect = None
    subprocess_run.return_value = completed(text + ";; Query time: 3 msec\n")

    result = dns_collector.dns_latency("example.com")

    assert result.resolved is False
    assert result.answer_count == 0


def test_dns_latency_noerror_without_answer_count_leaves_resolution_unknown(subprocess_run):
    text = ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n;; Query time: 3 msec\n"
    subprocess_run.side_effect = None
    subprocess_run.return_value = completed(text)

    result = dns_collector.dns_latency("example.com")

    assert result.execution_status is COMPLETE
    assert result.resolved is None
    assert result.answer_count is None


def test_dns_latency_unparsable_output_is_parsing_failed(subprocess_run):
    subprocess_run.side_effect = None
    subprocess_run.return_value = completed("garbage\n")

    result = dns_collector.dns_latency("example.com")

    assert result.execution_status is FAILED
    assert result.error_code == "parsing_failed"


def test_dns_latency_lets_missing_dig_propagate_as_command_not_found(subprocess_run):
    subprocess_run.side_effect = FileNotFoundError("dig")

    with pytest.raises(CommandNotFoundError):
        dns_collector.dns_latency("example.com")


def test_dns_query_name_not_found_is_a_completed_negative_result(subprocess_run):
    subprocess_run.side_effect = None
    subprocess_run.return_value = completed("", code=2)

    result = dns_collector.dns_query("missing.example.com")

    assert result.execution_status is COMPLETE
    assert result.resolved is False
    assert result.error_code is None


def test_dns_query_unparsable_output_is_parsing_failed(subprocess_run):
    subprocess_run.side_effect = None
    subprocess_run.return_value = completed("not-an-address example.com\n")

    result = dns_collector.dns_query("example.com")

    assert result.execution_status is FAILED
    assert result.error_code == "parsing_failed"
