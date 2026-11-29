"""Phase 14C.3 regression tests: snapshot time budget and partial completion.

Sections: budget validation, Command Runner deadline, core functions (network,
ping, DNS), snapshot timing and partial results on a fake clock, routing,
model contract, exports and CLI output, compatibility without a budget.

Every test is offline and deterministic. Time is a FakeClock that only moves
when a faked process "runs" or a test advances it. Processes are replaced at
the runner seams command_runner._run_bounded, _resolve_executable and
_remaining_seconds; time.monotonic is never patched.

The DNS latency test runs dig exactly once: there are no repetitions, so a
series of partial latency samples cannot exist.
"""

import dataclasses
import enum
import inspect
import json
import subprocess
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from fractions import Fraction
from pathlib import Path
from unittest.mock import Mock
from types import SimpleNamespace

import pytest

from network_diagnostic import diagnostic_service
from network_diagnostic.cli import output
from network_diagnostic.core import command_runner, dns, network, ping, system_info
from network_diagnostic.core.exceptions import (
    CommandError, CommandExecutionError, CommandNotFoundError, CommandOutputLimitError, CommandTimeoutError,
    TimeBudgetExhaustedError, TimeBudgetTimeoutError, ValidationError, diagnostic_error_code,
)
from network_diagnostic.core.models import (
    COLLECTION_ISSUE_MESSAGES, MAX_SNAPSHOT_TIME_BUDGET_SECONDS, SKIPPED_ISSUE_CODES, TIMEOUT_ISSUE_CODES,
    AddressFamilyResult, CollectionIssue, CollectionResult, CollectionStatus, CommandResult, DnsAddressResult,
    DnsLatencyResult, DnsQueryResult, ExecutionStatus, ListeningPortReport, NetworkInterface, PingResult,
    RoutingSnapshot, SystemInfo, SystemInfoIssue, is_valid_time_budget,
)
from network_diagnostic.core.snapshot_serialization import snapshot_to_dict


FIXTURES = Path(__file__).parent / "fixtures"
S = CollectionStatus
CLOCK_START = 123456.0
BASE_TIME = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
SNAPSHOT_ID = "3f2b8c1e-9d4a-4b6e-8f10-2a7c5d9e1b34"
EXHAUSTED = "time_budget_exhausted"
INTERRUPTED = "time_budget_interrupted"
ORIGINAL_STATUSES = ("completed", "partial", "failed", "timeout", "unavailable", "unsupported", "not_collected")
ORIGINAL_CODES = (
    "not_requested", "unsupported_platform", "command_unavailable", "command_timeout", "command_failed",
    "parsing_failed", "measurement_failed", "dependency_unavailable", "invalid_result",
)
V1_KEYS = {
    "schema_version", "snapshot_id", "started_at", "finished_at", "duration_seconds", "routing", "interfaces",
    "listening_sockets", "pings", "dns_query", "dns_latency", "dns_addresses",
}
EVERYTHING_OFF = {
    "ping_targets": (), "address_hostnames": (), "include_routing": False, "include_interfaces": False,
    "include_listening_sockets": False, "include_dns_query": False, "include_dns_latency": False,
}
V4_ADDRESSES = ["192.0.2.10", "192.0.2.20"]


def fixture_text(*parts):
    return FIXTURES.joinpath(*parts).read_text(encoding="utf-8")


def issue_pairs(result):
    pairs = []
    for item in result.issues:
        pairs.append((item.code, item.field))
    return pairs


def result_statuses(results):
    statuses = []
    for result in results:
        statuses.append(result.status)
    return statuses


def assert_not_performed(result, code):
    assert result.status is S.NOT_COLLECTED
    assert result.value is None
    assert issue_pairs(result) == [(code, None)]
    assert (result.started_at, result.finished_at, result.duration_seconds) == (None, None, None)


# --- Fake clock and fake processes ---------------------------------------------------


class FakeClock:
    """A monotonic clock that moves only when a test or a fake process advances it."""

    def __init__(self):
        self.now = CLOCK_START

    def monotonic(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds

    def remaining(self, deadline):
        return deadline - self.now


def command_label(arguments):
    """Short name of a command form, used to script costs and outputs."""
    name = arguments[0]
    if name == "getent":
        return " ".join(arguments[:3])
    if name == "ping":
        return "ping " + arguments[-1]
    if name == "ip" and "route" in arguments:
        return "ip route"
    if name == "ip":
        return "ip addr"
    return name


class FakeProcesses:
    """Replace the process seams of the Command Runner and drive the fake clock.

    Every command costs `default_cost` seconds unless `costs` names its label.
    A command that costs more than its timeout advances the clock by the
    timeout (plus `overshoot`, the cleanup time) and raises TimeoutExpired.
    """

    def __init__(self, monkeypatch, clock):
        self.clock = clock
        self.default_cost = 1.0
        self.costs = {}
        self.overshoot = 0.0
        self.started = []
        self.deadlines = []
        self.stdout = {
            "ip route": fixture_text("network", "ip_route.txt"),
            "ip addr": fixture_text("network", "ip_address.txt"),
            "hostname": "testhost\n",
            "nmcli": fixture_text("network", "nmcli_devices.txt"),
            "ss": fixture_text("network", "ss_sockets.txt"),
            "dig": fixture_text("dns", "dig_noerror.txt"),
            "ping 127.0.0.1": fixture_text("ping", "success.txt"),
        }
        monkeypatch.setattr(command_runner, "_remaining_seconds", self.remaining_seconds)
        monkeypatch.setattr(command_runner, "_run_bounded", self.run)

    def remaining_seconds(self, deadline):
        self.deadlines.append(deadline)
        return deadline - self.clock.now

    def stdout_for(self, label):
        if label in self.stdout:
            return self.stdout[label]
        if label.startswith("getent ahostsv4"):
            return fixture_text("dns", "getent_ahostsv4.txt")
        if label.startswith("getent ahostsv6"):
            return fixture_text("dns", "getent_ahostsv6.txt")
        if label.startswith("getent hosts"):
            return fixture_text("dns", "getent_hosts.txt")
        return fixture_text("ping", "success.txt")

    def run(self, arguments, **options):
        label = command_label(arguments)
        timeout = options["timeout"]
        self.started.append((label, timeout))
        cost = self.costs.get(label, self.default_cost)
        if cost > timeout:
            self.clock.advance(timeout + self.overshoot)
            raise subprocess.TimeoutExpired(arguments, timeout, output=b"partial output")
        self.clock.advance(cost)
        return subprocess.CompletedProcess(arguments, 0, self.stdout_for(label), "")

    def labels(self):
        labels = []
        for label, timeout in self.started:
            labels.append(label)
        return labels


class Stack:
    """The real service, core and Command Runner on a fake clock and fake processes."""

    def __init__(self, monkeypatch):
        self.clock = FakeClock()
        self.processes = FakeProcesses(monkeypatch, self.clock)
        self.wall_direction = 1
        self.wall_ticks = 0
        self.system_info_cost = 0.0
        self.system_info = Mock(side_effect=self.read_system_info)
        monkeypatch.setattr(diagnostic_service, "_is_linux", Mock(return_value=True))
        monkeypatch.setattr(diagnostic_service, "_new_snapshot_id", Mock(return_value=SNAPSHOT_ID))
        monkeypatch.setattr(diagnostic_service, "_utc_now", self.utc_now)
        monkeypatch.setattr(diagnostic_service, "_monotonic", self.clock.monotonic)
        monkeypatch.setattr(diagnostic_service, "get_system_info", self.system_info)

    def utc_now(self):
        moment = BASE_TIME + self.wall_direction * timedelta(seconds=self.wall_ticks)
        self.wall_ticks += 1
        return moment

    def read_system_info(self):
        self.clock.advance(self.system_info_cost)
        return SystemInfo(operating_system="Linux")

    def collect(self, time_budget=None, **options):
        request = dict(EVERYTHING_OFF)
        request.update(options)
        return diagnostic_service.collect_diagnostic_snapshot(time_budget=time_budget, **request)


@pytest.fixture
def stack(monkeypatch):
    return Stack(monkeypatch)


# --- Budget validation ---------------------------------------------------------------


class FloatSubclass(float):
    pass


class IntSubclass(int):
    pass


class BudgetEnum(enum.IntEnum):
    FIVE = 5


VALID_BUDGETS = [1, 60, 600, 600.0, 1e-9, 0.001, 59.5, 0.5]
INVALID_BUDGETS = [
    0, 0.0, -0.0, -1, -0.5, -1e-9, True, False, float("nan"), float("inf"), float("-inf"), "60", "", b"60",
    [60], (60,), {60: 60}, 600.000001, 601, 10**6, 10**18, 10**400, -(10**400), 1.7976931348623157e308,
    Decimal("5"), Fraction(1, 2), 1 + 0j, object(),
    FloatSubclass(5.0), IntSubclass(5), BudgetEnum.FIVE,
]


@pytest.mark.parametrize("budget", VALID_BUDGETS)
def test_valid_budget_is_accepted_and_recorded_unchanged(budget, stack):
    snapshot = stack.collect(time_budget=budget)

    assert snapshot.time_budget_seconds == budget
    assert type(snapshot.time_budget_seconds) is type(budget)
    assert snapshot.time_budget_exhausted is False
    assert is_valid_time_budget(budget) is True


def test_no_budget_is_the_default_and_is_recorded_as_none(stack):
    snapshot = stack.collect()

    assert snapshot.time_budget_seconds is None
    assert snapshot.time_budget_exhausted is False


def test_maximum_budget_constant_is_600_seconds():
    assert MAX_SNAPSHOT_TIME_BUDGET_SECONDS == 600


@pytest.mark.parametrize("budget", INVALID_BUDGETS)
def test_invalid_budget_raises_before_any_command_or_system_read(budget, stack, subprocess_run):
    with pytest.raises(ValidationError):
        diagnostic_service.collect_diagnostic_snapshot(time_budget=budget, include_system_info=True)

    assert stack.processes.started == []
    assert stack.processes.deadlines == []
    stack.system_info.assert_not_called()
    subprocess_run.assert_not_called()
    assert is_valid_time_budget(budget) is False


def test_invalid_budget_does_not_read_the_clock(monkeypatch):
    clock = Mock(return_value=1.0)
    monkeypatch.setattr(diagnostic_service, "_monotonic", clock)

    with pytest.raises(ValidationError):
        diagnostic_service.collect_diagnostic_snapshot(time_budget=0)

    clock.assert_not_called()


def test_budget_is_keyword_only():
    parameter = inspect.signature(diagnostic_service.collect_diagnostic_snapshot).parameters["time_budget"]

    assert parameter.kind is inspect.Parameter.KEYWORD_ONLY
    assert parameter.default is None


def test_budget_validation_is_separate_from_the_command_timeout_limit(stack):
    # A budget above any single command timeout (at most 60 s) is valid.
    snapshot = stack.collect(time_budget=600)

    assert snapshot.time_budget_seconds == 600


# --- Command Runner deadline ---------------------------------------------------------


class RunnerSeams:
    """Controlled _remaining_seconds and _run_bounded for run_command tests."""

    def __init__(self, monkeypatch, subprocess_run):
        self.remaining = Mock(return_value=100.0)
        self.run = subprocess_run
        self.run.side_effect = None
        self.run.return_value = subprocess.CompletedProcess([], 0, "ok\n", "")
        self.resolve = Mock(return_value="/usr/bin/hostname")
        monkeypatch.setattr(command_runner, "_remaining_seconds", self.remaining)
        monkeypatch.setattr(command_runner, "_resolve_executable", self.resolve)

    def timeout_passed_to_process(self):
        return self.run.call_args.kwargs["timeout"]


@pytest.fixture
def seams(monkeypatch, subprocess_run):
    return RunnerSeams(monkeypatch, subprocess_run)


def test_command_timeout_smaller_than_remaining_time_is_used_unchanged(seams):
    seams.remaining.return_value = 5.0

    result = command_runner.run_command(["hostname"], timeout=2, deadline=1000.0)

    assert seams.timeout_passed_to_process() == 2
    seams.remaining.assert_called_once_with(1000.0)
    assert result.stdout == "ok\n"


@pytest.mark.parametrize("remaining", [0.75, 0.123456789, 1e-9, 9.999999, 0.001])
def test_remaining_time_smaller_than_timeout_becomes_the_exact_timeout(remaining, seams):
    seams.remaining.return_value = remaining

    command_runner.run_command(["hostname"], timeout=10, deadline=1000.0)

    # Never rounded up: the process gets exactly the time that is left.
    assert seams.timeout_passed_to_process() == remaining


def test_remaining_time_equal_to_timeout_is_a_normal_command_timeout(seams):
    seams.remaining.return_value = 10.0
    seams.run.side_effect = subprocess.TimeoutExpired(["hostname"], 10, output=b"partial")

    with pytest.raises(CommandTimeoutError) as caught:
        command_runner.run_command(["hostname"], timeout=10, deadline=1000.0)

    assert type(caught.value) is CommandTimeoutError
    assert not isinstance(caught.value, TimeBudgetTimeoutError)
    assert diagnostic_error_code(caught.value) == "command_timeout"
    assert seams.timeout_passed_to_process() == 10


def test_remaining_time_larger_than_timeout_is_a_normal_command_timeout(seams):
    seams.remaining.return_value = 50.0
    seams.run.side_effect = subprocess.TimeoutExpired(["hostname"], 10)

    with pytest.raises(CommandTimeoutError) as caught:
        command_runner.run_command(["hostname"], timeout=10, deadline=1000.0)

    assert type(caught.value) is CommandTimeoutError


@pytest.mark.parametrize("remaining", [0, 0.0, -0.0, -1e-9, -0.5, -1000.0])
def test_exhausted_budget_starts_no_process(remaining, seams):
    seams.remaining.return_value = remaining

    with pytest.raises(TimeBudgetExhaustedError) as caught:
        command_runner.run_command(["hostname"], deadline=1000.0)

    seams.run.assert_not_called()
    assert isinstance(caught.value, CommandError)
    assert not isinstance(caught.value, CommandTimeoutError)
    assert caught.value.arguments == ["hostname"]
    assert diagnostic_error_code(caught.value) == EXHAUSTED


def test_budget_that_runs_out_during_resolution_starts_no_process(monkeypatch, seams):
    clock = FakeClock()
    deadline = clock.now + 1.0

    def slow_resolve(name):
        clock.advance(1.0)
        return "/usr/bin/hostname"

    monkeypatch.setattr(command_runner, "_resolve_executable", slow_resolve)
    monkeypatch.setattr(command_runner, "_remaining_seconds", clock.remaining)

    with pytest.raises(TimeBudgetExhaustedError):
        command_runner.run_command(["hostname"], deadline=deadline)

    seams.run.assert_not_called()


def test_resolution_time_shortens_the_timeout_that_is_left(monkeypatch, seams):
    clock = FakeClock()
    deadline = clock.now + 4.0

    def slow_resolve(name):
        clock.advance(1.5)
        return "/usr/bin/hostname"

    monkeypatch.setattr(command_runner, "_resolve_executable", slow_resolve)
    monkeypatch.setattr(command_runner, "_remaining_seconds", clock.remaining)

    command_runner.run_command(["hostname"], deadline=deadline)

    assert seams.timeout_passed_to_process() == 2.5


def test_resolution_error_wins_over_an_exhausted_budget(seams):
    seams.resolve.side_effect = CommandNotFoundError("missing")
    seams.remaining.return_value = -5.0

    with pytest.raises(CommandNotFoundError):
        command_runner.run_command(["hostname"], deadline=1000.0)

    seams.remaining.assert_not_called()
    seams.run.assert_not_called()


def test_budget_timeout_raises_the_budget_error_and_keeps_partial_output(seams):
    seams.remaining.return_value = 0.5
    seams.run.side_effect = subprocess.TimeoutExpired(
        ["hostname"], 0.5, output=b"part\xff", stderr=b"warning",
    )

    with pytest.raises(TimeBudgetTimeoutError) as caught:
        command_runner.run_command(["hostname"], timeout=10, deadline=1000.0)

    error = caught.value
    assert isinstance(error, CommandTimeoutError)
    assert error.stdout == "part�"
    assert error.stderr == "warning"
    assert error.timeout == 0.5
    assert error.arguments == ["hostname"]
    assert isinstance(error.__cause__, subprocess.TimeoutExpired)
    assert diagnostic_error_code(error) == INTERRUPTED
    assert seams.timeout_passed_to_process() == 0.5


def test_budget_timeout_without_output_has_empty_text(seams):
    seams.remaining.return_value = 0.5
    seams.run.side_effect = subprocess.TimeoutExpired(["hostname"], 0.5)

    with pytest.raises(TimeBudgetTimeoutError) as caught:
        command_runner.run_command(["hostname"], timeout=10, deadline=1000.0)

    assert (caught.value.stdout, caught.value.stderr) == ("", "")


def test_the_shortened_timeout_reaches_the_bounded_runner_that_cleans_up(seams):
    # _run_bounded owns the process group termination (tested in
    # test_command_runner_processes.py); it must receive the shortened timeout.
    seams.remaining.return_value = 0.25

    command_runner.run_command(["hostname"], timeout=10, deadline=1000.0)

    assert seams.run.call_args.args[0] == ["hostname"]
    assert seams.timeout_passed_to_process() == 0.25
    assert seams.run.call_args.kwargs["executable"] == "/usr/bin/hostname"


@pytest.mark.parametrize("error", [
    CommandOutputLimitError("too much output"), CommandExecutionError("failed"),
])
def test_other_errors_at_a_shortened_timeout_stay_unchanged(error, seams):
    seams.remaining.return_value = 0.5
    seams.run.side_effect = error

    with pytest.raises(type(error)) as caught:
        command_runner.run_command(["hostname"], timeout=10, deadline=1000.0)

    assert caught.value is error
    assert error.timeout == 0.5
    assert not isinstance(error, TimeBudgetTimeoutError)


def test_start_failure_at_a_shortened_timeout_is_a_normal_start_error(seams):
    seams.remaining.return_value = 0.5
    seams.run.side_effect = FileNotFoundError("gone")

    with pytest.raises(CommandNotFoundError):
        command_runner.run_command(["hostname"], timeout=10, deadline=1000.0)


def test_without_a_deadline_the_remaining_time_is_never_read(seams):
    seams.run.side_effect = subprocess.TimeoutExpired(["hostname"], 10)

    with pytest.raises(CommandTimeoutError) as caught:
        command_runner.run_command(["hostname"])

    assert type(caught.value) is CommandTimeoutError
    seams.remaining.assert_not_called()
    assert seams.timeout_passed_to_process() == 10


def test_a_successful_command_under_a_deadline_returns_its_result(seams):
    seams.remaining.return_value = 3.0

    result = command_runner.run_command(["hostname"], deadline=1000.0)

    assert result.return_code == 0
    assert result.stdout == "ok\n"


@pytest.mark.parametrize("deadline", [-5.0, 0, 0.0, 1, 123456.789, 10**12])
def test_any_finite_number_is_a_valid_deadline(deadline, seams):
    command_runner.run_command(["hostname"], deadline=deadline)

    seams.remaining.assert_called_once_with(deadline)


@pytest.mark.parametrize("deadline", [
    True, False, "1000", b"1", [1.0], (1.0,), float("nan"), float("inf"), float("-inf"), Decimal("1"),
    Fraction(1, 2), 1 + 0j, object(), 10**400, -(10**400),
])
def test_invalid_deadline_raises_before_resolution_and_start(deadline, seams):
    with pytest.raises(ValidationError) as caught:
        command_runner.run_command(["hostname"], deadline=deadline)
    assert "deadline" in str(caught.value)

    seams.resolve.assert_not_called()
    seams.remaining.assert_not_called()
    seams.run.assert_not_called()


def test_a_near_zero_positive_remaining_time_still_starts_the_command_with_that_timeout(seams):
    # Documented: any remaining time above zero starts the command; it is
    # stopped almost at once and reported as a budget interruption.
    seams.remaining.return_value = 1e-12
    seams.run.side_effect = subprocess.TimeoutExpired(["hostname"], 1e-12)

    with pytest.raises(TimeBudgetTimeoutError):
        command_runner.run_command(["hostname"], deadline=1000.0)

    seams.run.assert_called_once()
    assert seams.timeout_passed_to_process() == 1e-12


def test_a_huge_integer_deadline_is_a_validation_error_not_an_overflow_error(seams):
    with pytest.raises(ValidationError) as caught:
        command_runner.run_command(["hostname"], deadline=10**400)
    assert "deadline" in str(caught.value)


def test_ping_with_a_huge_integer_deadline_returns_a_failed_result(seams):
    result = diagnostic_service.run_ping_diagnostic("internet", deadline=10**400)

    assert result.execution_status is ExecutionStatus.FAILED
    assert result.target == "internet"
    seams.run.assert_not_called()


def test_deadline_is_keyword_only():
    parameter = inspect.signature(command_runner.run_command).parameters["deadline"]

    assert parameter.kind is inspect.Parameter.KEYWORD_ONLY
    assert parameter.default is None


@pytest.mark.parametrize("arguments", [
    ["rm", "-rf", "/"], ["hostname", "--evil"], ["ip", "-4", "route;reboot"], ["ping", "-f", "example.com"],
    [], ["hostname\n"], ["getent", "passwd", "root"],
])
def test_a_deadline_does_not_bypass_command_validation(arguments, seams):
    with pytest.raises(ValidationError) as caught:
        command_runner.run_command(arguments, deadline=1000.0)

    assert "deadline" not in str(caught.value)
    seams.resolve.assert_not_called()
    seams.remaining.assert_not_called()
    seams.run.assert_not_called()


def test_command_validation_errors_come_before_deadline_validation(seams):
    with pytest.raises(ValidationError) as caught:
        command_runner.run_command(["rm", "-rf", "/"], deadline=float("nan"))

    assert "deadline" not in str(caught.value)


@pytest.mark.parametrize("timeout", [0, -1, True, float("nan"), 61, 10**400])
def test_a_deadline_does_not_bypass_timeout_validation(timeout, seams):
    with pytest.raises(ValidationError):
        command_runner.run_command(["hostname"], timeout=timeout, deadline=10**9)

    seams.run.assert_not_called()


def test_a_deadline_does_not_raise_the_per_command_maximum_timeout(seams):
    with pytest.raises(ValidationError) as caught:
        command_runner.run_command(["hostname"], timeout=11, deadline=10**9)
    assert "at most 10" in str(caught.value)

    seams.run.assert_not_called()


def test_allowed_codes_are_still_validated_with_a_deadline(seams):
    with pytest.raises(ValidationError):
        command_runner.run_command(["hostname"], allowed_codes=(True,), deadline=1000.0)

    seams.run.assert_not_called()


def test_a_disallowed_exit_code_is_still_a_command_execution_error_under_a_deadline(seams):
    seams.remaining.return_value = 0.5
    seams.run.return_value = subprocess.CompletedProcess([], 3, "", "boom")

    with pytest.raises(CommandExecutionError):
        command_runner.run_command(["hostname"], deadline=1000.0)


def test_remaining_seconds_is_the_deadline_minus_the_monotonic_clock(monkeypatch):
    monkeypatch.setattr(command_runner, "time", SimpleNamespace(monotonic=Mock(return_value=250.0)))

    assert command_runner._remaining_seconds(260.5) == 10.5
    assert command_runner._remaining_seconds(250.0) == 0.0
    assert command_runner._remaining_seconds(240.0) == -10.0


# --- Exceptions ----------------------------------------------------------------------


def test_budget_exceptions_extend_the_existing_command_errors():
    assert issubclass(TimeBudgetExhaustedError, CommandError)
    assert not issubclass(TimeBudgetExhaustedError, CommandTimeoutError)
    assert issubclass(TimeBudgetTimeoutError, CommandTimeoutError)


@pytest.mark.parametrize("error, code", [
    (TimeBudgetExhaustedError("x"), EXHAUSTED),
    (TimeBudgetTimeoutError("x"), INTERRUPTED),
    (CommandTimeoutError("x"), "command_timeout"),
])
def test_budget_error_codes_depend_only_on_the_class(error, code):
    assert diagnostic_error_code(error) == code


def test_budget_codes_have_messages_and_belong_to_their_groups():
    assert EXHAUSTED in COLLECTION_ISSUE_MESSAGES
    assert INTERRUPTED in COLLECTION_ISSUE_MESSAGES
    assert INTERRUPTED in TIMEOUT_ISSUE_CODES
    assert "command_timeout" in TIMEOUT_ISSUE_CODES
    assert EXHAUSTED in SKIPPED_ISSUE_CODES
    assert ExecutionStatus.SKIPPED.value == "skipped"


# --- Core functions pass the deadline to run_command -------------------------------------


class CommandRecorder:
    """Replace run_command in the core modules; record arguments and options."""

    def __init__(self, monkeypatch):
        self.calls = []
        self.outcome = None
        for module in (network, ping, dns):
            monkeypatch.setattr(module, "run_command", self.run)

    def run(self, arguments, **options):
        self.calls.append((list(arguments), options))
        if isinstance(self.outcome, BaseException):
            raise self.outcome
        if self.outcome is not None:
            return self.outcome
        label = command_label(arguments)
        stdout = fixture_text("network", "ip_route.txt")
        if label == "ip addr":
            stdout = fixture_text("network", "ip_address.txt")
        if label.startswith("getent ahostsv4"):
            stdout = fixture_text("dns", "getent_ahostsv4.txt")
        if label.startswith("getent ahostsv6"):
            stdout = fixture_text("dns", "getent_ahostsv6.txt")
        if label.startswith("getent hosts"):
            stdout = fixture_text("dns", "getent_hosts.txt")
        if label == "dig":
            stdout = fixture_text("dns", "dig_noerror.txt")
        if label.startswith("ping"):
            stdout = fixture_text("ping", "success.txt")
        if label == "hostname":
            stdout = "testhost\n"
        return CommandResult(list(arguments), stdout, "", 0, 0.0)

    def deadlines(self):
        values = []
        for arguments, options in self.calls:
            values.append(options.get("deadline", "missing"))
        return values


@pytest.fixture
def recorder(monkeypatch):
    return CommandRecorder(monkeypatch)


def call_nmcli_status(deadline):
    network.nmcli_status(deadline=deadline)


def call_get_listening_sockets(deadline):
    network.get_listening_sockets(deadline=deadline)


def call_get_ip_route(deadline):
    network.get_ip_route(deadline=deadline)


def call_get_hostname(deadline):
    network.get_hostname(deadline=deadline)


def call_get_ip(deadline):
    network.get_ip(["default dev eth0"], deadline=deadline)


def call_get_gateway(deadline):
    network.get_gateway(deadline=deadline)


def call_ping_localhost(deadline):
    ping.ping_localhost(deadline=deadline)


def call_ping_gateway(deadline):
    ping.ping_gateway(deadline=deadline)


def call_ping_internet(deadline):
    ping.ping_internet(deadline=deadline)


def call_ping_internet_dns(deadline):
    ping.ping_internet_dns(deadline=deadline)


def call_dns_run(deadline):
    dns.dns_run("example.com", deadline=deadline)


def call_dns_query(deadline):
    dns.dns_query("example.com", deadline=deadline)


def call_dns_latency(deadline):
    dns.dns_latency("example.com", deadline=deadline)


def call_lookup_address_family(deadline):
    dns.lookup_address_family("example.com", 4, deadline=deadline)


def call_lookup_addresses(deadline):
    dns.lookup_addresses("example.com", deadline=deadline)


CORE_CALLS = [
    ("nmcli_status", call_nmcli_status, 1),
    ("get_listening_sockets", call_get_listening_sockets, 1),
    ("get_ip_route", call_get_ip_route, 1),
    ("get_hostname", call_get_hostname, 1),
    ("get_ip", call_get_ip, 1),
    ("get_gateway", call_get_gateway, 1),
    ("ping_localhost", call_ping_localhost, 1),
    ("ping_gateway", call_ping_gateway, 2),
    ("ping_internet", call_ping_internet, 1),
    ("ping_internet_dns", call_ping_internet_dns, 1),
    ("dns_run", call_dns_run, 1),
    ("dns_query", call_dns_query, 1),
    ("dns_latency", call_dns_latency, 1),
    ("lookup_address_family", call_lookup_address_family, 1),
    ("lookup_addresses", call_lookup_addresses, 2),
]
CORE_CALL_IDS = []
for core_call in CORE_CALLS:
    CORE_CALL_IDS.append(core_call[0])


@pytest.mark.parametrize("name, call, command_count", CORE_CALLS, ids=CORE_CALL_IDS)
def test_every_command_of_a_core_function_receives_the_deadline(name, call, command_count, recorder):
    call(4242.5)

    assert recorder.deadlines() == [4242.5] * command_count


@pytest.mark.parametrize("name, call, command_count", CORE_CALLS, ids=CORE_CALL_IDS)
def test_core_functions_pass_no_deadline_by_default(name, call, command_count, recorder):
    call(None)

    assert recorder.deadlines() == [None] * command_count


def test_get_gateway_with_known_routes_runs_no_command(recorder):
    assert network.get_gateway(["default via 192.0.2.1 dev eth0"], deadline=5.0) == "192.0.2.1"
    assert recorder.calls == []


def test_get_ip_with_a_route_source_runs_no_command(recorder):
    assert network.get_ip(["default via 192.0.2.1 dev eth0 src 192.0.2.5"], deadline=5.0) == "192.0.2.5"
    assert recorder.calls == []


def test_core_functions_take_the_deadline_by_keyword_or_position_with_a_default_of_none():
    functions = [
        network.nmcli_status, network.get_listening_sockets, network.get_ip_route, network.get_hostname,
        network.get_ip, network.get_gateway, ping.ping_localhost, ping.ping_gateway, ping.ping_internet,
        ping.ping_internet_dns, ping.ping_target, ping.run_ping_diagnostic, dns.dns_run, dns.dns_query,
        dns.dns_latency, dns.lookup_address_family, dns.lookup_addresses,
    ]
    for function in functions:
        assert inspect.signature(function).parameters["deadline"].default is None


# --- Ping ----------------------------------------------------------------------------


@pytest.mark.parametrize("target", ["localhost", "gateway", "internet", "google.com"])
def test_ping_target_skips_a_ping_that_cannot_start(target, recorder):
    recorder.outcome = TimeBudgetExhaustedError("not started")

    result = ping.ping_target(target, deadline=10.0)

    assert result.execution_status is ExecutionStatus.SKIPPED
    assert result.error_code == EXHAUSTED
    assert result.target == target


def test_ping_target_reports_a_budget_timeout_as_timeout_with_the_budget_code(recorder):
    recorder.outcome = TimeBudgetTimeoutError("stopped", stdout="partial reply\n")

    result = ping.ping_target("localhost", deadline=10.0)

    assert result.execution_status is ExecutionStatus.TIMEOUT
    assert result.error_code == INTERRUPTED
    assert result.raw_output == "partial reply\n"


def test_ping_target_keeps_the_technical_timeout_code(recorder):
    recorder.outcome = CommandTimeoutError("timed out", stdout="partial reply\n")

    result = ping.ping_target("localhost", deadline=10.0)

    assert result.execution_status is ExecutionStatus.TIMEOUT
    assert result.error_code == "command_timeout"


def test_ping_target_without_a_deadline_calls_the_ping_without_arguments(monkeypatch):
    ping_localhost = Mock(return_value=Mock())
    monkeypatch.setattr(ping, "ping_localhost", ping_localhost)
    monkeypatch.setattr(ping, "parse_ping_statistics", parse_without_measurements)

    ping.ping_target("localhost")

    ping_localhost.assert_called_once_with()


def parse_without_measurements(stdout, target):
    return PingResult(target=target)


def test_run_ping_diagnostic_of_a_skipped_ping_has_no_analysis(recorder):
    recorder.outcome = TimeBudgetExhaustedError("not started")

    result = ping.run_ping_diagnostic("internet", deadline=10.0)

    assert result.execution_status is ExecutionStatus.SKIPPED
    assert result.latency_analysis is None
    assert result.rtt_range_analysis is None
    assert result.reachable is None


def test_gateway_ping_skips_when_the_route_lookup_runs_out_of_budget(recorder):
    recorder.outcome = TimeBudgetExhaustedError("not started")

    result = ping.ping_target("gateway", deadline=10.0)

    assert result.execution_status is ExecutionStatus.SKIPPED
    values = []
    for arguments, options in recorder.calls:
        values.append(arguments[0])
    assert values == ["ip"]


# --- DNS -----------------------------------------------------------------------------


@pytest.mark.parametrize("version", [4, 6])
def test_address_family_lookup_that_cannot_start_is_skipped(version, recorder):
    recorder.outcome = TimeBudgetExhaustedError("not started")

    family = dns.lookup_address_family("example.com", version, deadline=10.0)

    assert family.execution_status is ExecutionStatus.SKIPPED
    assert family.addresses is None
    assert family.error_code == EXHAUSTED
    assert family.family == version


def test_address_family_lookup_stopped_by_the_budget_is_a_timeout(recorder):
    recorder.outcome = TimeBudgetTimeoutError("stopped")

    family = dns.lookup_address_family("example.com", 6, deadline=10.0)

    assert family.execution_status is ExecutionStatus.TIMEOUT
    assert family.addresses is None
    assert family.error_code == INTERRUPTED


def test_address_family_lookup_keeps_the_technical_timeout_code(recorder):
    recorder.outcome = CommandTimeoutError("timed out")

    family = dns.lookup_address_family("example.com", 6, deadline=10.0)

    assert family.execution_status is ExecutionStatus.TIMEOUT
    assert family.error_code == "command_timeout"


def completed_family(version):
    return CommandResult([], fixture_text("dns", f"getent_ahostsv{version}.txt"), "", 0, 0.0)


def lookup_with_outcomes(monkeypatch, ipv4, ipv6):
    outcomes = {"ahostsv4": ipv4, "ahostsv6": ipv6}

    def run(arguments, **options):
        outcome = outcomes[arguments[1]]
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    monkeypatch.setattr(dns, "run_command", run)
    return dns.lookup_addresses("example.com", deadline=10.0)


@pytest.mark.parametrize("ipv4, ipv6, status, error_code, ipv4_kept", [
    ("ok", TimeBudgetExhaustedError("x"), ExecutionStatus.SKIPPED, EXHAUSTED, True),
    ("ok", TimeBudgetTimeoutError("x"), ExecutionStatus.TIMEOUT, INTERRUPTED, True),
    (TimeBudgetExhaustedError("x"), TimeBudgetExhaustedError("x"), ExecutionStatus.SKIPPED, EXHAUSTED, False),
    (CommandTimeoutError("x"), TimeBudgetExhaustedError("x"), ExecutionStatus.TIMEOUT, "command_timeout", False),
    (CommandExecutionError("x"), TimeBudgetExhaustedError("x"), ExecutionStatus.FAILED, "command_execution_failed", False),
    (TimeBudgetTimeoutError("x"), TimeBudgetExhaustedError("x"), ExecutionStatus.TIMEOUT, INTERRUPTED, False),
    (TimeBudgetExhaustedError("x"), TimeBudgetTimeoutError("x"), ExecutionStatus.TIMEOUT, EXHAUSTED, False),
    (CommandTimeoutError("x"), TimeBudgetTimeoutError("x"), ExecutionStatus.TIMEOUT, "command_timeout", False),
    (CommandExecutionError("x"), TimeBudgetTimeoutError("x"), ExecutionStatus.FAILED, "command_execution_failed", False),
])
def test_lookup_addresses_does_not_count_skipped_families_as_failures(
    ipv4, ipv6, status, error_code, ipv4_kept, monkeypatch,
):
    if ipv4 == "ok":
        ipv4 = completed_family(4)

    result = lookup_with_outcomes(monkeypatch, ipv4, ipv6)

    assert result.execution_status is status
    assert result.error_code == error_code
    if ipv4_kept:
        assert result.ipv4_addresses == V4_ADDRESSES
        assert result.ipv4.addresses == V4_ADDRESSES
    else:
        assert result.ipv4_addresses == []


def test_lookup_addresses_keeps_a_completed_ipv6_family_when_ipv4_is_skipped(monkeypatch):
    result = lookup_with_outcomes(monkeypatch, TimeBudgetExhaustedError("x"), completed_family(6))

    assert result.execution_status is ExecutionStatus.SKIPPED
    assert result.ipv4.execution_status is ExecutionStatus.SKIPPED
    assert result.ipv6.execution_status is ExecutionStatus.COMPLETED
    assert result.ipv6_addresses == ["2001:db8::10", "2001:db8::20"]


def test_lookup_addresses_is_skipped_when_every_family_that_did_not_complete_was_skipped(monkeypatch):
    result = lookup_with_outcomes(monkeypatch, completed_family(4), TimeBudgetExhaustedError("x"))

    # The legacy status is SKIPPED, yet the legacy list keeps the completed family.
    assert result.execution_status is ExecutionStatus.SKIPPED
    assert result.ipv4_addresses == V4_ADDRESSES
    assert result.ipv4.execution_status is ExecutionStatus.COMPLETED


def test_lookup_addresses_with_both_families_complete_is_completed(monkeypatch):
    result = lookup_with_outcomes(monkeypatch, completed_family(4), completed_family(6))

    assert result.execution_status is ExecutionStatus.COMPLETED
    assert result.error_code is None


def test_lookup_addresses_still_validates_the_host_before_any_command(recorder):
    with pytest.raises(ValidationError):
        dns.lookup_addresses("bad host;", deadline=10.0)

    assert recorder.calls == []


def test_dns_latency_runs_dig_once_with_the_deadline(recorder):
    dns.dns_latency("example.com", deadline=77.0)

    values = []
    for arguments, options in recorder.calls:
        values.append(arguments[0])
    assert values == ["dig"]
    assert recorder.deadlines() == [77.0]


@pytest.mark.parametrize("error", [TimeBudgetExhaustedError("x"), TimeBudgetTimeoutError("x")])
def test_dns_latency_and_query_let_budget_errors_propagate_to_the_snapshot(error, recorder):
    recorder.outcome = error

    with pytest.raises(type(error)):
        dns.dns_latency("example.com", deadline=77.0)
    with pytest.raises(type(error)):
        dns.dns_query("example.com", deadline=77.0)


# --- Snapshot timing -----------------------------------------------------------------


FULL_LOCAL_REQUEST = {"include_routing": True, "include_interfaces": True, "include_listening_sockets": True}
SMALL_REQUEST = {
    "ping_targets": ("localhost",), "address_hostnames": ("example.com",), "include_routing": True,
    "include_interfaces": True, "include_listening_sockets": True, "include_dns_query": True,
    "include_dns_latency": True,
}


def test_all_operations_complete_under_a_generous_budget(stack):
    snapshot = stack.collect(time_budget=100, **SMALL_REQUEST)

    statuses = result_statuses([
        snapshot.routing, snapshot.interfaces, snapshot.listening_sockets, *snapshot.pings,
        snapshot.dns_query, snapshot.dns_latency, *snapshot.dns_addresses,
    ])
    assert statuses == [S.COMPLETED] * 7
    assert snapshot.time_budget_exhausted is False
    assert snapshot.time_budget_seconds == 100
    # Ten commands of one second each: routing 3, interfaces, sockets, ping, query, latency, 2 lookups.
    assert len(stack.processes.started) == 10
    assert snapshot.duration_seconds == 10.0


def test_the_deadline_is_computed_once_and_shared_by_every_command(stack):
    stack.collect(time_budget=100, **SMALL_REQUEST)

    assert len(stack.processes.deadlines) == 10
    assert set(stack.processes.deadlines) == {CLOCK_START + 100}


def test_time_left_gives_each_command_its_own_timeout_or_the_remaining_time(stack):
    stack.collect(time_budget=12, **FULL_LOCAL_REQUEST)

    # Command timeout 10 s; the remaining time is 12, 11, 10, 9, 8 and shortens only below 10.
    assert stack.processes.started == [
        ("ip route", 10), ("hostname", 10), ("ip addr", 10), ("nmcli", 9), ("ss", 8),
    ]


def test_budget_exactly_reached_does_not_start_the_next_operation(stack):
    snapshot = stack.collect(time_budget=4, **FULL_LOCAL_REQUEST)

    assert snapshot.routing.status is S.COMPLETED
    assert snapshot.interfaces.status is S.COMPLETED
    assert_not_performed(snapshot.listening_sockets, EXHAUSTED)
    assert stack.clock.now == CLOCK_START + 4
    assert stack.processes.labels() == ["ip route", "hostname", "ip addr", "nmcli"]
    assert snapshot.time_budget_exhausted is True
    assert snapshot.duration_seconds == 4.0


def test_budget_exceeded_by_cleanup_time_does_not_start_later_operations(stack):
    stack.processes.costs["ip route"] = 30
    stack.processes.overshoot = 0.5

    snapshot = stack.collect(time_budget=2, **FULL_LOCAL_REQUEST)

    assert stack.processes.started[0] == ("ip route", 2)
    assert snapshot.duration_seconds == 2.5
    assert snapshot.duration_seconds > snapshot.time_budget_seconds
    assert_not_performed(snapshot.interfaces, EXHAUSTED)
    assert_not_performed(snapshot.listening_sockets, EXHAUSTED)
    assert snapshot.time_budget_exhausted is True


def test_a_budget_ending_before_the_first_section_leaves_every_section_not_collected(stack):
    stack.system_info_cost = 3.0

    snapshot = stack.collect(time_budget=3, include_system_info=True, **SMALL_REQUEST)

    for result in (
        snapshot.routing, snapshot.interfaces, snapshot.listening_sockets, *snapshot.pings,
        snapshot.dns_query, snapshot.dns_latency, *snapshot.dns_addresses,
    ):
        assert_not_performed(result, EXHAUSTED)
    assert stack.processes.started == []
    assert snapshot.time_budget_exhausted is True
    assert snapshot.duration_seconds == 3.0


def test_some_sections_complete_and_the_rest_are_not_collected(stack):
    snapshot = stack.collect(time_budget=4, **FULL_LOCAL_REQUEST)

    assert snapshot.routing.value.hostname == "testhost"
    assert snapshot.routing.value.interface == "enp3s0"
    assert snapshot.interfaces.value[0].device == "enp3s0"
    assert snapshot.routing.started_at is not None
    assert snapshot.routing.duration_seconds == 3.0
    assert snapshot.interfaces.duration_seconds == 1.0
    assert snapshot.listening_sockets.value is None


@pytest.mark.parametrize("direction", [1, -1])
def test_the_wall_clock_moving_backwards_does_not_change_the_deadline(direction, stack):
    stack.wall_direction = direction

    snapshot = stack.collect(time_budget=4, **FULL_LOCAL_REQUEST)

    assert result_statuses([snapshot.routing, snapshot.interfaces, snapshot.listening_sockets]) == [
        S.COMPLETED, S.COMPLETED, S.NOT_COLLECTED,
    ]
    assert set(stack.processes.deadlines) == {CLOCK_START + 4}
    assert snapshot.duration_seconds == 4.0
    assert snapshot.time_budget_exhausted is True
    if direction == -1:
        assert snapshot.finished_at < snapshot.started_at


def test_two_snapshots_have_independent_deadlines(stack):
    first = stack.collect(time_budget=4, **FULL_LOCAL_REQUEST)
    first_deadlines = list(stack.processes.deadlines)
    stack.processes.deadlines.clear()
    clock_after_first = stack.clock.now

    second = stack.collect(time_budget=4, **FULL_LOCAL_REQUEST)

    assert set(first_deadlines) == {CLOCK_START + 4}
    assert set(stack.processes.deadlines) == {clock_after_first + 4}
    assert result_statuses([first.routing, first.interfaces, first.listening_sockets]) == [
        S.COMPLETED, S.COMPLETED, S.NOT_COLLECTED,
    ]
    assert result_statuses([second.routing, second.interfaces, second.listening_sockets]) == [
        S.COMPLETED, S.COMPLETED, S.NOT_COLLECTED,
    ]


def test_a_second_snapshot_without_a_budget_is_not_limited_by_the_first(stack):
    stack.collect(time_budget=1, **FULL_LOCAL_REQUEST)
    stack.processes.deadlines.clear()

    second = stack.collect(**FULL_LOCAL_REQUEST)

    assert stack.processes.deadlines == []
    assert second.time_budget_seconds is None
    assert second.time_budget_exhausted is False
    assert second.listening_sockets.status is S.COMPLETED


def test_the_budget_is_not_stored_between_calls(stack):
    stack.collect(time_budget=1, **FULL_LOCAL_REQUEST)

    snapshot = stack.collect(time_budget=500, **FULL_LOCAL_REQUEST)

    assert snapshot.time_budget_exhausted is False
    assert snapshot.listening_sockets.status is S.COMPLETED


def test_a_nearly_zero_budget_interrupts_the_first_command_without_starting_more(stack):
    snapshot = stack.collect(time_budget=0.5, include_routing=True, include_interfaces=True)

    assert stack.processes.started == [("ip route", 0.5)]
    assert snapshot.routing.status is S.TIMEOUT
    assert_not_performed(snapshot.interfaces, EXHAUSTED)
    assert snapshot.time_budget_exhausted is True


# --- Partial results -----------------------------------------------------------------


def test_ipv4_completes_and_ipv6_is_skipped_as_a_partial_result(stack):
    snapshot = stack.collect(time_budget=1, address_hostnames=("example.com",))

    result = snapshot.dns_addresses[0]
    assert result.status is S.PARTIAL
    assert issue_pairs(result) == [(EXHAUSTED, "ipv6")]
    assert result.value.ipv4_addresses == V4_ADDRESSES
    assert result.value.ipv4.addresses == V4_ADDRESSES
    assert result.value.ipv4.execution_status is ExecutionStatus.COMPLETED
    assert result.value.ipv6.execution_status is ExecutionStatus.SKIPPED
    assert result.value.ipv6.addresses is None
    assert result.value.ipv6_addresses == []
    assert result.started_at is not None
    assert snapshot.time_budget_exhausted is True
    assert stack.processes.labels() == ["getent ahostsv4 example.com"]


def test_a_skipped_family_is_not_a_dns_failure_code(stack):
    snapshot = stack.collect(time_budget=1, address_hostnames=("example.com",))

    codes = []
    for item in snapshot.dns_addresses[0].issues:
        codes.append(item.code)
    assert codes == [EXHAUSTED]
    assert "dns_no_response" not in codes
    assert "command_timeout" not in codes


def test_ipv4_completes_and_ipv6_is_interrupted_as_a_partial_result(stack):
    snapshot = stack.collect(time_budget=1.5, address_hostnames=("example.com",))

    result = snapshot.dns_addresses[0]
    assert result.status is S.PARTIAL
    assert issue_pairs(result) == [(INTERRUPTED, "ipv6")]
    assert result.value.ipv4_addresses == V4_ADDRESSES
    assert result.value.ipv6.execution_status is ExecutionStatus.TIMEOUT
    assert stack.processes.started[1] == ("getent ahostsv6 example.com", 0.5)
    assert snapshot.time_budget_exhausted is True


@pytest.fixture
def runner_without_time(monkeypatch, stack):
    """The service clock has time left, but every command finds the budget used up."""
    monkeypatch.setattr(command_runner, "_remaining_seconds", Mock(return_value=0.0))
    return stack


def test_both_families_skipped_is_not_collected_without_timing(runner_without_time):
    snapshot = runner_without_time.collect(time_budget=100, address_hostnames=("example.com",))

    result = snapshot.dns_addresses[0]
    assert result.status is S.NOT_COLLECTED
    assert result.value is None
    assert result.duration_seconds is None
    assert sorted(issue_pairs(result)) == [(EXHAUSTED, "ipv4"), (EXHAUSTED, "ipv6")]
    assert snapshot.time_budget_exhausted is True


def test_a_ping_that_cannot_start_is_not_collected_without_timing(runner_without_time):
    snapshot = runner_without_time.collect(time_budget=100, ping_targets=("localhost",))

    assert_not_performed(snapshot.pings[0], EXHAUSTED)
    assert snapshot.time_budget_exhausted is True
    assert runner_without_time.processes.started == []


def test_every_command_based_section_not_started_is_not_collected(runner_without_time):
    snapshot = runner_without_time.collect(
        time_budget=100, include_interfaces=True, include_listening_sockets=True, include_dns_query=True,
        include_dns_latency=True, ping_targets=("gateway",),
    )

    for result in (
        snapshot.interfaces, snapshot.listening_sockets, snapshot.dns_query, snapshot.dns_latency, snapshot.pings[0],
    ):
        assert_not_performed(result, EXHAUSTED)
    assert runner_without_time.processes.started == []


def test_multiple_pings_are_partly_done(stack):
    snapshot = stack.collect(time_budget=1.5, ping_targets=("localhost", "internet", "google.com"))

    localhost, internet, google = snapshot.pings
    assert localhost.status is S.COMPLETED
    assert localhost.value.reachable is True
    assert internet.status is S.TIMEOUT
    assert issue_pairs(internet) == [(INTERRUPTED, None)]
    assert internet.value is None
    assert internet.duration_seconds == 0.5
    assert_not_performed(google, EXHAUSTED)
    assert stack.processes.started == [("ping 127.0.0.1", 1.5), ("ping 8.8.8.8", 0.5)]
    assert snapshot.time_budget_exhausted is True


def test_multiple_hostnames_are_partly_done(stack):
    snapshot = stack.collect(time_budget=3, address_hostnames=("a.example.com", "b.example.com", "c.example.com"))

    first, second, third = snapshot.dns_addresses
    assert first.status is S.COMPLETED
    assert first.value.ipv4_addresses == V4_ADDRESSES
    assert second.status is S.PARTIAL
    assert issue_pairs(second) == [(EXHAUSTED, "ipv6")]
    assert second.value.ipv4_addresses == V4_ADDRESSES
    assert_not_performed(third, EXHAUSTED)
    assert snapshot.time_budget_exhausted is True


def test_earlier_completed_results_are_never_lost(stack):
    snapshot = stack.collect(
        time_budget=6, ping_targets=("localhost", "internet"), include_interfaces=True, include_dns_query=True,
        include_dns_latency=True, address_hostnames=("example.com",),
    )

    # interfaces, ping, ping, query, latency use 5 seconds; one lookup fits, the other family is skipped.
    assert snapshot.interfaces.status is S.COMPLETED
    assert snapshot.pings[0].status is S.COMPLETED
    assert snapshot.pings[1].status is S.COMPLETED
    assert snapshot.dns_query.value.resolved is True
    assert snapshot.dns_latency.status is S.COMPLETED
    assert snapshot.dns_addresses[0].status is S.PARTIAL
    assert snapshot.dns_addresses[0].value.ipv4_addresses == V4_ADDRESSES


def test_system_info_is_kept_when_every_later_operation_is_not_collected(stack):
    stack.system_info_cost = 5.0

    snapshot = stack.collect(time_budget=5, include_system_info=True, include_routing=True)

    assert snapshot.system_info == SystemInfo(operating_system="Linux")
    assert_not_performed(snapshot.routing, EXHAUSTED)
    assert snapshot.time_budget_exhausted is True


def test_system_info_is_kept_when_a_later_operation_fails(stack):
    stack.processes.costs["ip route"] = 30

    snapshot = stack.collect(time_budget=3, include_system_info=True, include_routing=True)

    assert snapshot.system_info == SystemInfo(operating_system="Linux")
    assert snapshot.routing.status is S.TIMEOUT
    assert issue_pairs(snapshot.routing) == [(EXHAUSTED, "hostname"), (INTERRUPTED, "routes")]


class StepClock:
    """Returns the given values in order, then the last one for ever."""

    def __init__(self, values):
        self.values = list(values)
        self.calls = 0

    def monotonic(self):
        index = min(self.calls, len(self.values) - 1)
        self.calls += 1
        return self.values[index]


def test_system_info_is_not_read_when_the_budget_is_already_used_up(monkeypatch, stack):
    clock = StepClock([0.0, 5.0])
    monkeypatch.setattr(diagnostic_service, "_monotonic", clock.monotonic)

    snapshot = stack.collect(time_budget=5, include_system_info=True, include_routing=True)

    stack.system_info.assert_not_called()
    assert snapshot.system_info == SystemInfo(issues=(SystemInfoIssue("system", EXHAUSTED),))
    assert snapshot.time_budget_exhausted is True
    assert_not_performed(snapshot.routing, EXHAUSTED)


def test_system_info_is_read_normally_when_the_budget_has_time_left(monkeypatch, stack):
    clock = StepClock([0.0, 4.5])
    monkeypatch.setattr(diagnostic_service, "_monotonic", clock.monotonic)

    snapshot = stack.collect(time_budget=5, include_system_info=True)

    stack.system_info.assert_called_once_with()
    assert snapshot.system_info == SystemInfo(operating_system="Linux")
    assert snapshot.time_budget_exhausted is False


def test_the_system_info_issue_alone_sets_the_exhausted_flag(monkeypatch, stack):
    clock = StepClock([0.0, 9.0])
    monkeypatch.setattr(diagnostic_service, "_monotonic", clock.monotonic)

    snapshot = stack.collect(time_budget=5, include_system_info=True)

    assert snapshot.system_info.issues == (SystemInfoIssue("system", EXHAUSTED),)
    assert snapshot.time_budget_exhausted is True


def test_technical_timeout_is_distinguished_from_a_budget_interruption(stack):
    stack.processes.costs["ping 127.0.0.1"] = 30

    technical = stack.collect(time_budget=100, ping_targets=("localhost",))
    budget = stack.collect(time_budget=5, ping_targets=("localhost",))

    assert technical.pings[0].status is S.TIMEOUT
    assert issue_pairs(technical.pings[0]) == [("command_timeout", None)]
    assert technical.time_budget_exhausted is False
    assert budget.pings[0].status is S.TIMEOUT
    assert issue_pairs(budget.pings[0]) == [(INTERRUPTED, None)]
    assert budget.time_budget_exhausted is True


def test_a_timeout_equal_to_the_remaining_budget_is_a_technical_timeout(stack):
    stack.processes.costs["ping 127.0.0.1"] = 30

    snapshot = stack.collect(time_budget=10, ping_targets=("localhost",))

    assert issue_pairs(snapshot.pings[0]) == [("command_timeout", None)]
    assert snapshot.time_budget_exhausted is False


def test_not_requested_is_distinguished_from_skipped_by_the_budget(stack):
    stack.system_info_cost = 2.0

    snapshot = stack.collect(time_budget=2, include_system_info=True, include_dns_latency=True)

    assert_not_performed(snapshot.dns_query, "not_requested")
    assert_not_performed(snapshot.dns_latency, EXHAUSTED)
    assert_not_performed(snapshot.routing, "not_requested")


def test_requested_operations_after_a_budget_end_are_exhausted_while_unrequested_stay_not_requested(stack):
    snapshot = stack.collect(time_budget=1, include_interfaces=True, include_listening_sockets=True)

    assert snapshot.interfaces.status is S.COMPLETED
    assert_not_performed(snapshot.listening_sockets, EXHAUSTED)
    assert_not_performed(snapshot.routing, "not_requested")
    assert snapshot.time_budget_exhausted is True


def test_unrequested_sections_alone_never_set_the_exhausted_flag(stack):
    snapshot = stack.collect(time_budget=5)

    assert_not_performed(snapshot.routing, "not_requested")
    assert snapshot.time_budget_exhausted is False


def test_the_flag_is_false_when_the_budget_ends_exactly_after_the_last_operation(stack):
    snapshot = stack.collect(time_budget=1, include_interfaces=True)

    assert snapshot.interfaces.status is S.COMPLETED
    assert snapshot.time_budget_exhausted is False
    assert snapshot.duration_seconds == 1.0


def test_a_non_budget_failure_does_not_set_the_exhausted_flag(stack):
    stack.processes.stdout["ss"] = "garbage line\n"

    snapshot = stack.collect(time_budget=100, include_listening_sockets=True)

    assert snapshot.listening_sockets.status is S.FAILED
    assert snapshot.time_budget_exhausted is False


def test_an_unexpected_programming_error_propagates_under_a_budget(monkeypatch, stack):
    monkeypatch.setattr(diagnostic_service, "get_network_interfaces", Mock(side_effect=TypeError("bug")))

    with pytest.raises(TypeError):
        stack.collect(time_budget=100, include_interfaces=True)


# --- Routing -------------------------------------------------------------------------


def test_routes_complete_and_the_hostname_is_skipped_as_a_partial_result(stack):
    snapshot = stack.collect(time_budget=1, include_routing=True)

    result = snapshot.routing
    assert result.status is S.PARTIAL
    assert (EXHAUSTED, "hostname") in issue_pairs(result)
    assert (EXHAUSTED, "ip_address") in issue_pairs(result)
    assert result.value.hostname is None
    assert result.value.interface == "enp3s0"
    assert result.value.gateway == "192.0.2.1"
    assert result.value.routes is not None
    assert result.started_at is not None
    assert snapshot.time_budget_exhausted is True
    assert stack.processes.labels() == ["ip route"]


def test_the_interface_address_command_receives_the_deadline_and_can_be_interrupted(stack):
    snapshot = stack.collect(time_budget=2.5, include_routing=True)

    assert issue_pairs(snapshot.routing) == [(INTERRUPTED, "ip_address")]
    assert snapshot.routing.status is S.PARTIAL
    assert snapshot.routing.value.hostname == "testhost"
    assert stack.processes.started[-1] == ("ip addr", 0.5)
    assert set(stack.processes.deadlines) == {CLOCK_START + 2.5}


def test_routing_with_every_command_exhausted_is_not_collected_without_timing(runner_without_time):
    snapshot = runner_without_time.collect(time_budget=100, include_routing=True)

    result = snapshot.routing
    assert result.status is S.NOT_COLLECTED
    assert result.value is None
    assert (result.started_at, result.finished_at, result.duration_seconds) == (None, None, None)
    codes = set()
    for item in result.issues:
        codes.add(item.code)
    assert codes == {EXHAUSTED}
    assert snapshot.time_budget_exhausted is True


def test_routing_snapshot_service_function_records_budget_codes(monkeypatch):
    monkeypatch.setattr(network, "run_command", Mock(side_effect=TimeBudgetExhaustedError("not started")))

    result = diagnostic_service.get_routing_snapshot(deadline=5.0)

    assert result.error_codes == {"routes": EXHAUSTED, "hostname": EXHAUSTED}
    assert result.routes is None


def route_command_result(arguments, **options):
    return CommandResult(list(arguments), fixture_text("network", "ip_route.txt"), "", 0, 0.0)


@pytest.mark.parametrize("error", [TimeBudgetExhaustedError("x"), TimeBudgetTimeoutError("x")])
def test_a_budget_error_in_the_address_part_keeps_the_gateway_and_interface(error, monkeypatch):
    commands = Mock(side_effect=route_command_result)
    monkeypatch.setattr(network, "run_command", commands)
    monkeypatch.setattr(network, "get_ip", Mock(side_effect=error))

    result = diagnostic_service.get_routing_snapshot(deadline=5.0)

    assert result.error_codes == {"ip_address": diagnostic_error_code(error)}
    assert result.interface == "enp3s0"
    assert result.gateway == "192.0.2.1"
    assert result.ip_address is None


def test_routing_snapshot_service_function_passes_the_deadline_to_every_command(monkeypatch):
    commands = Mock(side_effect=route_command_result)
    monkeypatch.setattr(network, "run_command", commands)

    diagnostic_service.get_routing_snapshot(deadline=5.0)

    for call in commands.call_args_list:
        assert call.kwargs["deadline"] == 5.0
    assert commands.call_count == 3


def test_routing_snapshot_service_function_without_a_deadline_is_unchanged(monkeypatch):
    commands = Mock(side_effect=route_command_result)
    monkeypatch.setattr(network, "run_command", commands)

    diagnostic_service.get_routing_snapshot()

    for call in commands.call_args_list:
        assert call.kwargs == {"deadline": None}


# --- Service functions with a deadline -----------------------------------------------


def test_service_functions_take_the_deadline_as_a_keyword_only_argument():
    for function in (
        diagnostic_service.get_routing_snapshot, diagnostic_service.get_network_interfaces,
        diagnostic_service.get_listening_ports, diagnostic_service.run_ping_diagnostic,
    ):
        parameter = inspect.signature(function).parameters["deadline"]
        assert parameter.kind is inspect.Parameter.KEYWORD_ONLY
        assert parameter.default is None


def interface_or_socket_command_result(arguments, **options):
    if arguments[0] == "nmcli":
        output = fixture_text("network", "nmcli_devices.txt")
    else:
        output = fixture_text("network", "ss_sockets.txt")
    return CommandResult(list(arguments), output, "", 0, 0.0)


def test_service_functions_pass_the_deadline_to_the_commands(monkeypatch):
    commands = Mock(side_effect=interface_or_socket_command_result)
    monkeypatch.setattr(network, "run_command", commands)

    diagnostic_service.get_network_interfaces(deadline=9.5)
    diagnostic_service.get_listening_ports(deadline=9.5)

    deadlines = []
    for call in commands.call_args_list:
        deadlines.append(call.kwargs["deadline"])
    assert deadlines == [9.5, 9.5]


def test_run_ping_diagnostic_service_function_skips_when_the_budget_is_used_up(recorder):
    recorder.outcome = TimeBudgetExhaustedError("not started")

    result = diagnostic_service.run_ping_diagnostic("internet", deadline=3.0)

    assert result.execution_status is ExecutionStatus.SKIPPED
    assert result.error_code == EXHAUSTED


# --- Compatibility without a budget --------------------------------------------------


def routing_value():
    return RoutingSnapshot(hostname="host", interface="eth0", ip_address="192.0.2.5", gateway="192.0.2.1", routes=[])


def source_for(name, args):
    if name == "routing":
        return routing_value()
    if name == "interfaces":
        return [NetworkInterface("eth0", "ethernet", "connected", "Wired")]
    if name == "sockets":
        return ListeningPortReport()
    if name == "ping":
        return PingResult(target=args[0], execution_status=ExecutionStatus.COMPLETED, packets_sent=3,
                          packets_received=3, packet_loss_percent=0.0, reachable=True, icmp_errors=0)
    if name == "dns_query":
        return DnsQueryResult(hostname=args[0], execution_status=ExecutionStatus.COMPLETED, resolved=False)
    if name == "dns_latency":
        return DnsLatencyResult(hostname=args[0], execution_status=ExecutionStatus.COMPLETED, resolved=False)
    families = {
        4: AddressFamilyResult(family=4, execution_status=ExecutionStatus.COMPLETED, addresses=[]),
        6: AddressFamilyResult(family=6, execution_status=ExecutionStatus.COMPLETED, addresses=[]),
    }
    return DnsAddressResult(
        hostname=args[0], execution_status=ExecutionStatus.COMPLETED, ipv4=families[4], ipv6=families[6],
    )


class Operations:
    """Replace every diagnostic function; record positional and keyword arguments."""

    def __init__(self, monkeypatch):
        self.calls = []
        targets = {
            "routing": (diagnostic_service, "get_routing_snapshot"),
            "interfaces": (diagnostic_service, "get_network_interfaces"),
            "sockets": (diagnostic_service, "get_listening_ports"),
            "ping": (diagnostic_service, "run_ping_diagnostic"),
            "dns_query": (diagnostic_service.dns, "dns_query"),
            "dns_latency": (diagnostic_service.dns, "dns_latency"),
            "lookup_addresses": (diagnostic_service.dns, "lookup_addresses"),
        }
        for name, (owner, attribute) in targets.items():
            monkeypatch.setattr(owner, attribute, self.recorder(name))
        self.clock_calls = 0
        monkeypatch.setattr(diagnostic_service, "_is_linux", Mock(return_value=True))
        monkeypatch.setattr(diagnostic_service, "_monotonic", self.monotonic)

    def recorder(self, name):
        def call(*args, **kwargs):
            self.calls.append((name, args, kwargs))
            return source_for(name, args)
        return call

    def monotonic(self):
        self.clock_calls += 1
        return 1000.0


@pytest.fixture
def operations(monkeypatch):
    return Operations(monkeypatch)


DEFAULT_OPERATION_CALLS = [
    ("routing", ()), ("interfaces", ()), ("sockets", ()),
    ("ping", ("localhost",)), ("ping", ("gateway",)), ("ping", ("internet",)), ("ping", ("google.com",)),
    ("dns_query", ("google.com",)), ("dns_latency", ("google.com",)),
    ("lookup_addresses", ("google.com",)), ("lookup_addresses", ("wikipedia.com",)),
    ("lookup_addresses", ("example.com",)), ("lookup_addresses", ("yle.fi",)),
]


def test_without_a_budget_the_operations_are_called_exactly_as_before(operations):
    snapshot = diagnostic_service.collect_diagnostic_snapshot()

    expected = []
    for name, args in DEFAULT_OPERATION_CALLS:
        expected.append((name, args, {}))
    assert operations.calls == expected
    assert snapshot.time_budget_seconds is None
    assert snapshot.time_budget_exhausted is False


def test_without_a_budget_the_clock_is_read_only_for_timing(operations):
    diagnostic_service.collect_diagnostic_snapshot()

    # One start and one end read for the snapshot, and two reads per operation.
    assert operations.clock_calls == 2 + 2 * len(DEFAULT_OPERATION_CALLS)


def test_with_a_budget_every_operation_receives_the_same_deadline_keyword(operations):
    diagnostic_service.collect_diagnostic_snapshot(time_budget=60)

    expected = []
    for name, args in DEFAULT_OPERATION_CALLS:
        expected.append((name, args, {"deadline": 1060.0}))
    assert operations.calls == expected


def test_with_a_budget_the_clock_is_read_before_each_operation_too(operations):
    diagnostic_service.collect_diagnostic_snapshot(time_budget=60, include_system_info=False)

    # Start, then per operation: one deadline check and two timing reads, and one end read.
    assert operations.clock_calls == 1 + 3 * len(DEFAULT_OPERATION_CALLS) + 1


def test_the_deadline_is_the_start_reading_plus_the_budget_computed_once(monkeypatch, operations):
    readings = StepClock([500.0, 501.0, 502.0, 503.0])
    monkeypatch.setattr(diagnostic_service, "_monotonic", readings.monotonic)

    diagnostic_service.collect_diagnostic_snapshot(
        time_budget=30, ping_targets=("localhost",), address_hostnames=(), include_routing=False,
        include_interfaces=False, include_listening_sockets=False, include_dns_query=False,
        include_dns_latency=False,
    )

    assert operations.calls == [("ping", ("localhost",), {"deadline": 530.0})]


def test_the_budget_does_not_change_which_operations_run_when_time_is_plentiful(operations):
    diagnostic_service.collect_diagnostic_snapshot(time_budget=600)
    with_budget = []
    for name, args, kwargs in operations.calls:
        with_budget.append((name, args))

    assert with_budget == DEFAULT_OPERATION_CALLS


def test_no_budget_keeps_linux_system_info_unaffected(monkeypatch, operations):
    reader = Mock(return_value=SystemInfo(operating_system="Linux"))
    monkeypatch.setattr(diagnostic_service, "get_system_info", reader)

    without_budget = diagnostic_service.collect_diagnostic_snapshot(include_system_info=True)
    with_budget = diagnostic_service.collect_diagnostic_snapshot(include_system_info=True, time_budget=60)

    assert without_budget.system_info == with_budget.system_info == SystemInfo(operating_system="Linux")
    assert reader.call_count == 2
    reader.assert_called_with()
    assert inspect.signature(system_info.collect_system_info).parameters == {}


# --- Model contract ------------------------------------------------------------------


@pytest.mark.parametrize("value, valid", [
    (1, True), (600, True), (1e-9, True), (0, False), (601, False), (True, False), (None, False),
    (float("nan"), False), (float("inf"), False), ("5", False),
])
def test_is_valid_time_budget(value, valid):
    assert is_valid_time_budget(value) is valid


def test_snapshot_rejects_an_exhausted_flag_without_a_budget(stack):
    snapshot = stack.collect()

    with pytest.raises(ValueError):
        dataclasses.replace(snapshot, time_budget_exhausted=True)


@pytest.mark.parametrize("budget", [0, -1, True, float("nan"), float("inf"), "5", 601, 10**400])
def test_snapshot_rejects_an_invalid_budget_value(budget, stack):
    snapshot = stack.collect()

    with pytest.raises(ValueError):
        dataclasses.replace(snapshot, time_budget_seconds=budget)


@pytest.mark.parametrize("flag", [1, 0, "yes", None])
def test_snapshot_rejects_a_non_bool_exhausted_flag(flag, stack):
    snapshot = stack.collect(time_budget=5)

    with pytest.raises(ValueError):
        dataclasses.replace(snapshot, time_budget_exhausted=flag)


def test_snapshot_accepts_an_exhausted_flag_with_a_budget(stack):
    snapshot = stack.collect(time_budget=5)

    exhausted = dataclasses.replace(snapshot, time_budget_exhausted=True)

    assert exhausted.time_budget_exhausted is True


def test_system_info_accepts_the_budget_issue_only_for_the_system_source():
    SystemInfo(issues=(SystemInfoIssue("system", EXHAUSTED),)).validate()
    with pytest.raises(ValueError):
        SystemInfo(issues=(SystemInfoIssue("uname", EXHAUSTED),)).validate()
    with pytest.raises(ValueError):
        SystemInfo(issues=(SystemInfoIssue("os_release", EXHAUSTED),)).validate()


def collection_result(status, code, field=None, with_timing=True):
    timing = {}
    if with_timing:
        timing = {
            "started_at": BASE_TIME, "finished_at": BASE_TIME + timedelta(seconds=1), "duration_seconds": 1.0,
        }
    return CollectionResult(
        operation_id="dns.query", source="system_resolver", target="example.com", status=status,
        issues=(CollectionIssue(code, COLLECTION_ISSUE_MESSAGES[code], field),), **timing,
    )


@pytest.mark.parametrize("status, code, timing", [
    (S.NOT_COLLECTED, EXHAUSTED, False), (S.NOT_COLLECTED, "not_requested", False),
    (S.TIMEOUT, INTERRUPTED, True), (S.TIMEOUT, "command_timeout", True),
    (S.TIMEOUT, EXHAUSTED, True), (S.UNAVAILABLE, EXHAUSTED, True), (S.FAILED, EXHAUSTED, True),
    (S.FAILED, INTERRUPTED, True),
])
def test_collection_results_accept_the_budget_codes_for_their_statuses(status, code, timing):
    result = collection_result(status, code, with_timing=timing)

    assert result.status is status


@pytest.mark.parametrize("status, code, timing", [
    (S.COMPLETED, EXHAUSTED, True), (S.UNSUPPORTED, EXHAUSTED, False), (S.NOT_COLLECTED, INTERRUPTED, False),
    (S.UNAVAILABLE, INTERRUPTED, True),
])
def test_collection_results_reject_budget_codes_that_do_not_fit_the_status(status, code, timing):
    with pytest.raises(ValueError):
        collection_result(status, code, with_timing=timing)


def test_not_collected_results_never_have_timing():
    with pytest.raises(ValueError):
        collection_result(S.NOT_COLLECTED, EXHAUSTED, with_timing=True)


# --- Exports -------------------------------------------------------------------------


@pytest.fixture
def mixed_snapshot(stack):
    """Pings complete, one is interrupted, and the DNS sections are not started."""
    return stack.collect(
        time_budget=2.5, ping_targets=("localhost", "internet", "google.com"), include_interfaces=False,
        include_dns_query=True, include_dns_latency=True, address_hostnames=("example.com",),
    )


@pytest.fixture
def family_snapshot(stack):
    """IPv4 complete, IPv6 skipped."""
    return stack.collect(time_budget=1, address_hostnames=("example.com",))


@pytest.fixture
def interrupted_family_snapshot(stack):
    return stack.collect(time_budget=1.5, address_hostnames=("example.com",))


@pytest.fixture
def routing_snapshot(stack):
    """Routes interrupted and the hostname not started: TIMEOUT with a companion code."""
    return stack.collect(time_budget=0.5, include_routing=True)


def collect_results(exported):
    results = [
        exported["routing"], exported["interfaces"], exported["listening_sockets"], exported["dns_query"],
        exported["dns_latency"],
    ]
    results.extend(exported["pings"])
    results.extend(exported["dns_addresses"])
    return results


def exported_pairs(result):
    pairs = []
    for item in result["issues"]:
        pairs.append((item["code"], item["field"]))
    return pairs


def test_the_mixed_snapshot_has_the_expected_shape(mixed_snapshot):
    assert result_statuses(mixed_snapshot.pings) == [S.COMPLETED, S.COMPLETED, S.TIMEOUT]
    assert issue_pairs(mixed_snapshot.pings[2]) == [(INTERRUPTED, None)]
    assert_not_performed(mixed_snapshot.dns_query, EXHAUSTED)
    assert_not_performed(mixed_snapshot.dns_addresses[0], EXHAUSTED)


def test_schema_1_has_its_original_keys_and_no_time_budget(mixed_snapshot):
    exported = snapshot_to_dict(mixed_snapshot)

    assert set(exported) == V1_KEYS
    assert "time_budget" not in exported
    assert exported["schema_version"] == 1


def test_schema_1_uses_only_original_statuses_and_codes(mixed_snapshot, family_snapshot, routing_snapshot):
    for snapshot in (mixed_snapshot, family_snapshot, routing_snapshot):
        for result in collect_results(snapshot_to_dict(snapshot)):
            assert result["status"] in ORIGINAL_STATUSES
            for item in result["issues"]:
                assert item["code"] in ORIGINAL_CODES
                assert item["message"] == COLLECTION_ISSUE_MESSAGES[item["code"]]


def test_schema_1_projects_an_interrupted_command_to_command_timeout(mixed_snapshot):
    result = snapshot_to_dict(mixed_snapshot)["pings"][2]

    assert result["status"] == "timeout"
    assert exported_pairs(result) == [("command_timeout", None)]
    assert result["value"] is None


def test_schema_1_projects_a_not_started_operation_to_unavailable(mixed_snapshot):
    exported = snapshot_to_dict(mixed_snapshot)

    for result in (exported["dns_query"], exported["dns_latency"], exported["dns_addresses"][0]):
        assert result["status"] == "unavailable"
        assert exported_pairs(result) == [("dependency_unavailable", None)]
        assert result["value"] is None
        assert result["started_at"] is None
        assert result["duration_seconds"] is None


def test_schema_1_keeps_not_requested_separate_from_a_not_started_operation(mixed_snapshot):
    exported = snapshot_to_dict(mixed_snapshot)

    assert exported["interfaces"]["status"] == "not_collected"
    assert exported_pairs(exported["interfaces"]) == [("not_requested", None)]
    assert exported["dns_query"]["status"] == "unavailable"


def test_schema_1_projects_a_skipped_family_as_a_failed_lookup(family_snapshot):
    result = snapshot_to_dict(family_snapshot)["dns_addresses"][0]

    assert result["status"] == "unavailable"
    assert result["value"] is None
    assert exported_pairs(result) == [("dependency_unavailable", None)]


def test_schema_1_projects_an_interrupted_family_as_a_timeout(interrupted_family_snapshot):
    result = snapshot_to_dict(interrupted_family_snapshot)["dns_addresses"][0]

    assert result["status"] == "timeout"
    assert exported_pairs(result) == [("command_timeout", None)]


def test_schema_1_turns_a_timeout_with_a_not_started_companion_into_a_failure(routing_snapshot):
    assert routing_snapshot.routing.status is S.TIMEOUT
    assert issue_pairs(routing_snapshot.routing) == [(EXHAUSTED, "hostname"), (INTERRUPTED, "routes")]

    result = snapshot_to_dict(routing_snapshot)["routing"]

    assert result["status"] == "failed"
    assert exported_pairs(result) == [("measurement_failed", "hostname"), ("measurement_failed", "routes")]
    assert result["started_at"] is not None


def test_schema_2_adds_the_time_budget_object(mixed_snapshot):
    exported = snapshot_to_dict(mixed_snapshot, schema_version=2)

    assert set(exported) == V1_KEYS | {"time_budget", "local_addresses", "dns_configuration", "interface_statistics"}
    assert exported["time_budget"] == {"requested_seconds": 2.5, "exhausted": True}
    assert exported["schema_version"] == 2


def test_schema_2_without_a_budget_exports_null_and_false(stack):
    exported = snapshot_to_dict(stack.collect(), schema_version=2)

    assert exported["time_budget"] == {"requested_seconds": None, "exhausted": False}


def test_schema_2_with_an_integer_budget_that_was_not_exhausted(stack):
    exported = snapshot_to_dict(stack.collect(time_budget=60), schema_version=2)

    assert exported["time_budget"] == {"requested_seconds": 60, "exhausted": False}
    assert type(exported["time_budget"]["requested_seconds"]) is int


def test_schema_2_keeps_the_structured_budget_codes(mixed_snapshot):
    exported = snapshot_to_dict(mixed_snapshot, schema_version=2)

    assert exported_pairs(exported["pings"][2]) == [(INTERRUPTED, None)]
    assert exported["pings"][2]["status"] == "timeout"
    assert exported_pairs(exported["dns_query"]) == [(EXHAUSTED, None)]
    assert exported["dns_query"]["status"] == "not_collected"


def test_schema_2_exports_a_skipped_family_status(family_snapshot):
    result = snapshot_to_dict(family_snapshot, schema_version=2)["dns_addresses"][0]

    assert result["status"] == "partial"
    assert exported_pairs(result) == [(EXHAUSTED, "ipv6")]
    assert result["value"]["ipv4"] == {"status": "completed", "addresses": V4_ADDRESSES, "error_code": None}
    assert result["value"]["ipv6"] == {"status": "skipped", "addresses": None, "error_code": EXHAUSTED}


def test_schema_2_exports_an_interrupted_family_as_a_timeout(interrupted_family_snapshot):
    result = snapshot_to_dict(interrupted_family_snapshot, schema_version=2)["dns_addresses"][0]

    assert result["value"]["ipv6"] == {"status": "timeout", "addresses": None, "error_code": INTERRUPTED}


@pytest.mark.parametrize("schema_version", [1, 2])
def test_exports_contain_no_deadline_or_monotonic_value(schema_version, mixed_snapshot, family_snapshot):
    for snapshot in (mixed_snapshot, family_snapshot):
        text = json.dumps(snapshot_to_dict(snapshot, schema_version=schema_version), allow_nan=False)

        assert "deadline" not in text.lower()
        assert "monotonic" not in text.lower()
        assert str(CLOCK_START) not in text
        for offset in (1, 1.5, 2, 2.5, 3, 4):
            assert str(CLOCK_START + offset) not in text


@pytest.mark.parametrize("schema_version", [1, 2])
def test_exports_contain_no_error_text_or_raw_output(schema_version, mixed_snapshot, family_snapshot):
    for snapshot in (mixed_snapshot, family_snapshot):
        text = json.dumps(snapshot_to_dict(snapshot, schema_version=schema_version))

        assert "partial output" not in text
        assert "was stopped when the time budget ran out after" not in text
        assert "was not started: the time budget ran out" not in text
        assert "TimeoutExpired" not in text
        assert "/usr/bin" not in text


def test_every_budget_issue_message_in_the_export_is_the_controlled_message(mixed_snapshot):
    exported = snapshot_to_dict(mixed_snapshot, schema_version=2)

    messages = set()
    for result in collect_results(exported):
        for item in result["issues"]:
            messages.add(item["message"])
    assert messages <= set(COLLECTION_ISSUE_MESSAGES.values())
    assert COLLECTION_ISSUE_MESSAGES[INTERRUPTED] in messages
    assert COLLECTION_ISSUE_MESSAGES[EXHAUSTED] in messages


@pytest.mark.parametrize("schema_version", [1, 2])
def test_budget_snapshots_serialize_to_json_without_nan(schema_version, mixed_snapshot):
    text = json.dumps(snapshot_to_dict(mixed_snapshot, schema_version=schema_version), allow_nan=False)

    assert json.loads(text)["schema_version"] == schema_version


def test_schema_1_of_a_snapshot_without_a_budget_is_identical_to_one_with_a_budget_that_did_not_matter(stack):
    request = {"include_interfaces": True, "include_listening_sockets": True}
    without = snapshot_to_dict(stack.collect(**request))
    with_budget = snapshot_to_dict(stack.collect(time_budget=500, **request))

    for key in ("routing", "interfaces", "listening_sockets"):
        assert without[key]["status"] == with_budget[key]["status"]
        assert without[key]["value"] == with_budget[key]["value"]
    assert set(without) == set(with_budget)


# --- CLI output ----------------------------------------------------------------------


def lookup_result(monkeypatch, ipv4, ipv6):
    return lookup_with_outcomes(monkeypatch, ipv4, ipv6)


def test_cli_shows_a_skipped_family_as_not_looked_up(monkeypatch, capsys):
    result = lookup_result(monkeypatch, completed_family(4), TimeBudgetExhaustedError("x"))

    output.ipv_check_output(result)
    text = capsys.readouterr().out

    assert "IPv6 addresses: Not looked up (skipped)\n" in text
    assert "  Cause : " + COLLECTION_ISSUE_MESSAGES[EXHAUSTED] + "\n" in text
    assert "IPv4 addresses:\n  - 192.0.2.10\n  - 192.0.2.20\n" in text
    assert "Unavailable" not in text


def test_cli_shows_an_interrupted_family_as_unavailable_with_the_budget_cause(monkeypatch, capsys):
    result = lookup_result(monkeypatch, completed_family(4), TimeBudgetTimeoutError("x"))

    output.ipv_check_output(result)
    text = capsys.readouterr().out

    assert "IPv6 addresses: Unavailable (timeout)" in text
    assert COLLECTION_ISSUE_MESSAGES[INTERRUPTED] in text
    assert "Not looked up" not in text


def test_cli_shows_two_skipped_families(monkeypatch, capsys):
    result = lookup_result(monkeypatch, TimeBudgetExhaustedError("x"), TimeBudgetExhaustedError("x"))

    output.ipv_check_output(result)
    text = capsys.readouterr().out

    assert "IPv4 addresses: Not looked up (skipped)\n" in text
    assert "IPv6 addresses: Not looked up (skipped)\n" in text


def test_cli_ping_report_of_a_skipped_ping_does_not_crash(capsys):
    skipped = PingResult(
        target="internet", execution_status=ExecutionStatus.SKIPPED, error="not started", error_code=EXHAUSTED,
    )

    output.display_ping_report(skipped)
    text = capsys.readouterr().out

    assert COLLECTION_ISSUE_MESSAGES[EXHAUSTED] in text
