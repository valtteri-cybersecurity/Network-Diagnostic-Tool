"""Ping measurements of the predefined targets."""

from network_diagnostic.common.exceptions import (
    CommandError, CommandTimeoutError, DependencyUnavailableError, DiagnosticError, ParsingError,
    TimeBudgetExhaustedError, diagnostic_error_code,
)
from network_diagnostic.common.models import ExecutionStatus
from network_diagnostic.common.validation import validate_host, validate_ipv4_address
from network_diagnostic.diagnostics.icmp.analysis import (
    analyze_jitter, analyze_packet_loss, ping_latency_analyzation,
)
from network_diagnostic.diagnostics.icmp.models import PingResult
from network_diagnostic.diagnostics.icmp.parser import parse_ping_statistics
from network_diagnostic.diagnostics.routing.collector import get_gateway, get_ip_route
from network_diagnostic.diagnostics.routing.parser import select_default_route
from network_diagnostic.infrastructure.command_runner import CommandResult, run_command

PING_TIMEOUT = 10
PING_COUNT = 3
# Seconds to wait for a reply when no reply has been received (ping -W). The
# iputils default of 10 s made total loss exceed PING_TIMEOUT and appear as a
# technical timeout. Sending takes PING_COUNT - 1 seconds before this wait.
PING_REPLY_WAIT = 2


def _run_ping(target: str, deadline=None) -> CommandResult:
    validate_host(target)
    return run_command(
        ["ping", "-n", "-c", str(PING_COUNT), "-W", str(PING_REPLY_WAIT), target],
        allowed_codes=(0, 1), timeout=PING_TIMEOUT, deadline=deadline,
    )


def ping_localhost(deadline=None) -> CommandResult:
    return _run_ping("127.0.0.1", deadline)


def ping_gateway(deadline=None) -> CommandResult:
    routes = get_ip_route(deadline=deadline)
    if select_default_route(routes) is None:
        raise DependencyUnavailableError("No IPv4 default route found.")
    gateway = get_gateway(routes)
    if gateway is None:
        # For example, a point-to-point link such as `default dev ppp0`.
        raise DependencyUnavailableError("The IPv4 default route has no gateway address.")
    validate_ipv4_address(gateway)
    return _run_ping(gateway, deadline)


def ping_internet_dns(deadline=None) -> CommandResult:
    return _run_ping("google.com", deadline)


def ping_internet(deadline=None) -> CommandResult:
    return _run_ping("8.8.8.8", deadline)


def ping_target(target: str, deadline=None) -> PingResult:
    """Ping a predefined target; `deadline` is an optional time.monotonic() deadline.

    When the deadline has passed before the ping starts, the result is SKIPPED
    with error_code "time_budget_exhausted": no measurement was attempted.
    """
    if not isinstance(target, str):
        return PingResult(
            target=str(target), error=f"Invalid ping target type: {type(target).__name__}",
            error_code="unsupported_operation",
        )

    targets = {
        "localhost": ping_localhost,
        "gateway": ping_gateway,
        "internet": ping_internet,
        "google.com": ping_internet_dns,
    }
    ping_function = targets.get(target)
    if ping_function is None:
        return PingResult(
            target=target, error=f"Unknown ping target: {target}", error_code="unsupported_operation",
        )

    try:
        if deadline is None:
            result = ping_function()
        else:
            result = ping_function(deadline)
    except TimeBudgetExhaustedError as error:
        return PingResult(
            target=target, execution_status=ExecutionStatus.SKIPPED,
            error=str(error), error_code=diagnostic_error_code(error),
        )
    except CommandTimeoutError as error:
        # command_timeout, or time_budget_interrupted when the budget set the limit.
        return PingResult(
            target=target, execution_status=ExecutionStatus.TIMEOUT,
            error=str(error), raw_output=error.stdout, error_code=diagnostic_error_code(error),
        )
    except DiagnosticError as error:
        raw_output = ""
        if isinstance(error, CommandError):
            raw_output = error.stdout
        return PingResult(
            target=target, error=str(error), raw_output=raw_output,
            error_code=diagnostic_error_code(error),
        )

    if not result.stdout.strip() and result.stderr.strip():
        # ping ran but reported only an error message; no measurement exists.
        return PingResult(
            target=target, error=result.stderr.strip(), raw_output=result.stdout,
            error_code="measurement_failed",
        )

    try:
        return parse_ping_statistics(result.stdout, target)
    except ParsingError as error:
        return PingResult(
            target=target, error=str(error), raw_output=result.stdout, error_code="parsing_failed",
        )


def run_ping_diagnostic(target: str, deadline=None) -> PingResult:
    """Return measurements and analyses without interacting with a user interface."""
    report = ping_target(target, deadline)
    report.packet_loss_status = analyze_packet_loss(report.packet_loss_percent)

    if report.execution_status is ExecutionStatus.COMPLETED:
        if report.min_rtt_ms is not None and report.max_rtt_ms is not None:
            report.rtt_range_analysis = analyze_jitter(report.min_rtt_ms, report.max_rtt_ms)
        if report.avg_rtt_ms is not None:
            report.latency_analysis = ping_latency_analyzation(report)

    return report
