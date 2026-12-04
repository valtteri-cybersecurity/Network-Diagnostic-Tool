"""Collection of one diagnostic snapshot under a shared time budget."""

import sys
import time
import uuid
from datetime import datetime, timezone
from typing import Callable

from network_diagnostic.common.deadline import call_with_deadline
from network_diagnostic.common.exceptions import PART_ERRORS, CollectionCancelledError, ValidationError, diagnostic_error_code
from network_diagnostic.common.validation import MAX_DIAGNOSTIC_TARGETS, is_valid_dns_target_structure, validate_host
from network_diagnostic.diagnostics.dns import collector as dns_collector
from network_diagnostic.diagnostics.dns.collector import (
    ADDRESS_LOOKUP_HOSTNAMES, DEFAULT_DNS_HOSTNAME, get_dns_configuration,
)
from network_diagnostic.diagnostics.icmp.collector import run_ping_diagnostic
from network_diagnostic.diagnostics.interfaces.collector import (
    get_interface_statistics, get_local_ip_configuration, get_network_interfaces,
)
from network_diagnostic.diagnostics.routing.collector import get_routing_snapshot
from network_diagnostic.diagnostics.sockets.collector import get_listening_ports
from network_diagnostic.diagnostics.system.collector import collect_system_info
from network_diagnostic.diagnostics.system.models import SystemInfo, SystemInfoIssue
from network_diagnostic.snapshot.interpretation import (
    failure_status_of, interpret_dns_addresses, interpret_dns_configuration, interpret_dns_latency,
    interpret_dns_query, interpret_interface_statistics, interpret_interfaces,
    interpret_local_addresses, interpret_ping, interpret_routing, interpret_sockets, new_issue,
)
from network_diagnostic.snapshot.models import (
    CollectionResult, DiagnosticSnapshot, MAX_SNAPSHOT_TIME_BUDGET_SECONDS, is_valid_time_budget,
)
from network_diagnostic.snapshot.status import COLLECTION_SOURCES, CollectionStatus

DEFAULT_PING_TARGETS = ("localhost", "gateway", "internet", "google.com")
_MAX_TARGETS = MAX_DIAGNOSTIC_TARGETS


def _is_linux() -> bool:
    return sys.platform.startswith("linux")


def _new_snapshot_id() -> str:
    # uuid4 is random; uuid1 would leak the MAC address.
    return str(uuid.uuid4())


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _monotonic() -> float:
    return time.monotonic()


def _validate_host_argument(hostname) -> None:
    if type(hostname) is not str:
        raise ValidationError("hostname must be a string")
    validate_host(hostname)
    if not is_valid_dns_target_structure(hostname):
        raise ValidationError("hostname has an unsupported structure")


def _validate_time_budget(time_budget) -> None:
    if time_budget is None:
        return
    if not is_valid_time_budget(time_budget):
        raise ValidationError(
            f"time_budget must be None or a number above 0 and at most "
            f"{MAX_SNAPSHOT_TIME_BUDGET_SECONDS} seconds"
        )


def _deadline_passed(deadline) -> bool:
    if deadline is None:
        return False
    return _monotonic() >= deadline


def _validate_snapshot_request(ping_targets, address_hostnames, dns_hostname, flags):
    """Validate every argument and return the targets as new tuples."""
    if type(ping_targets) not in (list, tuple) or type(address_hostnames) not in (list, tuple):
        raise ValidationError("targets must be a list or tuple of strings")
    ping_targets = tuple(ping_targets[:_MAX_TARGETS + 1])
    address_hostnames = tuple(address_hostnames[:_MAX_TARGETS + 1])
    if len(ping_targets) > _MAX_TARGETS or len(address_hostnames) > _MAX_TARGETS:
        raise ValidationError("at most four targets are allowed per group")
    for target in ping_targets:
        if type(target) is not str or target not in DEFAULT_PING_TARGETS:
            raise ValidationError("unknown ping target")
    for hostname in address_hostnames:
        _validate_host_argument(hostname)
    if len(set(ping_targets)) != len(ping_targets) or len(set(address_hostnames)) != len(address_hostnames):
        raise ValidationError("targets must not contain duplicates")
    _validate_host_argument(dns_hostname)
    for flag in flags:
        if type(flag) is not bool:
            raise ValidationError("include flags must be booleans")

    return ping_targets, address_hostnames


def _invalid_outcome():
    return CollectionStatus.FAILED, None, (new_issue("invalid_result"),)


def _unperformed(operation_id, kind, target, status, code) -> CollectionResult:
    return CollectionResult(
        operation_id=operation_id, source=COLLECTION_SOURCES[kind], target=target,
        status=status, value=None, issues=(new_issue(code),),
    )


def _build_result(operation_id, kind, target, timing, status, value, issues) -> CollectionResult:
    if status is CollectionStatus.NOT_COLLECTED:
        # The time budget ran out before the measurement started, so no
        # observation exists. A not-collected result has no timing, even
        # when a preparatory command ran (for example the route read of
        # the gateway ping).
        return CollectionResult(
            operation_id=operation_id, source=COLLECTION_SOURCES[kind], target=target,
            status=status, value=value, issues=issues,
        )
    return CollectionResult(
        operation_id=operation_id, source=COLLECTION_SOURCES[kind], target=target,
        status=status, value=value, issues=issues, **timing,
    )


def _attempt(operation_id, kind, target, function, interpret, arguments, deadline) -> CollectionResult:
    """Run one operation with timing and map only the expected exceptions."""
    started_at = _utc_now()
    start = _monotonic()
    legacy = None
    failure = None
    try:
        legacy = call_with_deadline(function, arguments, deadline)
    except PART_ERRORS as error:
        code = diagnostic_error_code(error)
        failure = (failure_status_of((code,)), code)
    end = _monotonic()
    finished_at = _utc_now()
    timing = {"started_at": started_at, "finished_at": finished_at, "duration_seconds": end - start}

    if failure is not None:
        failure_status, code = failure
        return _build_result(operation_id, kind, target, timing, failure_status, None, (new_issue(code),))

    outcome = interpret(legacy)
    if outcome is None:
        status, value, issues = _invalid_outcome()
        return _build_result(operation_id, kind, target, timing, status, value, issues)
    status, value, issues = outcome
    try:
        return _build_result(operation_id, kind, target, timing, status, value, issues)
    except ValueError:
        # The interpreted observation did not pass the model validation.
        status, value, issues = _invalid_outcome()
        return _build_result(operation_id, kind, target, timing, status, value, issues)


def _collect(
    operation_id, kind, target, requested, linux, function, interpret, deadline=None, arguments=(),
) -> CollectionResult:
    if not requested:
        return _unperformed(operation_id, kind, target, CollectionStatus.NOT_COLLECTED, "not_requested")
    if not linux:
        return _unperformed(operation_id, kind, target, CollectionStatus.UNSUPPORTED, "unsupported_platform")
    if _deadline_passed(deadline):
        return _unperformed(operation_id, kind, target, CollectionStatus.NOT_COLLECTED, "time_budget_exhausted")
    return _attempt(operation_id, kind, target, function, interpret, arguments, deadline)


def _budget_was_exhausted(results, system_info) -> bool:
    """True when any operation or part was not started or was stopped by the budget."""
    for result in results:
        for issue in result.issues:
            if issue.code in ("time_budget_exhausted", "time_budget_interrupted"):
                return True
    if system_info is not None:
        for issue in system_info.issues:
            if issue.code == "time_budget_exhausted":
                return True
    return False


def collect_diagnostic_snapshot(
    *,
    ping_targets: tuple[str, ...] | list[str] = DEFAULT_PING_TARGETS,
    dns_hostname: str = DEFAULT_DNS_HOSTNAME,
    address_hostnames: tuple[str, ...] | list[str] = ADDRESS_LOOKUP_HOSTNAMES,
    include_routing: bool = True,
    include_interfaces: bool = True,
    include_listening_sockets: bool = True,
    include_dns_query: bool = True,
    include_dns_latency: bool = True,
    include_system_info: bool = False,
    time_budget: float | None = None,
    include_local_addresses: bool = False,
    include_dns_configuration: bool = False,
    include_interface_statistics: bool = False,
    cancel_requested: Callable[[], bool] | None = None,
) -> DiagnosticSnapshot:
    """Collect one DiagnosticSnapshot, running the operations one after another.

    Order: routing, interfaces, listening sockets, local addresses, DNS
    configuration and interface statistics (each only with its include_*
    flag set to True, so the default request is unchanged), pings
    in the requested order, DNS query, DNS latency, address lookups in the
    requested order.
    cancel_requested is checked before each operation and after the last.
    A true result raises CollectionCancelledError without returning a snapshot.
    An operation already in progress completes or follows its timeout cleanup.

    Invalid input raises ValidationError before any command runs. On other
    platforms than Linux no command runs and requested operations are
    UNSUPPORTED. Operations that are not requested are NOT_COLLECTED.

    The default request sends ICMP packets to external hosts ("internet" and
    "google.com") and DNS requests for google.com, wikipedia.com, example.com
    and yle.fi. The include_* flags and empty ping_targets and
    address_hostnames tuples allow purely local collection.

    Optional system_info is a local observation and is not included in schema 1
    JSON exports.

    time_budget (seconds) is one shared limit for the whole request; None (the
    default) keeps the earlier behavior without a limit. It must be above 0 and
    at most MAX_SNAPSHOT_TIME_BUDGET_SECONDS (bool, NaN and infinities are
    rejected). One time.monotonic() deadline is computed once and passed to
    every operation and every command: no new command starts after it, and a
    command never runs longer than the time that is left. Operations not
    started are NOT_COLLECTED with "time_budget_exhausted"; a command stopped
    by the budget is "time_budget_interrupted". Completed results are kept.
    Process start and safe cleanup can exceed the budget slightly.

    The snapshot holds detached copies without error text, raw output or
    analysis fields. Programming errors are never caught.
    """
    ping_targets, address_hostnames = _validate_snapshot_request(
        ping_targets, address_hostnames, dns_hostname,
        (include_routing, include_interfaces, include_listening_sockets,
         include_dns_query, include_dns_latency, include_system_info, include_local_addresses,
         include_dns_configuration, include_interface_statistics),
    )
    _validate_time_budget(time_budget)

    if cancel_requested is not None and not callable(cancel_requested):
        raise ValidationError("cancel_requested must be callable or None")

    def check_cancel():
        if cancel_requested is not None and cancel_requested():
            raise CollectionCancelledError("Diagnostic collection was cancelled")

    check_cancel()
    snapshot_id = _new_snapshot_id()
    started_at = _utc_now()
    start = _monotonic()
    # One deadline for the whole request, local to this call.
    deadline = None
    if time_budget is not None:
        deadline = start + time_budget
    linux = _is_linux()

    def collect(operation_id, kind, target, requested, function, interpret, arguments=()):
        check_cancel()
        return _collect(operation_id, kind, target, requested, linux, function, interpret, deadline, arguments)

    local_system_info = None
    if include_system_info:
        check_cancel()
        if _deadline_passed(deadline):
            local_system_info = SystemInfo(issues=(SystemInfoIssue("system", "time_budget_exhausted"),))
        else:
            # Bounded local file reads; they are not interrupted once started.
            local_system_info = collect_system_info()

    routing = collect(
        "routing", "routing", None, include_routing,
        get_routing_snapshot, interpret_routing,
    )
    interfaces = collect(
        "interfaces", "interfaces", None, include_interfaces,
        get_network_interfaces, interpret_interfaces,
    )
    listening_sockets = collect(
        "listening_sockets", "listening_sockets", None, include_listening_sockets,
        get_listening_ports, interpret_sockets,
    )
    local_addresses = collect(
        "local_addresses", "local_addresses", None, include_local_addresses,
        get_local_ip_configuration, interpret_local_addresses,
    )
    dns_configuration = collect(
        "dns_configuration", "dns_configuration", None, include_dns_configuration,
        get_dns_configuration, interpret_dns_configuration,
    )
    interface_statistics = collect(
        "interface_statistics", "interface_statistics", None, include_interface_statistics,
        get_interface_statistics, interpret_interface_statistics,
    )
    ping_results = []
    for alias in ping_targets:
        result = collect(
            f"ping.{alias}", "ping", alias, True,
            run_ping_diagnostic, interpret_ping, arguments=(alias,),
        )
        ping_results.append(result)
    pings = tuple(ping_results)
    dns_query = collect(
        "dns.query", "dns.query", dns_hostname, include_dns_query,
        dns_collector.dns_query, interpret_dns_query, arguments=(dns_hostname,),
    )
    dns_latency = collect(
        "dns.latency", "dns.latency", dns_hostname, include_dns_latency,
        dns_collector.dns_latency, interpret_dns_latency, arguments=(dns_hostname,),
    )
    address_results = []
    for hostname in address_hostnames:
        result = collect(
            f"dns.addresses:{hostname}", "dns.addresses", hostname, True,
            dns_collector.lookup_addresses, interpret_dns_addresses, arguments=(hostname,),
        )
        address_results.append(result)
    dns_addresses = tuple(address_results)

    check_cancel()
    finished_at = _utc_now()
    duration_seconds = _monotonic() - start

    results = [
        routing, interfaces, listening_sockets, local_addresses, dns_configuration, interface_statistics,
        *pings, dns_query, dns_latency, *dns_addresses,
    ]
    return DiagnosticSnapshot(
        schema_version=1, snapshot_id=snapshot_id, started_at=started_at,
        finished_at=finished_at, duration_seconds=duration_seconds,
        routing=routing, interfaces=interfaces, listening_sockets=listening_sockets,
        pings=pings, dns_query=dns_query, dns_latency=dns_latency, dns_addresses=dns_addresses,
        system_info=local_system_info,
        time_budget_seconds=time_budget,
        time_budget_exhausted=_budget_was_exhausted(results, local_system_info),
        local_addresses=local_addresses,
        dns_configuration=dns_configuration,
        interface_statistics=interface_statistics,
    )
