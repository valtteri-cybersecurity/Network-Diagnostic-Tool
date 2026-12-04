"""UI-independent application interface to the diagnostic engine.

The CLI and a future GUI call these functions instead of the engine modules.
The functions are synchronous, keep no state between calls, never print or
prompt, and return the dataclasses from the models modules of
network_diagnostic.diagnostics and network_diagnostic.snapshot.

Error contract:

- Invalid caller input raises ValidationError before any command runs. Ping
  keeps its own contract and returns a failed PingResult instead.
- A function built on one diagnostic operation lets CommandError and
  ParsingError propagate. Measurements, including negative ones, are results.
- A function built on independent operations returns the parts that succeeded
  and records the error of each failed part in its result, with a controlled
  error code (see common.exceptions.diagnostic_error_code()).
- Programming errors are never caught.

collect_diagnostic_snapshot() combines the operations below into one
DiagnosticSnapshot. It validates all input before any command runs, runs the
operations one after another and records each failed, timed out, unavailable,
unsupported or unrequested operation in its own CollectionResult. Only
CommandError (with its subclasses), ParsingError and DependencyUnavailableError
are mapped to results, each
with the structured issue code of its exception class; programming errors
propagate. On other platforms than Linux no command runs.

Network traffic of the default request: the pings to "internet" and
"google.com" send ICMP packets to external hosts, and the DNS query, DNS
latency test and address lookups send DNS requests for google.com,
wikipedia.com, example.com and yle.fi through the system resolver. Purely local
collection is possible with ping_targets=(), address_hostnames=() and
include_dns_query=False and include_dns_latency=False; the include_* flags and
empty target tuples disable the matching operations. The "localhost" and
"gateway" pings stay on the local host and local network.

analyze_snapshot() analyses an already collected DiagnosticSnapshot and returns
an AnalysisReport. It runs no command, collects nothing and does not modify the
snapshot; an invalid snapshot raises ValueError.
"""

from network_diagnostic.common.deadline import call_with_deadline, deadline_from_budget
from network_diagnostic.common.exceptions import CollectionCancelledError, ValidationError
from network_diagnostic.common.models import ExecutionStatus
from network_diagnostic.common.presentation import diagnostic_display_text
from network_diagnostic.common.validation import MAX_DIAGNOSTIC_TARGETS, validate_host
from network_diagnostic.diagnostic_analysis.models import (
    AnalysisReport, CorrelationDecision, CorrelationEvaluation, CorrelationReasonCode, DiagnosticConclusion,
    DiagnosticFinding, EvaluationReasonCode, EvaluationStatus, Evidence, EvidenceStrength, FindingKey,
    RuleEvaluation, Severity,
)
# Public analysis entry point; implemented in the analysis package.
from network_diagnostic.diagnostic_analysis.report_builder import analyze_snapshot
from network_diagnostic.diagnostic_analysis.rules import RULESET_VERSION as ANALYSIS_RULESET_VERSION
from network_diagnostic.diagnostic_analysis.serialization import report_to_dict
from network_diagnostic.diagnostics.dns import analysis as dns_analysis
from network_diagnostic.diagnostics.dns import collector as dns_collector
from network_diagnostic.diagnostics.dns.collector import (
    ADDRESS_LOOKUP_HOSTNAMES, DEFAULT_DNS_HOSTNAME,
)
from network_diagnostic.diagnostics.dns.models import (
    DnsAddressResult, DnsConfiguration, DnsLatencyResult, DnsQueryResult,
)
from network_diagnostic.diagnostics.icmp import collector as icmp_collector
from network_diagnostic.diagnostics.icmp.models import PacketLossStatus, PingResult
from network_diagnostic.diagnostics.interfaces import collector as interfaces_collector
from network_diagnostic.diagnostics.interfaces.models import (
    InterfaceStatisticsReport, LocalIpConfiguration, NetworkInterface,
)
from network_diagnostic.diagnostics.routing import collector as routing_collector
from network_diagnostic.diagnostics.routing.models import RoutingSnapshot
from network_diagnostic.diagnostics.sockets import collector as sockets_collector
from network_diagnostic.diagnostics.sockets.models import ListeningPortReport
from network_diagnostic.diagnostics.system import collector as system_collector
from network_diagnostic.diagnostics.system.models import SystemInfo
# Public snapshot entry point and its default; implemented in the snapshot package.
from network_diagnostic.snapshot.collector import DEFAULT_PING_TARGETS, collect_diagnostic_snapshot
from network_diagnostic.snapshot.models import CollectionIssue, CollectionResult, DiagnosticSnapshot
from network_diagnostic.snapshot.serialization import snapshot_to_dict
from network_diagnostic.snapshot.status import CollectionStatus

__all__ = [
    "ADDRESS_LOOKUP_HOSTNAMES", "ANALYSIS_RULESET_VERSION", "DEFAULT_DNS_HOSTNAME", "DEFAULT_PING_TARGETS", "MAX_DIAGNOSTIC_TARGETS",
    "AnalysisReport", "CollectionCancelledError", "CollectionIssue", "CollectionResult", "CollectionStatus",
    "CorrelationDecision", "CorrelationEvaluation", "CorrelationReasonCode", "DiagnosticConclusion",
    "DiagnosticFinding", "DiagnosticSnapshot", "EvaluationReasonCode", "EvaluationStatus", "Evidence",
    "EvidenceStrength", "ExecutionStatus", "FindingKey", "PacketLossStatus", "RuleEvaluation", "Severity",
    "ValidationError",
    "analyze_snapshot", "collect_diagnostic_snapshot", "diagnostic_display_text", "get_connection_status", "get_dns_configuration",
    "get_interface_statistics", "get_listening_ports", "get_local_ip_configuration",
    "get_network_interfaces", "get_routing_snapshot", "get_system_info", "lookup_ip_addresses",
    "report_to_dict", "run_dns_latency_test", "run_dns_query", "run_ping_diagnostic", "snapshot_to_dict",
]


def get_connection_status() -> bool:
    """Return True when NetworkManager reports a connected non-loopback device.

    Raises CommandError or ParsingError when the status cannot be read.
    """
    return interfaces_collector.get_network_plugin()


def run_ping_diagnostic(target: str, *, deadline: float | None = None) -> PingResult:
    """Ping a predefined target: "localhost", "gateway", "internet" or "google.com".

    Never raises a DiagnosticError: unknown targets, invalid input and technical
    failures are returned as a FAILED or TIMEOUT PingResult with an error.
    `deadline` is an optional time.monotonic() deadline (see
    collect_diagnostic_snapshot()); a ping that cannot start before it is SKIPPED.
    """
    return call_with_deadline(icmp_collector.run_ping_diagnostic, (target,), deadline)


def run_dns_query(hostname: str = DEFAULT_DNS_HOSTNAME) -> DnsQueryResult:
    """Resolve a hostname with the system resolver.

    A name that is not found is a completed result with resolved=False.
    Raises ValidationError for an invalid hostname and CommandError when getent fails.
    """
    return dns_collector.dns_query(hostname)


def run_dns_latency_test(hostname: str = DEFAULT_DNS_HOSTNAME) -> DnsLatencyResult:
    """Measure the DNS response time and classify it when it was measured.

    latency_analysis stays None when no response time is available. Raises
    ValidationError for an invalid hostname and CommandError when dig fails.
    """
    result = dns_collector.dns_latency(hostname)

    if result.dns_latency_ms is not None:
        result.latency_analysis = dns_analysis.dns_latency_analyzation(result)

    return result


def lookup_ip_addresses(
    hostnames: list[str] | tuple[str, ...] = ADDRESS_LOOKUP_HOSTNAMES, *, time_budget: float = 80,
) -> list[DnsAddressResult]:
    """Look up at most four hosts in order under one monotonic time budget.

    The budget is in seconds (0 < budget <= 600). All inputs are validated
    before collection. Each family keeps its own result, including SKIPPED
    with time_budget_exhausted when it could not start. Completed data is kept
    even when another family or hostname times out.
    """
    if type(hostnames) not in (list, tuple):
        raise ValidationError("hostnames must be a list or tuple of strings")
    hostnames = tuple(hostnames[:MAX_DIAGNOSTIC_TARGETS + 1])
    if len(hostnames) > MAX_DIAGNOSTIC_TARGETS:
        raise ValidationError("at most four hostnames are allowed")
    for hostname in hostnames:
        validate_host(hostname)

    deadline = deadline_from_budget(time_budget)
    results = []
    for hostname in hostnames:
        results.append(dns_collector.lookup_addresses(hostname, deadline=deadline))
    return results


def get_listening_ports(*, deadline: float | None = None) -> ListeningPortReport:
    """Return listening TCP and unconnected UDP sockets, their counts and service names.

    The result is all-or-nothing: an unrecognized `ss` line raises ParsingError
    so that a partial list is never presented as complete. Raises CommandError
    when ss fails.
    """
    return call_with_deadline(sockets_collector.get_listening_ports, (), deadline)


def get_routing_snapshot(*, deadline: float | None = None) -> RoutingSnapshot:
    """Return the hostname, the default-route interface, IPv4 address and gateway.

    The routing table is read once. The hostname does not depend on it, so each
    is collected even if the other fails. The interface, address and gateway are
    read from the routing table only when it is available. Failed parts are
    recorded in `errors` (message) and `error_codes` (controlled code) instead
    of being raised. With a time.monotonic() `deadline`, a part that cannot
    start before it is recorded with the code "time_budget_exhausted".
    """
    return call_with_deadline(routing_collector.get_routing_snapshot, (), deadline)


def get_network_interfaces(*, deadline: float | None = None) -> list[NetworkInterface]:
    """Return NetworkManager device states and connection names.

    Raises CommandError when nmcli fails.
    """
    return call_with_deadline(interfaces_collector.get_network_interfaces, (), deadline)


def get_local_ip_configuration(*, deadline: float | None = None) -> LocalIpConfiguration:
    """Return the IPv4 and IPv6 addresses and prefixes of every local interface.

    Reads `ip -j address show` once. Interfaces without addresses have an empty
    list. Invalid entries are counted (rejected_interface_count,
    rejected_address_count) and the valid ones are kept. Raises CommandError
    when ip fails and ParsingError when its output is not valid JSON.
    """
    return call_with_deadline(interfaces_collector.get_local_ip_configuration, (), deadline)


def get_dns_configuration(*, deadline: float | None = None) -> DnsConfiguration:
    """Return the local DNS configuration; no DNS query is sent.

    Reads /etc/resolv.conf safely (one accepted link to a well-known resolver
    file) and, only for a systemd-resolved file, runs `resolvectl dns`. Failed
    parts are recorded as controlled codes (resolv_conf_error_code,
    resolver_servers_error_code) instead of being raised.
    """
    return call_with_deadline(dns_collector.get_dns_configuration, (), deadline)


def get_interface_statistics(*, deadline: float | None = None) -> InterfaceStatisticsReport:
    """Return MTU, operational state, UP/LOWER_UP flags and cumulative traffic counters.

    Reads `ip -j -s link show` once. Counters are cumulative since they were
    last reset; a single value says nothing about when traffic, errors or drops
    happened, and no rate is computed. Missing values are None; invalid ones
    are None and counted (invalid_field_count, rejected_interface_count).
    Raises CommandError when ip fails and ParsingError for malformed JSON.
    """
    return call_with_deadline(interfaces_collector.get_interface_statistics, (), deadline)


def get_system_info() -> SystemInfo:
    """Return local Linux observations with structured source and field issues."""
    return system_collector.collect_system_info()
