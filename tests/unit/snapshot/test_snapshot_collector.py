import json
import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock, call

import pytest

from network_diagnostic import diagnostic_service
from network_diagnostic.common.exceptions import (
    CommandError, CommandExecutionError, CommandIncompleteOutputError, CommandNotFoundError,
    CommandOutputLimitError, CommandPermissionError, CommandStartError, CommandTimeoutError,
    CommandUntrustedError, ParsingError, ValidationError,
)
from network_diagnostic.common.models import ExecutionStatus
from network_diagnostic.diagnostics.dns import collector as dns_collector
from network_diagnostic.diagnostics.dns.models import (
    DnsAddressResult, DnsLatencyResult, DnsQueryResult, LatencyAnalysis,
)
from network_diagnostic.diagnostics.icmp.models import PacketLossStatus, PingResult
from network_diagnostic.diagnostics.interfaces.models import NetworkInterface
from network_diagnostic.diagnostics.routing.models import RoutingSnapshot
from network_diagnostic.diagnostics.sockets.models import (
    ListeningPortReport, ListeningSocket, ServiceInfo, SocketCounts,
)
from network_diagnostic.diagnostics.system import collector as system_collector
from network_diagnostic.diagnostics.system.models import SystemInfo, SystemInfoIssue
from network_diagnostic.snapshot import collector as snapshot_collector
from network_diagnostic.snapshot.models import DiagnosticSnapshot
from network_diagnostic.snapshot.serialization import snapshot_to_dict
from network_diagnostic.snapshot.status import COLLECTION_ISSUE_MESSAGES, CollectionStatus


COMPLETE = ExecutionStatus.COMPLETED


S = CollectionStatus


SNAPSHOT_ID = "3f2b8c1e-9d4a-4b6e-8f10-2a7c5d9e1b34"


BASE_TIME = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)


WALL_STEP = timedelta(seconds=1)


MONOTONIC_STEP = 0.25


ALIASES = ("localhost", "gateway", "internet", "google.com")


DEFAULT_HOSTS = ("google.com", "wikipedia.com", "example.com", "yle.fi")


REAL_HELPERS = {
    "_new_snapshot_id": snapshot_collector._new_snapshot_id,
    "_utc_now": snapshot_collector._utc_now,
    "_monotonic": snapshot_collector._monotonic,
}


DEFAULT_CALLS = [("routing",), ("interfaces",), ("sockets",)]


DEFAULT_OPERATION_IDS = ["routing", "interfaces", "listening_sockets"]


for default_alias in ALIASES:
    DEFAULT_CALLS.append(("ping", default_alias))
    DEFAULT_OPERATION_IDS.append(f"ping.{default_alias}")


DEFAULT_CALLS.append(("dns_query", "google.com"))


DEFAULT_CALLS.append(("dns_latency", "google.com"))


DEFAULT_OPERATION_IDS.append("dns.query")


DEFAULT_OPERATION_IDS.append("dns.latency")


for default_host in DEFAULT_HOSTS:
    DEFAULT_CALLS.append(("lookup_addresses", default_host))
    DEFAULT_OPERATION_IDS.append(f"dns.addresses:{default_host}")


def routing_source():
    return RoutingSnapshot(
        hostname="host", interface="eth0", ip_address="192.168.1.5", gateway="192.168.1.1",
        routes=["default via 192.168.1.1 dev eth0"],
    )


def interfaces_source():
    return [NetworkInterface("eth0", "ethernet", "connected", "Wired"), NetworkInterface("lo", "loopback")]


def sockets_source():
    sockets = [ListeningSocket("tcp", "LISTEN", "127.0.0.1", "22", "0.0.0.0", "*")]
    return ListeningPortReport(
        sockets=sockets, counts=SocketCounts(tcp_count=1),
        services=[ServiceInfo("tcp", "127.0.0.1", 22, "ssh")],
    )


def ping_source(alias, **fields):
    values = {
        "target": alias, "execution_status": COMPLETE, "packets_sent": 4, "packets_received": 4,
        "packet_loss_percent": 0.0, "min_rtt_ms": 1.0, "avg_rtt_ms": 2.0, "max_rtt_ms": 3.0, "mdev_ms": 0.5,
        "reachable": True, "packet_loss_status": PacketLossStatus.NO_LOSS, "icmp_errors": 0,
    }
    values.update(fields)
    return PingResult(**values)


def query_source(hostname, **fields):
    values = {"hostname": hostname, "execution_status": COMPLETE, "resolved": True, "ip_address": "93.184.216.34"}
    values.update(fields)
    return DnsQueryResult(**values)


def latency_source(hostname, **fields):
    values = {
        "hostname": hostname, "execution_status": COMPLETE, "dns_status": "NOERROR", "resolved": True,
        "dns_latency_ms": 12.5, "answer_count": 1,
    }
    values.update(fields)
    return DnsLatencyResult(**values)


def addresses_source(hostname, **fields):
    values = {
        "hostname": hostname, "execution_status": COMPLETE,
        "ipv4_addresses": ["93.184.216.34"], "ipv6_addresses": ["2001:db8::1"],
    }
    values.update(fields)
    return DnsAddressResult(**values)


class Harness:
    """Replace every diagnostic function and clock; record the call order."""

    def __init__(self, monkeypatch):
        self.calls = []
        self.linux = True
        self.wall_direction = 1
        self.wall_ticks = 0
        self.monotonic_ticks = 0
        self.behaviors = {
            "routing": routing_source,
            "interfaces": interfaces_source,
            "sockets": sockets_source,
            "ping": ping_source,
            "dns_query": query_source,
            "dns_latency": latency_source,
            "lookup_addresses": addresses_source,
        }
        targets = {
            "routing": (snapshot_collector, "get_routing_snapshot"),
            "interfaces": (snapshot_collector, "get_network_interfaces"),
            "sockets": (snapshot_collector, "get_listening_ports"),
            "ping": (snapshot_collector, "run_ping_diagnostic"),
            "dns_query": (dns_collector, "dns_query"),
            "dns_latency": (dns_collector, "dns_latency"),
            "lookup_addresses": (dns_collector, "lookup_addresses"),
        }
        for name, (owner, attribute) in targets.items():
            monkeypatch.setattr(owner, attribute, self.recorder(name))
        monkeypatch.setattr(snapshot_collector, "_is_linux", self.is_linux)
        monkeypatch.setattr(snapshot_collector, "_new_snapshot_id", Mock(return_value=SNAPSHOT_ID))
        monkeypatch.setattr(snapshot_collector, "_utc_now", self.utc_now)
        monkeypatch.setattr(snapshot_collector, "_monotonic", self.monotonic)

    def is_linux(self):
        return self.linux

    def recorder(self, name):
        def call(*arguments):
            self.calls.append((name, *arguments))
            return self.behaviors[name](*arguments)
        return call

    def utc_now(self):
        moment = BASE_TIME + self.wall_direction * self.wall_ticks * WALL_STEP
        self.wall_ticks += 1
        return moment

    def monotonic(self):
        value = self.monotonic_ticks * MONOTONIC_STEP
        self.monotonic_ticks += 1
        return value

    def returns(self, name, value):
        self.behaviors[name] = Mock(return_value=value)

    def raises(self, name, error, only=None):
        """Raise for every call of one operation, or only when the first argument matches."""
        default = self.behaviors[name]

        def behavior(*arguments):
            if only is None or arguments[0] == only:
                raise error
            return default(*arguments)
        self.behaviors[name] = behavior

    def transform(self, name, change):
        """Change the legacy object that the default behavior returns."""
        default = self.behaviors[name]

        def behavior(*arguments):
            value = default(*arguments)
            change(value)
            return value
        self.behaviors[name] = behavior


@pytest.fixture
def harness(monkeypatch):
    return Harness(monkeypatch)


def sections(snapshot):
    """All results of a snapshot in collection order."""
    return [
        snapshot.routing, snapshot.interfaces, snapshot.listening_sockets, *snapshot.pings,
        snapshot.dns_query, snapshot.dns_latency, *snapshot.dns_addresses,
    ]


def issue_pairs(result):
    pairs = []
    for issue in result.issues:
        pairs.append((issue.code, issue.field))
    return pairs


def assert_not_performed(result, status, code):
    assert result.status is status
    assert result.value is None
    assert issue_pairs(result) == [(code, None)]
    assert result.issues[0].message == COLLECTION_ISSUE_MESSAGES[code]
    assert (result.started_at, result.finished_at, result.duration_seconds) == (None, None, None)


def assert_failed_attempt(result, status, code):
    assert result.status is status
    assert result.value is None
    assert issue_pairs(result) == [(code, None)]
    assert result.started_at is not None and result.finished_at is not None
    assert result.duration_seconds == MONOTONIC_STEP


def test_default_request_collects_everything_in_the_documented_order(harness):
    snapshot = diagnostic_service.collect_diagnostic_snapshot()

    assert harness.calls == DEFAULT_CALLS
    assert isinstance(snapshot, DiagnosticSnapshot)
    assert snapshot.schema_version == 1 and snapshot.snapshot_id == SNAPSHOT_ID
    operation_ids = []
    for r in sections(snapshot):
        operation_ids.append(r.operation_id)
    assert operation_ids == DEFAULT_OPERATION_IDS
    for r in sections(snapshot):
        assert r.status is S.COMPLETED and r.issues == ()
    targets = []
    for r in snapshot.pings:
        targets.append(r.target)
    assert targets == list(ALIASES)
    targets = []
    for r in snapshot.dns_addresses:
        targets.append(r.target)
    assert targets == list(DEFAULT_HOSTS)
    assert snapshot.routing.target is None and snapshot.dns_query.target == "google.com"


def test_collected_values_hold_the_observations(harness):
    snapshot = diagnostic_service.collect_diagnostic_snapshot()

    assert snapshot.routing.value == RoutingSnapshot(
        hostname="host", interface="eth0", ip_address="192.168.1.5", gateway="192.168.1.1",
        routes=["default via 192.168.1.1 dev eth0"],
    )
    assert snapshot.interfaces.value == interfaces_source()
    assert snapshot.listening_sockets.value == sockets_source().sockets
    assert snapshot.pings[1].value == ping_source("gateway")
    assert snapshot.dns_query.value == query_source("google.com")
    assert snapshot.dns_latency.value == latency_source("google.com")
    assert snapshot.dns_addresses[3].value == addresses_source("yle.fi")


def test_custom_request_keeps_the_requested_order_and_targets(harness):
    snapshot = diagnostic_service.collect_diagnostic_snapshot(
        ping_targets=["internet", "localhost"], dns_hostname="example.com",
        address_hostnames=["yle.fi", "2001:db8::1"], include_interfaces=False,
    )

    assert harness.calls == [
        ("routing",), ("sockets",), ("ping", "internet"), ("ping", "localhost"),
        ("dns_query", "example.com"), ("dns_latency", "example.com"),
        ("lookup_addresses", "yle.fi"), ("lookup_addresses", "2001:db8::1"),
    ]
    targets = []
    for r in snapshot.pings:
        targets.append(r.target)
    assert targets == ["internet", "localhost"]
    operation_ids = []
    for r in snapshot.dns_addresses:
        operation_ids.append(r.operation_id)
    assert operation_ids == ["dns.addresses:yle.fi", "dns.addresses:2001:db8::1"]
    assert snapshot.dns_latency.target == "example.com"


def test_local_only_request_runs_no_ping_and_no_dns(harness):
    snapshot = diagnostic_service.collect_diagnostic_snapshot(
        ping_targets=(), address_hostnames=(), include_dns_query=False, include_dns_latency=False,
    )

    assert harness.calls == [("routing",), ("interfaces",), ("sockets",)]
    assert snapshot.pings == () and snapshot.dns_addresses == ()
    assert_not_performed(snapshot.dns_query, S.NOT_COLLECTED, "not_requested")
    assert_not_performed(snapshot.dns_latency, S.NOT_COLLECTED, "not_requested")


def test_empty_request_runs_nothing_and_still_builds_a_snapshot(harness):
    snapshot = diagnostic_service.collect_diagnostic_snapshot(
        ping_targets=(), address_hostnames=(), include_routing=False, include_interfaces=False,
        include_listening_sockets=False, include_dns_query=False, include_dns_latency=False,
    )

    assert harness.calls == []
    for r in sections(snapshot):
        assert r.status is S.NOT_COLLECTED
    assert snapshot.duration_seconds == MONOTONIC_STEP


@pytest.mark.parametrize(
    ("flag", "attribute", "target"),
    [
        ("include_routing", "routing", None),
        ("include_interfaces", "interfaces", None),
        ("include_listening_sockets", "listening_sockets", None),
        ("include_dns_query", "dns_query", "wikipedia.com"),
        ("include_dns_latency", "dns_latency", "wikipedia.com"),
    ],
)
def test_disabled_section_is_not_collected_without_timing(harness, flag, attribute, target):
    snapshot = diagnostic_service.collect_diagnostic_snapshot(dns_hostname="wikipedia.com", **{flag: False})

    result = getattr(snapshot, attribute)
    assert_not_performed(result, S.NOT_COLLECTED, "not_requested")
    assert result.target == target
    assert len(harness.calls) == len(DEFAULT_CALLS) - 1
    not_collected = 0
    for r in sections(snapshot):
        if r.status is S.NOT_COLLECTED:
            not_collected += 1
    assert not_collected == 1


class StrSubclass(str):
    pass


INVALID_REQUESTS = [
    {"ping_targets": ("gateway", "gateway")},
    {"ping_targets": ("localhost", "gateway", "internet", "google.com", "localhost")},
    {"ping_targets": ("example.com",)},
    {"ping_targets": ("Gateway",)},
    {"ping_targets": ("gateway", "")},
    {"ping_targets": (5,)},
    {"ping_targets": (None,)},
    {"ping_targets": (["gateway"],)},
    {"ping_targets": ({"gateway"},)},
    {"ping_targets": ({},)},
    {"ping_targets": (StrSubclass("gateway"),)},
    {"ping_targets": "gateway"},
    {"ping_targets": {"gateway"}},
    {"ping_targets": iter(["gateway"])},
    {"ping_targets": None},
    {"address_hostnames": ("a.example", "a.example")},
    {"address_hostnames": ("h0.example", "h1.example", "h2.example", "h3.example", "h4.example")},
    {"address_hostnames": ("-f",)},
    {"address_hostnames": ("+trace",)},
    {"address_hostnames": ("a b",)},
    {"address_hostnames": ("bad\n",)},
    {"address_hostnames": ("",)},
    {"address_hostnames": ("a" * 255,)},
    {"address_hostnames": ("exämple.com",)},
    {"address_hostnames": ("a/b",)},
    {"address_hostnames": (5,)},
    {"address_hostnames": (None,)},
    {"address_hostnames": (["a.example"],)},
    {"address_hostnames": ({"a.example"},)},
    {"address_hostnames": ({},)},
    {"address_hostnames": (StrSubclass("a.example"),)},
    {"address_hostnames": "google.com"},
    {"address_hostnames": {"google.com"}},
    {"address_hostnames": None},
    {"dns_hostname": "-f"},
    {"dns_hostname": "a b"},
    {"dns_hostname": ""},
    {"dns_hostname": "a" * 255},
    {"dns_hostname": 5},
    {"dns_hostname": None},
    {"dns_hostname": ["google.com"]},
    {"dns_hostname": StrSubclass("google.com")},
    {"include_routing": 1},
    {"include_interfaces": None},
    {"include_listening_sockets": "yes"},
    {"include_dns_query": 0},
    {"include_dns_latency": 1.0},
    {"dns_hostname": "-f", "include_dns_query": False, "include_dns_latency": False},
]


@pytest.mark.parametrize("request_arguments", INVALID_REQUESTS, ids=repr)
@pytest.mark.parametrize("linux", [True, False])
def test_invalid_request_raises_validation_error_before_any_call(harness, request_arguments, linux):
    harness.linux = linux

    with pytest.raises(ValidationError):
        diagnostic_service.collect_diagnostic_snapshot(**request_arguments)

    assert harness.calls == []
    assert harness.wall_ticks == 0 and harness.monotonic_ticks == 0


def test_collector_takes_keyword_arguments_only(harness):
    with pytest.raises(TypeError):
        diagnostic_service.collect_diagnostic_snapshot(("gateway",))
    with pytest.raises(TypeError):
        diagnostic_service.collect_diagnostic_snapshot(unknown=True)


@pytest.mark.parametrize("hosts", [
    ("a.example", "b.example", "c.example", "d.example"),
    ("192.0.2.1", "2001:db8::1", "a-b.example", "A.Example"),
])
def test_four_valid_address_hostnames_are_accepted(harness, hosts):
    snapshot = diagnostic_service.collect_diagnostic_snapshot(address_hostnames=hosts)

    targets = []
    for r in snapshot.dns_addresses:
        targets.append(r.target)
    assert targets == list(hosts)


def test_request_sequences_are_copied_before_collection(harness):
    targets = ["gateway"]
    hosts = ["a.example"]

    def ping_and_change_the_requests(alias):
        targets.append("internet")
        hosts.append("b.example")
        return ping_source(alias)

    harness.behaviors["ping"] = ping_and_change_the_requests

    snapshot = diagnostic_service.collect_diagnostic_snapshot(ping_targets=targets, address_hostnames=hosts)

    assert len(snapshot.pings) == 1
    assert snapshot.pings[0].target == "gateway"
    assert len(snapshot.dns_addresses) == 1
    assert snapshot.dns_addresses[0].target == "a.example"


OPERATION_NAMES = ["routing", "interfaces", "sockets", "ping", "dns_query", "dns_latency", "lookup_addresses"]


def operation_result(snapshot, name, position):
    """Return the result of one operation; position selects a ping or address lookup."""
    if name == "routing":
        return snapshot.routing
    if name == "interfaces":
        return snapshot.interfaces
    if name == "sockets":
        return snapshot.listening_sockets
    if name == "ping":
        return snapshot.pings[position]
    if name == "dns_query":
        return snapshot.dns_query
    if name == "dns_latency":
        return snapshot.dns_latency
    return snapshot.dns_addresses[position]


# Phase 14C.2: each exception class keeps its own structured issue code.
# Schema 1 exports project these codes to the original ones (see the export tests).
EXCEPTION_MAPPING = [
    (CommandNotFoundError("nmcli missing"), S.UNAVAILABLE, "command_not_found"),
    (CommandTimeoutError("timed out"), S.TIMEOUT, "command_timeout"),
    (CommandExecutionError("exit 1"), S.FAILED, "command_execution_failed"),
    (CommandError("generic"), S.FAILED, "command_execution_failed"),
    (CommandUntrustedError("untrusted command"), S.UNAVAILABLE, "command_untrusted"),
    (CommandPermissionError("permission denied"), S.FAILED, "command_permission_denied"),
    (CommandStartError("start failed"), S.FAILED, "command_start_failed"),
    (CommandOutputLimitError("output limit"), S.FAILED, "command_output_limit_exceeded"),
    (CommandIncompleteOutputError("incomplete"), S.FAILED, "command_incomplete_output"),
    (ParsingError("bad output"), S.FAILED, "parsing_failed"),
]


EXCEPTION_MAPPING_IDS = []


for mapped_error, _, _ in EXCEPTION_MAPPING:
    EXCEPTION_MAPPING_IDS.append(type(mapped_error).__name__)


@pytest.mark.parametrize("name", OPERATION_NAMES)
@pytest.mark.parametrize(("error", "status", "code"), EXCEPTION_MAPPING, ids=EXCEPTION_MAPPING_IDS)
def test_expected_errors_become_results_with_timing(harness, name, error, status, code):
    harness.raises(name, error)

    snapshot = diagnostic_service.collect_diagnostic_snapshot()

    result = operation_result(snapshot, name, 2)
    assert_failed_attempt(result, status, code)
    assert COLLECTION_ISSUE_MESSAGES[code] == result.issues[0].message
    assert "nmcli" not in repr(result) and "exit 1" not in repr(result)
    assert harness.calls == DEFAULT_CALLS
    other_completed = False
    for r in sections(snapshot):
        if r.operation_id != result.operation_id and r.status is S.COMPLETED:
            other_completed = True
    assert other_completed


@pytest.mark.parametrize("name", OPERATION_NAMES)
@pytest.mark.parametrize("error", [
    RuntimeError("bug"), ValueError("raised by the diagnostic function"), KeyError("k"),
    ValidationError("late validation"), TypeError("t"), OSError("o"),
], ids=["RuntimeError", "ValueError", "KeyError", "ValidationError", "TypeError", "OSError"])
def test_unexpected_errors_propagate_unchanged(harness, name, error):
    harness.raises(name, error)

    with pytest.raises(type(error)) as raised:
        diagnostic_service.collect_diagnostic_snapshot()

    assert raised.value is error


def test_one_failure_does_not_stop_later_operations(harness):
    harness.raises("interfaces", CommandTimeoutError("nmcli"))

    snapshot = diagnostic_service.collect_diagnostic_snapshot()

    assert harness.calls == DEFAULT_CALLS
    assert snapshot.interfaces.status is S.TIMEOUT
    assert snapshot.listening_sockets.status is S.COMPLETED
    for r in snapshot.pings:
        assert r.status is S.COMPLETED
    for r in snapshot.dns_addresses:
        assert r.status is S.COMPLETED


def test_several_failures_are_recorded_independently(harness):
    harness.raises("sockets", ParsingError("ss"))
    harness.raises("ping", CommandNotFoundError("ping"), only="gateway")
    harness.raises("lookup_addresses", CommandExecutionError("getent"), only="example.com")
    harness.returns("dns_query", query_source("google.com", execution_status=ExecutionStatus.TIMEOUT))

    snapshot = diagnostic_service.collect_diagnostic_snapshot()

    assert harness.calls == DEFAULT_CALLS
    values = []
    for r in sections(snapshot):
        values.append(r.status.value)
    assert values == [
        "completed", "completed", "failed", "completed", "unavailable", "completed", "completed",
        "timeout", "completed", "completed", "completed", "failed", "completed",
    ]
    assert issue_pairs(snapshot.listening_sockets) == [("parsing_failed", None)]
    assert issue_pairs(snapshot.pings[1]) == [("command_not_found", None)]
    assert issue_pairs(snapshot.dns_addresses[2]) == [("command_execution_failed", None)]
    assert issue_pairs(snapshot.dns_query) == [("command_timeout", None)]


EXECUTION_SOURCES = [
    ("ping", ping_source),
    ("dns_query", query_source),
    ("dns_latency", latency_source),
    ("lookup_addresses", addresses_source),
]


@pytest.mark.parametrize("source", EXECUTION_SOURCES, ids=["ping", "dns_query", "dns_latency", "lookup_addresses"])
@pytest.mark.parametrize(("execution", "status", "code"), [
    (ExecutionStatus.FAILED, S.FAILED, "measurement_failed"),
    (ExecutionStatus.TIMEOUT, S.TIMEOUT, "command_timeout"),
])
def test_failed_and_timed_out_observations_have_no_value(harness, source, execution, status, code):
    name, build = source

    def unsuccessful_observation(target):
        return build(target, execution_status=execution, error="raw failure text")

    harness.behaviors[name] = unsuccessful_observation

    snapshot = diagnostic_service.collect_diagnostic_snapshot()

    assert_failed_attempt(operation_result(snapshot, name, 0), status, code)
    assert "raw failure text" not in repr(snapshot)


def test_routing_without_errors_is_completed_with_an_empty_errors_dict(harness):
    snapshot = diagnostic_service.collect_diagnostic_snapshot()

    assert snapshot.routing.status is S.COMPLETED
    assert snapshot.routing.value.errors == {}


def routing_with_errors(errors, **fields):
    value = RoutingSnapshot(errors=errors, **fields)
    return value


@pytest.mark.parametrize(
    ("legacy", "issues"),
    [
        (routing_with_errors({"routes": "ip route failed"}, hostname="host"),
         [("measurement_failed", "routes"), ("dependency_unavailable", "interface"),
          ("dependency_unavailable", "ip_address"), ("dependency_unavailable", "gateway")]),
        (routing_with_errors({"hostname": "no hostname"}, interface="eth0", ip_address="192.168.1.5",
                             gateway="192.168.1.1", routes=[]),
         [("measurement_failed", "hostname")]),
        (routing_with_errors({"gateway": "no gateway"}, hostname="host", interface="eth0",
                             ip_address="192.168.1.5", routes=[]),
         [("measurement_failed", "gateway")]),
        (routing_with_errors({"routes": "x", "hostname": "y"}, interface=None),
         None),
        (routing_with_errors({"hostname": "x", "interface": "y", "ip_address": "z", "gateway": "w"}, routes=[]),
         [("measurement_failed", "hostname"), ("measurement_failed", "interface"),
          ("measurement_failed", "ip_address"), ("measurement_failed", "gateway")]),
    ],
    ids=["routes_failed", "hostname_failed", "gateway_failed", "nothing_usable_with_routes_failed",
         "only_empty_routes_usable"],
)
def test_routing_errors_become_partial_or_failed(harness, legacy, issues):
    harness.returns("routing", legacy)

    result = diagnostic_service.collect_diagnostic_snapshot().routing

    if issues is None:
        assert result.status is S.FAILED and result.value is None
        assert issue_pairs(result) == [("measurement_failed", "hostname"), ("measurement_failed", "routes")]
    else:
        assert result.status is S.PARTIAL
        assert issue_pairs(result) == issues
        assert result.value.errors == {}
        assert result.value.hostname == legacy.hostname
    assert result.started_at is not None and result.duration_seconds == MONOTONIC_STEP


def test_routing_partial_value_is_detached_and_keeps_none_fields(harness):
    legacy = RoutingSnapshot(hostname="host", routes=None, errors={"routes": "text must not leak"})
    harness.returns("routing", legacy)

    result = diagnostic_service.collect_diagnostic_snapshot().routing

    assert result.value is not legacy
    assert (result.value.interface, result.value.ip_address, result.value.gateway, result.value.routes) == (
        None, None, None, None,
    )
    assert "text must not leak" not in repr(result)
    assert legacy.errors == {"routes": "text must not leak"}


def test_routing_with_nothing_usable_and_all_fields_failed_is_failed(harness):
    legacy = RoutingSnapshot(errors={"hostname": "x", "routes": "x"})
    harness.returns("routing", legacy)

    result = diagnostic_service.collect_diagnostic_snapshot().routing

    assert result.status is S.FAILED
    values = []
    for pair in issue_pairs(result):
        values.append(pair[1])
    assert values == ["hostname", "routes"]


def test_routing_with_none_gateway_and_empty_routes_stays_completed(harness):
    harness.returns("routing", RoutingSnapshot(hostname="host", routes=[]))

    result = diagnostic_service.collect_diagnostic_snapshot().routing

    assert result.status is S.COMPLETED
    assert result.value.gateway is None and result.value.routes == []


def test_total_packet_loss_is_a_completed_observation(harness):
    lost = dict(
        packets_received=0, packet_loss_percent=100.0, min_rtt_ms=None, avg_rtt_ms=None,
        max_rtt_ms=None, mdev_ms=None, reachable=False, packet_loss_status=PacketLossStatus.TOTAL_LOSS,
    )

    def lost_ping(alias):
        return ping_source(alias, **lost)

    harness.behaviors["ping"] = lost_ping

    snapshot = diagnostic_service.collect_diagnostic_snapshot()

    for r in snapshot.pings:
        assert r.status is S.COMPLETED
    value = snapshot.pings[0].value
    assert (value.packet_loss_percent, value.reachable, value.avg_rtt_ms) == (100.0, False, None)
    assert value.packet_loss_status is PacketLossStatus.TOTAL_LOSS


def test_zero_latency_and_missing_measurements_stay_completed(harness):

    def zero_latency_ping(alias):
        return ping_source(
            alias, min_rtt_ms=0.0, avg_rtt_ms=0.0, max_rtt_ms=0.0, mdev_ms=0.0, icmp_errors=None,
            packets_sent=None, packets_received=None, packet_loss_percent=None, reachable=None,
        )

    def zero_latency_dns(host):
        return latency_source(host, dns_latency_ms=0.0, answer_count=0, dns_status=None, resolved=None)

    harness.behaviors["ping"] = zero_latency_ping
    harness.behaviors["dns_latency"] = zero_latency_dns

    snapshot = diagnostic_service.collect_diagnostic_snapshot()

    assert snapshot.pings[0].status is S.COMPLETED and snapshot.pings[0].value.avg_rtt_ms == 0.0
    assert snapshot.dns_latency.status is S.COMPLETED
    assert snapshot.dns_latency.value.dns_latency_ms == 0.0


@pytest.mark.parametrize("dns_status", ["NXDOMAIN", "SERVFAIL"])
def test_negative_dns_answers_are_completed_observations(harness, dns_status):

    def unresolved_query(host):
        return query_source(host, resolved=False, ip_address=None)

    def negative_latency_answer(host):
        return latency_source(host, dns_status=dns_status, resolved=False, dns_latency_ms=None, answer_count=0)

    def no_addresses(host):
        return addresses_source(host, ipv4_addresses=[], ipv6_addresses=[])

    harness.behaviors["dns_query"] = unresolved_query
    harness.behaviors["dns_latency"] = negative_latency_answer
    harness.behaviors["lookup_addresses"] = no_addresses

    snapshot = diagnostic_service.collect_diagnostic_snapshot()

    assert snapshot.dns_query.status is S.COMPLETED and snapshot.dns_query.value.resolved is False
    assert snapshot.dns_latency.value.dns_status == dns_status
    assert snapshot.dns_addresses[0].value.ipv4_addresses == []


def test_empty_interface_and_socket_lists_are_completed(harness):
    harness.returns("interfaces", [])
    harness.returns("sockets", ListeningPortReport())

    snapshot = diagnostic_service.collect_diagnostic_snapshot()

    assert snapshot.interfaces.status is S.COMPLETED and snapshot.interfaces.value == []
    assert snapshot.listening_sockets.status is S.COMPLETED and snapshot.listening_sockets.value == []


# Observations that are the same object for every call of the operation.
INVALID_VALUES = [
    ("routing", RoutingSnapshot(hostname="host\x1b[31m")),
    ("routing", RoutingSnapshot(gateway="not-an-ip")),
    ("routing", RoutingSnapshot(hostname="host", gateway="192.168.1.1", errors={"gateway": "x"})),
    ("routing", RoutingSnapshot(hostname="host", errors={"unknown": "x"})),
    ("routing", RoutingSnapshot(hostname="host", routes=("a",))),
    ("routing", RoutingSnapshot(hostname="host", errors=None)),
    ("routing", {"hostname": "host"}),
    ("routing", None),
    ("interfaces", [NetworkInterface(connection="Wi\x00Fi")]),
    ("interfaces", [NetworkInterface(), "eth0"]),
    ("interfaces", (NetworkInterface(),)),
    ("interfaces", None),
    ("sockets", ListeningPortReport(sockets=[ListeningSocket(local_port="65536")])),
    ("sockets", ListeningPortReport(sockets=[ListeningSocket(peer_address="a b")])),
    ("sockets", ListeningPortReport(sockets=[None])),
    ("sockets", ListeningPortReport(sockets=())),
    ("sockets", [ListeningSocket()]),
    ("ping", None),
    ("ping", ping_source("8.8.8.8")),
    ("dns_query", query_source("other.example")),
    ("lookup_addresses", addresses_source("other.example")),
]


# Observations built for the requested target: (operation, source function, changed fields).
INVALID_TARGET_OBSERVATIONS = [
    ("ping", query_source, {}),
    ("ping", ping_source, {"packet_loss_percent": 150.0}),
    ("ping", ping_source, {"avg_rtt_ms": float("nan")}),
    ("ping", ping_source, {"packets_received": 9}),
    ("ping", ping_source, {"execution_status": "completed"}),
    ("ping", ping_source, {"execution_status": None}),
    ("dns_query", query_source, {"ip_address": "bogus"}),
    ("dns_query", latency_source, {}),
    ("dns_latency", latency_source, {"answer_count": 70000}),
    ("dns_latency", latency_source, {"dns_status": "no error"}),
    ("dns_latency", latency_source, {"dns_latency_ms": -1.0}),
    ("lookup_addresses", addresses_source, {"ipv4_addresses": ["2001:db8::1"]}),
    ("lookup_addresses", addresses_source, {"ipv4_addresses": ("1.1.1.1",)}),
    ("lookup_addresses", addresses_source, {"ipv6_addresses": None}),
]


def assert_only_operation_is_invalid(harness, snapshot, name):
    assert harness.calls == DEFAULT_CALLS
    expected_invalid_count = 0
    for default_call in DEFAULT_CALLS:
        if default_call[0] == name:
            expected_invalid_count += 1
    invalid_count = 0
    for r in sections(snapshot):
        if r.status is S.FAILED:
            invalid_count += 1
            assert issue_pairs(r) == [("invalid_result", None)]
            assert r.value is None and r.duration_seconds == MONOTONIC_STEP
        else:
            assert r.status is S.COMPLETED
    assert invalid_count == expected_invalid_count


@pytest.mark.parametrize(("name", "value"), INVALID_VALUES, ids=range(len(INVALID_VALUES)))
def test_invalid_observation_becomes_invalid_result_with_timing(harness, name, value):
    harness.returns(name, value)

    snapshot = diagnostic_service.collect_diagnostic_snapshot()

    assert_only_operation_is_invalid(harness, snapshot, name)


@pytest.mark.parametrize(
    ("name", "source", "fields"), INVALID_TARGET_OBSERVATIONS, ids=range(len(INVALID_TARGET_OBSERVATIONS)),
)
def test_invalid_target_observation_becomes_invalid_result_with_timing(harness, name, source, fields):

    def invalid_observation(target):
        return source(target, **fields)

    harness.behaviors[name] = invalid_observation

    snapshot = diagnostic_service.collect_diagnostic_snapshot()

    assert_only_operation_is_invalid(harness, snapshot, name)


def test_non_linux_marks_requested_operations_unsupported_and_runs_nothing(harness, subprocess_run):
    harness.linux = False

    snapshot = diagnostic_service.collect_diagnostic_snapshot(include_interfaces=False, include_dns_latency=False)

    assert harness.calls == []
    subprocess_run.assert_not_called()
    for result in sections(snapshot):
        if result.operation_id in ("interfaces", "dns.latency"):
            assert_not_performed(result, S.NOT_COLLECTED, "not_requested")
        else:
            assert_not_performed(result, S.UNSUPPORTED, "unsupported_platform")
    assert len(snapshot.pings) == 4 and len(snapshot.dns_addresses) == 4
    assert snapshot.started_at == BASE_TIME and snapshot.duration_seconds == MONOTONIC_STEP


@pytest.mark.parametrize(("platform", "expected"), [
    ("linux", True), ("linux2", True), ("darwin", False), ("win32", False), ("freebsd14", False), ("", False),
])
def test_is_linux_follows_sys_platform(monkeypatch, platform, expected):
    monkeypatch.setattr(snapshot_collector.sys, "platform", platform)

    assert snapshot_collector._is_linux() is expected


def test_every_attempted_operation_has_its_own_timing(harness):
    snapshot = diagnostic_service.collect_diagnostic_snapshot()

    results = sections(snapshot)
    # Wall ticks: snapshot start, then two per operation, then snapshot end.
    for index, result in enumerate(results):
        assert result.started_at == BASE_TIME + WALL_STEP * (1 + 2 * index)
        assert result.finished_at == BASE_TIME + WALL_STEP * (2 + 2 * index)
        assert result.duration_seconds == MONOTONIC_STEP
    assert snapshot.started_at == BASE_TIME
    assert snapshot.finished_at == BASE_TIME + WALL_STEP * (1 + 2 * len(results))
    assert snapshot.duration_seconds == (1 + 2 * len(results)) * MONOTONIC_STEP
    for r in results:
        assert r.started_at.tzinfo is timezone.utc


def test_duration_comes_from_the_monotonic_clock_when_the_wall_clock_goes_backwards(harness):
    harness.wall_direction = -1

    snapshot = diagnostic_service.collect_diagnostic_snapshot()

    assert snapshot.finished_at < snapshot.started_at
    assert snapshot.duration_seconds > 0
    for r in sections(snapshot):
        assert r.finished_at < r.started_at and r.duration_seconds == MONOTONIC_STEP


def test_snapshot_id_is_requested_once_per_collection(monkeypatch, harness):
    ids = ["3f2b8c1e-9d4a-4b6e-8f10-2a7c5d9e1b34", "7a1d2c3b-4e5f-4a6b-9c8d-0e1f2a3b4c5d"]
    monkeypatch.setattr(snapshot_collector, "_new_snapshot_id", Mock(side_effect=ids))

    first = diagnostic_service.collect_diagnostic_snapshot()
    second = diagnostic_service.collect_diagnostic_snapshot()

    assert first.snapshot_id != second.snapshot_id


def test_real_helpers_return_random_uuid_utc_time_and_a_monotonic_float():
    first = snapshot_collector._new_snapshot_id()
    second = snapshot_collector._new_snapshot_id()
    before = snapshot_collector._monotonic()
    after = snapshot_collector._monotonic()
    now = snapshot_collector._utc_now()

    assert first != second
    assert uuid.UUID(first).version == 4 and str(uuid.UUID(first)) == first
    assert isinstance(before, float) and after >= before
    assert now.tzinfo is timezone.utc


def test_collection_with_real_clocks_and_ids_builds_a_valid_snapshot(monkeypatch, harness):
    for name, function in REAL_HELPERS.items():
        monkeypatch.setattr(snapshot_collector, name, function)

    snapshot = diagnostic_service.collect_diagnostic_snapshot(ping_targets=("gateway",), address_hostnames=())

    snapshot.validate()
    assert snapshot.duration_seconds >= 0
    assert uuid.UUID(snapshot.snapshot_id).version == 4


def test_snapshot_values_are_detached_from_the_source_objects(harness):
    sources = {"routing": routing_source(), "interfaces": interfaces_source(), "sockets": sockets_source(),
               "ping": {}, "address": {}}
    harness.returns("routing", sources["routing"])
    harness.returns("interfaces", sources["interfaces"])
    harness.returns("sockets", sources["sockets"])

    def remembered_ping(alias):
        if alias not in sources["ping"]:
            sources["ping"][alias] = ping_source(alias)
        return sources["ping"][alias]

    def remembered_addresses(host):
        if host not in sources["address"]:
            sources["address"][host] = addresses_source(host)
        return sources["address"][host]

    harness.behaviors["ping"] = remembered_ping
    harness.behaviors["lookup_addresses"] = remembered_addresses

    snapshot = diagnostic_service.collect_diagnostic_snapshot()
    expected = diagnostic_service.collect_diagnostic_snapshot()

    sources["routing"].routes.append("tampered")
    sources["routing"].hostname = "tampered"
    sources["interfaces"][0].device = "tampered"
    sources["interfaces"].append(NetworkInterface())
    sources["sockets"].sockets[0].local_port = "9"
    sources["sockets"].sockets.clear()
    sources["ping"]["gateway"].avg_rtt_ms = 999.0
    sources["address"]["yle.fi"].ipv4_addresses.append("6.6.6.6")
    sources["address"]["yle.fi"].ipv6_addresses.clear()

    assert snapshot.routing.value == expected.routing.value
    assert snapshot.routing.value.routes == ["default via 192.168.1.1 dev eth0"]
    assert snapshot.interfaces.value == interfaces_source()
    assert snapshot.listening_sockets.value == sockets_source().sockets
    assert snapshot.pings[1].value.avg_rtt_ms == 2.0
    assert snapshot.dns_addresses[3].value == addresses_source("yle.fi")
    snapshot.validate()


def test_two_snapshots_share_no_mutable_objects(harness):
    legacy = {"routing": routing_source(), "interfaces": interfaces_source(), "sockets": sockets_source()}
    for name, value in legacy.items():
        harness.returns(name, value)

    first = diagnostic_service.collect_diagnostic_snapshot()
    second = diagnostic_service.collect_diagnostic_snapshot()

    assert first is not second and first.routing is not second.routing
    assert first.routing.value is not second.routing.value
    assert first.routing.value.routes is not second.routing.value.routes
    assert first.interfaces.value is not second.interfaces.value
    assert first.interfaces.value[0] is not second.interfaces.value[0]
    assert first.listening_sockets.value[0] is not second.listening_sockets.value[0]
    assert first.dns_addresses[0].value.ipv4_addresses is not second.dns_addresses[0].value.ipv4_addresses
    first.interfaces.value.clear()
    assert len(second.interfaces.value) == 2


def test_error_text_raw_output_and_analysis_are_not_copied(harness):

    def ping_with_text(alias):
        return ping_source(
            alias, error="boom", raw_output="64 bytes \x1b[31m", latency_analysis="OK", rtt_range_analysis="Good",
        )

    def query_with_text(host):
        return query_source(host, error="getent says no")

    def latency_with_text(host):
        return latency_source(
            host, error="dig says no", latency_analysis=LatencyAnalysis(latency_ms=12.5, status="OK"),
        )

    def addresses_with_text(host):
        return addresses_source(host, error="resolver text")

    harness.behaviors["ping"] = ping_with_text
    harness.behaviors["dns_query"] = query_with_text
    harness.behaviors["dns_latency"] = latency_with_text
    harness.behaviors["lookup_addresses"] = addresses_with_text

    snapshot = diagnostic_service.collect_diagnostic_snapshot()

    ping = snapshot.pings[0].value
    assert (ping.error, ping.raw_output, ping.latency_analysis, ping.rtt_range_analysis) == (None, "", None, None)
    assert snapshot.dns_query.value.error is None
    assert snapshot.dns_latency.value.error is None and snapshot.dns_latency.value.latency_analysis is None
    assert snapshot.dns_addresses[0].value.error is None
    for r in sections(snapshot):
        assert r.status is S.COMPLETED


def test_collection_prints_nothing_and_starts_no_process(harness, subprocess_run, system_command, capsys):
    diagnostic_service.collect_diagnostic_snapshot()

    captured = capsys.readouterr()
    assert captured.out == "" and captured.err == ""
    subprocess_run.assert_not_called()
    system_command.assert_not_called()


@pytest.mark.parametrize("hostname", ["bad host", "-x", "a/b", "exämple.com", "a" * 255, "a\n"])
def test_structure_check_rejects_hostnames_even_if_host_validation_is_bypassed(harness, monkeypatch, hostname):
    monkeypatch.setattr(snapshot_collector, "validate_host", Mock(return_value=None))

    with pytest.raises(ValidationError):
        diagnostic_service.collect_diagnostic_snapshot(dns_hostname=hostname)
    with pytest.raises(ValidationError):
        diagnostic_service.collect_diagnostic_snapshot(address_hostnames=(hostname,))

    assert harness.calls == []


def test_ping_count_above_the_json_safe_range_is_invalid_result_and_snapshot_still_exports(harness):

    def ping_with_unsafe_gateway_count(alias):
        if alias == "gateway":
            return ping_source(alias, packets_sent=2**53, packets_received=0)
        return ping_source(alias, packets_sent=4, packets_received=4)

    harness.behaviors["ping"] = ping_with_unsafe_gateway_count

    snapshot = diagnostic_service.collect_diagnostic_snapshot()

    gateway = snapshot.pings[1]
    assert gateway.status is S.FAILED and gateway.value is None
    assert issue_pairs(gateway) == [("invalid_result", None)]
    assert snapshot.pings[0].status is S.COMPLETED
    data = snapshot_to_dict(snapshot)
    assert json.loads(json.dumps(data, allow_nan=False)) == data


def test_default_snapshot_does_not_collect_optional_system_information(harness, monkeypatch):
    collect = Mock(side_effect=AssertionError("System information collection requires opt-in"))
    monkeypatch.setattr(snapshot_collector, "collect_system_info", collect)

    snapshot = diagnostic_service.collect_diagnostic_snapshot()

    assert snapshot.system_info is None
    assert harness.calls == DEFAULT_CALLS
    collect.assert_not_called()


def test_system_only_snapshot_preserves_partial_values_and_issues(harness, monkeypatch, subprocess_run):
    issue = SystemInfoIssue("os_release", "permission_denied")
    observation = SystemInfo(operating_system="Linux", architecture="x86_64", issues=(issue,))
    collect = Mock(return_value=observation)
    monkeypatch.setattr(snapshot_collector, "collect_system_info", collect)

    snapshot = diagnostic_service.collect_diagnostic_snapshot(
        ping_targets=(), address_hostnames=(), include_routing=False, include_interfaces=False,
        include_listening_sockets=False, include_dns_query=False, include_dns_latency=False,
        include_system_info=True,
    )

    assert snapshot.system_info == observation
    assert snapshot.system_info.issues == (issue,)
    assert harness.calls == []
    collect.assert_called_once_with()
    subprocess_run.assert_not_called()


def test_invalid_opt_in_type_is_rejected_before_collection(harness, monkeypatch):
    collect = Mock(side_effect=AssertionError("Invalid request must not collect system information"))
    monkeypatch.setattr(snapshot_collector, "collect_system_info", collect)

    with pytest.raises(ValidationError):
        diagnostic_service.collect_diagnostic_snapshot(include_system_info=1)

    assert harness.calls == []
    collect.assert_not_called()


def test_system_info_opt_in_preserves_unsupported_status_without_reading_files(harness, monkeypatch, subprocess_run):
    harness.linux = False
    monkeypatch.setattr(system_collector, "_is_linux", Mock(return_value=False))
    reader = Mock(side_effect=AssertionError("Unsupported platform must not read files"))
    monkeypatch.setattr(system_collector, "_read_os_release", reader)

    snapshot = diagnostic_service.collect_diagnostic_snapshot(include_system_info=True)

    assert snapshot.system_info == SystemInfo(issues=(SystemInfoIssue("system", "unsupported_platform"),))
    assert harness.calls == []
    reader.assert_not_called()
    subprocess_run.assert_not_called()
