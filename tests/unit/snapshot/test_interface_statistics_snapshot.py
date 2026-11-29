"""Tests for phase 14C.6: interface statistics from `ip -j -s link show`."""

import subprocess
from dataclasses import replace
from datetime import datetime, timezone
from unittest.mock import Mock

import pytest

from network_diagnostic import diagnostic_service
from network_diagnostic.diagnostics.interfaces import collector as interfaces_collector
from network_diagnostic.diagnostics.interfaces.models import (
    InterfaceStatistics, InterfaceStatisticsReport, MAX_COUNTER_VALUE, STATISTICS_SOURCES,
    TrafficCounters,
)
from network_diagnostic.diagnostics.system.models import SystemInfo
from network_diagnostic.infrastructure import command_runner
from network_diagnostic.snapshot import collector as snapshot_collector
from network_diagnostic.snapshot import interpretation
from network_diagnostic.snapshot.models import CollectionIssue, CollectionResult
from network_diagnostic.snapshot.serialization import snapshot_to_dict
from network_diagnostic.snapshot.status import (
    COLLECTION_ISSUE_MESSAGES, COLLECTION_SOURCES, CollectionStatus, INTERFACE_STATISTICS_FIELDS,
)


S = CollectionStatus


MAX_COUNTER = 2**64 - 1


COMMAND = ["ip", "-j", "-s", "link", "show"]


REALISTIC_OUTPUT = """[
 {"ifindex":1,"ifname":"lo","flags":["LOOPBACK","UP","LOWER_UP"],"mtu":65536,"qdisc":"noqueue",
  "operstate":"UNKNOWN","linkmode":"DEFAULT","group":"default","txqlen":1000,"link_type":"loopback",
  "address":"00:00:00:00:00:00","broadcast":"00:00:00:00:00:00",
  "stats64":{"rx":{"bytes":123456,"packets":1500,"errors":0,"dropped":0,"over_errors":0,"multicast":0},
             "tx":{"bytes":123456,"packets":1500,"errors":0,"dropped":0,"carrier_errors":0,"collisions":0}}},
 {"ifindex":2,"ifname":"enp3s0","flags":["BROADCAST","MULTICAST","UP","LOWER_UP"],"mtu":1500,
  "qdisc":"fq_codel","operstate":"UP","group":"default","txqlen":1000,"link_type":"ether",
  "address":"aa:bb:cc:dd:ee:ff","broadcast":"ff:ff:ff:ff:ff:ff",
  "stats64":{"rx":{"bytes":18446744073709551615,"packets":98765432,"errors":2,"dropped":3,
                   "over_errors":0,"multicast":1234,"length_errors":0},
             "tx":{"bytes":5555555555,"packets":4444444,"errors":0,"dropped":0,
                   "carrier_errors":0,"collisions":0}}},
 {"ifindex":3,"ifname":"wlp2s0","flags":["BROADCAST","MULTICAST"],"mtu":1500,
  "qdisc":"noqueue","operstate":"DOWN","group":"default","txqlen":1000,"link_type":"ether",
  "address":"11:22:33:44:55:66","broadcast":"ff:ff:ff:ff:ff:ff",
  "stats64":{"rx":{"bytes":0,"packets":0,"errors":0,"dropped":0},
             "tx":{"bytes":0,"packets":0,"errors":0,"dropped":0}}},
 {"ifindex":4,"ifname":"br0","flags":["BROADCAST","MULTICAST","UP"],"mtu":1500,
  "qdisc":"noqueue","operstate":"LOWERLAYERDOWN","group":"default","txqlen":1000,"link_type":"ether",
  "address":"de:ad:be:ef:00:01","broadcast":"ff:ff:ff:ff:ff:ff",
  "stats64":{"rx":{"bytes":10,"packets":1,"errors":0,"dropped":0},
             "tx":{"bytes":20,"packets":2,"errors":0,"dropped":0}}},
 {"ifindex":5,"ifname":"veth1a2b","link":"eth0","flags":["BROADCAST","MULTICAST","UP","LOWER_UP"],"mtu":1500,
  "qdisc":"noqueue","operstate":"UP","group":"default","txqlen":0,"link_type":"ether",
  "address":"fe:ed:fa:ce:00:02","broadcast":"ff:ff:ff:ff:ff:ff","link_netnsid":0,
  "stats64":{"rx":{"bytes":77,"packets":7,"errors":0,"dropped":0},
             "tx":{"bytes":88,"packets":8,"errors":0,"dropped":0}}}
]"""


STATISTICS_ONLY = {
    "ping_targets": (), "address_hostnames": (), "include_routing": False, "include_interfaces": False,
    "include_listening_sockets": False, "include_dns_query": False, "include_dns_latency": False,
    "include_interface_statistics": True,
}


CLOCK_START = 1000.0


BASE_TIME = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)


def issue_pairs(result):
    pairs = []
    for item in result.issues:
        pairs.append((item.code, item.field))
    return pairs


def test_model_constants():
    assert INTERFACE_STATISTICS_FIELDS == ("interfaces", "fields")
    assert COLLECTION_SOURCES["interface_statistics"] == "ip_link_statistics"
    assert MAX_COUNTER_VALUE == 2**64 - 1
    assert STATISTICS_SOURCES == ("stats64", "stats")


def test_programming_errors_are_not_caught(monkeypatch):
    monkeypatch.setattr(snapshot_collector, "_is_linux", Mock(return_value=True))

    def broken(arguments, **options):
        raise KeyError("bug")

    monkeypatch.setattr(interfaces_collector, "run_command", broken)

    with pytest.raises(KeyError):
        diagnostic_service.collect_diagnostic_snapshot(**STATISTICS_ONLY)


def test_statistics_are_collected_after_dns_configuration_and_before_pings(monkeypatch):
    monkeypatch.setattr(snapshot_collector, "_is_linux", Mock(return_value=True))
    order = []

    def label(name, value):
        def call(*arguments, **options):
            order.append(name)
            return value
        return call

    monkeypatch.setattr(snapshot_collector, "get_routing_snapshot", label("routing", None))
    monkeypatch.setattr(snapshot_collector, "get_network_interfaces", label("interfaces", []))
    monkeypatch.setattr(snapshot_collector, "get_listening_ports", label("sockets", None))
    monkeypatch.setattr(snapshot_collector, "get_local_ip_configuration", label("local", None))
    monkeypatch.setattr(snapshot_collector, "get_dns_configuration", label("dns_configuration", None))
    monkeypatch.setattr(
        snapshot_collector, "get_interface_statistics", label("statistics", InterfaceStatisticsReport()),
    )
    monkeypatch.setattr(snapshot_collector, "run_ping_diagnostic", label("ping", None))

    diagnostic_service.collect_diagnostic_snapshot(
        ping_targets=("internet",), address_hostnames=(), include_dns_query=False, include_dns_latency=False,
        include_local_addresses=True, include_dns_configuration=True, include_interface_statistics=True,
    )

    assert order == ["routing", "interfaces", "sockets", "local", "dns_configuration", "statistics", "ping"]


class FakeClock:
    def __init__(self):
        self.now = CLOCK_START

    def monotonic(self):
        return self.now


def install_clock(monkeypatch, command_cost):
    """Fake clock, fake runner seams and a Linux platform; returns the clock and the started commands."""
    clock = FakeClock()
    started = []

    def remaining(deadline):
        return deadline - clock.now

    def run(arguments, **options):
        started.append((list(arguments), options["timeout"]))
        if command_cost > options["timeout"]:
            clock.now += options["timeout"]
            raise subprocess.TimeoutExpired(arguments, options["timeout"])
        clock.now += command_cost
        return subprocess.CompletedProcess(arguments, 0, REALISTIC_OUTPUT, "")

    monkeypatch.setattr(command_runner, "_remaining_seconds", remaining)
    monkeypatch.setattr(command_runner, "_run_bounded", run)
    monkeypatch.setattr(snapshot_collector, "_monotonic", clock.monotonic)
    monkeypatch.setattr(snapshot_collector, "_is_linux", Mock(return_value=True))
    return clock, started


def test_budget_exhausted_before_the_command_starts_no_command(monkeypatch):
    clock, started = install_clock(monkeypatch, 1.0)

    def slow_system_info():
        clock.now += 6.0
        return SystemInfo(operating_system="Linux")

    monkeypatch.setattr(snapshot_collector, "collect_system_info", slow_system_info)

    snapshot = diagnostic_service.collect_diagnostic_snapshot(
        **dict(STATISTICS_ONLY, include_system_info=True), time_budget=5.0,
    )

    result = snapshot.interface_statistics
    assert result.status is S.NOT_COLLECTED
    assert issue_pairs(result) == [("time_budget_exhausted", None)]
    assert result.value is None
    assert result.started_at is None
    assert started == []
    assert snapshot.time_budget_exhausted is True


def test_budget_limited_timeout_is_time_budget_interrupted(monkeypatch):
    clock, started = install_clock(monkeypatch, 50.0)

    snapshot = diagnostic_service.collect_diagnostic_snapshot(**STATISTICS_ONLY, time_budget=3.0)

    result = snapshot.interface_statistics
    assert result.status is S.TIMEOUT
    assert issue_pairs(result) == [("time_budget_interrupted", None)]
    assert started == [(COMMAND, 3.0)]
    assert snapshot.time_budget_exhausted is True


def test_command_that_fits_in_the_budget_completes(monkeypatch):
    clock, started = install_clock(monkeypatch, 1.0)

    snapshot = diagnostic_service.collect_diagnostic_snapshot(**STATISTICS_ONLY, time_budget=30.0)

    assert snapshot.interface_statistics.status is S.COMPLETED
    assert started == [(COMMAND, 10)]
    assert snapshot.time_budget_exhausted is False


def test_without_a_budget_a_slow_command_gets_the_normal_timeout(monkeypatch):
    clock, started = install_clock(monkeypatch, 50.0)

    snapshot = diagnostic_service.collect_diagnostic_snapshot(**STATISTICS_ONLY)

    assert snapshot.interface_statistics.status is S.TIMEOUT
    assert issue_pairs(snapshot.interface_statistics) == [("command_timeout", None)]
    assert started == [(COMMAND, 10)]


def test_command_timeout_smaller_than_the_budget_is_a_command_timeout(monkeypatch):
    clock, started = install_clock(monkeypatch, 50.0)

    snapshot = diagnostic_service.collect_diagnostic_snapshot(**STATISTICS_ONLY, time_budget=100.0)

    assert issue_pairs(snapshot.interface_statistics) == [("command_timeout", None)]
    assert started == [(COMMAND, 10)]
    assert snapshot.time_budget_exhausted is False


def issue(field_name, code="parsing_failed"):
    return CollectionIssue(code, COLLECTION_ISSUE_MESSAGES[code], field_name)


def make_result(value, status=S.COMPLETED, issues=()):
    return CollectionResult(
        operation_id="interface_statistics", source="ip_link_statistics", target=None,
        status=status, value=value, issues=issues,
        started_at=BASE_TIME, finished_at=BASE_TIME, duration_seconds=0.0,
    )


def valid_item(**changes):
    item = InterfaceStatistics(
        interface_index=1, interface_name="eth0", mtu=1500, operational_state="UP",
        administrative_up=True, lower_up=True, rx=TrafficCounters(1, 2, 3, 4), tx=TrafficCounters(5, 6, 7, 8),
        statistics_source="stats64",
    )
    return replace(item, **changes)


def report_with(item=None, **report_changes):
    if item is None:
        item = valid_item()
    return replace(InterfaceStatisticsReport(interfaces=[item]), **report_changes)


def test_a_valid_result_is_accepted():
    assert make_result(report_with()).status is S.COMPLETED


def test_the_stats_source_is_accepted():
    assert make_result(report_with(valid_item(statistics_source="stats"))).status is S.COMPLETED


def test_an_item_without_optional_values_is_accepted():
    item = InterfaceStatistics(interface_index=3, interface_name="lo")

    assert make_result(report_with(item)).status is S.COMPLETED


def test_extreme_valid_values_are_accepted():
    item = valid_item(mtu=2**31 - 1, rx=TrafficCounters(MAX_COUNTER, 0, 0, MAX_COUNTER), interface_index=2**31 - 1)

    assert make_result(report_with(item)).status is S.COMPLETED


def test_statistics_result_has_no_target():
    with pytest.raises(ValueError):
        CollectionResult(
            operation_id="interface_statistics", source="ip_link_statistics", target="eth0",
            status=S.COMPLETED, value=InterfaceStatisticsReport(),
        )


def test_wrong_source_is_rejected():
    with pytest.raises(ValueError):
        CollectionResult(
            operation_id="interface_statistics", source="ip_address_table", target=None,
            status=S.COMPLETED, value=InterfaceStatisticsReport(),
        )


@pytest.mark.parametrize("value", [None, [], {}, "x", InterfaceStatistics()])
def test_value_must_be_an_interface_statistics_report(value):
    with pytest.raises(ValueError):
        make_result(value)


@pytest.mark.parametrize("changes", [
    {"interface_index": 0}, {"interface_index": -1}, {"interface_index": True}, {"interface_index": "1"},
    {"interface_index": 2**31 + 2**53}, {"interface_name": None}, {"interface_name": ""},
    {"interface_name": "a/b"}, {"interface_name": "eth\n0"}, {"interface_name": "-x"},
    {"interface_name": "a" * 16},
    {"mtu": 0}, {"mtu": -1}, {"mtu": 2**31}, {"mtu": True}, {"mtu": "1500"}, {"mtu": 1500.0},
    {"operational_state": ""}, {"operational_state": "up"}, {"operational_state": "A" * 33},
    {"operational_state": 5}, {"operational_state": "UP\n"},
    {"administrative_up": 1}, {"administrative_up": "yes"}, {"lower_up": 0}, {"lower_up": "no"},
    {"statistics_source": "stats32"}, {"statistics_source": ""}, {"statistics_source": 64},
    {"statistics_source": None},
    {"rx": "counters"}, {"tx": {"bytes": 1}},
    {"rx": TrafficCounters(bytes=-1)}, {"rx": TrafficCounters(packets=2**64)},
    {"tx": TrafficCounters(errors=True)}, {"tx": TrafficCounters(dropped=1.5)},
    {"rx": TrafficCounters(bytes="1")},
    {"invalid_field_count": None}, {"invalid_field_count": -1}, {"invalid_field_count": True},
    {"invalid_field_count": "0"},
])
def test_invalid_item_fields_are_rejected(changes):
    with pytest.raises(ValueError):
        make_result(report_with(valid_item(**changes)))


@pytest.mark.parametrize("changes", [
    {"statistics_source": None, "rx": None, "tx": TrafficCounters(bytes=1)},
    {"statistics_source": None, "rx": TrafficCounters(bytes=1), "tx": None},
])
def test_counters_require_a_statistics_source(changes):
    with pytest.raises(ValueError):
        make_result(report_with(valid_item(**changes)))


def test_no_source_and_no_counters_is_accepted():
    item = valid_item(statistics_source=None, rx=None, tx=None)

    assert make_result(report_with(item)).status is S.COMPLETED


def test_a_source_without_counters_is_accepted():
    item = valid_item(rx=None, tx=None)

    assert make_result(report_with(item)).status is S.COMPLETED


def test_duplicate_interface_indexes_are_rejected():
    first = valid_item(interface_index=1, interface_name="eth0")
    second = valid_item(interface_index=1, interface_name="eth1")

    with pytest.raises(ValueError):
        make_result(InterfaceStatisticsReport(interfaces=[first, second]))


@pytest.mark.parametrize("report", [
    InterfaceStatisticsReport(interfaces=(), rejected_interface_count=0),
    InterfaceStatisticsReport(interfaces=[], rejected_interface_count=-1),
    InterfaceStatisticsReport(interfaces=[], rejected_interface_count=True),
    InterfaceStatisticsReport(interfaces=[], rejected_interface_count=None),
    InterfaceStatisticsReport(interfaces=["eth0"], rejected_interface_count=0),
    InterfaceStatisticsReport(interfaces=[TrafficCounters()], rejected_interface_count=0),
])
def test_invalid_report_fields_are_rejected(report):
    with pytest.raises(ValueError):
        make_result(report)


def test_completed_result_with_a_rejected_interface_is_rejected():
    with pytest.raises(ValueError):
        make_result(InterfaceStatisticsReport(rejected_interface_count=1))


def test_completed_result_with_an_invalid_field_is_rejected():
    with pytest.raises(ValueError):
        make_result(report_with(valid_item(invalid_field_count=1)))


@pytest.mark.parametrize("field_name", INTERFACE_STATISTICS_FIELDS)
def test_both_issue_fields_are_valid_issue_fields(field_name):
    assert issue(field_name).field == field_name


def test_partial_result_needs_issues_that_match_the_rejected_entries():
    rejected = report_with(rejected_interface_count=1)

    assert make_result(rejected, S.PARTIAL, (issue("interfaces"),)).status is S.PARTIAL
    with pytest.raises(ValueError):
        make_result(rejected, S.PARTIAL, (issue("fields"),))
    with pytest.raises(ValueError):
        make_result(rejected, S.PARTIAL, ())
    with pytest.raises(ValueError):
        make_result(rejected, S.PARTIAL, (issue("interfaces"), issue("fields")))


def test_partial_result_with_invalid_fields_needs_the_fields_issue():
    value = report_with(valid_item(invalid_field_count=2))

    assert make_result(value, S.PARTIAL, (issue("fields"),)).status is S.PARTIAL
    with pytest.raises(ValueError):
        make_result(value, S.PARTIAL, (issue("interfaces"),))


def test_partial_result_with_both_parts_needs_both_issues():
    value = report_with(valid_item(invalid_field_count=1), rejected_interface_count=1)

    assert make_result(value, S.PARTIAL, (issue("interfaces"), issue("fields"))).status is S.PARTIAL
    with pytest.raises(ValueError):
        make_result(value, S.PARTIAL, (issue("fields"),))


def test_partial_result_without_rejected_or_invalid_entries_is_rejected():
    with pytest.raises(ValueError):
        make_result(report_with(), S.PARTIAL, (issue("interfaces"),))


def test_partial_result_must_keep_a_valid_interface():
    value = InterfaceStatisticsReport(interfaces=[], rejected_interface_count=2)

    with pytest.raises(ValueError):
        make_result(value, S.PARTIAL, (issue("interfaces"),))


def test_partial_issue_with_another_code_than_parsing_failed_is_rejected():
    value = report_with(rejected_interface_count=1)

    with pytest.raises(ValueError):
        make_result(value, S.PARTIAL, (issue("interfaces", "measurement_failed"),))


def test_snapshot_without_interface_statistics_is_valid(monkeypatch):
    monkeypatch.setattr(snapshot_collector, "_is_linux", Mock(return_value=True))
    snapshot = diagnostic_service.collect_diagnostic_snapshot(
        **dict(STATISTICS_ONLY, include_interface_statistics=False),
    )

    old_style = replace(snapshot, interface_statistics=None)
    old_style.validate()

    assert old_style.interface_statistics is None


def collect_legacy(monkeypatch, legacy):
    monkeypatch.setattr(snapshot_collector, "get_interface_statistics", Mock(return_value=legacy))
    return diagnostic_service.collect_diagnostic_snapshot(
        ping_targets=(), address_hostnames=(), include_routing=False, include_interfaces=False,
        include_listening_sockets=False, include_dns_query=False, include_dns_latency=False,
        include_interface_statistics=True,
    )


@pytest.mark.parametrize("legacy", [
    None,
    [],
    InterfaceStatisticsReport(interfaces=("not", "a", "list")),
    InterfaceStatisticsReport(interfaces=["not an interface"]),
    InterfaceStatisticsReport(interfaces=[InterfaceStatistics(interface_index=1, interface_name="eth0", rx="bad")]),
    InterfaceStatisticsReport(interfaces=[InterfaceStatistics(interface_index=1, interface_name="eth0", tx=5)]),
    InterfaceStatisticsReport(interfaces=[
        InterfaceStatistics(interface_index=1, interface_name="eth0", invalid_field_count=None),
    ]),
    InterfaceStatisticsReport(interfaces=[InterfaceStatistics(interface_index=0, interface_name="eth0")]),
])
def test_invalid_legacy_objects_become_invalid_result(legacy, monkeypatch):
    snapshot = collect_legacy(monkeypatch, legacy)

    assert snapshot.interface_statistics.status is S.FAILED
    assert snapshot.interface_statistics.value is None
    assert issue_pairs(snapshot.interface_statistics) == [("invalid_result", None)]


def test_legacy_value_is_copied_not_shared(monkeypatch):
    legacy = InterfaceStatisticsReport(interfaces=[
        InterfaceStatistics(
            interface_index=1, interface_name="eth0", rx=TrafficCounters(bytes=1), statistics_source="stats64",
        ),
    ])

    snapshot = collect_legacy(monkeypatch, legacy)

    value = snapshot.interface_statistics.value
    assert value == legacy
    assert value is not legacy
    assert value.interfaces[0] is not legacy.interfaces[0]
    assert value.interfaces[0].rx is not legacy.interfaces[0].rx


def test_legacy_rejected_count_gives_partial(monkeypatch):
    legacy = InterfaceStatisticsReport(
        interfaces=[InterfaceStatistics(interface_index=1, interface_name="eth0")], rejected_interface_count=2,
    )

    snapshot = collect_legacy(monkeypatch, legacy)

    assert snapshot.interface_statistics.status is S.PARTIAL
    assert issue_pairs(snapshot.interface_statistics) == [("parsing_failed", "interfaces")]


def test_legacy_invalid_fields_only_without_interfaces_is_a_failure(monkeypatch):
    snapshot = collect_legacy(monkeypatch, InterfaceStatisticsReport(rejected_interface_count=1))

    assert snapshot.interface_statistics.status is S.FAILED
    assert issue_pairs(snapshot.interface_statistics) == [("parsing_failed", None)]


def test_v2_not_requested_section_is_exported_without_a_value(monkeypatch):
    monkeypatch.setattr(snapshot_collector, "_is_linux", Mock(return_value=True))
    snapshot = diagnostic_service.collect_diagnostic_snapshot(
        **dict(STATISTICS_ONLY, include_interface_statistics=False),
    )

    result = snapshot_to_dict(snapshot, schema_version=2)["interface_statistics"]

    assert result["status"] == "not_collected"
    assert result["value"] is None
    codes = []
    for item in result["issues"]:
        codes.append(item["code"])
    assert codes == ["not_requested"]


@pytest.mark.parametrize("counter", [-1, 2**64, True, 1.5, "5"])
def test_export_refuses_an_invalid_counter_in_a_hand_built_value(counter):
    item = valid_item()
    item.rx = TrafficCounters(bytes=counter)
    value = InterfaceStatisticsReport(interfaces=[item])
    from network_diagnostic.snapshot import serialization

    with pytest.raises(ValueError):
        serialization._interface_statistics(value)


@pytest.mark.parametrize("administrative_up, lower_up", [(True, None), (None, True), (False, None), (None, False)])
def test_a_flag_pair_with_one_none_is_rejected_by_the_model(administrative_up, lower_up):
    item = valid_item(administrative_up=administrative_up, lower_up=lower_up)

    with pytest.raises(ValueError):
        make_result(report_with(item))


@pytest.mark.parametrize("administrative_up, lower_up", [
    (None, None), (True, True), (True, False), (False, True), (False, False),
])
def test_a_flag_pair_that_is_both_none_or_both_bool_is_accepted(administrative_up, lower_up):
    item = valid_item(administrative_up=administrative_up, lower_up=lower_up)

    assert make_result(report_with(item)).status is S.COMPLETED


def test_copy_counters_keeps_none_and_copies_counters():
    assert interpretation._copy_counters(None) is None
    original = TrafficCounters(bytes=1)
    copied = interpretation._copy_counters(original)
    assert copied == TrafficCounters(bytes=1)
    assert copied is not original
