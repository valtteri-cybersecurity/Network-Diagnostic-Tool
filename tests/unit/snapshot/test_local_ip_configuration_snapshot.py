"""Tests for phase 14C.4: local IP configuration from `ip -j address show`."""

import subprocess
from dataclasses import replace
from datetime import datetime, timezone
from unittest.mock import Mock

import pytest

from network_diagnostic import diagnostic_service
from network_diagnostic.diagnostics.interfaces import collector as interfaces_collector
from network_diagnostic.diagnostics.interfaces.models import (
    InterfaceAddresses, LOCAL_ADDRESS_FLAGS, LocalAddress, LocalIpConfiguration,
)
from network_diagnostic.diagnostics.system.models import SystemInfo
from network_diagnostic.infrastructure import command_runner
from network_diagnostic.snapshot import collector as snapshot_collector
from network_diagnostic.snapshot.models import CollectionIssue, CollectionResult
from network_diagnostic.snapshot.serialization import snapshot_to_dict
from network_diagnostic.snapshot.status import (
    COLLECTION_ISSUE_MESSAGES, COLLECTION_SOURCES, CollectionStatus, LOCAL_ADDRESS_FIELDS,
)


S = CollectionStatus


REALISTIC_OUTPUT = """[
 {"ifindex":1,"ifname":"lo","flags":["LOOPBACK","UP","LOWER_UP"],"mtu":65536,"qdisc":"noqueue",
  "operstate":"UNKNOWN","group":"default","txqlen":1000,"link_type":"loopback",
  "address":"00:00:00:00:00:00","broadcast":"00:00:00:00:00:00",
  "addr_info":[
   {"family":"inet","local":"127.0.0.1","prefixlen":8,"scope":"host","label":"lo",
    "valid_life_time":4294967295,"preferred_life_time":4294967295},
   {"family":"inet6","local":"::1","prefixlen":128,"scope":"host","noprefixroute":true,
    "valid_life_time":4294967295,"preferred_life_time":4294967295}]},
 {"ifindex":2,"ifname":"enp3s0","flags":["BROADCAST","MULTICAST","UP","LOWER_UP"],"mtu":1500,
  "qdisc":"fq_codel","operstate":"UP","group":"default","txqlen":1000,"link_type":"ether",
  "address":"aa:bb:cc:dd:ee:ff","broadcast":"ff:ff:ff:ff:ff:ff",
  "addr_info":[
   {"family":"inet","local":"192.168.1.23","prefixlen":24,"broadcast":"192.168.1.255",
    "scope":"global","dynamic":true,"noprefixroute":true,"label":"enp3s0",
    "valid_life_time":86391,"preferred_life_time":86391},
   {"family":"inet6","local":"2001:db8:85a3::8a2e:370:7334","prefixlen":64,"scope":"global",
    "temporary":true,"dynamic":true,"valid_life_time":86391,"preferred_life_time":14391},
   {"family":"inet6","local":"fe80::a8bb:ccff:fedd:eeff","prefixlen":64,"scope":"link",
    "noprefixroute":true,"valid_life_time":4294967295,"preferred_life_time":4294967295}]}
]"""


LOCAL_ONLY = {
    "ping_targets": (), "address_hostnames": (), "include_routing": False, "include_interfaces": False,
    "include_listening_sockets": False, "include_dns_query": False, "include_dns_latency": False,
    "include_local_addresses": True,
}


CLOCK_START = 1000.0


BASE_TIME = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)


def issue_pairs(result):
    pairs = []
    for item in result.issues:
        pairs.append((item.code, item.field))
    return pairs


def test_model_constants():
    assert LOCAL_ADDRESS_FIELDS == ("interfaces", "addresses")
    assert COLLECTION_SOURCES["local_addresses"] == "ip_address_table"
    assert LOCAL_ADDRESS_FLAGS == (
        "dynamic", "temporary", "deprecated", "tentative", "dadfailed", "secondary", "noprefixroute",
        "mngtmpaddr",
    )


def test_partial_model_result_must_keep_a_valid_interface():
    value = LocalIpConfiguration(interfaces=[], rejected_interface_count=2)

    with pytest.raises(ValueError):
        make_result(value, S.PARTIAL, (issue("interfaces"),))


def test_programming_errors_are_not_caught(monkeypatch):
    monkeypatch.setattr(snapshot_collector, "_is_linux", Mock(return_value=True))

    def broken(arguments, **options):
        raise KeyError("bug")

    monkeypatch.setattr(interfaces_collector, "run_command", broken)

    with pytest.raises(KeyError):
        diagnostic_service.collect_diagnostic_snapshot(**LOCAL_ONLY)


def test_local_addresses_are_collected_after_sockets_and_before_pings(monkeypatch):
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
    monkeypatch.setattr(snapshot_collector, "get_local_ip_configuration", label("local", LocalIpConfiguration()))
    monkeypatch.setattr(snapshot_collector, "run_ping_diagnostic", label("ping", None))

    diagnostic_service.collect_diagnostic_snapshot(
        ping_targets=("internet",), address_hostnames=(), include_dns_query=False, include_dns_latency=False,
        include_local_addresses=True,
    )

    assert order == ["routing", "interfaces", "sockets", "local", "ping"]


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
        **dict(LOCAL_ONLY, include_system_info=True), time_budget=5.0,
    )

    result = snapshot.local_addresses
    assert result.status is S.NOT_COLLECTED
    assert issue_pairs(result) == [("time_budget_exhausted", None)]
    assert result.value is None
    assert result.started_at is None
    assert started == []
    assert snapshot.time_budget_exhausted is True


def test_budget_limited_timeout_is_time_budget_interrupted(monkeypatch):
    clock, started = install_clock(monkeypatch, 50.0)

    snapshot = diagnostic_service.collect_diagnostic_snapshot(**LOCAL_ONLY, time_budget=3.0)

    result = snapshot.local_addresses
    assert result.status is S.TIMEOUT
    assert issue_pairs(result) == [("time_budget_interrupted", None)]
    assert started == [(["ip", "-j", "address", "show"], 3.0)]
    assert snapshot.time_budget_exhausted is True


def test_command_that_fits_in_the_budget_completes(monkeypatch):
    clock, started = install_clock(monkeypatch, 1.0)

    snapshot = diagnostic_service.collect_diagnostic_snapshot(**LOCAL_ONLY, time_budget=30.0)

    assert snapshot.local_addresses.status is S.COMPLETED
    assert started == [(["ip", "-j", "address", "show"], 10)]
    assert snapshot.time_budget_exhausted is False


def test_without_a_budget_a_slow_command_gets_the_normal_timeout(monkeypatch):
    clock, started = install_clock(monkeypatch, 50.0)

    snapshot = diagnostic_service.collect_diagnostic_snapshot(**LOCAL_ONLY)

    assert snapshot.local_addresses.status is S.TIMEOUT
    assert issue_pairs(snapshot.local_addresses) == [("command_timeout", None)]
    assert started == [(["ip", "-j", "address", "show"], 10)]


def issue(field_name, code="parsing_failed"):
    return CollectionIssue(code, COLLECTION_ISSUE_MESSAGES[code], field_name)


def make_result(value, status=S.COMPLETED, issues=()):
    return CollectionResult(
        operation_id="local_addresses", source="ip_address_table", target=None,
        status=status, value=value, issues=issues,
        started_at=BASE_TIME, finished_at=BASE_TIME, duration_seconds=0.0,
    )


def valid_address(**changes):
    return replace(LocalAddress(family=4, address="192.0.2.1", prefix_length=24, scope="global"), **changes)


def configuration_with(address=None, **interface_changes):
    if address is None:
        address = valid_address()
    item = InterfaceAddresses(interface_index=1, interface_name="eth0", addresses=[address])
    item = replace(item, **interface_changes)
    return LocalIpConfiguration(interfaces=[item])


def test_a_valid_result_is_accepted():
    assert make_result(configuration_with()).status is S.COMPLETED


def test_local_addresses_result_has_no_target():
    with pytest.raises(ValueError):
        CollectionResult(
            operation_id="local_addresses", source="ip_address_table", target="eth0",
            status=S.COMPLETED, value=LocalIpConfiguration(),
        )


def test_wrong_source_is_rejected():
    with pytest.raises(ValueError):
        CollectionResult(
            operation_id="local_addresses", source="routing_table", target=None,
            status=S.COMPLETED, value=LocalIpConfiguration(),
        )


@pytest.mark.parametrize("value", [None, [], {}, "x", InterfaceAddresses()])
def test_value_must_be_a_local_ip_configuration(value):
    with pytest.raises(ValueError):
        make_result(value)


@pytest.mark.parametrize("address", [
    valid_address(family=5), valid_address(family=True), valid_address(family="4"),
    valid_address(address=None), valid_address(address=""), valid_address(address="bad"),
    valid_address(address="2001:db8::1"), valid_address(family=6),
    valid_address(address="192.0.2.1\n"), valid_address(address="192.0.2.1 "),
    valid_address(prefix_length=33), valid_address(prefix_length=-1), valid_address(prefix_length=True),
    valid_address(prefix_length="24"), valid_address(prefix_length=None),
    valid_address(family=6, address="2001:db8::1", prefix_length=129),
    valid_address(scope="Global"), valid_address(scope=""), valid_address(scope=5),
    valid_address(scope="a" * 33), valid_address(scope="link\x1b"),
    valid_address(flags=["dynamic"]), valid_address(flags=("unknown",)),
    valid_address(flags=("dynamic", "dynamic")), valid_address(flags=None), valid_address(flags=(1,)),
    "192.0.2.1",
])
def test_invalid_addresses_are_rejected(address):
    configuration = configuration_with(address=address)

    with pytest.raises(ValueError):
        make_result(configuration)


@pytest.mark.parametrize("address", [
    valid_address(scope=None), valid_address(prefix_length=0), valid_address(prefix_length=32),
    valid_address(flags=("dynamic", "temporary")),
    valid_address(family=6, address="fe80::1%eth0", prefix_length=128),
])
def test_valid_address_variants_are_accepted(address):
    assert make_result(configuration_with(address=address)).value is not None


@pytest.mark.parametrize("changes", [
    {"interface_index": 0}, {"interface_index": -1}, {"interface_index": True}, {"interface_index": "1"},
    {"interface_index": 2**31 + 2**53}, {"interface_name": None}, {"interface_name": ""},
    {"interface_name": "a/b"}, {"interface_name": "eth\n0"}, {"interface_name": "-x"},
    {"interface_name": "a" * 16}, {"addresses": None}, {"addresses": ()},
    {"rejected_address_count": -1}, {"rejected_address_count": True}, {"rejected_address_count": None},
    {"unrecognized_address_count": -1}, {"unrecognized_address_count": "0"},
    {"unrecognized_address_count": None},
])
def test_invalid_interface_fields_are_rejected(changes):
    with pytest.raises(ValueError):
        make_result(configuration_with(**changes))


def test_duplicate_interface_indexes_are_rejected():
    first = InterfaceAddresses(interface_index=1, interface_name="eth0")
    second = InterfaceAddresses(interface_index=1, interface_name="eth1")

    with pytest.raises(ValueError):
        make_result(LocalIpConfiguration(interfaces=[first, second]))


@pytest.mark.parametrize("configuration", [
    LocalIpConfiguration(interfaces=(), rejected_interface_count=0),
    LocalIpConfiguration(interfaces=[], rejected_interface_count=-1),
    LocalIpConfiguration(interfaces=[], rejected_interface_count=True),
    LocalIpConfiguration(interfaces=[], rejected_interface_count=None),
    LocalIpConfiguration(interfaces=["eth0"], rejected_interface_count=0),
])
def test_invalid_configuration_fields_are_rejected(configuration):
    with pytest.raises(ValueError):
        make_result(configuration)


def test_completed_result_with_a_rejected_interface_is_rejected():
    with pytest.raises(ValueError):
        make_result(LocalIpConfiguration(rejected_interface_count=1))


def test_completed_result_with_a_rejected_address_is_rejected():
    with pytest.raises(ValueError):
        make_result(configuration_with(rejected_address_count=1))


def test_completed_result_with_an_unrecognized_address_is_accepted():
    assert make_result(configuration_with(unrecognized_address_count=3)).status is S.COMPLETED


@pytest.mark.parametrize("field_name", LOCAL_ADDRESS_FIELDS)
def test_both_issue_fields_are_valid_issue_fields(field_name):
    assert issue(field_name).field == field_name


def test_partial_result_needs_issues_that_match_the_rejected_entries():
    kept = InterfaceAddresses(interface_index=1, interface_name="eth0")
    rejected_interface = LocalIpConfiguration(interfaces=[kept], rejected_interface_count=1)
    interfaces_issue = (issue("interfaces"),)
    addresses_issue = (issue("addresses"),)

    assert make_result(rejected_interface, S.PARTIAL, interfaces_issue).status is S.PARTIAL
    with pytest.raises(ValueError):
        make_result(rejected_interface, S.PARTIAL, addresses_issue)
    with pytest.raises(ValueError):
        make_result(rejected_interface, S.PARTIAL, ())
    with pytest.raises(ValueError):
        make_result(rejected_interface, S.PARTIAL, interfaces_issue + addresses_issue)


def test_partial_result_without_rejected_entries_is_rejected():
    with pytest.raises(ValueError):
        make_result(
            configuration_with(), S.PARTIAL, (issue("interfaces"),),
        )


def test_partial_result_with_a_rejected_address_needs_the_addresses_issue():
    value = configuration_with(rejected_address_count=2)

    assert make_result(value, S.PARTIAL, (issue("addresses"),)).status is S.PARTIAL
    with pytest.raises(ValueError):
        make_result(value, S.PARTIAL, (issue("interfaces"),))


def test_partial_result_with_another_issue_code_is_rejected():
    with pytest.raises(ValueError):
        make_result(
            LocalIpConfiguration(rejected_interface_count=1), S.PARTIAL,
            (issue("interfaces", "measurement_failed"),),
        )


def test_snapshot_without_local_addresses_is_valid(monkeypatch):
    monkeypatch.setattr(snapshot_collector, "_is_linux", Mock(return_value=True))
    snapshot = diagnostic_service.collect_diagnostic_snapshot(**dict(LOCAL_ONLY, include_local_addresses=False))

    old_style = replace(snapshot, local_addresses=None)
    old_style.validate()

    assert old_style.local_addresses is None


def test_v2_not_requested_section_is_exported_without_a_value(monkeypatch):
    monkeypatch.setattr(snapshot_collector, "_is_linux", Mock(return_value=True))
    snapshot = diagnostic_service.collect_diagnostic_snapshot(**dict(LOCAL_ONLY, include_local_addresses=False))

    section = snapshot_to_dict(snapshot, schema_version=2)["local_addresses"]

    assert section["status"] == "not_collected"
    assert section["value"] is None
    codes = []
    for item in section["issues"]:
        codes.append(item["code"])
    assert codes == ["not_requested"]


def test_partial_issue_with_another_code_than_parsing_failed_is_rejected():
    value = configuration_with(rejected_address_count=1)

    with pytest.raises(ValueError):
        make_result(value, S.PARTIAL, (issue("addresses", "measurement_failed"),))


@pytest.mark.parametrize("legacy", [
    None,
    [],
    LocalIpConfiguration(interfaces=("not", "a", "list")),
    LocalIpConfiguration(interfaces=["not an interface"]),
    LocalIpConfiguration(interfaces=[InterfaceAddresses(interface_index=1, interface_name="eth0", addresses=())]),
    LocalIpConfiguration(interfaces=[
        InterfaceAddresses(interface_index=1, interface_name="eth0", addresses=["192.0.2.1"]),
    ]),
    LocalIpConfiguration(interfaces=[
        InterfaceAddresses(interface_index=1, interface_name="eth0", rejected_address_count=None),
    ]),
])
def test_invalid_legacy_objects_become_invalid_result(legacy, monkeypatch):
    monkeypatch.setattr(snapshot_collector, "get_local_ip_configuration", Mock(return_value=legacy))

    snapshot = diagnostic_service.collect_diagnostic_snapshot(
        ping_targets=(), address_hostnames=(), include_routing=False, include_interfaces=False,
        include_listening_sockets=False, include_dns_query=False, include_dns_latency=False,
        include_local_addresses=True,
    )

    assert snapshot.local_addresses.status is S.FAILED
    assert snapshot.local_addresses.value is None
    assert issue_pairs(snapshot.local_addresses) == [("invalid_result", None)]
