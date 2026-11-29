"""Tests for phase 14C.4: local IP configuration from `ip -j address show`.

Everything is offline: the Command Runner seams and the collectors' run_command are
replaced, so no process starts and no real network state is read.
"""

import ipaddress
import json
from dataclasses import replace
from unittest.mock import Mock

import pytest

from network_diagnostic import diagnostic_service
from network_diagnostic.common.exceptions import (
    CommandIncompleteOutputError, CommandNotFoundError, CommandOutputLimitError,
    CommandPermissionError, CommandTimeoutError, ParsingError, ValidationError,
)
from network_diagnostic.diagnostics.interfaces import collector as interfaces_collector
from network_diagnostic.diagnostics.interfaces import parser as interfaces_parser
from network_diagnostic.diagnostics.interfaces.models import (
    InterfaceAddresses, LOCAL_ADDRESS_FLAGS, LocalAddress, LocalIpConfiguration,
)
from network_diagnostic.infrastructure.command_runner import CommandResult
from network_diagnostic.snapshot import collector as snapshot_collector
from network_diagnostic.snapshot.serialization import snapshot_to_dict
from network_diagnostic.snapshot.status import CollectionStatus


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


MAC_TEXTS = ("aa:bb:cc:dd:ee:ff", "ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00")


LOCAL_ONLY = {
    "ping_targets": (), "address_hostnames": (), "include_routing": False, "include_interfaces": False,
    "include_listening_sockets": False, "include_dns_query": False, "include_dns_latency": False,
    "include_local_addresses": True,
}


def v4(local="192.0.2.10", prefix=24, **extra):
    entry = {"family": "inet", "local": local, "prefixlen": prefix}
    entry.update(extra)
    return entry


def v6(local="2001:db8::1", prefix=64, **extra):
    entry = {"family": "inet6", "local": local, "prefixlen": prefix}
    entry.update(extra)
    return entry


def interface(index=1, name="eth0", addresses=None, **extra):
    if addresses is None:
        addresses = []
    entry = {"ifindex": index, "ifname": name, "addr_info": addresses}
    entry.update(extra)
    return entry


def parse(entries):
    return interfaces_parser.parse_ip_address_json(json.dumps(entries))


def one_address(entry):
    """Parse one address entry on one interface and return the interface result."""
    return parse([interface(addresses=[entry])]).interfaces[0]


def issue_pairs(result):
    pairs = []
    for item in result.issues:
        pairs.append((item.code, item.field))
    return pairs


def command_result(stdout):
    return CommandResult(["ip", "-j", "address", "show"], stdout, "", 0, 0.0)


def install_ip(monkeypatch, outcome):
    """Replace the interface collector's run_command; the outcome is a text or an exception."""
    calls = []

    def run(arguments, **options):
        calls.append((list(arguments), options))
        if isinstance(outcome, BaseException):
            raise outcome
        return command_result(outcome)

    monkeypatch.setattr(interfaces_collector, "run_command", run)
    return calls


def collect(monkeypatch, outcome, **options):
    monkeypatch.setattr(snapshot_collector, "_is_linux", Mock(return_value=True))
    install_ip(monkeypatch, outcome)
    request = dict(LOCAL_ONLY)
    request.update(options)
    return diagnostic_service.collect_diagnostic_snapshot(**request)


def test_one_ipv4_address():
    configuration = parse([interface(2, "eth0", [v4("192.0.2.10", 24, scope="global")])])

    assert configuration == LocalIpConfiguration(
        interfaces=[InterfaceAddresses(
            interface_index=2, interface_name="eth0",
            addresses=[LocalAddress(family=4, address="192.0.2.10", prefix_length=24, scope="global", flags=())],
        )],
        rejected_interface_count=0,
    )


def test_multiple_ipv4_addresses_keep_their_order():
    result = one_address_list([v4("192.0.2.10", 24), v4("198.51.100.7", 25), v4("203.0.113.1", 32)])

    addresses = []
    for item in result.addresses:
        addresses.append(item.address)
    assert addresses == ["192.0.2.10", "198.51.100.7", "203.0.113.1"]
    prefix_lengths = []
    for item in result.addresses:
        prefix_lengths.append(item.prefix_length)
    assert prefix_lengths == [24, 25, 32]


def one_address_list(entries):
    return parse([interface(addresses=entries)]).interfaces[0]


def test_ipv4_and_ipv6_on_one_interface():
    result = one_address_list([v4(), v6()])

    pairs = []
    for item in result.addresses:
        pairs.append((item.family, item.address))
    assert pairs == [
        (4, "192.0.2.10"), (6, "2001:db8::1"),
    ]


def test_ipv6_only_interface():
    result = one_address_list([v6("2001:db8::5", 64, scope="global")])

    assert len(result.addresses) == 1
    assert result.addresses[0].family == 6
    assert result.addresses[0].prefix_length == 64


def test_ipv6_link_local_address():
    result = one_address_list([v6("fe80::1", 64, scope="link")])

    assert result.addresses[0] == LocalAddress(
        family=6, address="fe80::1", prefix_length=64, scope="link", flags=(),
    )


def test_loopback_addresses():
    result = one_address_list([v4("127.0.0.1", 8, scope="host"), v6("::1", 128, scope="host")])

    addresses = []
    for item in result.addresses:
        addresses.append(item.address)
    assert addresses == ["127.0.0.1", "::1"]
    scopes = []
    for item in result.addresses:
        scopes.append(item.scope)
    assert scopes == ["host", "host"]


def test_interface_without_addresses_is_an_observation():
    configuration = parse([interface(3, "wlan0", [])])

    assert configuration.interfaces == [InterfaceAddresses(interface_index=3, interface_name="wlan0")]
    assert configuration.interfaces[0].addresses == []
    assert configuration.rejected_interface_count == 0


def test_multiple_interfaces_keep_their_order():
    configuration = parse([interface(1, "lo", [v4("127.0.0.1", 8)]), interface(2, "eth0"), interface(7, "wlan0")])

    names = []
    for item in configuration.interfaces:
        names.append(item.interface_name)
    assert names == ["lo", "eth0", "wlan0"]


@pytest.mark.parametrize("prefix, family_entry", [
    (0, v4), (32, v4), (0, v6), (128, v6),
])
def test_prefix_boundaries_are_accepted(prefix, family_entry):
    result = one_address(family_entry(prefix=prefix))

    assert result.addresses[0].prefix_length == prefix
    assert result.rejected_address_count == 0


@pytest.mark.parametrize("index", [1, 2**31 - 1])
def test_interface_index_boundaries_are_accepted(index):
    assert parse([interface(index)]).interfaces[0].interface_index == index


def test_missing_scope_is_none():
    assert one_address(v4()).addresses[0].scope is None


@pytest.mark.parametrize("scope", ["global", "link", "host", "site", "nowhere", "0", "a" * 32])
def test_valid_scopes_are_kept(scope):
    assert one_address(v4(scope=scope)).addresses[0].scope == scope


def test_addresses_are_normalized():
    result = one_address_list([v6("2001:0DB8:0000:0000:0000:0000:0000:0001"), v6("FE80::0001")])

    addresses = []
    for item in result.addresses:
        addresses.append(item.address)
    assert addresses == ["2001:db8::1", "fe80::1"]


def test_ipv4_mapped_ipv6_address_is_normalized_by_the_standard_library():
    result = one_address(v6("::ffff:192.0.2.1", 96))

    expected = ipaddress.IPv6Address("::ffff:192.0.2.1")
    actual = result.addresses[0]
    assert ipaddress.IPv6Address(actual.address) == expected
    assert actual.address == str(expected)
    assert actual.family == 6
    assert actual.prefix_length == 96


def test_ipv6_with_a_scope_id_is_rejected_because_iproute2_never_prints_one():
    # ipaddress accepts "fe80::1%eth0"; the parser rejects every "%" in local.
    result = one_address(v6("fe80::1%eth0", 64, scope="link"))

    assert result.addresses == []
    assert result.rejected_address_count == 1


def test_empty_objects_are_skipped_and_not_counted():
    configuration = parse([{}, interface(1, "eth0", [{}, v4(), {}]), {}])

    assert configuration.rejected_interface_count == 0
    assert len(configuration.interfaces) == 1
    assert len(configuration.interfaces[0].addresses) == 1
    assert configuration.interfaces[0].rejected_address_count == 0
    assert configuration.interfaces[0].unrecognized_address_count == 0


def test_only_known_flags_that_are_true_are_collected_in_tuple_order():
    entry = v4(
        mngtmpaddr=True, noprefixroute=True, secondary=True, dadfailed=True, tentative=True,
        deprecated=True, temporary=True, dynamic=True,
    )

    assert one_address(entry).addresses[0].flags == LOCAL_ADDRESS_FLAGS


def test_flag_order_follows_the_tuple_not_the_json_order():
    entry = v6(noprefixroute=True, dynamic=True)

    assert one_address(entry).addresses[0].flags == ("dynamic", "noprefixroute")


@pytest.mark.parametrize("value", [False, None, 1, 0, "true", "True", [True], {}, 1.0])
def test_flags_that_are_not_exactly_true_are_not_collected(value):
    assert one_address(v4(dynamic=value, temporary=value)).addresses[0].flags == ()


def test_unknown_flag_names_are_ignored():
    assert one_address(v4(permanent=True, optimistic=True, home=True)).addresses[0].flags == ()


def test_unknown_keys_are_ignored_at_every_level():
    entries = [interface(
        1, "eth0", [v4(label="eth0", valid_life_time=5, extra={"deep": [1, 2]})],
        mtu=1500, vendor="x", link_type="ether",
    )]

    configuration = parse(entries)

    assert configuration.interfaces[0].addresses[0].address == "192.0.2.10"
    assert configuration.rejected_interface_count == 0
    assert configuration.interfaces[0].rejected_address_count == 0


def test_unrecognized_families_are_counted_and_not_an_error():
    entries = [interface(addresses=[
        {"family": "inet", "local": "192.0.2.1", "prefixlen": 24},
        {"family": "link", "local": "x", "prefixlen": 0},
        {"family": "mpls", "local": "100"},
        {"family": "INET", "local": "192.0.2.2", "prefixlen": 24},
        {"family": "", "local": "192.0.2.3"},
    ])]

    result = parse(entries).interfaces[0]

    addresses = []
    for item in result.addresses:
        addresses.append(item.address)
    assert addresses == ["192.0.2.1"]
    assert result.unrecognized_address_count == 4
    assert result.rejected_address_count == 0


@pytest.mark.parametrize("entry", [
    None, 1, "eth0", [], [interface()], True,
    {"ifname": "eth0", "addr_info": []},
    {"ifindex": 1, "addr_info": []},
    {"ifindex": 1, "ifname": "eth0"},
    {"ifindex": 1, "ifname": "eth0", "addr_info": None},
    {"ifindex": 1, "ifname": "eth0", "addr_info": {}},
    {"ifindex": 1, "ifname": "eth0", "addr_info": "[]"},
])
def test_invalid_interface_entries_are_rejected_and_counted(entry):
    configuration = parse([entry, interface(9, "good")])

    assert configuration.rejected_interface_count == 1
    interface_names = []
    for item in configuration.interfaces:
        interface_names.append(item.interface_name)
    assert interface_names == ["good"]


@pytest.mark.parametrize("index", [
    True, False, 0, -1, 2**31, 2**63, "1", 1.0, 1.5, None, [1], {"a": 1},
])
def test_invalid_interface_indexes_are_rejected(index):
    configuration = parse([interface(index, "eth0")])

    assert configuration.interfaces == []
    assert configuration.rejected_interface_count == 1


@pytest.mark.parametrize("name", [
    None, 5, True, [], "", " ", "eth 0", "eth0 ", "a/b", "../etc", "..", ".", "-eth0", "-", "a" * 16,
    "eth\n0", "eth0\n", "eth\x1b[31m", "eth\x00", "e‮th", "‮eth", "ethé", "eth\t0", "eth\r",
])
def test_invalid_interface_names_are_rejected(name):
    configuration = parse([interface(1, name)])

    assert configuration.interfaces == []
    assert configuration.rejected_interface_count == 1


@pytest.mark.parametrize("name", ["lo", "eth0", "enp3s0", "wlan0", "br-lan", "docker0", "veth1.2", "a" * 15])
def test_valid_interface_names_are_accepted(name):
    assert parse([interface(1, name)]).interfaces[0].interface_name == name


def test_duplicate_interface_index_rejects_the_later_entry():
    configuration = parse([
        interface(1, "lo", [v4("127.0.0.1", 8)]),
        interface(1, "eth0", [v4("192.0.2.1", 24)]),
        interface(2, "eth1"),
    ])

    interface_names = []
    for item in configuration.interfaces:
        interface_names.append(item.interface_name)
    assert interface_names == ["lo", "eth1"]
    assert configuration.rejected_interface_count == 1


@pytest.mark.parametrize("entry", [
    None, 1, "192.0.2.1", [], [v4()], True,
    {"local": "192.0.2.1", "prefixlen": 24},
    {"family": None, "local": "192.0.2.1", "prefixlen": 24},
    {"family": 4, "local": "192.0.2.1", "prefixlen": 24},
    {"family": ["inet"], "local": "192.0.2.1", "prefixlen": 24},
])
def test_address_entries_without_a_string_family_are_rejected(entry):
    result = parse([interface(addresses=[entry, v4("192.0.2.9")])]).interfaces[0]

    assert result.rejected_address_count == 1
    assert result.unrecognized_address_count == 0
    addresses = []
    for item in result.addresses:
        addresses.append(item.address)
    assert addresses == ["192.0.2.9"]


@pytest.mark.parametrize("local", [
    None, 5, True, [], {}, "", " ", "not-an-ip", "192.0.2", "192.0.2.256", "192.0.2.1/24", "192.0.2.1 ",
    " 192.0.2.1", "192.0.2.1\n", "010.0.0.1", "0x7f.0.0.1", "2001:db8::1", "::1", "192.0.2.1\x1b[0m",
    "‮192.0.2.1", "../../192.0.2.1", "1" * 5000,
])
def test_invalid_or_wrong_version_ipv4_local_is_rejected(local):
    result = one_address({"family": "inet", "local": local, "prefixlen": 24})

    assert result.addresses == []
    assert result.rejected_address_count == 1


@pytest.mark.parametrize("local", [
    None, 5, True, "", "not-an-ip", "2001:db8::g", "2001:db8:::1", "192.0.2.1", "2001:db8::1/64",
    "2001:db8::1\n", "::1\x1b", "../::1", "2001:db8::" + "1" * 5000,
])
def test_invalid_or_wrong_version_ipv6_local_is_rejected(local):
    result = one_address({"family": "inet6", "local": local, "prefixlen": 64})

    assert result.addresses == []
    assert result.rejected_address_count == 1


def test_missing_local_is_rejected():
    assert one_address({"family": "inet", "prefixlen": 24}).rejected_address_count == 1


@pytest.mark.parametrize("family, local, prefix", [
    ("inet", "192.0.2.1", 33), ("inet", "192.0.2.1", -1), ("inet", "192.0.2.1", 2**31),
    ("inet6", "2001:db8::1", 129), ("inet6", "2001:db8::1", -1), ("inet6", "2001:db8::1", 2**63),
])
def test_prefix_outside_the_family_range_is_rejected(family, local, prefix):
    result = one_address({"family": family, "local": local, "prefixlen": prefix})

    assert result.addresses == []
    assert result.rejected_address_count == 1


@pytest.mark.parametrize("prefix", [True, False, "24", 24.0, 24.5, None, [24], {}, "/24"])
def test_prefix_that_is_not_an_exact_integer_is_rejected(prefix):
    result = one_address({"family": "inet", "local": "192.0.2.1", "prefixlen": prefix})

    assert result.addresses == []
    assert result.rejected_address_count == 1


def test_missing_prefix_is_rejected():
    assert one_address({"family": "inet", "local": "192.0.2.1"}).rejected_address_count == 1


def test_ipv4_prefix_above_32_is_valid_for_ipv6_only():
    result = one_address_list([v4("192.0.2.1", 64), v6("2001:db8::1", 64)])

    addresses = []
    for item in result.addresses:
        addresses.append(item.address)
    assert addresses == ["2001:db8::1"]
    assert result.rejected_address_count == 1


@pytest.mark.parametrize("scope", [
    None, 5, True, [], {}, "", "Global", "GLOBAL", "glo bal", "global\n", "link\x1b[0m", "‮link",
    "../link", "a/b", "a" * 33, "a-b", "a_b", "é", " ", "global ", "a" * 5000,
])
def test_invalid_scope_rejects_the_address(scope):
    result = one_address(v4(scope=scope))

    assert result.addresses == []
    assert result.rejected_address_count == 1


def test_one_bad_address_does_not_hide_the_valid_ones():
    result = one_address_list([
        v4("192.0.2.1"), v4("bad"), v6("2001:db8::1"), v6("2001:db8::1", 500), v4("192.0.2.2"),
    ])

    addresses = []
    for item in result.addresses:
        addresses.append(item.address)
    assert addresses == ["192.0.2.1", "2001:db8::1", "192.0.2.2"]
    assert result.rejected_address_count == 2


def test_rejected_address_does_not_reject_the_interface():
    configuration = parse([interface(1, "eth0", [v4("bad")])])

    assert configuration.rejected_interface_count == 0
    assert configuration.interfaces[0].rejected_address_count == 1


def test_a_very_large_number_of_addresses_is_parsed():
    entries = []
    for number in range(2000):
        entries.append(v4("10.0.%d.%d" % (number // 250, number % 250 + 1), 24))

    assert len(one_address_list(entries).addresses) == 2000


def test_core_runs_the_fixed_command_and_parses_the_output(monkeypatch):
    calls = install_ip(monkeypatch, REALISTIC_OUTPUT)

    configuration = interfaces_collector.get_local_ip_configuration()

    assert calls == [(["ip", "-j", "address", "show"], {"deadline": None})]
    assert len(configuration.interfaces) == 2


def test_core_passes_the_deadline_to_the_runner(monkeypatch):
    calls = install_ip(monkeypatch, "[]")

    interfaces_collector.get_local_ip_configuration(deadline=42.5)

    assert calls[0][1] == {"deadline": 42.5}


def test_core_lets_parsing_errors_propagate(monkeypatch):
    install_ip(monkeypatch, "not json")

    with pytest.raises(ParsingError):
        interfaces_collector.get_local_ip_configuration()


def test_core_lets_command_errors_propagate(monkeypatch):
    install_ip(monkeypatch, CommandNotFoundError("ip is missing"))

    with pytest.raises(CommandNotFoundError):
        interfaces_collector.get_local_ip_configuration()


def test_service_returns_the_configuration(monkeypatch):
    install_ip(monkeypatch, REALISTIC_OUTPUT)

    configuration = diagnostic_service.get_local_ip_configuration()

    assert configuration.interfaces[1].interface_name == "enp3s0"


def test_service_passes_the_deadline(monkeypatch):
    calls = install_ip(monkeypatch, "[]")

    diagnostic_service.get_local_ip_configuration(deadline=7.0)

    assert calls[0][1] == {"deadline": 7.0}


def test_default_request_does_not_collect_local_addresses(monkeypatch):
    monkeypatch.setattr(snapshot_collector, "_is_linux", Mock(return_value=True))
    calls = install_ip(monkeypatch, REALISTIC_OUTPUT)
    request = dict(LOCAL_ONLY)
    request["include_local_addresses"] = False

    snapshot = diagnostic_service.collect_diagnostic_snapshot(**request)

    assert snapshot.local_addresses.status is S.NOT_COLLECTED
    assert issue_pairs(snapshot.local_addresses) == [("not_requested", None)]
    assert snapshot.local_addresses.value is None
    assert calls == []


def test_the_include_flag_defaults_to_false(monkeypatch):
    monkeypatch.setattr(snapshot_collector, "_is_linux", Mock(return_value=True))
    calls = install_ip(monkeypatch, REALISTIC_OUTPUT)
    request = dict(LOCAL_ONLY)
    del request["include_local_addresses"]

    snapshot = diagnostic_service.collect_diagnostic_snapshot(**request)

    assert calls == []
    assert snapshot.local_addresses.status is S.NOT_COLLECTED


@pytest.mark.parametrize("flag", [1, 0, "yes", None, [], 1.0])
def test_the_include_flag_must_be_a_bool(flag, monkeypatch):
    calls = install_ip(monkeypatch, "[]")

    with pytest.raises(ValidationError):
        diagnostic_service.collect_diagnostic_snapshot(**dict(LOCAL_ONLY, include_local_addresses=flag))

    assert calls == []


def test_unsupported_platform_does_not_run_ip(monkeypatch):
    monkeypatch.setattr(snapshot_collector, "_is_linux", Mock(return_value=False))
    calls = install_ip(monkeypatch, "[]")

    snapshot = diagnostic_service.collect_diagnostic_snapshot(**LOCAL_ONLY)

    assert snapshot.local_addresses.status is S.UNSUPPORTED
    assert issue_pairs(snapshot.local_addresses) == [("unsupported_platform", None)]
    assert calls == []


def test_complete_collection(monkeypatch):
    snapshot = collect(monkeypatch, REALISTIC_OUTPUT)

    result = snapshot.local_addresses
    assert result.operation_id == "local_addresses"
    assert result.source == "ip_address_table"
    assert result.target is None
    assert result.status is S.COMPLETED
    assert result.issues == ()
    assert len(result.value.interfaces) == 2
    assert result.started_at is not None
    assert snapshot.time_budget_exhausted is False


def test_empty_list_is_completed_without_interfaces(monkeypatch):
    result = collect(monkeypatch, "[]").local_addresses

    assert result.status is S.COMPLETED
    assert result.value == LocalIpConfiguration()


def test_interface_without_addresses_is_completed(monkeypatch):
    result = collect(monkeypatch, json.dumps([interface(2, "eth0", [])])).local_addresses

    assert result.status is S.COMPLETED
    assert result.value.interfaces[0].addresses == []


def test_unrecognized_families_keep_the_result_completed(monkeypatch):
    text = json.dumps([interface(1, "eth0", [v4(), {"family": "link", "local": "x"}])])

    result = collect(monkeypatch, text).local_addresses

    assert result.status is S.COMPLETED
    assert result.value.interfaces[0].unrecognized_address_count == 1


def test_rejected_interface_gives_partial_with_an_interfaces_issue(monkeypatch):
    text = json.dumps([interface(1, "eth0", [v4()]), {"ifindex": True, "ifname": "x", "addr_info": []}])

    result = collect(monkeypatch, text).local_addresses

    assert result.status is S.PARTIAL
    assert issue_pairs(result) == [("parsing_failed", "interfaces")]
    assert result.value.rejected_interface_count == 1
    assert result.value.interfaces[0].addresses[0].address == "192.0.2.10"


def test_rejected_address_gives_partial_with_an_addresses_issue(monkeypatch):
    text = json.dumps([interface(1, "eth0", [v4("192.0.2.1"), v4("bad")])])

    result = collect(monkeypatch, text).local_addresses

    assert result.status is S.PARTIAL
    assert issue_pairs(result) == [("parsing_failed", "addresses")]
    assert result.value.interfaces[0].rejected_address_count == 1
    assert len(result.value.interfaces[0].addresses) == 1


def test_rejected_interface_and_address_give_both_issues(monkeypatch):
    text = json.dumps([interface(1, "eth0", [v4("bad"), v4("192.0.2.1")]), 5])

    result = collect(monkeypatch, text).local_addresses

    assert result.status is S.PARTIAL
    assert sorted(issue_pairs(result)) == [("parsing_failed", "addresses"), ("parsing_failed", "interfaces")]
    assert result.value.rejected_interface_count == 1
    assert result.value.interfaces[0].rejected_address_count == 1


def test_all_interfaces_rejected_is_a_failed_parsing_result(monkeypatch):
    result = collect(monkeypatch, "[1, 2]").local_addresses

    assert result.status is S.FAILED
    assert issue_pairs(result) == [("parsing_failed", None)]
    assert result.value is None


def test_all_interfaces_rejected_with_empty_objects_around_is_failed(monkeypatch):
    result = collect(monkeypatch, "[{}, 1, {}]").local_addresses

    assert result.status is S.FAILED
    assert issue_pairs(result) == [("parsing_failed", None)]


def test_only_empty_objects_are_completed(monkeypatch):
    result = collect(monkeypatch, "[{}]").local_addresses

    assert result.status is S.COMPLETED
    assert result.value == LocalIpConfiguration()


def test_address_issue_is_reported_once_for_many_rejected_addresses(monkeypatch):
    text = json.dumps([
        interface(1, "eth0", [v4("bad")]), interface(2, "eth1", [v4("worse"), v6("also-bad")]),
    ])

    result = collect(monkeypatch, text).local_addresses

    assert issue_pairs(result) == [("parsing_failed", "addresses")]


def test_scope_id_with_a_control_character_never_corrupts_the_section(monkeypatch):
    # ipaddress accepts any scope id, but the model does not. The parser rejects
    # the address, so the valid one survives as a PARTIAL result, not invalid_result.
    text = json.dumps([interface(1, "eth0", [v6("fe80::1%bad\x1b[0m", 64), v4("192.0.2.1")])])

    result = collect(monkeypatch, text).local_addresses

    assert result.status is S.PARTIAL
    assert issue_pairs(result) == [("parsing_failed", "addresses")]
    addresses = []
    for item in result.value.interfaces[0].addresses:
        addresses.append(item.address)
    assert addresses == ["192.0.2.1"]


@pytest.mark.parametrize("scope_id", ["bad\x1b[0m", "a b", "a\nb", "-x", "a" * 40, "‮eth", "../x", "a/b"])
def test_parser_rejects_ipv6_addresses_whose_scope_id_is_not_an_interface_name(scope_id):
    result = one_address(v6("fe80::1%" + scope_id, 64))

    assert result.addresses == []
    assert result.rejected_address_count == 1


@pytest.mark.parametrize("error, status, code", [
    (CommandNotFoundError("x"), S.UNAVAILABLE, "command_not_found"),
    (CommandTimeoutError("x"), S.TIMEOUT, "command_timeout"),
    (CommandIncompleteOutputError("x"), S.FAILED, "command_incomplete_output"),
    (CommandOutputLimitError("x"), S.FAILED, "command_output_limit_exceeded"),
    (CommandPermissionError("x"), S.FAILED, "command_permission_denied"),
])
def test_command_errors_map_to_structured_codes(error, status, code, monkeypatch):
    result = collect(monkeypatch, error).local_addresses

    assert result.status is status
    assert issue_pairs(result) == [(code, None)]
    assert result.value is None


@pytest.mark.parametrize("text", ["not json", "{}", "", "[", "null"])
def test_parsing_errors_give_a_failed_parsing_result(text, monkeypatch):
    result = collect(monkeypatch, text).local_addresses

    assert result.status is S.FAILED
    assert issue_pairs(result) == [("parsing_failed", None)]
    assert result.value is None


def test_error_text_never_reaches_the_snapshot(monkeypatch):
    result = collect(monkeypatch, CommandPermissionError("SECRET-DETAIL 192.0.2.77")).local_addresses

    assert "SECRET-DETAIL" not in repr(result)
    assert "192.0.2.77" not in repr(result)


def test_snapshot_rejects_a_local_addresses_section_with_the_wrong_operation(monkeypatch):
    snapshot = collect(monkeypatch, "[]")

    with pytest.raises(ValueError):
        replace(snapshot, local_addresses=snapshot.routing)


V1_KEYS = {
    "schema_version", "snapshot_id", "started_at", "finished_at", "duration_seconds", "routing", "interfaces",
    "listening_sockets", "pings", "dns_query", "dns_latency", "dns_addresses",
}


def test_v1_has_no_local_addresses_key_even_when_collected(monkeypatch):
    snapshot = collect(monkeypatch, REALISTIC_OUTPUT)

    data = snapshot_to_dict(snapshot)

    assert set(data) == V1_KEYS
    assert snapshot_to_dict(snapshot, schema_version=1) == data


def test_v1_is_identical_with_and_without_a_local_addresses_section(monkeypatch):
    snapshot = collect(monkeypatch, REALISTIC_OUTPUT)
    without = replace(snapshot, local_addresses=None)

    assert snapshot_to_dict(snapshot) == snapshot_to_dict(without)


def test_v1_text_does_not_mention_local_addresses(monkeypatch):
    text = json.dumps(snapshot_to_dict(collect(monkeypatch, REALISTIC_OUTPUT)), allow_nan=False)

    assert "local_addresses" not in text
    assert "ip_address_table" not in text
    assert "192.168.1.23" not in text


def test_v2_has_the_local_addresses_key_and_the_documented_value(monkeypatch):
    snapshot = collect(monkeypatch, json.dumps([
        interface(2, "eth0", [v4("192.0.2.10", 24, scope="global", dynamic=True)], mtu=1500),
        interface(5, "wlan0", []),
    ]))

    data = snapshot_to_dict(snapshot, schema_version=2)

    section = data["local_addresses"]
    assert section["operation_id"] == "local_addresses"
    assert section["source"] == "ip_address_table"
    assert section["target"] is None
    assert section["status"] == "completed"
    assert section["issues"] == []
    assert section["value"] == {
        "interfaces": [
            {
                "interface_index": 2, "interface_name": "eth0",
                "addresses": [{
                    "family": 4, "address": "192.0.2.10", "prefix_length": 24, "scope": "global",
                    "flags": ["dynamic"],
                }],
                "rejected_address_count": 0, "unrecognized_address_count": 0,
            },
            {
                "interface_index": 5, "interface_name": "wlan0", "addresses": [],
                "rejected_address_count": 0, "unrecognized_address_count": 0,
            },
        ],
        "rejected_interface_count": 0,
    }


def test_v2_scope_none_is_exported_as_null(monkeypatch):
    snapshot = collect(monkeypatch, json.dumps([interface(1, "eth0", [v4()])]))

    address = snapshot_to_dict(snapshot, schema_version=2)["local_addresses"]["value"]["interfaces"][0]["addresses"][0]

    assert address["scope"] is None
    assert address["flags"] == []


def test_v2_adds_only_the_expected_keys_to_the_v1_keys(monkeypatch):
    snapshot = collect(monkeypatch, "[]")

    data = snapshot_to_dict(snapshot, schema_version=2)

    # Phase 14C.5 adds dns_configuration as well.
    assert set(data) == V1_KEYS | {"time_budget", "local_addresses", "dns_configuration", "interface_statistics"}


def test_v2_local_addresses_is_null_when_the_snapshot_has_none(monkeypatch):
    snapshot = replace(collect(monkeypatch, "[]"), local_addresses=None)

    data = snapshot_to_dict(snapshot, schema_version=2)

    assert "local_addresses" in data
    assert data["local_addresses"] is None


def test_v2_partial_result_is_exported_with_its_issue_and_counts(monkeypatch):
    text = json.dumps([interface(1, "eth0", [v4(), v4("bad")]), 7])

    section = snapshot_to_dict(collect(monkeypatch, text), schema_version=2)["local_addresses"]

    assert section["status"] == "partial"
    fields = []
    for item in section["issues"]:
        fields.append(item["field"])
    assert sorted(fields) == ["addresses", "interfaces"]
    assert section["value"]["rejected_interface_count"] == 1
    assert section["value"]["interfaces"][0]["rejected_address_count"] == 1


def test_v2_failed_result_has_no_value_and_a_controlled_issue(monkeypatch):
    section = snapshot_to_dict(collect(monkeypatch, "oops"), schema_version=2)["local_addresses"]

    assert section["status"] == "failed"
    assert section["value"] is None
    codes = []
    for item in section["issues"]:
        codes.append(item["code"])
    assert codes == ["parsing_failed"]


def test_v2_export_is_strict_json_and_round_trips(monkeypatch):
    data = snapshot_to_dict(collect(monkeypatch, REALISTIC_OUTPUT), schema_version=2)

    text = json.dumps(data, allow_nan=False)

    assert json.loads(text)["local_addresses"] == data["local_addresses"]


def test_v2_export_has_plain_json_types(monkeypatch):
    data = snapshot_to_dict(collect(monkeypatch, REALISTIC_OUTPUT), schema_version=2)

    value = data["local_addresses"]["value"]
    assert type(value) is dict
    assert type(value["interfaces"]) is list
    first = value["interfaces"][0]
    assert type(first["addresses"]) is list
    assert type(first["addresses"][0]["flags"]) is list
    assert type(first["interface_index"]) is int


def test_v2_export_is_a_detached_copy(monkeypatch):
    snapshot = collect(monkeypatch, REALISTIC_OUTPUT)
    data = snapshot_to_dict(snapshot, schema_version=2)

    data["local_addresses"]["value"]["interfaces"].clear()

    assert len(snapshot.local_addresses.value.interfaces) == 2
    assert len(snapshot_to_dict(snapshot, schema_version=2)["local_addresses"]["value"]["interfaces"]) == 2


def test_v2_export_does_not_contain_mac_addresses_or_raw_output(monkeypatch):
    data = snapshot_to_dict(collect(monkeypatch, REALISTIC_OUTPUT), schema_version=2)

    text = json.dumps(data["local_addresses"])

    for mac in MAC_TEXTS:
        assert mac not in text
    for word in ("mtu", "qdisc", "operstate", "link_type", "BROADCAST", "valid_life_time", "label", "txqlen"):
        assert word not in text
    for key in ("raw_output", "stdout", "stderr", "error", "message_detail"):
        assert key not in data["local_addresses"]


def test_v2_export_does_not_contain_error_text(monkeypatch):
    snapshot = collect(monkeypatch, CommandExecutionErrorLike())
    section = snapshot_to_dict(snapshot, schema_version=2)["local_addresses"]

    assert "SECRET-DETAIL" not in json.dumps(section)


def CommandExecutionErrorLike():
    return CommandPermissionError("SECRET-DETAIL 192.0.2.77")


def test_unknown_schema_version_is_still_rejected(monkeypatch):
    snapshot = collect(monkeypatch, "[]")

    with pytest.raises(ValueError):
        snapshot_to_dict(snapshot, schema_version=3)


def test_hostile_strings_in_rejected_entries_never_reach_the_export(monkeypatch):
    hostile = "evil\x1b[31m\n‮../../x"
    text = json.dumps([
        interface(1, "eth0", [v4("192.0.2.1", scope=hostile), v4(hostile)]),
        interface(2, hostile, [v4()]),
    ])

    snapshot = collect(monkeypatch, text)
    exported = json.dumps(snapshot_to_dict(snapshot, schema_version=2)["local_addresses"], ensure_ascii=False)

    assert "\x1b" not in exported
    assert "‮" not in exported
    assert "evil" not in exported
    assert snapshot.local_addresses.status is S.PARTIAL
    interface_names = []
    for item in snapshot.local_addresses.value.interfaces:
        interface_names.append(item.interface_name)
    assert interface_names == ["eth0"]


@pytest.mark.parametrize("local", ["fe80::1%eth0", "fe80::1%a b", "fe80::1%"])
def test_collector_keeps_other_addresses_when_a_scope_id_address_is_rejected(local, monkeypatch):
    text = json.dumps([interface(1, "eth0", [v6(local, 64), v4("192.0.2.1")])])

    result = collect(monkeypatch, text).local_addresses

    assert result.status is S.PARTIAL
    assert issue_pairs(result) == [("parsing_failed", "addresses")]
    assert result.value.interfaces[0].rejected_address_count == 1
    addresses = []
    for item in result.value.interfaces[0].addresses:
        addresses.append(item.address)
    assert addresses == ["192.0.2.1"]
