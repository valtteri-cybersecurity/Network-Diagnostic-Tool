"""Tests for phase 14C.4: local IP configuration from `ip -j address show`.

Everything is offline: the Command Runner seams and network.run_command are
replaced, so no process starts and no real network state is read.
"""

import ipaddress
import json
import subprocess
from dataclasses import replace
from datetime import datetime, timezone
from unittest.mock import Mock

import pytest

from network_diagnostic import diagnostic_service
from network_diagnostic.core import command_runner, network, parsers
from network_diagnostic.core.exceptions import (
    CommandIncompleteOutputError, CommandNotFoundError, CommandOutputLimitError, CommandPermissionError,
    CommandTimeoutError, ParsingError, ValidationError,
)
from network_diagnostic.core.models import (
    COLLECTION_ISSUE_MESSAGES, COLLECTION_SOURCES, LOCAL_ADDRESS_FIELDS, LOCAL_ADDRESS_FLAGS, CollectionIssue, CollectionResult,
    CollectionStatus, CommandResult, InterfaceAddresses, LocalAddress, LocalIpConfiguration, SystemInfo,
)
from network_diagnostic.core.snapshot_serialization import snapshot_to_dict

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
CLOCK_START = 1000.0
BASE_TIME = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)


# --- Helpers -------------------------------------------------------------------------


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
    return parsers.parse_ip_address_json(json.dumps(entries))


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
    """Replace network.run_command; the outcome is a text or an exception."""
    calls = []

    def run(arguments, **options):
        calls.append((list(arguments), options))
        if isinstance(outcome, BaseException):
            raise outcome
        return command_result(outcome)

    monkeypatch.setattr(network, "run_command", run)
    return calls


def collect(monkeypatch, outcome, **options):
    monkeypatch.setattr(diagnostic_service, "_is_linux", Mock(return_value=True))
    install_ip(monkeypatch, outcome)
    request = dict(LOCAL_ONLY)
    request.update(options)
    return diagnostic_service.collect_diagnostic_snapshot(**request)


# --- Command policy ------------------------------------------------------------------


def test_the_json_address_form_is_allowed(subprocess_run):
    subprocess_run.side_effect = None
    subprocess_run.return_value = subprocess.CompletedProcess([], 0, "[]", "")

    result = command_runner.run_command(["ip", "-j", "address", "show"])

    assert result.stdout == "[]"
    assert subprocess_run.call_args.args[0] == ["ip", "-j", "address", "show"]


def test_the_json_address_form_is_in_the_ip_policy():
    forms = command_runner.COMMAND_POLICIES["ip"].argument_forms

    assert ("-j", "address", "show") in forms


@pytest.mark.parametrize("arguments", [
    ["ip", "-j", "address", "show", "dev", "eth0"],
    ["ip", "address", "add", "192.0.2.1/24", "dev", "eth0"],
    ["ip", "-j", "address", "flush"],
    ["ip", "-j", "addr", "show"],
    ["ip", "-j", "address"],
    ["ip", "address", "show"],
    ["ip", "-j", "address", "show", "-s"],
    ["ip", "-j", "link", "set", "eth0", "down"],
    ["ip", "-j", "route", "show"],
    ["ip"],
])
def test_other_ip_forms_are_rejected_before_resolution(arguments, monkeypatch, subprocess_run):
    resolve = Mock()
    monkeypatch.setattr(command_runner, "_resolve_executable", resolve)

    with pytest.raises(ValidationError):
        command_runner.run_command(arguments)

    resolve.assert_not_called()
    subprocess_run.assert_not_called()


# --- Parser: valid configurations ----------------------------------------------------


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


def test_empty_json_list_is_an_empty_configuration():
    configuration = parsers.parse_ip_address_json("[]")

    assert configuration == LocalIpConfiguration(interfaces=[], rejected_interface_count=0)


def test_surrounding_whitespace_is_accepted():
    assert parsers.parse_ip_address_json(" \n[ ]\n ").interfaces == []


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


def test_a_list_of_only_empty_objects_is_an_empty_completed_configuration():
    assert parse([{}, {}]) == LocalIpConfiguration()


def test_empty_object_is_not_the_same_as_a_non_dict_entry():
    configuration = parse([{}, [], {}, None])

    assert configuration.rejected_interface_count == 2


# --- Parser: flags, unknown keys, privacy --------------------------------------------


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


def test_mac_addresses_and_link_flags_are_not_collected():
    configuration = parsers.parse_ip_address_json(REALISTIC_OUTPUT)

    text = repr(configuration)
    for mac in MAC_TEXTS:
        assert mac not in text
    assert "BROADCAST" not in text
    assert "mtu" not in text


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


# --- Parser: JSON errors -------------------------------------------------------------


@pytest.mark.parametrize("text", [
    "", "   ", "not json", "[", "[1,", "{'a': 1}", "[1] extra", "NaN garbage", "\x00", "[}",
])
def test_invalid_json_raises_parsing_error(text):
    with pytest.raises(ParsingError) as caught:
        parsers.parse_ip_address_json(text)
    assert "Invalid JSON" in str(caught.value)


def test_deeply_nested_json_raises_parsing_error_not_recursion_error():
    text = "[" * 100000 + "]" * 100000

    with pytest.raises(ParsingError) as caught:
        parsers.parse_ip_address_json(text)
    assert "Invalid JSON" in str(caught.value)


@pytest.mark.parametrize("text", ["{}", '{"ifindex": 1}', "1", '"text"', "null", "true", "1.5"])
def test_top_level_that_is_not_a_list_raises_parsing_error(text):
    with pytest.raises(ParsingError):
        parsers.parse_ip_address_json(text)


def test_parsing_error_message_does_not_contain_the_output():
    secret = "SECRET-TOKEN-123"

    with pytest.raises(ParsingError) as caught:
        parsers.parse_ip_address_json("{" + secret)

    assert secret not in str(caught.value)


# --- Parser: rejected interfaces -----------------------------------------------------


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


def test_all_interfaces_invalid_gives_only_a_count():
    configuration = parse([1, 2, 3])

    assert configuration == LocalIpConfiguration(interfaces=[], rejected_interface_count=3)


# --- Parser: rejected addresses ------------------------------------------------------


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


# --- Realistic output ----------------------------------------------------------------


def test_realistic_output_is_parsed_completely():
    configuration = parsers.parse_ip_address_json(REALISTIC_OUTPUT)

    assert configuration.rejected_interface_count == 0
    interface_names = []
    for item in configuration.interfaces:
        interface_names.append(item.interface_name)
    assert interface_names == ["lo", "enp3s0"]
    loopback, ethernet = configuration.interfaces
    assert loopback.interface_index == 1
    assert loopback.addresses == [
        LocalAddress(family=4, address="127.0.0.1", prefix_length=8, scope="host", flags=()),
        LocalAddress(family=6, address="::1", prefix_length=128, scope="host", flags=("noprefixroute",)),
    ]
    assert ethernet.interface_index == 2
    assert ethernet.addresses == [
        LocalAddress(
            family=4, address="192.168.1.23", prefix_length=24, scope="global",
            flags=("dynamic", "noprefixroute"),
        ),
        LocalAddress(
            family=6, address="2001:db8:85a3::8a2e:370:7334", prefix_length=64, scope="global",
            flags=("dynamic", "temporary"),
        ),
        LocalAddress(
            family=6, address="fe80::a8bb:ccff:fedd:eeff", prefix_length=64, scope="link",
            flags=("noprefixroute",),
        ),
    ]
    assert ethernet.rejected_address_count == 0
    assert ethernet.unrecognized_address_count == 0


# --- Model constants -----------------------------------------------------------------


def test_model_constants():
    assert LOCAL_ADDRESS_FIELDS == ("interfaces", "addresses")
    assert COLLECTION_SOURCES["local_addresses"] == "ip_address_table"
    assert LOCAL_ADDRESS_FLAGS == (
        "dynamic", "temporary", "deprecated", "tentative", "dadfailed", "secondary", "noprefixroute",
        "mngtmpaddr",
    )


# --- Core and service ----------------------------------------------------------------


def test_core_runs_the_fixed_command_and_parses_the_output(monkeypatch):
    calls = install_ip(monkeypatch, REALISTIC_OUTPUT)

    configuration = network.get_local_ip_configuration()

    assert calls == [(["ip", "-j", "address", "show"], {"deadline": None})]
    assert len(configuration.interfaces) == 2


def test_core_passes_the_deadline_to_the_runner(monkeypatch):
    calls = install_ip(monkeypatch, "[]")

    network.get_local_ip_configuration(deadline=42.5)

    assert calls[0][1] == {"deadline": 42.5}


def test_core_lets_parsing_errors_propagate(monkeypatch):
    install_ip(monkeypatch, "not json")

    with pytest.raises(ParsingError):
        network.get_local_ip_configuration()


def test_core_lets_command_errors_propagate(monkeypatch):
    install_ip(monkeypatch, CommandNotFoundError("ip is missing"))

    with pytest.raises(CommandNotFoundError):
        network.get_local_ip_configuration()


def test_service_returns_the_configuration(monkeypatch):
    install_ip(monkeypatch, REALISTIC_OUTPUT)

    configuration = diagnostic_service.get_local_ip_configuration()

    assert configuration.interfaces[1].interface_name == "enp3s0"


def test_service_passes_the_deadline(monkeypatch):
    calls = install_ip(monkeypatch, "[]")

    diagnostic_service.get_local_ip_configuration(deadline=7.0)

    assert calls[0][1] == {"deadline": 7.0}


def test_service_deadline_is_keyword_only():
    with pytest.raises(TypeError):
        diagnostic_service.get_local_ip_configuration(7.0)


def test_runner_level_timeout_and_missing_ip_are_command_errors(monkeypatch, subprocess_run):
    subprocess_run.side_effect = subprocess.TimeoutExpired(["ip"], 10)

    with pytest.raises(CommandTimeoutError):
        network.get_local_ip_configuration()

    def missing(name):
        raise CommandNotFoundError("ip not found")

    monkeypatch.setattr(command_runner, "_resolve_executable", missing)
    with pytest.raises(CommandNotFoundError):
        network.get_local_ip_configuration()


# --- Snapshot: request ---------------------------------------------------------------


def test_default_request_does_not_collect_local_addresses(monkeypatch):
    monkeypatch.setattr(diagnostic_service, "_is_linux", Mock(return_value=True))
    calls = install_ip(monkeypatch, REALISTIC_OUTPUT)
    request = dict(LOCAL_ONLY)
    request["include_local_addresses"] = False

    snapshot = diagnostic_service.collect_diagnostic_snapshot(**request)

    assert snapshot.local_addresses.status is S.NOT_COLLECTED
    assert issue_pairs(snapshot.local_addresses) == [("not_requested", None)]
    assert snapshot.local_addresses.value is None
    assert calls == []


def test_the_include_flag_defaults_to_false(monkeypatch):
    monkeypatch.setattr(diagnostic_service, "_is_linux", Mock(return_value=True))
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
    monkeypatch.setattr(diagnostic_service, "_is_linux", Mock(return_value=False))
    calls = install_ip(monkeypatch, "[]")

    snapshot = diagnostic_service.collect_diagnostic_snapshot(**LOCAL_ONLY)

    assert snapshot.local_addresses.status is S.UNSUPPORTED
    assert issue_pairs(snapshot.local_addresses) == [("unsupported_platform", None)]
    assert calls == []


# --- Snapshot: results ---------------------------------------------------------------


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


def test_partial_model_result_must_keep_a_valid_interface():
    value = LocalIpConfiguration(interfaces=[], rejected_interface_count=2)

    with pytest.raises(ValueError):
        make_result(value, S.PARTIAL, (issue("interfaces"),))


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


# --- Snapshot: errors ----------------------------------------------------------------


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


def test_programming_errors_are_not_caught(monkeypatch):
    monkeypatch.setattr(diagnostic_service, "_is_linux", Mock(return_value=True))

    def broken(arguments, **options):
        raise KeyError("bug")

    monkeypatch.setattr(network, "run_command", broken)

    with pytest.raises(KeyError):
        diagnostic_service.collect_diagnostic_snapshot(**LOCAL_ONLY)


# --- Snapshot: order -----------------------------------------------------------------


def test_local_addresses_are_collected_after_sockets_and_before_pings(monkeypatch):
    monkeypatch.setattr(diagnostic_service, "_is_linux", Mock(return_value=True))
    order = []

    def label(name, value):
        def call(*arguments, **options):
            order.append(name)
            return value
        return call

    monkeypatch.setattr(diagnostic_service, "get_routing_snapshot", label("routing", None))
    monkeypatch.setattr(diagnostic_service, "get_network_interfaces", label("interfaces", []))
    monkeypatch.setattr(diagnostic_service, "get_listening_ports", label("sockets", None))
    monkeypatch.setattr(diagnostic_service, "get_local_ip_configuration", label("local", LocalIpConfiguration()))
    monkeypatch.setattr(diagnostic_service, "run_ping_diagnostic", label("ping", None))

    diagnostic_service.collect_diagnostic_snapshot(
        ping_targets=("internet",), address_hostnames=(), include_dns_query=False, include_dns_latency=False,
        include_local_addresses=True,
    )

    assert order == ["routing", "interfaces", "sockets", "local", "ping"]


# --- Snapshot: time budget -----------------------------------------------------------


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
    monkeypatch.setattr(diagnostic_service, "_monotonic", clock.monotonic)
    monkeypatch.setattr(diagnostic_service, "_is_linux", Mock(return_value=True))
    return clock, started


def test_budget_exhausted_before_the_command_starts_no_command(monkeypatch):
    clock, started = install_clock(monkeypatch, 1.0)

    def slow_system_info():
        clock.now += 6.0
        return SystemInfo(operating_system="Linux")

    monkeypatch.setattr(diagnostic_service, "get_system_info", slow_system_info)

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


# --- Model validation ----------------------------------------------------------------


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
    monkeypatch.setattr(diagnostic_service, "_is_linux", Mock(return_value=True))
    snapshot = diagnostic_service.collect_diagnostic_snapshot(**dict(LOCAL_ONLY, include_local_addresses=False))

    old_style = replace(snapshot, local_addresses=None)
    old_style.validate()

    assert old_style.local_addresses is None


def test_snapshot_rejects_a_local_addresses_section_with_the_wrong_operation(monkeypatch):
    snapshot = collect(monkeypatch, "[]")

    with pytest.raises(ValueError):
        replace(snapshot, local_addresses=snapshot.routing)


# --- Export --------------------------------------------------------------------------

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


def test_v2_not_requested_section_is_exported_without_a_value(monkeypatch):
    monkeypatch.setattr(diagnostic_service, "_is_linux", Mock(return_value=True))
    snapshot = diagnostic_service.collect_diagnostic_snapshot(**dict(LOCAL_ONLY, include_local_addresses=False))

    section = snapshot_to_dict(snapshot, schema_version=2)["local_addresses"]

    assert section["status"] == "not_collected"
    assert section["value"] is None
    codes = []
    for item in section["issues"]:
        codes.append(item["code"])
    assert codes == ["not_requested"]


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


# --- Tech Lead additions: invalid legacy objects and PARTIAL issue codes ---------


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
    monkeypatch.setattr(diagnostic_service, "get_local_ip_configuration", Mock(return_value=legacy))

    snapshot = diagnostic_service.collect_diagnostic_snapshot(
        ping_targets=(), address_hostnames=(), include_routing=False, include_interfaces=False,
        include_listening_sockets=False, include_dns_query=False, include_dns_latency=False,
        include_local_addresses=True,
    )

    assert snapshot.local_addresses.status is S.FAILED
    assert snapshot.local_addresses.value is None
    assert issue_pairs(snapshot.local_addresses) == [("invalid_result", None)]
