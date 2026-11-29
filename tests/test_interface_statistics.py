"""Tests for phase 14C.6: interface statistics from `ip -j -s link show`.

Everything is offline: the Command Runner seams and network.run_command are
replaced, so no process starts and no real network state is read.
"""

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
    CommandTimeoutError, CommandUntrustedError, ParsingError, ValidationError,
)
from network_diagnostic.core.models import (
    COLLECTION_ISSUE_MESSAGES, COLLECTION_SOURCES, INTERFACE_STATISTICS_FIELDS, MAX_COUNTER_VALUE,
    STATISTICS_SOURCES, CollectionIssue, CollectionResult, CollectionStatus, CommandResult,
    InterfaceStatistics, InterfaceStatisticsReport, SystemInfo, TrafficCounters, is_valid_counter,
    is_valid_operational_state,
)
from network_diagnostic.core.snapshot_serialization import snapshot_to_dict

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

MAC_TEXTS = (
    "aa:bb:cc:dd:ee:ff", "ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00", "11:22:33:44:55:66",
    "de:ad:be:ef:00:01", "fe:ed:fa:ce:00:02",
)

STATISTICS_ONLY = {
    "ping_targets": (), "address_hostnames": (), "include_routing": False, "include_interfaces": False,
    "include_listening_sockets": False, "include_dns_query": False, "include_dns_latency": False,
    "include_interface_statistics": True,
}
CLOCK_START = 1000.0
BASE_TIME = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)


# --- Helpers -------------------------------------------------------------------------


def counters(value=0):
    return {"bytes": value, "packets": value, "errors": value, "dropped": value}


def link(index=1, name="eth0", **extra):
    entry = {"ifindex": index, "ifname": name}
    entry.update(extra)
    return entry


def parse(entries):
    return parsers.parse_ip_link_statistics_json(json.dumps(entries))


def parse_one(**extra):
    """Parse one valid interface with the extra keys and return its statistics."""
    return parse([link(**extra)]).interfaces[0]


def parse_rx(rx):
    return parse_one(stats64={"rx": rx}).rx


def issue_pairs(result):
    pairs = []
    for item in result.issues:
        pairs.append((item.code, item.field))
    return pairs


def command_result(stdout):
    return CommandResult(COMMAND, stdout, "", 0, 0.0)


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
    request = dict(STATISTICS_ONLY)
    request.update(options)
    return diagnostic_service.collect_diagnostic_snapshot(**request)


def section(monkeypatch, outcome, **options):
    return collect(monkeypatch, outcome, **options).interface_statistics


def export_value(monkeypatch, outcome):
    snapshot = collect(monkeypatch, outcome)
    data = snapshot_to_dict(snapshot, schema_version=2)
    return data["interface_statistics"]["value"]


# --- Command policy ------------------------------------------------------------------


def test_the_statistics_form_is_allowed(subprocess_run):
    subprocess_run.side_effect = None
    subprocess_run.return_value = subprocess.CompletedProcess([], 0, "[]", "")

    result = command_runner.run_command(COMMAND)

    assert result.stdout == "[]"
    assert subprocess_run.call_args.args[0] == COMMAND


def test_the_statistics_form_is_in_the_ip_policy():
    forms = command_runner.COMMAND_POLICIES["ip"].argument_forms

    assert ("-j", "-s", "link", "show") in forms


@pytest.mark.parametrize("arguments", [
    ["ip", "link", "set", "eth0", "down"],
    ["ip", "link", "set", "dev", "eth0", "mtu", "9000"],
    ["ip", "-j", "-s", "link", "show", "dev", "eth0"],
    ["ip", "-j", "-s", "-s", "link", "show"],
    ["ip", "-s", "link", "show"],
    ["ip", "-j", "link", "show"],
    ["ip", "-j", "-s", "link"],
    ["ip", "-j", "-s", "link", "show", "eth0"],
    ["ip", "-j", "-s", "link", "delete", "eth0"],
])
def test_other_link_forms_are_rejected_before_resolution(arguments, monkeypatch, subprocess_run):
    resolve = Mock()
    monkeypatch.setattr(command_runner, "_resolve_executable", resolve)

    with pytest.raises(ValidationError):
        command_runner.run_command(arguments)

    resolve.assert_not_called()
    subprocess_run.assert_not_called()


# --- Parser: realistic and typical interfaces ----------------------------------------


def test_realistic_output_is_parsed_completely():
    report = parsers.parse_ip_link_statistics_json(REALISTIC_OUTPUT)

    names = []
    for item in report.interfaces:
        names.append(item.interface_name)
    assert names == ["lo", "enp3s0", "wlp2s0", "br0", "veth1a2b"]
    assert report.rejected_interface_count == 0
    for item in report.interfaces:
        assert item.invalid_field_count == 0
        assert item.statistics_source == "stats64"


def test_ethernet_interface_with_stats64_and_extra_fields():
    ethernet = parsers.parse_ip_link_statistics_json(REALISTIC_OUTPUT).interfaces[1]

    assert ethernet == InterfaceStatistics(
        interface_index=2, interface_name="enp3s0", mtu=1500, operational_state="UP",
        administrative_up=True, lower_up=True,
        rx=TrafficCounters(bytes=MAX_COUNTER, packets=98765432, errors=2, dropped=3),
        tx=TrafficCounters(bytes=5555555555, packets=4444444, errors=0, dropped=0),
        statistics_source="stats64", invalid_field_count=0,
    )


def test_loopback_interface_has_an_unknown_operational_state():
    loopback = parsers.parse_ip_link_statistics_json(REALISTIC_OUTPUT).interfaces[0]

    assert loopback.operational_state == "UNKNOWN"
    assert loopback.administrative_up is True
    assert loopback.lower_up is True
    assert loopback.mtu == 65536
    assert loopback.rx == TrafficCounters(bytes=123456, packets=1500, errors=0, dropped=0)


def test_down_interface_is_not_administratively_up():
    wifi = parsers.parse_ip_link_statistics_json(REALISTIC_OUTPUT).interfaces[2]

    assert wifi.operational_state == "DOWN"
    assert wifi.administrative_up is False
    assert wifi.lower_up is False
    assert wifi.rx == TrafficCounters(bytes=0, packets=0, errors=0, dropped=0)


def test_bridge_without_carrier_is_up_without_lower_up():
    bridge = parsers.parse_ip_link_statistics_json(REALISTIC_OUTPUT).interfaces[3]

    assert bridge.operational_state == "LOWERLAYERDOWN"
    assert bridge.administrative_up is True
    assert bridge.lower_up is False


def test_veth_interface_is_collected():
    veth = parsers.parse_ip_link_statistics_json(REALISTIC_OUTPUT).interfaces[4]

    assert veth.interface_name == "veth1a2b"
    assert veth.tx == TrafficCounters(bytes=88, packets=8, errors=0, dropped=0)


def test_multiple_interfaces_keep_their_order():
    report = parse([link(1, "lo"), link(2, "eth0"), link(7, "wlan0")])

    indexes = []
    for item in report.interfaces:
        indexes.append(item.interface_index)
    assert indexes == [1, 2, 7]


def test_empty_json_list_is_an_empty_report():
    assert parsers.parse_ip_link_statistics_json("[]") == InterfaceStatisticsReport()


def test_empty_objects_are_ignored_and_not_counted():
    report = parse([{}, link(1, "eth0"), {}])

    assert len(report.interfaces) == 1
    assert report.rejected_interface_count == 0


def test_an_interface_with_only_its_identity_has_only_none_fields():
    item = parse_one()

    assert item == InterfaceStatistics(interface_index=1, interface_name="eth0")


def test_unknown_keys_are_ignored_and_mac_is_not_collected():
    report = parsers.parse_ip_link_statistics_json(REALISTIC_OUTPUT)

    text = repr(report)
    for mac in MAC_TEXTS:
        assert mac not in text
    for word in ("qdisc", "fq_codel", "broadcast", "ether", "over_errors", "multicast", "carrier_errors"):
        assert word not in text


# --- Parser: administrative state, flags, operstate, MTU -----------------------------


@pytest.mark.parametrize("flags, admin_up, lower_up", [
    (["UP", "LOWER_UP"], True, True),
    (["UP"], True, False),
    (["LOWER_UP"], False, True),
    (["BROADCAST", "MULTICAST"], False, False),
    ([], False, False),
    (["up", "lower_up"], False, False),
])
def test_flags_list_gives_both_booleans(flags, admin_up, lower_up):
    item = parse_one(flags=flags)

    assert item.administrative_up is admin_up
    assert item.lower_up is lower_up
    assert item.invalid_field_count == 0


def test_missing_flags_give_none_and_are_not_invalid():
    item = parse_one()

    assert item.administrative_up is None
    assert item.lower_up is None
    assert item.invalid_field_count == 0


@pytest.mark.parametrize("flags", [None, "UP", {"UP": True}, 5, True, ["UP", 1], ["UP", None], [["UP"]]])
def test_invalid_flags_give_none_and_are_counted(flags):
    item = parse_one(flags=flags)

    assert item.administrative_up is None
    assert item.lower_up is None
    assert item.invalid_field_count == 1


@pytest.mark.parametrize("state", ["UP", "DOWN", "UNKNOWN", "DORMANT", "LOWERLAYERDOWN", "NOTPRESENT", "TESTING"])
def test_known_operational_states_are_kept(state):
    assert parse_one(operstate=state).operational_state == state


def test_unknown_well_formed_operational_state_is_kept_as_reported():
    item = parse_one(operstate="FOO")

    assert item.operational_state == "FOO"
    assert item.invalid_field_count == 0


def test_missing_operstate_is_none_and_not_invalid():
    item = parse_one()

    assert item.operational_state is None
    assert item.invalid_field_count == 0


@pytest.mark.parametrize("state", [
    "", "up", "Up", "1UP", "_UP", "UP DOWN", "UP\n", "UP\x1b[0m", "A" * 33, "U-P", None, 5, True, [], ["UP"],
    "‮UP", "ÄÖ",
])
def test_invalid_operational_states_give_none_and_are_counted(state):
    item = parse_one(operstate=state)

    assert item.operational_state is None
    assert item.invalid_field_count == 1


def test_operational_state_length_boundary():
    assert parse_one(operstate="A" * 32).operational_state == "A" * 32
    assert parse_one(operstate="A_B").operational_state == "A_B"


@pytest.mark.parametrize("mtu", [1, 1500, 65536, 2**31 - 1])
def test_valid_mtu_values_are_kept_exactly(mtu):
    item = parse_one(mtu=mtu)

    assert item.mtu == mtu
    assert item.invalid_field_count == 0


@pytest.mark.parametrize("mtu", [0, -1, 2**31, 2**64, True, False, 1500.0, 1500.5, "1500", None, [], {}])
def test_invalid_mtu_values_give_none_and_are_counted(mtu):
    item = parse_one(mtu=mtu)

    assert item.mtu is None
    assert item.invalid_field_count == 1


def test_missing_mtu_is_none_and_not_invalid():
    item = parse_one()

    assert item.mtu is None
    assert item.invalid_field_count == 0


# --- Parser: statistics source and structure -----------------------------------------


def test_stats64_is_used_as_the_source():
    item = parse_one(stats64={"rx": counters(5), "tx": counters(6)})

    assert item.statistics_source == "stats64"
    assert item.rx.bytes == 5
    assert item.tx.bytes == 6


def test_stats_is_the_fallback_when_stats64_is_missing():
    item = parse_one(stats={"rx": counters(7), "tx": counters(8)})

    assert item.statistics_source == "stats"
    assert item.rx.bytes == 7
    assert item.tx.packets == 8


def test_stats64_is_preferred_and_never_mixed_with_stats():
    item = parse_one(
        stats={"rx": counters(1), "tx": counters(2)},
        stats64={"rx": {"bytes": 10}, "tx": {"packets": 20}},
    )

    assert item.statistics_source == "stats64"
    assert item.rx == TrafficCounters(bytes=10)
    assert item.tx == TrafficCounters(packets=20)
    assert item.invalid_field_count == 0


def test_invalid_stats64_does_not_fall_back_to_stats():
    item = parse_one(stats64="broken", stats={"rx": counters(1), "tx": counters(2)})

    assert item.statistics_source is None
    assert item.rx is None
    assert item.tx is None
    assert item.invalid_field_count == 1


def test_missing_statistics_give_no_source_and_are_not_invalid():
    item = parse_one(mtu=1500)

    assert item.statistics_source is None
    assert item.rx is None
    assert item.tx is None
    assert item.invalid_field_count == 0


@pytest.mark.parametrize("key", ["stats64", "stats"])
@pytest.mark.parametrize("container", [None, [], "text", 5, True, [{"rx": {}}]])
def test_a_statistics_container_that_is_not_an_object_is_invalid(key, container):
    item = parse_one(**{key: container})

    assert item.statistics_source is None
    assert item.rx is None
    assert item.tx is None
    assert item.invalid_field_count == 1


def test_an_empty_statistics_container_has_a_source_and_no_counters():
    item = parse_one(stats64={})

    assert item.statistics_source == "stats64"
    assert item.rx is None
    assert item.tx is None
    assert item.invalid_field_count == 0


def test_missing_rx_is_none_and_not_invalid():
    item = parse_one(stats64={"tx": counters(3)})

    assert item.rx is None
    assert item.tx.bytes == 3
    assert item.invalid_field_count == 0


def test_missing_tx_is_none_and_not_invalid():
    item = parse_one(stats64={"rx": counters(3)})

    assert item.tx is None
    assert item.rx.bytes == 3
    assert item.invalid_field_count == 0


@pytest.mark.parametrize("direction", [[], "text", 5, True, [counters(1)]])
def test_a_direction_that_is_not_an_object_is_invalid(direction):
    item = parse_one(stats64={"rx": direction, "tx": counters(1)})

    assert item.rx is None
    assert item.tx.bytes == 1
    assert item.invalid_field_count == 1


def test_an_explicit_null_direction_is_present_and_therefore_invalid():
    # A counter that is present as null is invalid; the same must hold for a direction.
    item = parse_one(stats64={"rx": None, "tx": counters(1)})

    assert item.rx is None
    assert item.invalid_field_count == 1


def test_both_directions_invalid_are_counted_twice():
    item = parse_one(stats64={"rx": 1, "tx": 2})

    assert item.invalid_field_count == 2


def test_statistics_source_is_valid_even_with_an_invalid_direction():
    item = parse_one(stats64={"rx": "bad"})

    assert item.statistics_source == "stats64"


# --- Parser: counters ----------------------------------------------------------------


@pytest.mark.parametrize("name", ["bytes", "packets", "errors", "dropped"])
def test_every_counter_is_collected(name):
    result = parse_rx({name: 42})

    assert getattr(result, name) == 42
    for other in ("bytes", "packets", "errors", "dropped"):
        if other != name:
            assert getattr(result, other) is None


@pytest.mark.parametrize("name", ["bytes", "packets", "errors", "dropped"])
def test_a_missing_counter_is_none_and_not_counted(name):
    rx = counters(9)
    del rx[name]

    item = parse_one(stats64={"rx": rx})

    assert getattr(item.rx, name) is None
    assert item.invalid_field_count == 0


@pytest.mark.parametrize("name", ["bytes", "packets", "errors", "dropped"])
@pytest.mark.parametrize("value", [True, False, -1, 1.0, 1.5, "5", None, [], {}, 2**64, 2**100])
def test_an_invalid_counter_is_none_and_counted(name, value):
    rx = counters(9)
    rx[name] = value

    item = parse_one(stats64={"rx": rx})

    assert getattr(item.rx, name) is None
    assert item.invalid_field_count == 1


def test_zero_counters_are_observations():
    result = parse_rx(counters(0))

    assert result == TrafficCounters(bytes=0, packets=0, errors=0, dropped=0)


def test_the_largest_64_bit_counter_is_kept_exactly():
    result = parse_rx(counters(MAX_COUNTER))

    assert result.bytes == 18446744073709551615
    assert result.dropped == 18446744073709551615


def test_one_invalid_counter_does_not_hide_the_valid_ones():
    item = parse_one(stats64={"rx": {"bytes": 1, "packets": -1, "errors": 3, "dropped": "x"}, "tx": counters(4)})

    assert item.rx == TrafficCounters(bytes=1, packets=None, errors=3, dropped=None)
    assert item.tx == TrafficCounters(bytes=4, packets=4, errors=4, dropped=4)
    assert item.invalid_field_count == 2


def test_other_counters_are_not_collected():
    rx = counters(1)
    rx.update({"multicast": 5, "over_errors": 6, "carrier_errors": 7, "collisions": 8, "bogus": "x"})

    item = parse_one(stats64={"rx": rx})

    assert item.rx == TrafficCounters(bytes=1, packets=1, errors=1, dropped=1)
    assert item.invalid_field_count == 0


# --- Parser: JSON errors and rejected interfaces -------------------------------------


@pytest.mark.parametrize("text", [
    "", "   ", "not json", "[", "[1,", "{'a': 1}", "[1] extra", "NaN garbage", "\x00", "[}",
])
def test_invalid_json_raises_parsing_error(text):
    with pytest.raises(ParsingError) as caught:
        parsers.parse_ip_link_statistics_json(text)
    assert "Invalid JSON in ip link output" in str(caught.value)


def test_deeply_nested_json_raises_parsing_error_not_recursion_error():
    text = "[" * 100000 + "]" * 100000

    with pytest.raises(ParsingError) as caught:
        parsers.parse_ip_link_statistics_json(text)
    assert "Invalid JSON" in str(caught.value)


@pytest.mark.parametrize("text", ["{}", '{"ifindex": 1}', "1", '"text"', "null", "true", "1.5"])
def test_top_level_that_is_not_a_list_raises_parsing_error(text):
    with pytest.raises(ParsingError) as caught:
        parsers.parse_ip_link_statistics_json(text)
    assert "Unexpected JSON structure in ip link output" in str(caught.value)


def test_parsing_error_message_does_not_contain_the_output():
    secret = "SECRET-TOKEN-123"

    with pytest.raises(ParsingError) as caught:
        parsers.parse_ip_link_statistics_json("{" + secret)

    assert secret not in str(caught.value)


def test_the_address_parser_keeps_its_own_message():
    with pytest.raises(ParsingError) as caught:
        parsers.parse_ip_address_json("not json")
    assert "Invalid JSON in ip address output" in str(caught.value)
    with pytest.raises(ParsingError) as caught:
        parsers.parse_ip_address_json("{}")
    assert "Unexpected JSON structure in ip address output" in str(caught.value)


@pytest.mark.parametrize("entry", [
    None, 1, "eth0", [], [link()], True,
    {"ifname": "eth0"},
    {"ifindex": 1},
    {"ifindex": 1, "ifname": None},
])
def test_invalid_entries_are_rejected_and_counted(entry):
    report = parse([entry, link(9, "good")])

    assert report.rejected_interface_count == 1
    interface_names = []
    for item in report.interfaces:
        interface_names.append(item.interface_name)
    assert interface_names == ["good"]


@pytest.mark.parametrize("index", [True, False, 0, -1, 2**31, 2**63, "1", 1.0, 1.5, None, [1], {"a": 1}])
def test_invalid_interface_indexes_are_rejected(index):
    report = parse([link(index, "eth0")])

    assert report.interfaces == []
    assert report.rejected_interface_count == 1


@pytest.mark.parametrize("index", [1, 2**31 - 1])
def test_interface_index_boundaries_are_accepted(index):
    assert parse([link(index)]).interfaces[0].interface_index == index


@pytest.mark.parametrize("name", [
    None, 5, True, [], "", " ", "eth 0", "a/b", "../etc", "..", ".", "-eth0", "a" * 16,
    "eth\n0", "eth0\n", "eth\x1b[31m", "eth\x00", "e‮th", "‮eth", "ethé",
])
def test_invalid_interface_names_are_rejected(name):
    report = parse([link(1, name, mtu=1500)])

    assert report.interfaces == []
    assert report.rejected_interface_count == 1


@pytest.mark.parametrize("name", ["lo", "eth0", "enp3s0", "br-lan", "docker0", "veth1.2", "a" * 15])
def test_valid_interface_names_are_accepted(name):
    assert parse([link(1, name)]).interfaces[0].interface_name == name


def test_duplicate_interface_index_rejects_the_later_entry():
    report = parse([link(1, "lo", mtu=65536), link(1, "eth0", mtu=1500), link(2, "eth1")])

    interface_names = []
    for item in report.interfaces:
        interface_names.append(item.interface_name)
    assert interface_names == ["lo", "eth1"]
    assert report.interfaces[0].mtu == 65536
    assert report.rejected_interface_count == 1


def test_all_interfaces_invalid_gives_only_a_count():
    assert parse([1, 2, 3]) == InterfaceStatisticsReport(interfaces=[], rejected_interface_count=3)


def test_hostile_strings_in_fields_never_reach_the_report():
    hostile = "evil\x1b[31m\n‮../../x"

    report = parse([link(1, "eth0", operstate=hostile, flags=[hostile, 1]), link(2, hostile, mtu=1500)])

    assert report.rejected_interface_count == 1
    assert report.interfaces[0].operational_state is None
    assert report.interfaces[0].invalid_field_count == 2
    assert "evil" not in repr(report)


def test_a_partially_usable_result_keeps_the_valid_parts():
    report = parse([
        link(1, "eth0", mtu=1500, operstate="UP", stats64={"rx": {"bytes": 5, "packets": -1}}),
        {"ifindex": 0, "ifname": "bad"},
    ])

    assert report.rejected_interface_count == 1
    item = report.interfaces[0]
    assert item.mtu == 1500
    assert item.operational_state == "UP"
    assert item.rx == TrafficCounters(bytes=5)
    assert item.invalid_field_count == 1


# --- Model helpers and constants -----------------------------------------------------


def test_model_constants():
    assert INTERFACE_STATISTICS_FIELDS == ("interfaces", "fields")
    assert COLLECTION_SOURCES["interface_statistics"] == "ip_link_statistics"
    assert MAX_COUNTER_VALUE == 2**64 - 1
    assert STATISTICS_SOURCES == ("stats64", "stats")


@pytest.mark.parametrize("value", [0, 1, 2**53, 2**53 + 1, MAX_COUNTER])
def test_valid_counters(value):
    assert is_valid_counter(value) is True


@pytest.mark.parametrize("value", [-1, 2**64, True, False, 1.0, "1", None, [], 2**100])
def test_invalid_counters(value):
    assert is_valid_counter(value) is False


@pytest.mark.parametrize("value", ["UP", "FOO", "A", "A_B", "A" * 32])
def test_valid_operational_states(value):
    assert is_valid_operational_state(value) is True


@pytest.mark.parametrize("value", ["", "up", "_A", "1A", "A" * 33, "A B", "A\n", None, 5, b"UP"])
def test_invalid_operational_states(value):
    assert is_valid_operational_state(value) is False


# --- Core and service ----------------------------------------------------------------


def test_core_runs_the_fixed_command_and_parses_the_output(monkeypatch):
    calls = install_ip(monkeypatch, REALISTIC_OUTPUT)

    report = network.get_interface_statistics()

    assert calls == [(COMMAND, {"deadline": None})]
    assert len(report.interfaces) == 5


def test_core_passes_the_deadline_to_the_runner(monkeypatch):
    calls = install_ip(monkeypatch, "[]")

    network.get_interface_statistics(deadline=42.5)

    assert calls[0][1] == {"deadline": 42.5}


def test_core_lets_parsing_errors_propagate(monkeypatch):
    install_ip(monkeypatch, "not json")

    with pytest.raises(ParsingError):
        network.get_interface_statistics()


def test_core_lets_command_errors_propagate(monkeypatch):
    install_ip(monkeypatch, CommandNotFoundError("ip is missing"))

    with pytest.raises(CommandNotFoundError):
        network.get_interface_statistics()


def test_service_returns_the_report(monkeypatch):
    install_ip(monkeypatch, REALISTIC_OUTPUT)

    report = diagnostic_service.get_interface_statistics()

    assert report.interfaces[1].interface_name == "enp3s0"


def test_service_passes_the_deadline(monkeypatch):
    calls = install_ip(monkeypatch, "[]")

    diagnostic_service.get_interface_statistics(deadline=7.0)

    assert calls[0][1] == {"deadline": 7.0}


def test_service_deadline_is_keyword_only():
    with pytest.raises(TypeError):
        diagnostic_service.get_interface_statistics(7.0)


def test_runner_level_timeout_and_missing_ip_are_command_errors(monkeypatch, subprocess_run):
    subprocess_run.side_effect = subprocess.TimeoutExpired(["ip"], 10)

    with pytest.raises(CommandTimeoutError):
        network.get_interface_statistics()

    def missing(name):
        raise CommandNotFoundError("ip not found")

    monkeypatch.setattr(command_runner, "_resolve_executable", missing)
    with pytest.raises(CommandNotFoundError):
        network.get_interface_statistics()


def test_runner_rejects_an_untrusted_executable_location(monkeypatch):
    def untrusted(name):
        raise CommandUntrustedError("untrusted location")

    monkeypatch.setattr(command_runner, "_resolve_executable", untrusted)

    with pytest.raises(CommandUntrustedError):
        network.get_interface_statistics()


# --- Snapshot: request ---------------------------------------------------------------


def test_default_request_does_not_collect_statistics(monkeypatch):
    monkeypatch.setattr(diagnostic_service, "_is_linux", Mock(return_value=True))
    calls = install_ip(monkeypatch, REALISTIC_OUTPUT)
    request = dict(STATISTICS_ONLY)
    request["include_interface_statistics"] = False

    snapshot = diagnostic_service.collect_diagnostic_snapshot(**request)

    assert snapshot.interface_statistics.status is S.NOT_COLLECTED
    assert issue_pairs(snapshot.interface_statistics) == [("not_requested", None)]
    assert snapshot.interface_statistics.value is None
    assert calls == []


def test_the_include_flag_defaults_to_false(monkeypatch):
    monkeypatch.setattr(diagnostic_service, "_is_linux", Mock(return_value=True))
    calls = install_ip(monkeypatch, REALISTIC_OUTPUT)
    request = dict(STATISTICS_ONLY)
    del request["include_interface_statistics"]

    snapshot = diagnostic_service.collect_diagnostic_snapshot(**request)

    assert calls == []
    assert snapshot.interface_statistics.status is S.NOT_COLLECTED


@pytest.mark.parametrize("flag", [1, 0, "yes", None, [], 1.0])
def test_the_include_flag_must_be_a_bool(flag, monkeypatch):
    calls = install_ip(monkeypatch, "[]")

    with pytest.raises(ValidationError):
        diagnostic_service.collect_diagnostic_snapshot(**dict(STATISTICS_ONLY, include_interface_statistics=flag))

    assert calls == []


def test_unsupported_platform_does_not_run_ip(monkeypatch):
    monkeypatch.setattr(diagnostic_service, "_is_linux", Mock(return_value=False))
    calls = install_ip(monkeypatch, "[]")

    snapshot = diagnostic_service.collect_diagnostic_snapshot(**STATISTICS_ONLY)

    assert snapshot.interface_statistics.status is S.UNSUPPORTED
    assert issue_pairs(snapshot.interface_statistics) == [("unsupported_platform", None)]
    assert calls == []


def test_the_snapshot_runs_the_fixed_command(monkeypatch):
    monkeypatch.setattr(diagnostic_service, "_is_linux", Mock(return_value=True))
    calls = install_ip(monkeypatch, "[]")

    diagnostic_service.collect_diagnostic_snapshot(**STATISTICS_ONLY)

    assert len(calls) == 1
    assert calls[0][0] == COMMAND


# --- Snapshot: results ---------------------------------------------------------------


def test_complete_collection(monkeypatch):
    snapshot = collect(monkeypatch, REALISTIC_OUTPUT)

    result = snapshot.interface_statistics
    assert result.operation_id == "interface_statistics"
    assert result.source == "ip_link_statistics"
    assert result.target is None
    assert result.status is S.COMPLETED
    assert result.issues == ()
    assert len(result.value.interfaces) == 5
    assert result.started_at is not None
    assert result.finished_at is not None
    assert result.duration_seconds >= 0
    assert snapshot.time_budget_exhausted is False


def test_empty_list_is_completed_without_interfaces(monkeypatch):
    result = section(monkeypatch, "[]")

    assert result.status is S.COMPLETED
    assert result.value == InterfaceStatisticsReport()


def test_interface_without_optional_fields_is_completed(monkeypatch):
    result = section(monkeypatch, json.dumps([link(2, "eth0")]))

    assert result.status is S.COMPLETED
    assert result.value.interfaces[0].mtu is None


def test_zero_and_missing_counters_keep_the_result_completed(monkeypatch):
    text = json.dumps([link(1, "eth0", stats64={"rx": counters(0), "tx": {"bytes": 1}})])

    result = section(monkeypatch, text)

    assert result.status is S.COMPLETED
    assert result.value.interfaces[0].tx == TrafficCounters(bytes=1)


def test_the_result_values_are_copies_with_the_parsed_content(monkeypatch):
    result = section(monkeypatch, REALISTIC_OUTPUT)

    ethernet = result.value.interfaces[1]
    assert ethernet.rx == TrafficCounters(bytes=MAX_COUNTER, packets=98765432, errors=2, dropped=3)
    assert ethernet.statistics_source == "stats64"


def test_rejected_interface_gives_partial_with_an_interfaces_issue(monkeypatch):
    text = json.dumps([link(1, "eth0", mtu=1500), {"ifindex": True, "ifname": "x"}])

    result = section(monkeypatch, text)

    assert result.status is S.PARTIAL
    assert issue_pairs(result) == [("parsing_failed", "interfaces")]
    assert result.value.rejected_interface_count == 1
    assert result.value.interfaces[0].mtu == 1500


def test_invalid_field_gives_partial_with_a_fields_issue(monkeypatch):
    text = json.dumps([link(1, "eth0", mtu=0), link(2, "eth1", operstate="up")])

    result = section(monkeypatch, text)

    assert result.status is S.PARTIAL
    assert issue_pairs(result) == [("parsing_failed", "fields")]
    assert result.value.interfaces[0].invalid_field_count == 1
    assert result.value.interfaces[1].invalid_field_count == 1


def test_rejected_interface_and_invalid_field_give_both_issues(monkeypatch):
    text = json.dumps([link(1, "eth0", stats64={"rx": {"bytes": -1}}), 5])

    result = section(monkeypatch, text)

    assert result.status is S.PARTIAL
    assert sorted(issue_pairs(result)) == [("parsing_failed", "fields"), ("parsing_failed", "interfaces")]


def test_the_fields_issue_is_reported_once_for_many_invalid_fields(monkeypatch):
    text = json.dumps([link(1, "eth0", mtu=0, flags=5), link(2, "eth1", mtu=-1)])

    assert issue_pairs(section(monkeypatch, text)) == [("parsing_failed", "fields")]


def test_all_interfaces_rejected_is_a_failed_parsing_result(monkeypatch):
    result = section(monkeypatch, "[1, 2]")

    assert result.status is S.FAILED
    assert issue_pairs(result) == [("parsing_failed", None)]
    assert result.value is None


def test_only_empty_objects_are_completed(monkeypatch):
    result = section(monkeypatch, "[{}, {}]")

    assert result.status is S.COMPLETED
    assert result.value == InterfaceStatisticsReport()


@pytest.mark.parametrize("text", ["not json", "{}", "", "[", "null"])
def test_parsing_errors_give_a_failed_parsing_result(text, monkeypatch):
    result = section(monkeypatch, text)

    assert result.status is S.FAILED
    assert issue_pairs(result) == [("parsing_failed", None)]
    assert result.value is None


def test_hostile_names_are_rejected_and_the_rest_survives(monkeypatch):
    hostile_names = ["eth\x1b[31m", "e‮th", "eth\n0", "../x"]
    entries = [link(1, "eth0")]
    index = 2
    for name in hostile_names:
        entries.append(link(index, name))
        index += 1

    result = section(monkeypatch, json.dumps(entries))

    assert result.status is S.PARTIAL
    assert result.value.rejected_interface_count == 4
    interface_names = []
    for item in result.value.interfaces:
        interface_names.append(item.interface_name)
    assert interface_names == ["eth0"]


# --- Snapshot: errors ----------------------------------------------------------------


@pytest.mark.parametrize("error, status, code", [
    (CommandNotFoundError("x"), S.UNAVAILABLE, "command_not_found"),
    (CommandUntrustedError("x"), S.UNAVAILABLE, "command_untrusted"),
    (CommandTimeoutError("x"), S.TIMEOUT, "command_timeout"),
    (CommandIncompleteOutputError("x"), S.FAILED, "command_incomplete_output"),
    (CommandOutputLimitError("x"), S.FAILED, "command_output_limit_exceeded"),
    (CommandPermissionError("x"), S.FAILED, "command_permission_denied"),
])
def test_command_errors_map_to_structured_codes(error, status, code, monkeypatch):
    result = section(monkeypatch, error)

    assert result.status is status
    assert issue_pairs(result) == [(code, None)]
    assert result.value is None


def test_error_text_never_reaches_the_snapshot(monkeypatch):
    result = section(monkeypatch, CommandPermissionError("SECRET-DETAIL 192.0.2.77"))

    assert "SECRET-DETAIL" not in repr(result)
    assert "192.0.2.77" not in repr(result)


def test_programming_errors_are_not_caught(monkeypatch):
    monkeypatch.setattr(diagnostic_service, "_is_linux", Mock(return_value=True))

    def broken(arguments, **options):
        raise KeyError("bug")

    monkeypatch.setattr(network, "run_command", broken)

    with pytest.raises(KeyError):
        diagnostic_service.collect_diagnostic_snapshot(**STATISTICS_ONLY)


# --- Snapshot: order -----------------------------------------------------------------


def test_statistics_are_collected_after_dns_configuration_and_before_pings(monkeypatch):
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
    monkeypatch.setattr(diagnostic_service, "get_local_ip_configuration", label("local", None))
    monkeypatch.setattr(diagnostic_service, "get_dns_configuration", label("dns_configuration", None))
    monkeypatch.setattr(
        diagnostic_service, "get_interface_statistics", label("statistics", InterfaceStatisticsReport()),
    )
    monkeypatch.setattr(diagnostic_service, "run_ping_diagnostic", label("ping", None))

    diagnostic_service.collect_diagnostic_snapshot(
        ping_targets=("internet",), address_hostnames=(), include_dns_query=False, include_dns_latency=False,
        include_local_addresses=True, include_dns_configuration=True, include_interface_statistics=True,
    )

    assert order == ["routing", "interfaces", "sockets", "local", "dns_configuration", "statistics", "ping"]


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


# --- Model validation ----------------------------------------------------------------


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
    monkeypatch.setattr(diagnostic_service, "_is_linux", Mock(return_value=True))
    snapshot = diagnostic_service.collect_diagnostic_snapshot(
        **dict(STATISTICS_ONLY, include_interface_statistics=False),
    )

    old_style = replace(snapshot, interface_statistics=None)
    old_style.validate()

    assert old_style.interface_statistics is None


def test_snapshot_rejects_a_statistics_section_with_the_wrong_operation(monkeypatch):
    snapshot = collect(monkeypatch, "[]")

    with pytest.raises(ValueError):
        replace(snapshot, interface_statistics=snapshot.routing)


# --- Service: invalid legacy objects -------------------------------------------------


def collect_legacy(monkeypatch, legacy):
    monkeypatch.setattr(diagnostic_service, "get_interface_statistics", Mock(return_value=legacy))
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


# --- Export --------------------------------------------------------------------------

V1_KEYS = {
    "schema_version", "snapshot_id", "started_at", "finished_at", "duration_seconds", "routing", "interfaces",
    "listening_sockets", "pings", "dns_query", "dns_latency", "dns_addresses",
}


def test_v1_has_no_statistics_key_even_when_collected(monkeypatch):
    snapshot = collect(monkeypatch, REALISTIC_OUTPUT)

    data = snapshot_to_dict(snapshot)

    assert set(data) == V1_KEYS
    assert snapshot_to_dict(snapshot, schema_version=1) == data


def test_v1_is_identical_with_and_without_a_statistics_section(monkeypatch):
    snapshot = collect(monkeypatch, REALISTIC_OUTPUT)
    without = replace(snapshot, interface_statistics=None)

    assert snapshot_to_dict(snapshot) == snapshot_to_dict(without)


def test_v1_text_does_not_mention_statistics(monkeypatch):
    text = json.dumps(snapshot_to_dict(collect(monkeypatch, REALISTIC_OUTPUT)), allow_nan=False)

    assert "interface_statistics" not in text
    assert "ip_link_statistics" not in text
    assert "18446744073709551615" not in text


def test_v2_has_the_statistics_key_and_the_documented_value(monkeypatch):
    text = json.dumps([
        link(
            2, "eth0", mtu=1500, operstate="UP", flags=["UP", "LOWER_UP"],
            stats64={"rx": {"bytes": 100, "packets": 2, "errors": 0, "dropped": 1}, "tx": counters(3)},
        ),
        link(5, "wlan0"),
    ])
    snapshot = collect(monkeypatch, text)

    data = snapshot_to_dict(snapshot, schema_version=2)

    result = data["interface_statistics"]
    assert result["operation_id"] == "interface_statistics"
    assert result["source"] == "ip_link_statistics"
    assert result["target"] is None
    assert result["status"] == "completed"
    assert result["issues"] == []
    assert result["value"] == {
        "interfaces": [
            {
                "interface_index": 2, "interface_name": "eth0", "mtu": 1500, "operational_state": "UP",
                "administrative_up": True, "lower_up": True,
                "rx": {"bytes": "100", "packets": "2", "errors": "0", "dropped": "1"},
                "tx": {"bytes": "3", "packets": "3", "errors": "3", "dropped": "3"},
                "statistics_source": "stats64", "invalid_field_count": 0,
            },
            {
                "interface_index": 5, "interface_name": "wlan0", "mtu": None, "operational_state": None,
                "administrative_up": None, "lower_up": None, "rx": None, "tx": None,
                "statistics_source": None, "invalid_field_count": 0,
            },
        ],
        "rejected_interface_count": 0,
    }


def test_v2_counters_are_decimal_strings_and_64_bit_values_survive(monkeypatch):
    value = export_value(monkeypatch, REALISTIC_OUTPUT)

    ethernet = value["interfaces"][1]
    assert ethernet["rx"]["bytes"] == "18446744073709551615"
    assert type(ethernet["rx"]["bytes"]) is str
    assert ethernet["rx"]["packets"] == "98765432"


@pytest.mark.parametrize("counter", [0, 2**53 - 1, 2**53, 2**53 + 1, MAX_COUNTER])
def test_v2_counters_keep_their_exact_decimal_text(counter, monkeypatch):
    text = json.dumps([link(1, "eth0", stats64={"rx": counters(counter)})])

    value = export_value(monkeypatch, text)

    assert value["interfaces"][0]["rx"]["bytes"] == str(counter)


def test_v2_missing_and_invalid_counters_are_null(monkeypatch):
    text = json.dumps([link(1, "eth0", stats64={"rx": {"bytes": 5, "packets": -1}})])

    value = export_value(monkeypatch, text)

    assert value["interfaces"][0]["rx"] == {"bytes": "5", "packets": None, "errors": None, "dropped": None}
    assert value["interfaces"][0]["tx"] is None
    assert value["interfaces"][0]["invalid_field_count"] == 1


def test_v2_unknown_operational_state_is_exported_as_reported(monkeypatch):
    value = export_value(monkeypatch, json.dumps([link(1, "eth0", operstate="FOO")]))

    assert value["interfaces"][0]["operational_state"] == "FOO"


def test_v2_adds_only_the_expected_keys_to_the_v1_keys(monkeypatch):
    data = snapshot_to_dict(collect(monkeypatch, "[]"), schema_version=2)

    assert set(data) == V1_KEYS | {"time_budget", "local_addresses", "dns_configuration", "interface_statistics"}


def test_v2_statistics_is_null_when_the_snapshot_has_none(monkeypatch):
    snapshot = replace(collect(monkeypatch, "[]"), interface_statistics=None)

    data = snapshot_to_dict(snapshot, schema_version=2)

    assert "interface_statistics" in data
    assert data["interface_statistics"] is None


def test_v2_not_requested_section_is_exported_without_a_value(monkeypatch):
    monkeypatch.setattr(diagnostic_service, "_is_linux", Mock(return_value=True))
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


def test_v2_partial_result_is_exported_with_its_issues_and_counts(monkeypatch):
    text = json.dumps([link(1, "eth0", mtu=0), 7])

    result = snapshot_to_dict(collect(monkeypatch, text), schema_version=2)["interface_statistics"]

    assert result["status"] == "partial"
    fields = []
    for item in result["issues"]:
        fields.append(item["field"])
    assert sorted(fields) == ["fields", "interfaces"]
    assert result["value"]["rejected_interface_count"] == 1
    assert result["value"]["interfaces"][0]["invalid_field_count"] == 1


def test_v2_failed_result_has_no_value_and_a_controlled_issue(monkeypatch):
    result = snapshot_to_dict(collect(monkeypatch, "oops"), schema_version=2)["interface_statistics"]

    assert result["status"] == "failed"
    assert result["value"] is None
    codes = []
    for item in result["issues"]:
        codes.append(item["code"])
    assert codes == ["parsing_failed"]


def test_v2_export_is_strict_json_and_round_trips(monkeypatch):
    data = snapshot_to_dict(collect(monkeypatch, REALISTIC_OUTPUT), schema_version=2)

    text = json.dumps(data, allow_nan=False)

    assert json.loads(text)["interface_statistics"] == data["interface_statistics"]


def test_v2_export_with_the_largest_counter_is_strict_json(monkeypatch):
    text = json.dumps([link(1, "eth0", stats64={"rx": counters(MAX_COUNTER), "tx": counters(MAX_COUNTER)})])
    data = snapshot_to_dict(collect(monkeypatch, text), schema_version=2)

    encoded = json.dumps(data, allow_nan=False)

    assert '"18446744073709551615"' in encoded


def test_v2_export_has_plain_json_types(monkeypatch):
    value = export_value(monkeypatch, REALISTIC_OUTPUT)

    assert type(value) is dict
    assert type(value["interfaces"]) is list
    first = value["interfaces"][0]
    assert type(first["rx"]) is dict
    assert type(first["interface_index"]) is int
    assert type(first["administrative_up"]) is bool


def test_v2_export_is_a_detached_copy(monkeypatch):
    snapshot = collect(monkeypatch, REALISTIC_OUTPUT)
    data = snapshot_to_dict(snapshot, schema_version=2)

    data["interface_statistics"]["value"]["interfaces"].clear()

    assert len(snapshot.interface_statistics.value.interfaces) == 5
    assert len(snapshot_to_dict(snapshot, schema_version=2)["interface_statistics"]["value"]["interfaces"]) == 5


def test_v2_export_does_not_contain_mac_addresses_or_raw_output(monkeypatch):
    data = snapshot_to_dict(collect(monkeypatch, REALISTIC_OUTPUT), schema_version=2)

    text = json.dumps(data["interface_statistics"])

    for mac in MAC_TEXTS:
        assert mac not in text
    for word in ("qdisc", "fq_codel", "link_type", "BROADCAST", "txqlen", "multicast", "over_errors", "address"):
        assert word not in text
    for key in ("raw_output", "stdout", "stderr", "error", "message_detail"):
        assert key not in data["interface_statistics"]


def test_v2_export_does_not_contain_error_text(monkeypatch):
    snapshot = collect(monkeypatch, CommandPermissionError("SECRET-DETAIL 192.0.2.77"))

    result = snapshot_to_dict(snapshot, schema_version=2)["interface_statistics"]

    assert "SECRET-DETAIL" not in json.dumps(result)
    assert "192.0.2.77" not in json.dumps(result)


def test_hostile_names_never_reach_the_export(monkeypatch):
    hostile = "evil\x1b[31m\n‮../../x"
    text = json.dumps([link(1, "eth0", mtu=1500), link(2, hostile), link(3, "e‮th"), link(4, "a/b")])
    snapshot = collect(monkeypatch, text)

    exported = json.dumps(
        snapshot_to_dict(snapshot, schema_version=2)["interface_statistics"], ensure_ascii=False,
    )

    assert "\x1b" not in exported
    assert "‮" not in exported
    assert "evil" not in exported
    assert "../" not in exported
    assert snapshot.interface_statistics.status is S.PARTIAL
    interface_names = []
    for item in snapshot.interface_statistics.value.interfaces:
        interface_names.append(item.interface_name)
    assert interface_names == ["eth0"]


def test_unknown_schema_version_is_still_rejected(monkeypatch):
    snapshot = collect(monkeypatch, "[]")

    with pytest.raises(ValueError):
        snapshot_to_dict(snapshot, schema_version=3)


@pytest.mark.parametrize("counter", [-1, 2**64, True, 1.5, "5"])
def test_export_refuses_an_invalid_counter_in_a_hand_built_value(counter):
    item = valid_item()
    item.rx = TrafficCounters(bytes=counter)
    value = InterfaceStatisticsReport(interfaces=[item])
    from network_diagnostic.core import snapshot_serialization

    with pytest.raises(ValueError):
        snapshot_serialization._interface_statistics(value)


# --- Security review additions -------------------------------------------------------


def test_an_integer_with_more_than_4300_digits_raises_parsing_error():
    text = '[{"ifindex": 1, "ifname": "eth0", "mtu": ' + "9" * 5000 + "}]"

    with pytest.raises(ParsingError) as caught:
        parsers.parse_ip_link_statistics_json(text)
    assert "Invalid JSON" in str(caught.value)


@pytest.mark.parametrize("name", ["rx", "tx"])
def test_a_null_direction_is_invalid_and_a_missing_direction_is_not(name):
    present = parse_one(stats64={name: None})
    missing = parse_one(stats64={})

    assert present.invalid_field_count == 1
    assert missing.invalid_field_count == 0
    assert getattr(present, name) is None


def test_a_stats64_that_is_not_an_object_never_falls_back_to_stats():
    item = parse_one(stats64=None, stats={"rx": counters(1), "tx": counters(2)})

    assert item.statistics_source is None
    assert item.rx is None
    assert item.tx is None
    assert item.invalid_field_count == 1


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


def test_link_state_flag_text_is_never_stored_or_exported(monkeypatch):
    text = json.dumps([link(
        1, "eth0", flags=["NO-CARRIER", "M-DOWN", "BROADCAST", "UP"], operstate="DOWN", mtu=1500,
    )])

    snapshot = collect(monkeypatch, text)
    exported = json.dumps(snapshot_to_dict(snapshot, schema_version=2)["interface_statistics"])

    item = snapshot.interface_statistics.value.interfaces[0]
    assert item.administrative_up is True
    assert item.lower_up is False
    assert "NO-CARRIER" not in repr(item)
    assert "M-DOWN" not in exported
    assert "NO-CARRIER" not in exported
    assert "BROADCAST" not in exported


@pytest.mark.parametrize("state", ["DORMANT", "FOO"])
def test_unknown_operstate_is_kept_and_exported(state, monkeypatch):
    value = export_value(monkeypatch, json.dumps([link(1, "eth0", operstate=state)]))

    assert value["interfaces"][0]["operational_state"] == state


def test_export_contains_no_link_identity_details(monkeypatch):
    text = json.dumps([link(
        1, "eth0", address="aa:bb:cc:dd:ee:ff", broadcast="ff:ff:ff:ff:ff:ff", permaddr="00:11:22:33:44:55",
        qdisc="fq_codel", ifalias="SECRET-ALIAS", altnames=["SECRET-ALTNAME"], mtu=1500,
    )])

    snapshot = collect(monkeypatch, text)
    exported = json.dumps(snapshot_to_dict(snapshot, schema_version=2)["interface_statistics"])

    for word in ("address", "broadcast", "permaddr", "qdisc", "ifalias", "altnames", "SECRET", "fq_codel"):
        assert word not in exported
    assert "aa:bb" not in exported
    assert "00:11:22" not in repr(snapshot.interface_statistics)


def test_the_largest_counter_round_trips_through_strict_json(monkeypatch):
    text = json.dumps([link(1, "eth0", stats64={"rx": counters(MAX_COUNTER)})])
    data = snapshot_to_dict(collect(monkeypatch, text), schema_version=2)

    decoded = json.loads(json.dumps(data, allow_nan=False))

    assert decoded["interface_statistics"]["value"]["interfaces"][0]["rx"]["bytes"] == "18446744073709551615"


def test_copy_counters_keeps_none_and_copies_counters():
    assert diagnostic_service._copy_counters(None) is None
    original = TrafficCounters(bytes=1)
    copied = diagnostic_service._copy_counters(original)
    assert copied == TrafficCounters(bytes=1)
    assert copied is not original
