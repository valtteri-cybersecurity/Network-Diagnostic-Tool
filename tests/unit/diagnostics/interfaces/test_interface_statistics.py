"""Tests for phase 14C.6: interface statistics from `ip -j -s link show`."""

import json
import subprocess

import pytest

from network_diagnostic import diagnostic_service
from network_diagnostic.common.exceptions import (
    CommandNotFoundError, CommandTimeoutError, CommandUntrustedError, ParsingError,
)
from network_diagnostic.diagnostics.interfaces import collector as interfaces_collector
from network_diagnostic.diagnostics.interfaces import parser as interfaces_parser
from network_diagnostic.diagnostics.interfaces.models import (
    InterfaceStatistics, InterfaceStatisticsReport, TrafficCounters, is_valid_counter,
    is_valid_operational_state,
)
from network_diagnostic.infrastructure import command_runner


MAX_COUNTER = 2**64 - 1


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


def counters(value=0):
    return {"bytes": value, "packets": value, "errors": value, "dropped": value}


def link(index=1, name="eth0", **extra):
    entry = {"ifindex": index, "ifname": name}
    entry.update(extra)
    return entry


def parse(entries):
    return interfaces_parser.parse_ip_link_statistics_json(json.dumps(entries))


def parse_one(**extra):
    """Parse one valid interface with the extra keys and return its statistics."""
    return parse([link(**extra)]).interfaces[0]


def parse_rx(rx):
    return parse_one(stats64={"rx": rx}).rx


def test_realistic_output_is_parsed_completely():
    report = interfaces_parser.parse_ip_link_statistics_json(REALISTIC_OUTPUT)

    names = []
    for item in report.interfaces:
        names.append(item.interface_name)
    assert names == ["lo", "enp3s0", "wlp2s0", "br0", "veth1a2b"]
    assert report.rejected_interface_count == 0
    for item in report.interfaces:
        assert item.invalid_field_count == 0
        assert item.statistics_source == "stats64"


def test_ethernet_interface_with_stats64_and_extra_fields():
    ethernet = interfaces_parser.parse_ip_link_statistics_json(REALISTIC_OUTPUT).interfaces[1]

    assert ethernet == InterfaceStatistics(
        interface_index=2, interface_name="enp3s0", mtu=1500, operational_state="UP",
        administrative_up=True, lower_up=True,
        rx=TrafficCounters(bytes=MAX_COUNTER, packets=98765432, errors=2, dropped=3),
        tx=TrafficCounters(bytes=5555555555, packets=4444444, errors=0, dropped=0),
        statistics_source="stats64", invalid_field_count=0,
    )


def test_loopback_interface_has_an_unknown_operational_state():
    loopback = interfaces_parser.parse_ip_link_statistics_json(REALISTIC_OUTPUT).interfaces[0]

    assert loopback.operational_state == "UNKNOWN"
    assert loopback.administrative_up is True
    assert loopback.lower_up is True
    assert loopback.mtu == 65536
    assert loopback.rx == TrafficCounters(bytes=123456, packets=1500, errors=0, dropped=0)


def test_down_interface_is_not_administratively_up():
    wifi = interfaces_parser.parse_ip_link_statistics_json(REALISTIC_OUTPUT).interfaces[2]

    assert wifi.operational_state == "DOWN"
    assert wifi.administrative_up is False
    assert wifi.lower_up is False
    assert wifi.rx == TrafficCounters(bytes=0, packets=0, errors=0, dropped=0)


def test_bridge_without_carrier_is_up_without_lower_up():
    bridge = interfaces_parser.parse_ip_link_statistics_json(REALISTIC_OUTPUT).interfaces[3]

    assert bridge.operational_state == "LOWERLAYERDOWN"
    assert bridge.administrative_up is True
    assert bridge.lower_up is False


def test_veth_interface_is_collected():
    veth = interfaces_parser.parse_ip_link_statistics_json(REALISTIC_OUTPUT).interfaces[4]

    assert veth.interface_name == "veth1a2b"
    assert veth.tx == TrafficCounters(bytes=88, packets=8, errors=0, dropped=0)


def test_multiple_interfaces_keep_their_order():
    report = parse([link(1, "lo"), link(2, "eth0"), link(7, "wlan0")])

    indexes = []
    for item in report.interfaces:
        indexes.append(item.interface_index)
    assert indexes == [1, 2, 7]


def test_empty_json_list_is_an_empty_report():
    assert interfaces_parser.parse_ip_link_statistics_json("[]") == InterfaceStatisticsReport()


def test_empty_objects_are_ignored_and_not_counted():
    report = parse([{}, link(1, "eth0"), {}])

    assert len(report.interfaces) == 1
    assert report.rejected_interface_count == 0


def test_an_interface_with_only_its_identity_has_only_none_fields():
    item = parse_one()

    assert item == InterfaceStatistics(interface_index=1, interface_name="eth0")


def test_unknown_keys_are_ignored_and_mac_is_not_collected():
    report = interfaces_parser.parse_ip_link_statistics_json(REALISTIC_OUTPUT)

    text = repr(report)
    for mac in MAC_TEXTS:
        assert mac not in text
    for word in ("qdisc", "fq_codel", "broadcast", "ether", "over_errors", "multicast", "carrier_errors"):
        assert word not in text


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


@pytest.mark.parametrize("text", [
    "", "   ", "not json", "[", "[1,", "{'a': 1}", "[1] extra", "NaN garbage", "\x00", "[}",
])
def test_invalid_json_raises_parsing_error(text):
    with pytest.raises(ParsingError) as caught:
        interfaces_parser.parse_ip_link_statistics_json(text)
    assert "Invalid JSON in ip link output" in str(caught.value)


def test_deeply_nested_json_raises_parsing_error_not_recursion_error():
    text = "[" * 100000 + "]" * 100000

    with pytest.raises(ParsingError) as caught:
        interfaces_parser.parse_ip_link_statistics_json(text)
    assert "Invalid JSON" in str(caught.value)


@pytest.mark.parametrize("text", ["{}", '{"ifindex": 1}', "1", '"text"', "null", "true", "1.5"])
def test_top_level_that_is_not_a_list_raises_parsing_error(text):
    with pytest.raises(ParsingError) as caught:
        interfaces_parser.parse_ip_link_statistics_json(text)
    assert "Unexpected JSON structure in ip link output" in str(caught.value)


def test_parsing_error_message_does_not_contain_the_output():
    secret = "SECRET-TOKEN-123"

    with pytest.raises(ParsingError) as caught:
        interfaces_parser.parse_ip_link_statistics_json("{" + secret)

    assert secret not in str(caught.value)


def test_the_address_parser_keeps_its_own_message():
    with pytest.raises(ParsingError) as caught:
        interfaces_parser.parse_ip_address_json("not json")
    assert "Invalid JSON in ip address output" in str(caught.value)
    with pytest.raises(ParsingError) as caught:
        interfaces_parser.parse_ip_address_json("{}")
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


def test_service_deadline_is_keyword_only():
    with pytest.raises(TypeError):
        diagnostic_service.get_interface_statistics(7.0)


def test_runner_level_timeout_and_missing_ip_are_command_errors(monkeypatch, subprocess_run):
    subprocess_run.side_effect = subprocess.TimeoutExpired(["ip"], 10)

    with pytest.raises(CommandTimeoutError):
        interfaces_collector.get_interface_statistics()

    def missing(name):
        raise CommandNotFoundError("ip not found")

    monkeypatch.setattr(command_runner, "_resolve_executable", missing)
    with pytest.raises(CommandNotFoundError):
        interfaces_collector.get_interface_statistics()


def test_runner_rejects_an_untrusted_executable_location(monkeypatch):
    def untrusted(name):
        raise CommandUntrustedError("untrusted location")

    monkeypatch.setattr(command_runner, "_resolve_executable", untrusted)

    with pytest.raises(CommandUntrustedError):
        interfaces_collector.get_interface_statistics()


def test_an_integer_with_more_than_4300_digits_raises_parsing_error():
    text = '[{"ifindex": 1, "ifname": "eth0", "mtu": ' + "9" * 5000 + "}]"

    with pytest.raises(ParsingError) as caught:
        interfaces_parser.parse_ip_link_statistics_json(text)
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
