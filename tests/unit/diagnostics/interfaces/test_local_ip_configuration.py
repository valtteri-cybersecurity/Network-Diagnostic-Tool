"""Tests for phase 14C.4: local IP configuration from `ip -j address show`."""

import json
import subprocess

import pytest

from network_diagnostic import diagnostic_service
from network_diagnostic.common.exceptions import (
    CommandNotFoundError, CommandTimeoutError, ParsingError,
)
from network_diagnostic.diagnostics.interfaces import collector as interfaces_collector
from network_diagnostic.diagnostics.interfaces import parser as interfaces_parser
from network_diagnostic.diagnostics.interfaces.models import LocalAddress, LocalIpConfiguration
from network_diagnostic.infrastructure import command_runner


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


def parse(entries):
    return interfaces_parser.parse_ip_address_json(json.dumps(entries))


def test_empty_json_list_is_an_empty_configuration():
    configuration = interfaces_parser.parse_ip_address_json("[]")

    assert configuration == LocalIpConfiguration(interfaces=[], rejected_interface_count=0)


def test_surrounding_whitespace_is_accepted():
    assert interfaces_parser.parse_ip_address_json(" \n[ ]\n ").interfaces == []


def test_a_list_of_only_empty_objects_is_an_empty_completed_configuration():
    assert parse([{}, {}]) == LocalIpConfiguration()


def test_empty_object_is_not_the_same_as_a_non_dict_entry():
    configuration = parse([{}, [], {}, None])

    assert configuration.rejected_interface_count == 2


def test_mac_addresses_and_link_flags_are_not_collected():
    configuration = interfaces_parser.parse_ip_address_json(REALISTIC_OUTPUT)

    text = repr(configuration)
    for mac in MAC_TEXTS:
        assert mac not in text
    assert "BROADCAST" not in text
    assert "mtu" not in text


@pytest.mark.parametrize("text", [
    "", "   ", "not json", "[", "[1,", "{'a': 1}", "[1] extra", "NaN garbage", "\x00", "[}",
])
def test_invalid_json_raises_parsing_error(text):
    with pytest.raises(ParsingError) as caught:
        interfaces_parser.parse_ip_address_json(text)
    assert "Invalid JSON" in str(caught.value)


def test_deeply_nested_json_raises_parsing_error_not_recursion_error():
    text = "[" * 100000 + "]" * 100000

    with pytest.raises(ParsingError) as caught:
        interfaces_parser.parse_ip_address_json(text)
    assert "Invalid JSON" in str(caught.value)


@pytest.mark.parametrize("text", ["{}", '{"ifindex": 1}', "1", '"text"', "null", "true", "1.5"])
def test_top_level_that_is_not_a_list_raises_parsing_error(text):
    with pytest.raises(ParsingError):
        interfaces_parser.parse_ip_address_json(text)


def test_parsing_error_message_does_not_contain_the_output():
    secret = "SECRET-TOKEN-123"

    with pytest.raises(ParsingError) as caught:
        interfaces_parser.parse_ip_address_json("{" + secret)

    assert secret not in str(caught.value)


def test_all_interfaces_invalid_gives_only_a_count():
    configuration = parse([1, 2, 3])

    assert configuration == LocalIpConfiguration(interfaces=[], rejected_interface_count=3)


def test_realistic_output_is_parsed_completely():
    configuration = interfaces_parser.parse_ip_address_json(REALISTIC_OUTPUT)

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


def test_service_deadline_is_keyword_only():
    with pytest.raises(TypeError):
        diagnostic_service.get_local_ip_configuration(7.0)


def test_runner_level_timeout_and_missing_ip_are_command_errors(monkeypatch, subprocess_run):
    subprocess_run.side_effect = subprocess.TimeoutExpired(["ip"], 10)

    with pytest.raises(CommandTimeoutError):
        interfaces_collector.get_local_ip_configuration()

    def missing(name):
        raise CommandNotFoundError("ip not found")

    monkeypatch.setattr(command_runner, "_resolve_executable", missing)
    with pytest.raises(CommandNotFoundError):
        interfaces_collector.get_local_ip_configuration()
