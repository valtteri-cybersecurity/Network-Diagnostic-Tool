"""Focused, offline acceptance regressions for the version 1.0 collectors."""

import ipaddress
import json
import subprocess
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from network_diagnostic import diagnostic_service
from network_diagnostic.cli import output
from network_diagnostic.common.exceptions import ParsingError
from network_diagnostic.diagnostics.dns import collector as dns_collector
from network_diagnostic.diagnostics.interfaces import parser as interfaces_parser
from network_diagnostic.diagnostics.system.models import SystemInfo
from network_diagnostic.infrastructure import command_runner
from network_diagnostic.infrastructure.command_runner import CommandResult
from network_diagnostic.snapshot import collector as snapshot_collector
from network_diagnostic.snapshot.serialization import snapshot_to_dict
from network_diagnostic.snapshot.status import CollectionStatus


PARSERS = (interfaces_parser.parse_ip_address_json, interfaces_parser.parse_ip_link_statistics_json)


def nested_text(depth, kind):
    """Build nested JSON text without relying on the encoder's recursion limit."""
    text = "0"
    for level in range(depth):
        if kind == "object" or (kind == "mixed" and level % 2 == 0):
            text = '{"child":' + text + "}"
        else:
            text = "[" + text + "]"
    return text


def interface_text(unknown_value):
    return '[{"ifindex":1,"ifname":"lo","addr_info":[],"future":' + unknown_value + "}]"


@pytest.mark.parametrize("parse", PARSERS)
def test_empty_ip_json_list_is_a_valid_empty_observation(parse):
    assert parse("[]").interfaces == []


@pytest.mark.parametrize("parse", PARSERS)
@pytest.mark.parametrize("kind", ["list", "object", "mixed"])
@pytest.mark.parametrize("depth", [1, interfaces_parser.MAX_IP_JSON_DEPTH - 2])
def test_nested_unknown_fields_up_to_the_limit_keep_the_interface(parse, kind, depth):
    result = parse(interface_text(nested_text(depth, kind)))

    assert len(result.interfaces) == 1
    assert result.interfaces[0].interface_index == 1
    assert result.rejected_interface_count == 0


@pytest.mark.parametrize("parse", PARSERS)
@pytest.mark.parametrize("kind", ["list", "object", "mixed"])
def test_unknown_field_above_the_limit_is_rejected_before_decoding(parse, kind, monkeypatch):
    decoder = Mock(side_effect=AssertionError("Overdeep input must not reach the decoder"))
    monkeypatch.setattr(interfaces_parser, "json", SimpleNamespace(loads=decoder))
    text = interface_text(nested_text(interfaces_parser.MAX_IP_JSON_DEPTH - 1, kind))

    with pytest.raises(ParsingError) as caught:
        parse(text)
    assert str(caught.value).startswith("Invalid JSON in ")
    assert str(caught.value).endswith(": nesting limit exceeded")

    decoder.assert_not_called()
    assert text not in str(caught.value)


@pytest.mark.parametrize("parse", PARSERS)
@pytest.mark.parametrize("kind", ["list", "object", "mixed"])
def test_extremely_deep_json_is_a_controlled_parsing_error(parse, kind):
    # Join once so constructing the object/mixed case is linear too.
    openings = []
    closings = []
    for level in range(100000):
        if kind == "object" or (kind == "mixed" and level % 2 == 0):
            openings.append('{"child":')
            closings.append("}")
        else:
            openings.append("[")
            closings.append("]")
    text = "".join(openings) + "0" + "".join(reversed(closings))

    with pytest.raises(ParsingError) as caught:
        parse(text)
    assert str(caught.value).startswith("Invalid JSON in ")
    assert str(caught.value).endswith(": nesting limit exceeded")


@pytest.mark.parametrize("parse", PARSERS)
@pytest.mark.parametrize("value", [
    "[" * 100 + "]" * 100,
    "{" * 100 + "}" * 100,
    'escaped quote: " [{ still inside the string',
    "\\" * 5 + '"[{}]',
    "\\" * 6,
])
def test_json_string_contents_do_not_count_as_containers(parse, value):
    assert len(parse(interface_text(json.dumps(value))).interfaces) == 1


@pytest.mark.parametrize("parse", PARSERS)
@pytest.mark.parametrize("text", [
    "[{]}", "][", "[", '[{"future":"unfinished',
    '[{"future":"unfinished' + "\\", '[{"future":"invalid\\q"}]',
])
def test_invalid_json_and_unfinished_strings_still_raise_parsing_error(parse, text):
    with pytest.raises(ParsingError) as caught:
        parse(text)
    assert "Invalid JSON" in str(caught.value)


@pytest.mark.parametrize("parse", PARSERS)
def test_decoder_recursion_error_remains_a_defensive_fallback(parse, monkeypatch):
    decoder = Mock(side_effect=RecursionError("decoder-specific detail"))
    monkeypatch.setattr(interfaces_parser, "json", SimpleNamespace(loads=decoder))

    with pytest.raises(ParsingError) as caught:
        parse("[]")
    assert "Invalid JSON" in str(caught.value)

    assert "decoder-specific detail" not in str(caught.value)


@pytest.mark.parametrize("section, arguments", [
    ("local_addresses", ["ip", "-j", "address", "show"]),
    ("interface_statistics", ["ip", "-j", "-s", "link", "show"]),
])
def test_collectors_map_the_shared_depth_limit_to_a_structured_issue(
    section, arguments, subprocess_run,
):
    subprocess_run.side_effect = None
    text = interface_text(nested_text(interfaces_parser.MAX_IP_JSON_DEPTH, "mixed"))
    subprocess_run.return_value = subprocess.CompletedProcess(arguments, 0, text, "")
    request = {
        "ping_targets": (), "address_hostnames": (), "include_routing": False,
        "include_interfaces": False, "include_listening_sockets": False,
        "include_dns_query": False, "include_dns_latency": False,
        "include_local_addresses": section == "local_addresses",
        "include_interface_statistics": section == "interface_statistics", "time_budget": 60,
    }

    snapshot = diagnostic_service.collect_diagnostic_snapshot(**request)

    result = getattr(snapshot, section)
    assert result.status is CollectionStatus.FAILED
    assert result.value is None
    assert len(result.issues) == 1
    assert result.issues[0].code == "parsing_failed"
    assert snapshot_to_dict(snapshot, 2)[section]["issues"][0]["code"] == "parsing_failed"
    assert subprocess_run.call_args.args[0] == arguments
    assert subprocess_run.call_count == 1


def test_oversized_resolvectl_index_preserves_resolv_conf_in_the_snapshot(monkeypatch):
    resolv_conf = ("nameserver 127.0.0.53\n", "/run/systemd/resolve/stub-resolv.conf")
    monkeypatch.setattr(dns_collector, "read_resolv_conf", Mock(return_value=resolv_conf))
    monkeypatch.setattr(dns_collector, "is_systemd_resolved_running", Mock(return_value=True))
    response = CommandResult(["resolvectl", "dns"], "Link " + "9" * 5000 + " (lo): ::1", "", 0, 0.0)
    monkeypatch.setattr(dns_collector, "run_command", Mock(return_value=response))
    snapshot = diagnostic_service.collect_diagnostic_snapshot(
        ping_targets=(), address_hostnames=(), include_routing=False, include_interfaces=False,
        include_listening_sockets=False, include_dns_query=False, include_dns_latency=False,
        include_dns_configuration=True, time_budget=60,
    )

    result = snapshot.dns_configuration
    assert result.status is CollectionStatus.PARTIAL
    assert result.value.nameservers == ["127.0.0.53"]
    assert len(result.issues) == 1
    assert (result.issues[0].field, result.issues[0].code) == ("resolver_servers", "parsing_failed")
    assert snapshot_to_dict(snapshot, 2)["dns_configuration"]["value"]["nameservers"] == ["127.0.0.53"]


def test_dns_query_scoped_address_is_escaped_before_terminal_output(subprocess_run, capsys):
    subprocess_run.side_effect = None
    subprocess_run.return_value = subprocess.CompletedProcess([], 0, "fe80::1%\x1b[31m host\n", "")

    output.dns_query_output(diagnostic_service.run_dns_query("localhost"))

    text = capsys.readouterr().out
    assert "\x1b" not in text
    assert r"fe80::1%\x1b[31m" in text


@pytest.mark.parametrize("local_only", [False, True])
def test_all_version_one_collectors_share_one_budget_and_export_contract(
    monkeypatch, subprocess_run, local_only,
):
    commands = []
    deadlines = []
    mapped = ipaddress.IPv6Address("::ffff:192.0.2.1")
    monkeypatch.setattr(snapshot_collector, "collect_system_info", Mock(return_value=SystemInfo(operating_system="Linux")))
    resolv_conf = (
        "nameserver ::ffff:192.0.2.1\nnameserver fe80::1%lo\nsearch internal.example\n", "/etc/resolv.conf",
    )
    monkeypatch.setattr(dns_collector, "read_resolv_conf", Mock(return_value=resolv_conf))

    def remaining(deadline):
        deadlines.append(deadline)
        return 30.0

    def run(arguments, **options):
        commands.append(arguments)
        assert options["timeout"] <= 10
        name = arguments[0]
        if arguments == ["ip", "-4", "route"]:
            text = "default via 192.0.2.1 dev eth0 src 192.0.2.10\n"
        elif arguments == ["ip", "-j", "address", "show"]:
            text = json.dumps([{"ifindex": 1, "ifname": "lo", "addr_info": [
                {"family": "inet6", "local": "::ffff:192.0.2.1", "prefixlen": 96},
            ]}])
        elif arguments == ["ip", "-j", "-s", "link", "show"]:
            text = json.dumps([{"ifindex": 1, "ifname": "lo", "mtu": 65536,
                                "flags": ["UP", "LOWER_UP"], "operstate": "UNKNOWN",
                                "stats64": {"rx": {"bytes": 2**64 - 1, "errors": 0}}}])
        elif name == "hostname":
            text = "workstation\n"
        elif name == "nmcli":
            text = "eth0:ethernet:connected:Wired\n"
        elif name == "ss":
            text = "tcp LISTEN 0 128 127.0.0.1:22 0.0.0.0:*\n"
        elif name == "ping":
            text = ("3 packets transmitted, 3 received, 0% packet loss\n"
                    "rtt min/avg/max/mdev = 1/2/3/0.1 ms\n")
        elif name == "dig":
            text = ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n;; flags: qr; ANSWER: 1\n;; Query time: 1 msec\n"
        elif arguments[1] == "ahostsv6":
            # Equivalent text forms deduplicate; mapped IPv4 results are excluded.
            text = "2001:0db8::1 STREAM\n2001:db8::1 DGRAM\n::ffff:192.0.2.1 STREAM\n"
        else:
            text = "192.0.2.10 STREAM\n"
        return subprocess.CompletedProcess(arguments, 0, text, "")

    monkeypatch.setattr(command_runner, "_remaining_seconds", remaining)
    subprocess_run.side_effect = run
    request = {
        "include_system_info": True, "include_local_addresses": True,
        "include_dns_configuration": True, "include_interface_statistics": True, "time_budget": 60,
    }
    if local_only:
        request.update(ping_targets=(), address_hostnames=(), include_dns_query=False, include_dns_latency=False)
    snapshot = diagnostic_service.collect_diagnostic_snapshot(**request)

    assert snapshot.system_info.operating_system == "Linux"
    assert len(set(deadlines)) == 1
    assert len(deadlines) == len(commands)
    for result in (snapshot.routing, snapshot.interfaces, snapshot.listening_sockets,
                   snapshot.local_addresses, snapshot.dns_configuration, snapshot.interface_statistics):
        assert result.status is CollectionStatus.COMPLETED
    assert snapshot.interfaces.value[0].state == "connected"
    address = snapshot.local_addresses.value.interfaces[0].addresses[0]
    assert address.family == 6
    assert address.prefix_length == 96
    assert ipaddress.IPv6Address(address.address) == mapped
    v1 = snapshot_to_dict(snapshot)
    v2 = snapshot_to_dict(snapshot, 2)
    assert v1["schema_version"] == 1
    assert "local_addresses" not in v1
    assert "system_info" not in v1
    assert "system_info" not in v2
    assert v2["local_addresses"]["value"]["interfaces"][0]["addresses"][0]["address"] == str(mapped)
    assert v2["dns_configuration"]["value"]["nameservers"] == [str(mapped), "fe80::1%lo"]
    assert v2["interface_statistics"]["value"]["interfaces"][0]["rx"]["bytes"] == str(2**64 - 1)
    assert v2["interface_statistics"]["value"]["interfaces"][0]["rx"]["errors"] == "0"
    json.dumps(v1, allow_nan=False)
    json.dumps(v2, allow_nan=False)
    if local_only:
        assert len(commands) == 6
        for command in commands:
            assert command[0] not in ("ping", "getent", "dig")
    else:
        assert len(commands) == 21
        for result in snapshot.pings:
            assert result.status is CollectionStatus.COMPLETED
        assert snapshot.dns_query.status is CollectionStatus.COMPLETED
        assert snapshot.dns_latency.status is CollectionStatus.COMPLETED
        for result in snapshot.dns_addresses:
            assert result.status is CollectionStatus.COMPLETED
        assert snapshot.dns_addresses[0].value.ipv6_addresses == ["2001:db8::1"]
