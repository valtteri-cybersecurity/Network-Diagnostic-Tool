"""Tests for phase 14C.6: interface statistics from `ip -j -s link show`.

Everything is offline: the Command Runner seams and the collectors' run_command are
replaced, so no process starts and no real network state is read.
"""

import json
from dataclasses import replace
from unittest.mock import Mock

import pytest

from network_diagnostic import diagnostic_service
from network_diagnostic.common.exceptions import (
    CommandIncompleteOutputError, CommandNotFoundError, CommandOutputLimitError,
    CommandPermissionError, CommandTimeoutError, CommandUntrustedError, ParsingError,
    ValidationError,
)
from network_diagnostic.diagnostics.interfaces import collector as interfaces_collector
from network_diagnostic.diagnostics.interfaces.models import (
    InterfaceStatisticsReport, TrafficCounters,
)
from network_diagnostic.infrastructure.command_runner import CommandResult
from network_diagnostic.snapshot import collector as snapshot_collector
from network_diagnostic.snapshot.serialization import snapshot_to_dict
from network_diagnostic.snapshot.status import CollectionStatus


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


def counters(value=0):
    return {"bytes": value, "packets": value, "errors": value, "dropped": value}


def link(index=1, name="eth0", **extra):
    entry = {"ifindex": index, "ifname": name}
    entry.update(extra)
    return entry


def issue_pairs(result):
    pairs = []
    for item in result.issues:
        pairs.append((item.code, item.field))
    return pairs


def command_result(stdout):
    return CommandResult(COMMAND, stdout, "", 0, 0.0)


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
    request = dict(STATISTICS_ONLY)
    request.update(options)
    return diagnostic_service.collect_diagnostic_snapshot(**request)


def section(monkeypatch, outcome, **options):
    return collect(monkeypatch, outcome, **options).interface_statistics


def export_value(monkeypatch, outcome):
    snapshot = collect(monkeypatch, outcome)
    data = snapshot_to_dict(snapshot, schema_version=2)
    return data["interface_statistics"]["value"]


def test_core_runs_the_fixed_command_and_parses_the_output(monkeypatch):
    calls = install_ip(monkeypatch, REALISTIC_OUTPUT)

    report = interfaces_collector.get_interface_statistics()

    assert calls == [(COMMAND, {"deadline": None})]
    assert len(report.interfaces) == 5


def test_core_passes_the_deadline_to_the_runner(monkeypatch):
    calls = install_ip(monkeypatch, "[]")

    interfaces_collector.get_interface_statistics(deadline=42.5)

    assert calls[0][1] == {"deadline": 42.5}


def test_core_lets_parsing_errors_propagate(monkeypatch):
    install_ip(monkeypatch, "not json")

    with pytest.raises(ParsingError):
        interfaces_collector.get_interface_statistics()


def test_core_lets_command_errors_propagate(monkeypatch):
    install_ip(monkeypatch, CommandNotFoundError("ip is missing"))

    with pytest.raises(CommandNotFoundError):
        interfaces_collector.get_interface_statistics()


def test_service_returns_the_report(monkeypatch):
    install_ip(monkeypatch, REALISTIC_OUTPUT)

    report = diagnostic_service.get_interface_statistics()

    assert report.interfaces[1].interface_name == "enp3s0"


def test_service_passes_the_deadline(monkeypatch):
    calls = install_ip(monkeypatch, "[]")

    diagnostic_service.get_interface_statistics(deadline=7.0)

    assert calls[0][1] == {"deadline": 7.0}


def test_default_request_does_not_collect_statistics(monkeypatch):
    monkeypatch.setattr(snapshot_collector, "_is_linux", Mock(return_value=True))
    calls = install_ip(monkeypatch, REALISTIC_OUTPUT)
    request = dict(STATISTICS_ONLY)
    request["include_interface_statistics"] = False

    snapshot = diagnostic_service.collect_diagnostic_snapshot(**request)

    assert snapshot.interface_statistics.status is S.NOT_COLLECTED
    assert issue_pairs(snapshot.interface_statistics) == [("not_requested", None)]
    assert snapshot.interface_statistics.value is None
    assert calls == []


def test_the_include_flag_defaults_to_false(monkeypatch):
    monkeypatch.setattr(snapshot_collector, "_is_linux", Mock(return_value=True))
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
    monkeypatch.setattr(snapshot_collector, "_is_linux", Mock(return_value=False))
    calls = install_ip(monkeypatch, "[]")

    snapshot = diagnostic_service.collect_diagnostic_snapshot(**STATISTICS_ONLY)

    assert snapshot.interface_statistics.status is S.UNSUPPORTED
    assert issue_pairs(snapshot.interface_statistics) == [("unsupported_platform", None)]
    assert calls == []


def test_the_snapshot_runs_the_fixed_command(monkeypatch):
    monkeypatch.setattr(snapshot_collector, "_is_linux", Mock(return_value=True))
    calls = install_ip(monkeypatch, "[]")

    diagnostic_service.collect_diagnostic_snapshot(**STATISTICS_ONLY)

    assert len(calls) == 1
    assert calls[0][0] == COMMAND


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


def test_snapshot_rejects_a_statistics_section_with_the_wrong_operation(monkeypatch):
    snapshot = collect(monkeypatch, "[]")

    with pytest.raises(ValueError):
        replace(snapshot, interface_statistics=snapshot.routing)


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
