"""Tests for phase 14C.5: local DNS configuration (resolv.conf and `resolvectl dns`)."""

import subprocess
from dataclasses import replace
from datetime import datetime, timezone
from unittest.mock import Mock

import pytest

from network_diagnostic import diagnostic_service
from network_diagnostic.diagnostics.dns import collector as dns_collector
from network_diagnostic.diagnostics.dns.models import (
    DnsConfiguration, LinkDnsServers, RESOLV_CONF_LINK_TARGETS, RESOLV_CONF_SOURCES,
    SYSTEMD_RESOLVED_FILES,
)
from network_diagnostic.diagnostics.interfaces.models import LocalIpConfiguration
from network_diagnostic.diagnostics.system.models import SystemInfo
from network_diagnostic.infrastructure import command_runner
from network_diagnostic.snapshot import collector as snapshot_collector
from network_diagnostic.snapshot import interpretation, section_validation
from network_diagnostic.snapshot.models import CollectionIssue, CollectionResult
from network_diagnostic.snapshot.status import (
    COLLECTION_ISSUE_MESSAGES, COLLECTION_SOURCES, CollectionStatus, DNS_CONFIGURATION_FIELDS,
    FAILURE_ISSUE_CODES, UNAVAILABLE_ISSUE_CODES,
)


S = CollectionStatus


STUB = "/run/systemd/resolve/stub-resolv.conf"


STATIC = "/etc/resolv.conf"


NETWORK_MANAGER = "/run/NetworkManager/resolv.conf"


BASE_TIME = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)


CLOCK_START = 1000.0


DNS_ONLY = {
    "ping_targets": (), "address_hostnames": (), "include_routing": False, "include_interfaces": False,
    "include_listening_sockets": False, "include_dns_query": False, "include_dns_latency": False,
    "include_dns_configuration": True,
}


RESOLVECTL_OUTPUT = (
    "Global: 9.9.9.9\n"
    "Link 2 (enp3s0): 192.168.1.1 2001:db8::53\n"
    "Link 3 (wlan0):\n"
)


def issue_pairs(result):
    pairs = []
    for item in result.issues:
        pairs.append((item.code, item.field))
    return pairs


def make_configuration(**changes):
    """A valid collected value for a static resolv.conf file."""
    values = {"resolv_conf_source": STATIC, "nameservers": ["192.0.2.1"], "search_domains": ["example.org"]}
    values.update(changes)
    return DnsConfiguration(**values)


def make_systemd_configuration(**changes):
    values = {
        "resolv_conf_source": STUB, "nameservers": ["127.0.0.53"], "search_domains": [],
        "global_servers": [], "link_servers": [],
    }
    values.update(changes)
    return DnsConfiguration(**values)


def issue(field_name, code="parsing_failed"):
    return CollectionIssue(code, COLLECTION_ISSUE_MESSAGES[code], field_name)


def make_result(value, status=S.COMPLETED, issues=(), source="resolver_configuration"):
    return CollectionResult(
        operation_id="dns_configuration", source=source, target=None,
        status=status, value=value, issues=issues,
        started_at=BASE_TIME, finished_at=BASE_TIME, duration_seconds=0.0,
    )


@pytest.fixture(autouse=True)
def resolved_is_running(monkeypatch):
    """By default systemd-resolved is running; tests of the other case patch it again."""
    monkeypatch.setattr(dns_collector, "is_systemd_resolved_running", Mock(return_value=True))


def test_source_and_fields_are_registered():
    assert COLLECTION_SOURCES["dns_configuration"] == "resolver_configuration"
    assert DNS_CONFIGURATION_FIELDS == ("nameservers", "search_domains", "resolver_servers")


def test_file_codes_have_messages_and_groups():
    assert "file_missing" in UNAVAILABLE_ISSUE_CODES
    for code in ("file_permission_denied", "file_unsafe", "file_too_large", "file_invalid_encoding",
                 "file_read_failed"):
        assert code in FAILURE_ISSUE_CODES
        assert COLLECTION_ISSUE_MESSAGES[code]
    assert COLLECTION_ISSUE_MESSAGES["file_missing"]


def test_the_partial_model_accepts_dependency_unavailable_for_resolver_servers():
    value = make_systemd_configuration(global_servers=None, link_servers=None)

    make_result(value, S.PARTIAL, (issue("resolver_servers", "dependency_unavailable"),))


def test_dns_configuration_is_collected_after_local_addresses_and_before_pings(monkeypatch):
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
    monkeypatch.setattr(snapshot_collector, "get_dns_configuration", label("dns_configuration", None))
    monkeypatch.setattr(snapshot_collector, "run_ping_diagnostic", label("ping", None))

    diagnostic_service.collect_diagnostic_snapshot(
        ping_targets=("internet",), address_hostnames=(), include_dns_query=False, include_dns_latency=False,
        include_local_addresses=True, include_dns_configuration=True,
    )

    assert order == ["routing", "interfaces", "sockets", "local", "dns_configuration", "ping"]


def test_resolvectl_error_with_unsupported_counter_reports_the_error_code_once():
    legacy = make_systemd_configuration(
        global_servers=None, link_servers=None, resolver_servers_error_code="command_not_found",
    )
    outcome = interpretation.interpret_dns_configuration(legacy)

    assert outcome[0] is S.PARTIAL
    pairs = []
    for item in outcome[2]:
        pairs.append((item.code, item.field))
    assert pairs == [("command_not_found", "resolver_servers")]


def test_real_missing_file_in_a_snapshot_is_unavailable(resolv_files, monkeypatch):
    monkeypatch.setattr(snapshot_collector, "_is_linux", Mock(return_value=True))

    result = diagnostic_service.collect_diagnostic_snapshot(**DNS_ONLY).dns_configuration

    assert result.status is S.UNAVAILABLE
    assert issue_pairs(result) == [("file_missing", None)]


def test_real_static_file_in_a_snapshot(resolv_files, monkeypatch):
    path, _ = resolv_files
    path.write_text("nameserver 192.0.2.1\nsearch a.example\n", encoding="utf-8")
    monkeypatch.setattr(snapshot_collector, "_is_linux", Mock(return_value=True))
    monkeypatch.setattr(section_validation, "RESOLV_CONF_SOURCES", (str(path),) + RESOLV_CONF_LINK_TARGETS)

    result = diagnostic_service.collect_diagnostic_snapshot(**DNS_ONLY).dns_configuration

    assert result.status is S.COMPLETED
    assert result.value.resolv_conf_source == str(path)
    assert result.value.nameservers == ["192.0.2.1"]


def test_programming_errors_are_not_caught_by_the_snapshot(monkeypatch):
    monkeypatch.setattr(snapshot_collector, "_is_linux", Mock(return_value=True))
    monkeypatch.setattr(snapshot_collector, "get_dns_configuration", Mock(side_effect=KeyError("missing")))

    with pytest.raises(KeyError):
        diagnostic_service.collect_diagnostic_snapshot(**DNS_ONLY)


@pytest.mark.parametrize("legacy", [
    None,
    [],
    "nameserver 1.1.1.1",
    DnsConfiguration(resolv_conf_source=STATIC, nameservers=None, search_domains=[]),
    DnsConfiguration(resolv_conf_source=STATIC, nameservers=[], search_domains=None),
    DnsConfiguration(resolv_conf_source=STATIC, nameservers="1.1.1.1", search_domains=[]),
    DnsConfiguration(resolv_conf_source=STATIC, nameservers=[], search_domains=("a.example",)),
    DnsConfiguration(resolv_conf_source=STATIC, nameservers=["not-an-ip"], search_domains=[]),
    DnsConfiguration(resolv_conf_source=STATIC, nameservers=[None], search_domains=[]),
    DnsConfiguration(resolv_conf_source=STATIC, nameservers=[], search_domains=["bad..domain"]),
    DnsConfiguration(resolv_conf_source="/etc/other.conf", nameservers=[], search_domains=[]),
    DnsConfiguration(resolv_conf_source=None, nameservers=[], search_domains=[]),
    DnsConfiguration(resolv_conf_source=STATIC, nameservers=[], search_domains=[], rejected_nameserver_count=None),
    DnsConfiguration(resolv_conf_source=STATIC, nameservers=[], search_domains=[], rejected_search_count=-1),
    DnsConfiguration(resolv_conf_source=STATIC, nameservers=[], search_domains=[], unsupported_server_count=True),
    DnsConfiguration(resolv_conf_source=STATIC, nameservers=[], search_domains=[], global_servers=[]),
    DnsConfiguration(resolv_conf_source=STATIC, nameservers=[], search_domains=[], link_servers=[]),
    DnsConfiguration(
        resolv_conf_source=STATIC, nameservers=[], search_domains=[], global_servers=[], link_servers=[],
    ),
    DnsConfiguration(resolv_conf_source=STUB, nameservers=[], search_domains=[], global_servers=[],
                     link_servers="eth0"),
    DnsConfiguration(resolv_conf_source=STUB, nameservers=[], search_domains=[], global_servers=[],
                     link_servers=["eth0"]),
    DnsConfiguration(resolv_conf_source=STUB, nameservers=[], search_domains=[], global_servers=["x"],
                     link_servers=[]),
    DnsConfiguration(resolv_conf_source=STUB, nameservers=[], search_domains=[], global_servers=[],
                     link_servers=[LinkDnsServers(0, "eth0", [])]),
    DnsConfiguration(resolv_conf_source=STUB, nameservers=[], search_domains=[], global_servers=[],
                     link_servers=[LinkDnsServers(1, "bad name", [])]),
    DnsConfiguration(resolv_conf_source=STUB, nameservers=[], search_domains=[], global_servers=[],
                     link_servers=[LinkDnsServers(1, "eth0", "1.1.1.1")]),
    DnsConfiguration(resolv_conf_source=STUB, nameservers=[], search_domains=[], global_servers=[],
                     link_servers=[LinkDnsServers(1, "eth0", []), LinkDnsServers(1, "eth1", [])]),
    DnsConfiguration(resolv_conf_source=STUB, nameservers=[], search_domains=[],
                     resolver_servers_error_code="not_a_code"),
    DnsConfiguration(resolv_conf_source=STUB, nameservers=[], search_domains=[],
                     resolver_servers_error_code=7),
    DnsConfiguration(resolv_conf_error_code="not_a_code"),
    DnsConfiguration(resolv_conf_error_code=5),
    DnsConfiguration(resolv_conf_error_code="no_such_code"),
])
def test_invalid_legacy_objects_become_invalid_result(legacy, monkeypatch):
    monkeypatch.setattr(snapshot_collector, "_is_linux", Mock(return_value=True))
    monkeypatch.setattr(snapshot_collector, "get_dns_configuration", Mock(return_value=legacy))

    result = diagnostic_service.collect_diagnostic_snapshot(**DNS_ONLY).dns_configuration

    assert result.status is S.FAILED
    assert result.value is None
    assert issue_pairs(result) == [("invalid_result", None)]


def test_a_legacy_unsupported_count_without_servers_becomes_invalid_result(monkeypatch):
    legacy = make_configuration(unsupported_server_count=2)
    monkeypatch.setattr(snapshot_collector, "_is_linux", Mock(return_value=True))
    monkeypatch.setattr(snapshot_collector, "get_dns_configuration", Mock(return_value=legacy))

    result = diagnostic_service.collect_diagnostic_snapshot(**DNS_ONLY).dns_configuration

    assert issue_pairs(result) == [("invalid_result", None)]


def test_the_collected_value_is_a_detached_copy(monkeypatch):
    legacy = make_systemd_configuration(
        nameservers=["127.0.0.53"], global_servers=["9.9.9.9"],
        link_servers=[LinkDnsServers(2, "eth0", ["192.0.2.1"])],
    )
    monkeypatch.setattr(snapshot_collector, "_is_linux", Mock(return_value=True))
    monkeypatch.setattr(snapshot_collector, "get_dns_configuration", Mock(return_value=legacy))

    value = diagnostic_service.collect_diagnostic_snapshot(**DNS_ONLY).dns_configuration.value
    legacy.nameservers.append("1.1.1.1")
    legacy.global_servers.append("1.1.1.1")
    legacy.link_servers[0].servers.append("1.1.1.1")

    assert value is not legacy
    assert value.nameservers == ["127.0.0.53"]
    assert value.global_servers == ["9.9.9.9"]
    assert value.link_servers[0].servers == ["192.0.2.1"]
    assert value.link_servers[0] is not legacy.link_servers[0]


def test_interpret_returns_none_for_a_non_failure_resolv_conf_code():
    assert interpretation.interpret_dns_configuration(DnsConfiguration(resolv_conf_error_code="bogus")) is None


def test_interpret_accepts_a_time_budget_code_for_the_resolver_part():
    legacy = make_systemd_configuration(
        global_servers=None, link_servers=None, resolver_servers_error_code="time_budget_exhausted",
    )

    outcome = interpretation.interpret_dns_configuration(legacy)

    assert outcome[0] is S.PARTIAL
    pairs = []
    for item in outcome[2]:
        pairs.append((item.code, item.field))
    assert pairs == [("time_budget_exhausted", "resolver_servers")]


class FakeClock:
    def __init__(self):
        self.now = CLOCK_START

    def monotonic(self):
        return self.now


def install_clock(monkeypatch, command_cost, read_cost=0.0, text="nameserver 127.0.0.53\nsearch a.example\n"):
    """Fake clock and runner seams; returns the clock, the started commands and the file reads."""
    clock = FakeClock()
    started = []
    reads = []

    def remaining(deadline):
        return deadline - clock.now

    def run(arguments, **options):
        started.append((list(arguments), options["timeout"]))
        if command_cost > options["timeout"]:
            clock.now += options["timeout"]
            raise subprocess.TimeoutExpired(arguments, options["timeout"])
        clock.now += command_cost
        return subprocess.CompletedProcess(arguments, 0, RESOLVECTL_OUTPUT, "")

    def read():
        reads.append(clock.now)
        clock.now += read_cost
        return text, STUB

    monkeypatch.setattr(command_runner, "_remaining_seconds", remaining)
    monkeypatch.setattr(command_runner, "_run_bounded", run)
    monkeypatch.setattr(snapshot_collector, "_monotonic", clock.monotonic)
    monkeypatch.setattr(snapshot_collector, "_is_linux", Mock(return_value=True))
    monkeypatch.setattr(dns_collector, "read_resolv_conf", read)
    return clock, started, reads


def test_budget_exhausted_before_the_section_reads_nothing(monkeypatch):
    clock, started, reads = install_clock(monkeypatch, 1.0)

    def slow_system_info():
        clock.now += 6.0
        return SystemInfo(operating_system="Linux")

    monkeypatch.setattr(snapshot_collector, "collect_system_info", slow_system_info)

    snapshot = diagnostic_service.collect_diagnostic_snapshot(
        **dict(DNS_ONLY, include_system_info=True), time_budget=5.0,
    )

    result = snapshot.dns_configuration
    assert result.status is S.NOT_COLLECTED
    assert issue_pairs(result) == [("time_budget_exhausted", None)]
    assert result.value is None
    assert result.started_at is None
    assert reads == []
    assert started == []
    assert snapshot.time_budget_exhausted is True


def test_budget_ending_after_the_file_read_skips_resolvectl_and_keeps_the_file_data(monkeypatch):
    clock, started, reads = install_clock(monkeypatch, 1.0, read_cost=10.0)

    snapshot = diagnostic_service.collect_diagnostic_snapshot(**DNS_ONLY, time_budget=5.0)

    result = snapshot.dns_configuration
    assert result.status is S.PARTIAL
    assert issue_pairs(result) == [("time_budget_exhausted", "resolver_servers")]
    assert result.value.nameservers == ["127.0.0.53"]
    assert result.value.search_domains == ["a.example"]
    assert result.value.global_servers is None
    assert len(reads) == 1
    assert started == []
    assert snapshot.time_budget_exhausted is True


def test_budget_limited_resolvectl_timeout_is_time_budget_interrupted(monkeypatch):
    clock, started, reads = install_clock(monkeypatch, 50.0)

    snapshot = diagnostic_service.collect_diagnostic_snapshot(**DNS_ONLY, time_budget=3.0)

    result = snapshot.dns_configuration
    assert result.status is S.PARTIAL
    assert issue_pairs(result) == [("time_budget_interrupted", "resolver_servers")]
    assert result.value.nameservers == ["127.0.0.53"]
    assert started == [(["resolvectl", "dns"], 3.0)]
    assert snapshot.time_budget_exhausted is True


def test_resolvectl_that_fits_in_the_budget_completes(monkeypatch):
    clock, started, reads = install_clock(monkeypatch, 1.0)

    snapshot = diagnostic_service.collect_diagnostic_snapshot(**DNS_ONLY, time_budget=30.0)

    assert snapshot.dns_configuration.status is S.COMPLETED
    assert started == [(["resolvectl", "dns"], 10)]
    assert snapshot.time_budget_exhausted is False


def test_without_a_budget_a_slow_resolvectl_gets_the_normal_timeout(monkeypatch):
    clock, started, reads = install_clock(monkeypatch, 50.0)

    snapshot = diagnostic_service.collect_diagnostic_snapshot(**DNS_ONLY)

    result = snapshot.dns_configuration
    assert result.status is S.PARTIAL
    assert issue_pairs(result) == [("command_timeout", "resolver_servers")]
    assert started == [(["resolvectl", "dns"], 10)]
    assert snapshot.time_budget_exhausted is False


def test_valid_results_are_accepted():
    make_result(make_configuration())
    make_result(make_systemd_configuration())
    make_result(make_systemd_configuration(
        global_servers=["9.9.9.9", "2001:db8::1"],
        link_servers=[LinkDnsServers(2, "eth0", ["fe80::1%eth0"]), LinkDnsServers(3, "wlan0", [])],
    ))


@pytest.mark.parametrize("source", RESOLV_CONF_SOURCES)
def test_every_accepted_source_is_valid(source):
    value = make_configuration(resolv_conf_source=source)
    if source in SYSTEMD_RESOLVED_FILES:
        value = make_systemd_configuration(resolv_conf_source=source)

    make_result(value)


def test_wrong_envelope_source_is_rejected():
    with pytest.raises(ValueError):
        make_result(make_configuration(), source="ip_address_table")


@pytest.mark.parametrize("value", [
    None, [], {}, "text", LocalIpConfiguration(), LinkDnsServers(),
])
def test_value_must_be_a_dns_configuration(value):
    with pytest.raises(ValueError):
        make_result(value)


def test_subclasses_of_dns_configuration_are_rejected():
    class Subclass(DnsConfiguration):
        pass

    with pytest.raises(ValueError):
        make_result(Subclass(resolv_conf_source=STATIC, nameservers=[], search_domains=[]))


@pytest.mark.parametrize("changes", [
    {"resolv_conf_source": None},
    {"resolv_conf_source": "/etc/other.conf"},
    {"resolv_conf_source": "/etc/../etc/resolv.conf"},
    {"resolv_conf_source": b"/etc/resolv.conf"},
    {"nameservers": None},
    {"nameservers": "192.0.2.1"},
    {"nameservers": ("192.0.2.1",)},
    {"nameservers": [None]},
    {"nameservers": ["example.org"]},
    {"nameservers": [5]},
    {"nameservers": ["192.0.2.1%eth0"]},
    {"nameservers": ["fe80::1%bad name"]},
    {"nameservers": ["192.0.2.1\n"]},
    {"search_domains": None},
    {"search_domains": "a.example"},
    {"search_domains": ("a.example",)},
    {"search_domains": ["bad..example"]},
    {"search_domains": ["ex\x1b.org"]},
    {"search_domains": [None]},
    {"search_domains": [5]},
    {"rejected_nameserver_count": None},
    {"rejected_nameserver_count": -1},
    {"rejected_nameserver_count": True},
    {"rejected_nameserver_count": 1.0},
    {"rejected_nameserver_count": 2**53},
    {"rejected_search_count": None},
    {"rejected_search_count": -1},
    {"rejected_search_count": "1"},
    {"unsupported_server_count": None},
    {"unsupported_server_count": -1},
    {"resolv_conf_error_code": "file_missing"},
    {"resolver_servers_error_code": "command_not_found"},
    {"global_servers": []},
    {"link_servers": []},
    {"global_servers": [], "link_servers": []},
    {"unsupported_server_count": 1},
])
def test_invalid_static_values_are_rejected(changes):
    with pytest.raises(ValueError):
        make_result(make_configuration(**changes), S.COMPLETED)


@pytest.mark.parametrize("changes", [
    {"global_servers": None},
    {"link_servers": None},
    {"global_servers": "9.9.9.9"},
    {"global_servers": [None]},
    {"global_servers": ["example.org"]},
    {"link_servers": "eth0"},
    {"link_servers": ("x",)},
    {"link_servers": [None]},
    {"link_servers": ["eth0"]},
    {"link_servers": [LinkDnsServers(0, "eth0", [])]},
    {"link_servers": [LinkDnsServers(-1, "eth0", [])]},
    {"link_servers": [LinkDnsServers(2**53, "eth0", [])]},
    {"link_servers": [LinkDnsServers(True, "eth0", [])]},
    {"link_servers": [LinkDnsServers("2", "eth0", [])]},
    {"link_servers": [LinkDnsServers(1, None, [])]},
    {"link_servers": [LinkDnsServers(1, "", [])]},
    {"link_servers": [LinkDnsServers(1, "bad name", [])]},
    {"link_servers": [LinkDnsServers(1, "e\x1bth", [])]},
    {"link_servers": [LinkDnsServers(1, "aaaaaaaaaaaaaaaa", [])]},
    {"link_servers": [LinkDnsServers(1, "eth0", None)]},
    {"link_servers": [LinkDnsServers(1, "eth0", "1.1.1.1")]},
    {"link_servers": [LinkDnsServers(1, "eth0", [None])]},
    {"link_servers": [LinkDnsServers(1, "eth0", ["example.org"])]},
    {"link_servers": [LinkDnsServers(1, "eth0", []), LinkDnsServers(1, "eth1", [])]},
])
def test_invalid_systemd_values_are_rejected(changes):
    value = make_systemd_configuration(**changes)

    with pytest.raises(ValueError):
        make_result(value)


def test_global_and_link_servers_must_both_be_present_or_both_absent():
    with pytest.raises(ValueError):
        make_result(make_systemd_configuration(global_servers=["9.9.9.9"], link_servers=None), S.PARTIAL,
                    (issue("resolver_servers", "command_failed"),))
    with pytest.raises(ValueError):
        make_result(make_systemd_configuration(global_servers=None, link_servers=[]), S.PARTIAL,
                    (issue("resolver_servers", "command_failed"),))


def test_resolver_servers_on_a_file_that_is_not_systemd_resolved_are_rejected():
    value = make_configuration(global_servers=["9.9.9.9"], link_servers=[])

    with pytest.raises(ValueError):
        make_result(value)


def test_network_manager_file_cannot_carry_resolver_servers():
    value = make_configuration(resolv_conf_source=NETWORK_MANAGER, global_servers=[], link_servers=[])

    with pytest.raises(ValueError):
        make_result(value)


def test_link_index_boundaries():
    make_result(make_systemd_configuration(link_servers=[LinkDnsServers(1, "eth0", [])]))
    make_result(make_systemd_configuration(link_servers=[LinkDnsServers(2**53 - 1, "eth0", [])]))


def test_completed_result_with_rejected_entries_is_rejected():
    with pytest.raises(ValueError):
        make_result(make_configuration(rejected_nameserver_count=1))
    with pytest.raises(ValueError):
        make_result(make_configuration(rejected_search_count=1))


def test_completed_result_with_unsupported_servers_is_rejected():
    with pytest.raises(ValueError):
        make_result(make_systemd_configuration(unsupported_server_count=1))


def test_completed_systemd_result_without_resolver_servers_is_rejected():
    with pytest.raises(ValueError):
        make_result(make_systemd_configuration(global_servers=None, link_servers=None))


def test_completed_static_result_without_resolver_servers_is_accepted():
    make_result(make_configuration(global_servers=None, link_servers=None))


def test_partial_result_for_rejected_nameservers_needs_the_nameservers_issue():
    value = make_configuration(rejected_nameserver_count=1)

    make_result(value, S.PARTIAL, (issue("nameservers"),))
    with pytest.raises(ValueError):
        make_result(value, S.PARTIAL, (issue("search_domains"),))
    with pytest.raises(ValueError):
        make_result(value, S.PARTIAL, (issue("nameservers"), issue("search_domains")))


def test_partial_result_for_rejected_search_needs_the_search_domains_issue():
    value = make_configuration(rejected_search_count=1)

    make_result(value, S.PARTIAL, (issue("search_domains"),))
    with pytest.raises(ValueError):
        make_result(value, S.PARTIAL, (issue("nameservers"),))


def test_partial_result_with_both_rejected_counts_needs_both_issues():
    value = make_configuration(rejected_nameserver_count=2, rejected_search_count=3)

    make_result(value, S.PARTIAL, (issue("nameservers"), issue("search_domains")))
    make_result(value, S.PARTIAL, (issue("search_domains"), issue("nameservers")))
    with pytest.raises(ValueError):
        make_result(value, S.PARTIAL, (issue("nameservers"),))


def test_partial_result_without_any_failed_part_is_rejected():
    with pytest.raises(ValueError):
        make_result(make_configuration(), S.PARTIAL, (issue("nameservers"),))
    with pytest.raises(ValueError):
        make_result(make_configuration(), S.PARTIAL, ())


@pytest.mark.parametrize("field_name", ["nameservers", "search_domains"])
@pytest.mark.parametrize("code", ["measurement_failed", "command_failed", "file_unsafe", "time_budget_exhausted"])
def test_partial_rejected_entry_issue_must_be_a_parsing_failure(field_name, code):
    value = make_configuration(rejected_nameserver_count=1, rejected_search_count=1)
    issues = (issue("nameservers"), issue("search_domains"))
    replaced = []
    for item in issues:
        if item.field == field_name:
            replaced.append(issue(field_name, code))
        else:
            replaced.append(item)

    with pytest.raises(ValueError):
        make_result(value, S.PARTIAL, tuple(replaced))


def test_partial_systemd_result_without_resolver_servers_needs_a_resolver_servers_issue():
    value = make_systemd_configuration(global_servers=None, link_servers=None)

    make_result(value, S.PARTIAL, (issue("resolver_servers", "command_not_found"),))
    make_result(value, S.PARTIAL, (issue("resolver_servers", "time_budget_exhausted"),))
    with pytest.raises(ValueError):
        make_result(value, S.PARTIAL, (issue("nameservers"),))


def test_partial_systemd_result_with_unsupported_servers_needs_a_resolver_servers_issue():
    value = make_systemd_configuration(unsupported_server_count=2)

    make_result(value, S.PARTIAL, (issue("resolver_servers"),))
    with pytest.raises(ValueError):
        make_result(value, S.PARTIAL, ())


def test_partial_static_result_cannot_have_a_resolver_servers_issue():
    value = make_configuration(rejected_nameserver_count=1)

    with pytest.raises(ValueError):
        make_result(value, S.PARTIAL, (issue("nameservers"), issue("resolver_servers", "command_failed")))


def test_unknown_issue_field_is_rejected():
    value = make_configuration(rejected_nameserver_count=1)

    with pytest.raises(ValueError):
        make_result(value, S.PARTIAL, (issue("servers"),))


def test_partial_result_must_identify_the_failed_field():
    value = make_configuration(rejected_nameserver_count=1)

    with pytest.raises(ValueError):
        make_result(value, S.PARTIAL, (issue(None),))


def test_dns_configuration_fields_are_not_valid_for_other_operations():
    with pytest.raises(ValueError):
        CollectionResult(
            operation_id="routing", source="linux_routing", target=None, status=S.FAILED, value=None,
            issues=(issue("nameservers", "command_failed"),),
            started_at=BASE_TIME, finished_at=BASE_TIME, duration_seconds=0.0,
        )


@pytest.mark.parametrize("status, code", [
    (S.UNAVAILABLE, "file_missing"),
    (S.FAILED, "file_permission_denied"),
    (S.FAILED, "file_unsafe"),
    (S.FAILED, "file_too_large"),
    (S.FAILED, "file_invalid_encoding"),
    (S.FAILED, "file_read_failed"),
])
def test_file_failures_are_valid_without_a_value(status, code):
    result = make_result(None, status, (issue(None, code),))

    assert result.value is None


@pytest.mark.parametrize("status, code", [
    (S.UNAVAILABLE, "file_unsafe"),
    (S.UNAVAILABLE, "file_read_failed"),
    (S.TIMEOUT, "file_missing"),
    (S.COMPLETED, "file_missing"),
    (S.NOT_COLLECTED, "file_unsafe"),
])
def test_file_codes_contradicting_the_status_are_rejected(status, code):
    with pytest.raises(ValueError):
        make_result(None, status, (issue(None, code),))


def test_failure_status_with_a_value_is_rejected():
    with pytest.raises(ValueError):
        make_result(make_configuration(), S.FAILED, (issue(None, "file_unsafe"),))


def test_snapshot_without_dns_configuration_is_valid(monkeypatch):
    monkeypatch.setattr(snapshot_collector, "_is_linux", Mock(return_value=True))
    snapshot = diagnostic_service.collect_diagnostic_snapshot(**dict(DNS_ONLY, include_dns_configuration=False))

    old_style = replace(snapshot, dns_configuration=None)
    old_style.validate()

    assert old_style.dns_configuration is None
