"""Tests for phase 14C.5: local DNS configuration (resolv.conf and `resolvectl dns`).

Everything is offline and deterministic. resolv.conf safety is tested with real
files, links and FIFOs in tmp_path, with only module constants of system_info
patched. The Command Runner seams are replaced, so no process starts.
"""

import errno
import json
import os
import subprocess
from dataclasses import replace
from unittest.mock import Mock

import pytest

from network_diagnostic import diagnostic_service
from network_diagnostic.common.exceptions import (
    CommandExecutionError, CommandNotFoundError, CommandPermissionError, ParsingError,
    ValidationError,
)
from network_diagnostic.diagnostics.dns import collector as dns_collector
from network_diagnostic.diagnostics.dns.models import RESOLV_CONF_SOURCES, SYSTEMD_RESOLVED_FILES
from network_diagnostic.diagnostics.interfaces.models import LocalIpConfiguration
from network_diagnostic.infrastructure import command_runner, file_reader
from network_diagnostic.infrastructure.command_runner import CommandResult
from network_diagnostic.snapshot import collector as snapshot_collector
from network_diagnostic.snapshot import section_validation
from network_diagnostic.snapshot.serialization import snapshot_to_dict
from network_diagnostic.snapshot.status import CollectionStatus


S = CollectionStatus


STUB = "/run/systemd/resolve/stub-resolv.conf"


STATIC = "/etc/resolv.conf"


MAX_BYTES = 64 * 1024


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


def resolvectl_result(stdout):
    return CommandResult(["resolvectl", "dns"], stdout, "", 0, 0.0)


def install_resolv_conf(monkeypatch, outcome, source=STUB):
    """Replace system_info.read_resolv_conf; the outcome is a text or an exception."""
    calls = []

    def read():
        calls.append(source)
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome, source

    monkeypatch.setattr(dns_collector, "read_resolv_conf", read)
    return calls


def install_resolvectl(monkeypatch, outcome):
    """Replace dns.run_command; the outcome is a text or an exception."""
    calls = []

    def run(arguments, **options):
        calls.append((list(arguments), options))
        if isinstance(outcome, BaseException):
            raise outcome
        return resolvectl_result(outcome)

    monkeypatch.setattr(dns_collector, "run_command", run)
    return calls


def collect_configuration(monkeypatch, text, resolvectl=RESOLVECTL_OUTPUT, source=STUB):
    install_resolv_conf(monkeypatch, text, source)
    install_resolvectl(monkeypatch, resolvectl)
    return dns_collector.get_dns_configuration()


def collect(monkeypatch, text, resolvectl=RESOLVECTL_OUTPUT, source=STUB, **options):
    monkeypatch.setattr(snapshot_collector, "_is_linux", Mock(return_value=True))
    install_resolv_conf(monkeypatch, text, source)
    install_resolvectl(monkeypatch, resolvectl)
    request = dict(DNS_ONLY)
    request.update(options)
    return diagnostic_service.collect_diagnostic_snapshot(**request)


@pytest.fixture(autouse=True)
def resolved_is_running(monkeypatch):
    """By default systemd-resolved is running; tests of the other case patch it again."""
    monkeypatch.setattr(dns_collector, "is_systemd_resolved_running", Mock(return_value=True))


def _make_too_large(path, target):
    path.write_bytes(b"#" * (MAX_BYTES + 1))


def _make_bad_utf8(path, target):
    path.write_bytes(b"\xff\xfe\xfd")


def _make_fifo(path, target):
    os.mkfifo(path)


def _make_directory(path, target):
    path.mkdir()


def _make_bad_link(path, target):
    path.symlink_to("/etc/hostname")


def _make_broken_link(path, target):
    path.symlink_to(target)


def _make_missing(path, target):
    return None


@pytest.mark.parametrize("error, code", [
    (FileNotFoundError(errno.ENOENT, "missing"), "file_missing"),
    (PermissionError(errno.EACCES, "denied"), "file_permission_denied"),
    (file_reader.UnsafeFileError(), "file_unsafe"),
    (file_reader.FileSizeLimitError(), "file_too_large"),
    (UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid"), "file_invalid_encoding"),
    (OSError(errno.ELOOP, "too many links"), "file_unsafe"),
    (OSError(errno.EIO, "input/output error"), "file_read_failed"),
    (OSError(errno.EISDIR, "is a directory"), "file_read_failed"),
    (OSError(), "file_read_failed"),
    (IsADirectoryError(errno.EISDIR, "dir"), "file_read_failed"),
])
def test_read_errors_map_to_controlled_codes(error, code, monkeypatch):
    install_resolv_conf(monkeypatch, error)
    calls = install_resolvectl(monkeypatch, RESOLVECTL_OUTPUT)

    configuration = dns_collector.get_dns_configuration()

    assert configuration.resolv_conf_error_code == code
    assert configuration.resolv_conf_source is None
    assert configuration.nameservers is None
    assert configuration.search_domains is None
    assert configuration.global_servers is None
    assert calls == []


def test_programming_errors_from_the_reader_propagate(monkeypatch):
    install_resolv_conf(monkeypatch, KeyError("bug"))

    with pytest.raises(KeyError):
        dns_collector.get_dns_configuration()


@pytest.mark.parametrize("prepare, code", [
    (_make_missing, "file_missing"),
    (_make_broken_link, "file_missing"),
    (_make_too_large, "file_too_large"),
    (_make_bad_utf8, "file_invalid_encoding"),
    (_make_fifo, "file_unsafe"),
    (_make_directory, "file_unsafe"),
    (_make_bad_link, "file_unsafe"),
])
def test_real_files_give_the_expected_code(resolv_files, prepare, code, monkeypatch):
    path, target = resolv_files
    prepare(path, target)
    calls = install_resolvectl(monkeypatch, RESOLVECTL_OUTPUT)

    configuration = dns_collector.get_dns_configuration()

    assert configuration.resolv_conf_error_code == code
    assert calls == []


def test_static_file_does_not_run_resolvectl(monkeypatch):
    install_resolv_conf(monkeypatch, "nameserver 192.0.2.1\nsearch a.example\n", STATIC)
    calls = install_resolvectl(monkeypatch, RESOLVECTL_OUTPUT)

    configuration = dns_collector.get_dns_configuration()

    assert calls == []
    assert configuration.resolv_conf_source == STATIC
    assert configuration.nameservers == ["192.0.2.1"]
    assert configuration.search_domains == ["a.example"]
    assert configuration.global_servers is None
    assert configuration.link_servers is None


@pytest.mark.parametrize("source", sorted(set(RESOLV_CONF_SOURCES) - set(SYSTEMD_RESOLVED_FILES)))
def test_files_that_systemd_resolved_does_not_write_do_not_run_resolvectl(monkeypatch, source):
    install_resolv_conf(monkeypatch, "nameserver 192.0.2.1\n", source)
    calls = install_resolvectl(monkeypatch, RESOLVECTL_OUTPUT)

    configuration = dns_collector.get_dns_configuration()

    assert calls == []
    assert configuration.resolv_conf_source == source
    assert configuration.global_servers is None


@pytest.mark.parametrize("source", SYSTEMD_RESOLVED_FILES)
def test_systemd_resolved_files_run_the_fixed_resolvectl_form(monkeypatch, source):
    install_resolv_conf(monkeypatch, "nameserver 127.0.0.53\n", source)
    calls = install_resolvectl(monkeypatch, RESOLVECTL_OUTPUT)

    configuration = dns_collector.get_dns_configuration()

    assert calls == [(["resolvectl", "dns"], {"deadline": None})]
    assert configuration.resolv_conf_source == source
    assert configuration.global_servers == ["9.9.9.9"]


def test_global_and_link_servers_are_collected(monkeypatch):
    configuration = collect_configuration(monkeypatch, "nameserver 127.0.0.53\n")

    assert configuration.global_servers == ["9.9.9.9"]
    pairs = []
    for link in configuration.link_servers:
        pairs.append((link.interface_index, link.interface_name, link.servers))
    assert pairs == [
        (2, "enp3s0", ["192.168.1.1", "2001:db8::53"]),
        (3, "wlan0", []),
    ]
    assert configuration.unsupported_server_count == 0
    assert configuration.resolver_servers_error_code is None
    assert configuration.resolv_conf_error_code is None


def test_empty_resolvectl_output_gives_empty_lists_not_none(monkeypatch):
    configuration = collect_configuration(monkeypatch, "nameserver 127.0.0.53\n", resolvectl="")

    assert configuration.global_servers == []
    assert configuration.link_servers == []


def test_unsupported_servers_are_counted(monkeypatch):
    configuration = collect_configuration(
        monkeypatch, "nameserver 127.0.0.53\n",
        resolvectl="Global: 9.9.9.9 1.1.1.1#dns.quad9.net\nLink 2 (eth0): [2001:db8::1]:53 192.0.2.1\n",
    )

    assert configuration.global_servers == ["9.9.9.9"]
    assert configuration.link_servers[0].servers == ["192.0.2.1"]
    assert configuration.unsupported_server_count == 2


@pytest.mark.parametrize("nameserver", ["127.0.0.53", "127.0.0.1", "::1"])
def test_loopback_nameservers_do_not_imply_systemd_resolved(monkeypatch, nameserver):
    install_resolv_conf(monkeypatch, f"nameserver {nameserver}\n", STATIC)
    calls = install_resolvectl(monkeypatch, RESOLVECTL_OUTPUT)

    configuration = dns_collector.get_dns_configuration()

    assert configuration.nameservers == [nameserver]
    assert configuration.global_servers is None
    assert calls == []


def test_resolvectl_receives_the_deadline(monkeypatch):
    install_resolv_conf(monkeypatch, "nameserver 127.0.0.53\n")
    calls = install_resolvectl(monkeypatch, RESOLVECTL_OUTPUT)

    dns_collector.get_dns_configuration(deadline=1234.5)

    assert calls == [(["resolvectl", "dns"], {"deadline": 1234.5})]


@pytest.mark.parametrize("error, code", [
    (CommandNotFoundError("resolvectl missing"), "command_not_found"),
    (CommandExecutionError("exit 1"), "command_execution_failed"),
    (CommandPermissionError("denied"), "command_permission_denied"),
    (ParsingError("bad output"), "parsing_failed"),
])
def test_resolvectl_errors_keep_the_resolv_conf_data(monkeypatch, error, code):
    configuration = collect_configuration(
        monkeypatch, "nameserver 127.0.0.53\nsearch a.example\n", resolvectl=error,
    )

    assert configuration.resolver_servers_error_code == code
    assert configuration.resolv_conf_error_code is None
    assert configuration.nameservers == ["127.0.0.53"]
    assert configuration.search_domains == ["a.example"]
    assert configuration.global_servers is None
    assert configuration.link_servers is None
    assert configuration.unsupported_server_count == 0


def test_malformed_resolvectl_output_gives_parsing_failed(monkeypatch):
    configuration = collect_configuration(monkeypatch, "nameserver 127.0.0.53\n", resolvectl="oops\n")

    assert configuration.resolver_servers_error_code == "parsing_failed"
    assert configuration.global_servers is None
    assert configuration.nameservers == ["127.0.0.53"]


def test_programming_errors_from_resolvectl_propagate(monkeypatch):
    install_resolv_conf(monkeypatch, "nameserver 127.0.0.53\n")
    install_resolvectl(monkeypatch, KeyError("bug"))

    with pytest.raises(KeyError):
        dns_collector.get_dns_configuration()


def test_missing_resolvectl_through_the_runner(monkeypatch):
    install_resolv_conf(monkeypatch, "nameserver 127.0.0.53\n")

    def not_found(name):
        raise CommandNotFoundError("not found")

    monkeypatch.setattr(command_runner, "_resolve_executable", not_found)

    configuration = dns_collector.get_dns_configuration()

    assert configuration.resolver_servers_error_code == "command_not_found"
    assert configuration.nameservers == ["127.0.0.53"]


def test_failing_resolvectl_exit_code_through_the_runner(monkeypatch, subprocess_run):
    install_resolv_conf(monkeypatch, "nameserver 127.0.0.53\n")
    subprocess_run.side_effect = None
    subprocess_run.return_value = subprocess.CompletedProcess(["resolvectl", "dns"], 1, "", "boom")

    configuration = dns_collector.get_dns_configuration()

    assert configuration.resolver_servers_error_code == "command_execution_failed"
    assert configuration.nameservers == ["127.0.0.53"]


def test_resolvectl_output_through_the_runner(monkeypatch, subprocess_run):
    install_resolv_conf(monkeypatch, "nameserver 127.0.0.53\n")
    subprocess_run.side_effect = None
    subprocess_run.return_value = subprocess.CompletedProcess(["resolvectl", "dns"], 0, RESOLVECTL_OUTPUT, "")

    configuration = dns_collector.get_dns_configuration()

    assert configuration.global_servers == ["9.9.9.9"]
    assert subprocess_run.call_args.args[0] == ["resolvectl", "dns"]


def test_real_files_and_a_systemd_target_through_the_collector(resolv_files, monkeypatch):
    path, target = resolv_files
    target.write_text("nameserver 127.0.0.53\nsearch lan\n", encoding="utf-8")
    path.symlink_to(target)
    monkeypatch.setattr(dns_collector, "SYSTEMD_RESOLVED_FILES", (str(target),))
    calls = install_resolvectl(monkeypatch, RESOLVECTL_OUTPUT)

    configuration = dns_collector.get_dns_configuration()

    assert configuration.resolv_conf_source == str(target)
    assert configuration.nameservers == ["127.0.0.53"]
    assert configuration.global_servers == ["9.9.9.9"]
    assert len(calls) == 1


def test_real_static_file_through_the_collector(resolv_files, monkeypatch):
    path, _ = resolv_files
    path.write_text("nameserver 192.0.2.1\n", encoding="utf-8")
    calls = install_resolvectl(monkeypatch, RESOLVECTL_OUTPUT)

    configuration = dns_collector.get_dns_configuration()

    assert configuration.resolv_conf_source == str(path)
    assert configuration.global_servers is None
    assert calls == []


def test_the_collector_reads_the_file_only_once(monkeypatch):
    reads = install_resolv_conf(monkeypatch, "nameserver 127.0.0.53\n")
    install_resolvectl(monkeypatch, RESOLVECTL_OUTPUT)

    dns_collector.get_dns_configuration()

    assert len(reads) == 1


def test_resolvectl_is_not_run_when_systemd_resolved_is_not_running(monkeypatch):
    install_resolv_conf(monkeypatch, "nameserver 127.0.0.53\nsearch a.example\n")
    calls = install_resolvectl(monkeypatch, RESOLVECTL_OUTPUT)
    monkeypatch.setattr(dns_collector, "is_systemd_resolved_running", Mock(return_value=False))

    configuration = dns_collector.get_dns_configuration()

    assert calls == []
    assert configuration.resolver_servers_error_code == "dependency_unavailable"
    assert configuration.resolv_conf_error_code is None
    assert configuration.nameservers == ["127.0.0.53"]
    assert configuration.search_domains == ["a.example"]
    assert configuration.global_servers is None
    assert configuration.link_servers is None


@pytest.mark.parametrize("source", SYSTEMD_RESOLVED_FILES)
def test_the_running_check_is_made_for_every_systemd_file(monkeypatch, source):
    install_resolv_conf(monkeypatch, "nameserver 127.0.0.53\n", source)
    install_resolvectl(monkeypatch, RESOLVECTL_OUTPUT)
    running_check = Mock(return_value=False)
    monkeypatch.setattr(dns_collector, "is_systemd_resolved_running", running_check)

    configuration = dns_collector.get_dns_configuration()

    running_check.assert_called_once_with()
    assert configuration.resolver_servers_error_code == "dependency_unavailable"


@pytest.mark.parametrize("source", sorted(set(RESOLV_CONF_SOURCES) - set(SYSTEMD_RESOLVED_FILES)))
def test_the_running_check_is_not_made_for_other_files(monkeypatch, source):
    install_resolv_conf(monkeypatch, "nameserver 192.0.2.1\n", source)
    install_resolvectl(monkeypatch, RESOLVECTL_OUTPUT)

    def must_not_be_called():
        raise AssertionError("The process table must not be scanned")

    monkeypatch.setattr(dns_collector, "is_systemd_resolved_running", must_not_be_called)

    configuration = dns_collector.get_dns_configuration()

    assert configuration.resolver_servers_error_code is None


def test_the_running_check_is_not_made_when_resolv_conf_cannot_be_read(monkeypatch):
    install_resolv_conf(monkeypatch, FileNotFoundError(errno.ENOENT, "x"))

    def must_not_be_called():
        raise AssertionError("The process table must not be scanned")

    monkeypatch.setattr(dns_collector, "is_systemd_resolved_running", must_not_be_called)

    assert dns_collector.get_dns_configuration().resolv_conf_error_code == "file_missing"


def test_a_stopped_resolved_gives_a_partial_snapshot_result(monkeypatch):
    monkeypatch.setattr(dns_collector, "is_systemd_resolved_running", Mock(return_value=False))
    snapshot = collect(monkeypatch, "nameserver 127.0.0.53\n")

    result = snapshot.dns_configuration
    assert result.status is S.PARTIAL
    assert issue_pairs(result) == [("dependency_unavailable", "resolver_servers")]
    assert result.value.nameservers == ["127.0.0.53"]
    assert result.value.global_servers is None
    assert result.value.link_servers is None
    assert result.value.resolver_servers_error_code is None


def test_a_stopped_resolved_does_not_start_any_command_through_the_runner(monkeypatch, subprocess_run):
    monkeypatch.setattr(dns_collector, "is_systemd_resolved_running", Mock(return_value=False))
    install_resolv_conf(monkeypatch, "nameserver 127.0.0.53\n")

    configuration = dns_collector.get_dns_configuration()

    assert configuration.resolver_servers_error_code == "dependency_unavailable"
    subprocess_run.assert_not_called()


def test_v2_export_of_a_stopped_resolved(monkeypatch):
    monkeypatch.setattr(dns_collector, "is_systemd_resolved_running", Mock(return_value=False))
    snapshot = collect(monkeypatch, "nameserver 127.0.0.53\n")

    section = snapshot_to_dict(snapshot, schema_version=2)["dns_configuration"]

    assert section["status"] == "partial"
    pairs = []
    for item in section["issues"]:
        pairs.append((item["code"], item["field"]))
    assert pairs == [
        ("dependency_unavailable", "resolver_servers"),
    ]
    assert section["value"]["nameservers"] == ["127.0.0.53"]
    assert section["value"]["global_servers"] is None


def test_the_collector_asks_only_for_the_dns_listing(monkeypatch):
    install_resolv_conf(monkeypatch, "nameserver 127.0.0.53\n")
    calls = install_resolvectl(monkeypatch, RESOLVECTL_OUTPUT)

    dns_collector.get_dns_configuration()

    values = []
    for arguments, options in calls:
        values.append(arguments)
    assert values == [["resolvectl", "dns"]]


def test_service_collects_without_sending_dns_queries(monkeypatch):
    install_resolv_conf(monkeypatch, "nameserver 192.0.2.1\n", STATIC)
    install_resolvectl(monkeypatch, RESOLVECTL_OUTPUT)

    result = diagnostic_service.get_dns_configuration()

    assert result.nameservers == ["192.0.2.1"]


def test_default_request_does_not_collect_dns_configuration(monkeypatch):
    monkeypatch.setattr(snapshot_collector, "_is_linux", Mock(return_value=True))
    reads = install_resolv_conf(monkeypatch, "nameserver 192.0.2.1\n")
    calls = install_resolvectl(monkeypatch, RESOLVECTL_OUTPUT)
    request = dict(DNS_ONLY, include_dns_configuration=False)

    snapshot = diagnostic_service.collect_diagnostic_snapshot(**request)

    result = snapshot.dns_configuration
    assert result.status is S.NOT_COLLECTED
    assert issue_pairs(result) == [("not_requested", None)]
    assert result.value is None
    assert result.operation_id == "dns_configuration"
    assert result.source == "resolver_configuration"
    assert reads == []
    assert calls == []


def test_the_include_flag_is_not_part_of_the_default_request(monkeypatch):
    monkeypatch.setattr(snapshot_collector, "_is_linux", Mock(return_value=True))
    reads = install_resolv_conf(monkeypatch, "nameserver 192.0.2.1\n")
    monkeypatch.setattr(snapshot_collector, "get_routing_snapshot", Mock(return_value=None))
    monkeypatch.setattr(snapshot_collector, "get_network_interfaces", Mock(return_value=[]))
    monkeypatch.setattr(snapshot_collector, "get_listening_ports", Mock(return_value=None))

    snapshot = diagnostic_service.collect_diagnostic_snapshot(
        ping_targets=(), address_hostnames=(), include_dns_query=False, include_dns_latency=False,
    )

    assert snapshot.dns_configuration.status is S.NOT_COLLECTED
    assert reads == []


@pytest.mark.parametrize("flag", [1, 0, "yes", None, [], 1.0])
def test_the_include_flag_must_be_a_bool(flag, monkeypatch):
    monkeypatch.setattr(snapshot_collector, "_is_linux", Mock(return_value=True))
    reads = install_resolv_conf(monkeypatch, "nameserver 192.0.2.1\n")

    with pytest.raises(ValidationError):
        diagnostic_service.collect_diagnostic_snapshot(**dict(DNS_ONLY, include_dns_configuration=flag))

    assert reads == []


def test_unsupported_platform_does_not_read_the_file(monkeypatch):
    monkeypatch.setattr(snapshot_collector, "_is_linux", Mock(return_value=False))
    reads = install_resolv_conf(monkeypatch, "nameserver 192.0.2.1\n")
    calls = install_resolvectl(monkeypatch, RESOLVECTL_OUTPUT)

    snapshot = diagnostic_service.collect_diagnostic_snapshot(**DNS_ONLY)

    assert snapshot.dns_configuration.status is S.UNSUPPORTED
    assert issue_pairs(snapshot.dns_configuration) == [("unsupported_platform", None)]
    assert reads == []
    assert calls == []


def test_dns_configuration_can_be_requested_without_local_addresses(monkeypatch):
    snapshot = collect(monkeypatch, "nameserver 192.0.2.1\n")

    assert snapshot.dns_configuration.status is S.COMPLETED
    assert snapshot.local_addresses.status is S.NOT_COLLECTED


def test_complete_collection_of_a_systemd_file(monkeypatch):
    snapshot = collect(monkeypatch, "nameserver 127.0.0.53\nsearch home.arpa\n")

    result = snapshot.dns_configuration
    assert result.status is S.COMPLETED
    assert result.issues == ()
    assert result.target is None
    assert result.started_at is not None
    value = result.value
    assert value.resolv_conf_source == STUB
    assert value.nameservers == ["127.0.0.53"]
    assert value.search_domains == ["home.arpa"]
    assert value.global_servers == ["9.9.9.9"]
    assert value.link_servers[0].interface_name == "enp3s0"
    assert value.resolv_conf_error_code is None
    assert value.resolver_servers_error_code is None


def test_complete_collection_of_a_static_file(monkeypatch):
    snapshot = collect(monkeypatch, "nameserver 192.0.2.1\n", source=STATIC)

    result = snapshot.dns_configuration
    assert result.status is S.COMPLETED
    assert result.value.global_servers is None
    assert result.value.link_servers is None


def test_an_empty_file_is_a_completed_empty_configuration(monkeypatch):
    snapshot = collect(monkeypatch, "", source=STATIC)

    result = snapshot.dns_configuration
    assert result.status is S.COMPLETED
    assert result.value.nameservers == []
    assert result.value.search_domains == []


def test_loopback_nameservers_are_collected_as_plain_addresses_in_a_snapshot(monkeypatch):
    snapshot = collect(monkeypatch, "nameserver 127.0.0.1\nnameserver ::1\n", source=STATIC)

    assert snapshot.dns_configuration.value.nameservers == ["127.0.0.1", "::1"]
    assert snapshot.dns_configuration.value.global_servers is None


def test_rejected_nameserver_gives_partial_with_a_nameservers_issue(monkeypatch):
    result = collect(monkeypatch, "nameserver bogus\nnameserver 192.0.2.1\n", source=STATIC).dns_configuration

    assert result.status is S.PARTIAL
    assert issue_pairs(result) == [("parsing_failed", "nameservers")]
    assert result.value.nameservers == ["192.0.2.1"]
    assert result.value.rejected_nameserver_count == 1


def test_rejected_search_gives_partial_with_a_search_domains_issue(monkeypatch):
    result = collect(monkeypatch, "search a..b ok.example\n", source=STATIC).dns_configuration

    assert result.status is S.PARTIAL
    assert issue_pairs(result) == [("parsing_failed", "search_domains")]
    assert result.value.search_domains == ["ok.example"]
    assert result.value.rejected_search_count == 1


def test_many_rejected_entries_give_one_issue_per_field(monkeypatch):
    text = "nameserver a\nnameserver b\nnameserver c\nsearch x..y\ndomain z..w\n"

    result = collect(monkeypatch, text, source=STATIC).dns_configuration

    assert result.status is S.PARTIAL
    assert issue_pairs(result) == [("parsing_failed", "nameservers"), ("parsing_failed", "search_domains")]
    assert result.value.rejected_nameserver_count == 3
    assert result.value.rejected_search_count == 2


def test_all_nameservers_rejected_is_partial_not_failed(monkeypatch):
    result = collect(monkeypatch, "nameserver bogus\n", source=STATIC).dns_configuration

    assert result.status is S.PARTIAL
    assert result.value.nameservers == []


def test_unsupported_resolvectl_servers_give_partial_with_a_resolver_servers_issue(monkeypatch):
    snapshot = collect(
        monkeypatch, "nameserver 127.0.0.53\n", resolvectl="Global: 9.9.9.9 1.1.1.1#dns.quad9.net\n",
    )

    result = snapshot.dns_configuration
    assert result.status is S.PARTIAL
    assert issue_pairs(result) == [("parsing_failed", "resolver_servers")]
    assert result.value.global_servers == ["9.9.9.9"]
    assert result.value.unsupported_server_count == 1


def test_rejected_resolv_conf_entries_and_unsupported_servers_give_both_issues(monkeypatch):
    snapshot = collect(
        monkeypatch, "nameserver bogus\nsearch a..b\n", resolvectl="Global: [::1]:53\n",
    )

    assert issue_pairs(snapshot.dns_configuration) == [
        ("parsing_failed", "nameservers"), ("parsing_failed", "search_domains"),
        ("parsing_failed", "resolver_servers"),
    ]


@pytest.mark.parametrize("error, status, code", [
    (CommandNotFoundError("x"), S.PARTIAL, "command_not_found"),
    (CommandExecutionError("x"), S.PARTIAL, "command_execution_failed"),
    (CommandPermissionError("x"), S.PARTIAL, "command_permission_denied"),
    (ParsingError("x"), S.PARTIAL, "parsing_failed"),
])
def test_resolvectl_failure_gives_partial_and_keeps_resolv_conf_data(monkeypatch, error, status, code):
    result = collect(
        monkeypatch, "nameserver 127.0.0.53\nsearch a.example\n", resolvectl=error,
    ).dns_configuration

    assert result.status is status
    assert issue_pairs(result) == [(code, "resolver_servers")]
    assert result.value.nameservers == ["127.0.0.53"]
    assert result.value.search_domains == ["a.example"]
    assert result.value.global_servers is None
    assert result.value.link_servers is None


def test_resolvectl_failure_and_rejected_entries_are_all_reported(monkeypatch):
    result = collect(
        monkeypatch, "nameserver bogus\n", resolvectl=CommandNotFoundError("x"),
    ).dns_configuration

    assert result.status is S.PARTIAL
    assert issue_pairs(result) == [("parsing_failed", "nameservers"), ("command_not_found", "resolver_servers")]


@pytest.mark.parametrize("error, status, code", [
    (FileNotFoundError(errno.ENOENT, "x"), S.UNAVAILABLE, "file_missing"),
    (PermissionError(errno.EACCES, "x"), S.FAILED, "file_permission_denied"),
    (file_reader.UnsafeFileError(), S.FAILED, "file_unsafe"),
    (file_reader.FileSizeLimitError(), S.FAILED, "file_too_large"),
    (UnicodeDecodeError("utf-8", b"\xff", 0, 1, "x"), S.FAILED, "file_invalid_encoding"),
    (OSError(errno.ELOOP, "x"), S.FAILED, "file_unsafe"),
    (OSError(errno.EIO, "x"), S.FAILED, "file_read_failed"),
])
def test_resolv_conf_errors_give_a_failure_status_with_one_unfielded_issue(monkeypatch, error, status, code):
    install_resolv_conf(monkeypatch, error)
    calls = install_resolvectl(monkeypatch, RESOLVECTL_OUTPUT)
    monkeypatch.setattr(snapshot_collector, "_is_linux", Mock(return_value=True))

    result = diagnostic_service.collect_diagnostic_snapshot(**DNS_ONLY).dns_configuration

    assert result.status is status
    assert issue_pairs(result) == [(code, None)]
    assert result.value is None
    assert calls == []


def test_real_systemd_link_in_a_snapshot(resolv_files, monkeypatch):
    path, target = resolv_files
    target.write_text("nameserver 127.0.0.53\n", encoding="utf-8")
    path.symlink_to(target)
    monkeypatch.setattr(snapshot_collector, "_is_linux", Mock(return_value=True))
    monkeypatch.setattr(dns_collector, "SYSTEMD_RESOLVED_FILES", (str(target),))
    monkeypatch.setattr(section_validation, "SYSTEMD_RESOLVED_FILES", (str(target),))
    monkeypatch.setattr(section_validation, "RESOLV_CONF_SOURCES", (str(target),))
    install_resolvectl(monkeypatch, RESOLVECTL_OUTPUT)

    result = diagnostic_service.collect_diagnostic_snapshot(**DNS_ONLY).dns_configuration

    assert result.status is S.COMPLETED
    assert result.value.global_servers == ["9.9.9.9"]


def test_error_text_never_reaches_the_snapshot(monkeypatch):
    snapshot = collect(
        monkeypatch, "nameserver 127.0.0.53\n", resolvectl=CommandPermissionError("SECRET-DETAIL 192.0.2.77"),
    )

    assert "SECRET-DETAIL" not in repr(snapshot.dns_configuration)
    assert "SECRET-DETAIL" not in json.dumps(snapshot_to_dict(snapshot, schema_version=2))


def test_snapshot_rejects_a_dns_configuration_section_with_the_wrong_operation(monkeypatch):
    snapshot = collect(monkeypatch, "nameserver 192.0.2.1\n")

    with pytest.raises(ValueError):
        replace(snapshot, dns_configuration=snapshot.routing)


def test_snapshot_rejects_a_dns_configuration_section_with_the_wrong_value_type(monkeypatch):
    snapshot = collect(monkeypatch, "nameserver 192.0.2.1\n")
    section = snapshot.dns_configuration

    with pytest.raises(ValueError):
        replace(snapshot, dns_configuration=replace(section, value=LocalIpConfiguration()))


V1_KEYS = {
    "schema_version", "snapshot_id", "started_at", "finished_at", "duration_seconds", "routing", "interfaces",
    "listening_sockets", "pings", "dns_query", "dns_latency", "dns_addresses",
}


def test_v1_has_no_dns_configuration_key_even_when_collected(monkeypatch):
    snapshot = collect(monkeypatch, "nameserver 127.0.0.53\n")

    data = snapshot_to_dict(snapshot)

    assert set(data) == V1_KEYS
    assert snapshot_to_dict(snapshot, schema_version=1) == data


def test_v1_is_identical_with_and_without_a_dns_configuration_section(monkeypatch):
    snapshot = collect(monkeypatch, "nameserver 127.0.0.53\n")
    without = replace(snapshot, dns_configuration=None)

    assert snapshot_to_dict(snapshot) == snapshot_to_dict(without)


def test_v1_is_identical_for_a_failed_dns_configuration_section(monkeypatch):
    snapshot = collect(monkeypatch, PermissionError(errno.EACCES, "x"))
    without = replace(snapshot, dns_configuration=None)

    assert snapshot_to_dict(snapshot) == snapshot_to_dict(without)


def test_v1_text_does_not_mention_the_dns_configuration(monkeypatch):
    text = json.dumps(snapshot_to_dict(collect(monkeypatch, "nameserver 203.0.113.99\n")), allow_nan=False)

    assert "dns_configuration" not in text
    assert "resolver_configuration" not in text
    assert "203.0.113.99" not in text
    assert "9.9.9.9" not in text


def test_v2_has_the_dns_configuration_key_and_the_documented_value(monkeypatch):
    snapshot = collect(monkeypatch, "nameserver 127.0.0.53\nnameserver 192.0.2.1\nsearch home.arpa lan\n")

    data = snapshot_to_dict(snapshot, schema_version=2)

    assert "dns_configuration" in data
    section = data["dns_configuration"]
    assert section["operation_id"] == "dns_configuration"
    assert section["source"] == "resolver_configuration"
    assert section["target"] is None
    assert section["status"] == "completed"
    assert section["issues"] == []
    assert section["value"] == {
        "resolv_conf_source": STUB,
        "nameservers": ["127.0.0.53", "192.0.2.1"],
        "search_domains": ["home.arpa", "lan"],
        "rejected_nameserver_count": 0,
        "rejected_search_count": 0,
        "global_servers": ["9.9.9.9"],
        "link_servers": [
            {"interface_index": 2, "interface_name": "enp3s0", "servers": ["192.168.1.1", "2001:db8::53"]},
            {"interface_index": 3, "interface_name": "wlan0", "servers": []},
        ],
        "unsupported_server_count": 0,
    }


def test_v2_static_file_exports_null_resolver_servers(monkeypatch):
    snapshot = collect(monkeypatch, "nameserver 192.0.2.1\n", source=STATIC)

    value = snapshot_to_dict(snapshot, schema_version=2)["dns_configuration"]["value"]

    assert value["resolv_conf_source"] == STATIC
    assert value["global_servers"] is None
    assert value["link_servers"] is None


def test_v2_value_has_exactly_the_documented_keys_and_no_error_codes(monkeypatch):
    snapshot = collect(monkeypatch, "nameserver 127.0.0.53\n")

    value = snapshot_to_dict(snapshot, schema_version=2)["dns_configuration"]["value"]

    assert set(value) == {
        "resolv_conf_source", "nameservers", "search_domains", "rejected_nameserver_count",
        "rejected_search_count", "global_servers", "link_servers", "unsupported_server_count",
    }
    assert "error_code" not in json.dumps(value)


def test_v2_adds_the_dns_configuration_key_to_the_v1_keys(monkeypatch):
    snapshot = collect(monkeypatch, "nameserver 127.0.0.53\n")

    v1 = snapshot_to_dict(snapshot, schema_version=1)
    v2 = snapshot_to_dict(snapshot, schema_version=2)

    assert "dns_configuration" in set(v2) - set(v1)
    for key in V1_KEYS - {"schema_version", "dns_addresses"}:
        assert key in v2


def test_v2_dns_configuration_is_null_when_the_snapshot_has_none(monkeypatch):
    snapshot = replace(collect(monkeypatch, "nameserver 127.0.0.53\n"), dns_configuration=None)

    data = snapshot_to_dict(snapshot, schema_version=2)

    assert "dns_configuration" in data
    assert data["dns_configuration"] is None


def test_v2_not_requested_section_is_exported_without_a_value(monkeypatch):
    snapshot = collect(monkeypatch, "nameserver 127.0.0.53\n", include_dns_configuration=False)

    section = snapshot_to_dict(snapshot, schema_version=2)["dns_configuration"]

    assert section["status"] == "not_collected"
    assert section["value"] is None
    assert section["issues"][0]["code"] == "not_requested"


def test_v2_partial_result_is_exported_with_its_issues_and_counts(monkeypatch):
    snapshot = collect(monkeypatch, "nameserver bogus\nsearch a..b\n", source=STATIC)

    section = snapshot_to_dict(snapshot, schema_version=2)["dns_configuration"]

    assert section["status"] == "partial"
    pairs = []
    for item in section["issues"]:
        pairs.append((item["code"], item["field"]))
    assert pairs == [
        ("parsing_failed", "nameservers"), ("parsing_failed", "search_domains"),
    ]
    assert section["value"]["rejected_nameserver_count"] == 1
    assert section["value"]["rejected_search_count"] == 1
    assert section["value"]["nameservers"] == []


def test_v2_resolvectl_failure_keeps_the_resolv_conf_value(monkeypatch):
    snapshot = collect(monkeypatch, "nameserver 127.0.0.53\n", resolvectl=CommandNotFoundError("x"))

    section = snapshot_to_dict(snapshot, schema_version=2)["dns_configuration"]

    assert section["status"] == "partial"
    pairs = []
    for item in section["issues"]:
        pairs.append((item["code"], item["field"]))
    assert pairs == [("command_not_found", "resolver_servers")]
    assert section["value"]["nameservers"] == ["127.0.0.53"]
    assert section["value"]["global_servers"] is None
    assert section["value"]["link_servers"] is None


@pytest.mark.parametrize("error, status, code", [
    (FileNotFoundError(errno.ENOENT, "x"), "unavailable", "file_missing"),
    (PermissionError(errno.EACCES, "x"), "failed", "file_permission_denied"),
    (file_reader.UnsafeFileError(), "failed", "file_unsafe"),
    (file_reader.FileSizeLimitError(), "failed", "file_too_large"),
    (UnicodeDecodeError("utf-8", b"\xff", 0, 1, "x"), "failed", "file_invalid_encoding"),
    (OSError(errno.EIO, "x"), "failed", "file_read_failed"),
])
def test_v2_file_failure_has_no_value_and_a_controlled_issue(monkeypatch, error, status, code):
    snapshot = collect(monkeypatch, error)

    section = snapshot_to_dict(snapshot, schema_version=2)["dns_configuration"]

    assert section["status"] == status
    assert section["value"] is None
    pairs = []
    for item in section["issues"]:
        pairs.append((item["code"], item["field"]))
    assert pairs == [(code, None)]


def test_v2_export_is_strict_json_and_round_trips(monkeypatch):
    snapshot = collect(monkeypatch, "nameserver 127.0.0.53\n")
    data = snapshot_to_dict(snapshot, schema_version=2)

    text = json.dumps(data, allow_nan=False)

    assert json.loads(text)["dns_configuration"] == data["dns_configuration"]


def test_v2_export_has_plain_json_types(monkeypatch):
    snapshot = collect(monkeypatch, "nameserver 127.0.0.53\n")
    value = snapshot_to_dict(snapshot, schema_version=2)["dns_configuration"]["value"]

    assert type(value["nameservers"]) is list
    assert type(value["search_domains"]) is list
    assert type(value["link_servers"]) is list
    assert type(value["link_servers"][0]) is dict
    assert type(value["link_servers"][0]["servers"]) is list
    assert type(value["link_servers"][0]["interface_index"]) is int


def test_v2_export_is_a_detached_copy(monkeypatch):
    snapshot = collect(monkeypatch, "nameserver 127.0.0.53\n")
    data = snapshot_to_dict(snapshot, schema_version=2)

    data["dns_configuration"]["value"]["nameservers"].append("1.1.1.1")
    data["dns_configuration"]["value"]["link_servers"][0]["servers"].append("1.1.1.1")

    assert snapshot.dns_configuration.value.nameservers == ["127.0.0.53"]
    assert snapshot.dns_configuration.value.link_servers[0].servers == ["192.168.1.1", "2001:db8::53"]


def test_unknown_schema_version_is_still_rejected(monkeypatch):
    snapshot = collect(monkeypatch, "nameserver 127.0.0.53\n")

    with pytest.raises(ValueError):
        snapshot_to_dict(snapshot, schema_version=3)


RAW_RESOLV_CONF = (
    "# SECRET-COMMENT managed by tool 10.99.99.99\n"
    "; SECRET-SEMICOLON\n"
    "options edns0 SECRET-OPTION attempts:7\n"
    "sortlist 10.20.30.0/255.255.255.0\n"
    "nameserver 192.0.2.1\n"
    "nameserver 192.0.2.2 SECRET-TRAILING\n"
    "search home.arpa\n"
    "unknown SECRET-UNKNOWN\n"
)


RAW_RESOLVECTL = (
    "Global: 9.9.9.9\n"
    "Link 2 (eth0): 192.0.2.1\n"
)


def test_v2_export_does_not_contain_raw_resolv_conf_text(monkeypatch):
    snapshot = collect(monkeypatch, RAW_RESOLV_CONF, resolvectl=RAW_RESOLVECTL)

    exported = json.dumps(snapshot_to_dict(snapshot, schema_version=2)["dns_configuration"])

    for secret in ("SECRET", "10.99.99.99", "edns0", "attempts", "sortlist", "10.20.30.0", "unknown"):
        assert secret not in exported
    assert "192.0.2.1" in exported
    assert "home.arpa" in exported


def test_the_collected_value_does_not_keep_raw_text(monkeypatch):
    snapshot = collect(monkeypatch, RAW_RESOLV_CONF, resolvectl=RAW_RESOLVECTL)

    assert "SECRET" not in repr(snapshot.dns_configuration)


def test_v2_export_does_not_contain_raw_resolvectl_output(monkeypatch):
    output = "Global: 9.9.9.9\nLink 2 (eth0): 192.0.2.1 1.1.1.1#SECRET-NAME.example [::1]:5353\n"

    snapshot = collect(monkeypatch, "nameserver 127.0.0.53\n", resolvectl=output)
    exported = json.dumps(snapshot_to_dict(snapshot, schema_version=2)["dns_configuration"])

    assert "SECRET-NAME" not in exported
    assert "5353" not in exported
    assert "1.1.1.1" not in exported
    assert snapshot.dns_configuration.value.unsupported_server_count == 2


def test_hostile_strings_in_resolv_conf_are_rejected_and_never_exported(monkeypatch):
    hostile = "evil\x1b[31m‮../../x"
    text = (
        f"nameserver {hostile}\nnameserver fe80::1%{hostile}\nnameserver 192.0.2.1\n"
        f"search {hostile} good.example\ndomain {hostile}\n"
    )

    snapshot = collect(monkeypatch, text, source=STATIC)
    exported = json.dumps(snapshot_to_dict(snapshot, schema_version=2)["dns_configuration"], ensure_ascii=False)

    assert "\x1b" not in exported
    assert "‮" not in exported
    assert "evil" not in exported
    assert ".." not in exported
    result = snapshot.dns_configuration
    assert result.status is S.PARTIAL
    assert result.value.nameservers == ["192.0.2.1"]
    assert result.value.search_domains == ["good.example"]


def test_hostile_interface_name_in_resolvectl_gives_a_parsing_failed_issue(monkeypatch):
    snapshot = collect(monkeypatch, "nameserver 127.0.0.53\n", resolvectl="Link 2 (evil\x1b[31m): 1.1.1.1\n")

    result = snapshot.dns_configuration
    assert issue_pairs(result) == [("parsing_failed", "resolver_servers")]
    assert "evil" not in json.dumps(snapshot_to_dict(snapshot, schema_version=2))


def test_file_path_and_error_text_are_not_exported_for_a_failed_read(monkeypatch):
    snapshot = collect(monkeypatch, PermissionError(errno.EACCES, "SECRET-PATH /home/secret/resolv.conf"))

    text = json.dumps(snapshot_to_dict(snapshot, schema_version=2)["dns_configuration"])

    assert "SECRET-PATH" not in text
    assert "/home/secret" not in text
    assert STUB not in text
