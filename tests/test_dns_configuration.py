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
from datetime import datetime, timezone
from unittest.mock import Mock

import pytest

from network_diagnostic import diagnostic_service
from network_diagnostic.core import command_runner, dns, models, parsers, system_info
from network_diagnostic.core.exceptions import (
    CommandExecutionError, CommandNotFoundError, CommandPermissionError, ParsingError, ValidationError,
)
from network_diagnostic.core.models import (
    COLLECTION_ISSUE_MESSAGES, COLLECTION_SOURCES, DNS_CONFIGURATION_FIELDS, FAILURE_ISSUE_CODES,
    RESOLV_CONF_LINK_TARGETS, RESOLV_CONF_PATH, RESOLV_CONF_SOURCES, SYSTEMD_RESOLVED_FILES,
    UNAVAILABLE_ISSUE_CODES, CollectionIssue, CollectionResult, CollectionStatus, CommandResult,
    DnsConfiguration, LinkDnsServers, LocalIpConfiguration, SystemInfo, is_valid_search_domain,
)
from network_diagnostic.core.snapshot_serialization import snapshot_to_dict

S = CollectionStatus

STUB = "/run/systemd/resolve/stub-resolv.conf"
STATIC = "/etc/resolv.conf"
NETWORK_MANAGER = "/run/NetworkManager/resolv.conf"
BASE_TIME = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
CLOCK_START = 1000.0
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


# --- Helpers -------------------------------------------------------------------------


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

    monkeypatch.setattr(system_info, "read_resolv_conf", read)
    return calls


def install_resolvectl(monkeypatch, outcome):
    """Replace dns.run_command; the outcome is a text or an exception."""
    calls = []

    def run(arguments, **options):
        calls.append((list(arguments), options))
        if isinstance(outcome, BaseException):
            raise outcome
        return resolvectl_result(outcome)

    monkeypatch.setattr(dns, "run_command", run)
    return calls


def collect_configuration(monkeypatch, text, resolvectl=RESOLVECTL_OUTPUT, source=STUB):
    install_resolv_conf(monkeypatch, text, source)
    install_resolvectl(monkeypatch, resolvectl)
    return dns.get_dns_configuration()


def collect(monkeypatch, text, resolvectl=RESOLVECTL_OUTPUT, source=STUB, **options):
    monkeypatch.setattr(diagnostic_service, "_is_linux", Mock(return_value=True))
    install_resolv_conf(monkeypatch, text, source)
    install_resolvectl(monkeypatch, resolvectl)
    request = dict(DNS_ONLY)
    request.update(options)
    return diagnostic_service.collect_diagnostic_snapshot(**request)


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


def open_descriptors():
    return sorted(os.listdir("/proc/self/fd"))


@pytest.fixture(autouse=True)
def resolved_is_running(monkeypatch):
    """By default systemd-resolved is running; tests of the other case patch it again."""
    monkeypatch.setattr(system_info, "is_systemd_resolved_running", Mock(return_value=True))


@pytest.fixture
def resolv_files(monkeypatch, tmp_path):
    """A tmp resolv.conf path, an accepted link target and the patched constants."""
    etc = tmp_path / "etc"
    run = tmp_path / "run"
    etc.mkdir()
    run.mkdir()
    path = etc / "resolv.conf"
    target = run / "stub-resolv.conf"
    monkeypatch.setattr(system_info, "RESOLV_CONF_PATH", str(path))
    monkeypatch.setattr(system_info, "RESOLV_CONF_LINK_TARGETS", (str(target),))
    return path, target


# --- Constants and model helpers -----------------------------------------------------


def test_resolv_conf_constants():
    assert RESOLV_CONF_PATH == "/etc/resolv.conf"
    assert RESOLV_CONF_SOURCES == (RESOLV_CONF_PATH,) + RESOLV_CONF_LINK_TARGETS
    assert len(RESOLV_CONF_LINK_TARGETS) == 9
    assert "/run/netconfig/resolv.conf" in RESOLV_CONF_LINK_TARGETS
    assert "/run/connman/resolv.conf" in RESOLV_CONF_LINK_TARGETS
    assert set(SYSTEMD_RESOLVED_FILES) <= set(RESOLV_CONF_LINK_TARGETS)
    assert NETWORK_MANAGER in RESOLV_CONF_LINK_TARGETS
    assert NETWORK_MANAGER not in SYSTEMD_RESOLVED_FILES
    assert STATIC not in SYSTEMD_RESOLVED_FILES
    assert system_info.MAX_RESOLV_CONF_BYTES == MAX_BYTES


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


@pytest.mark.parametrize("value", [
    "example.org", "example.org.", "a", "a-b.example", "_dmarc.example", "x" * 63 + ".org",
    "1.2.3", ("a." * 126) + "a",
])
def test_valid_search_domains(value):
    assert is_valid_search_domain(value) is True


@pytest.mark.parametrize("value", [
    "", ".", "..", "a..b", "-a.org", "a-.org", "a b", "x" * 64 + ".org", "a" * 254, "a.b\n", "ex\x1b.org",
    "ex‮.org", "exämple.org", None, 5, b"a.org", ["a.org"], "a" * 253 + ".",
])
def test_invalid_search_domains(value):
    assert is_valid_search_domain(value) is False


def test_search_domain_total_length_boundary():
    longest = ".".join(["a" * 61, "b" * 61, "c" * 61, "d" * 61, "e"])
    assert len(longest) == 249
    assert is_valid_search_domain(longest) is True
    assert is_valid_search_domain(longest + "." + "f" * 5) is False


def test_link_dns_servers_defaults():
    link = LinkDnsServers()

    assert (link.interface_index, link.interface_name, link.servers) == (0, "", [])
    assert LinkDnsServers().servers is not link.servers


def test_dns_configuration_defaults():
    configuration = DnsConfiguration()

    assert configuration.resolv_conf_source is None
    assert configuration.nameservers is None
    assert configuration.search_domains is None
    assert configuration.rejected_nameserver_count == 0
    assert configuration.rejected_search_count == 0
    assert configuration.global_servers is None
    assert configuration.link_servers is None
    assert configuration.unsupported_server_count == 0
    assert configuration.resolv_conf_error_code is None
    assert configuration.resolver_servers_error_code is None


# --- resolv.conf parser --------------------------------------------------------------


def test_one_ipv4_nameserver():
    result = parsers.parse_resolv_conf("nameserver 192.0.2.1\n")

    assert result.nameservers == ["192.0.2.1"]
    assert result.search_domains == []
    assert result.rejected_nameserver_count == 0


def test_one_ipv6_nameserver_is_normalized():
    result = parsers.parse_resolv_conf("nameserver 2001:DB8:0:0::1\n")

    assert result.nameservers == ["2001:db8::1"]


def test_multiple_nameservers_keep_their_order_and_all_are_kept():
    text = "nameserver 192.0.2.3\nnameserver 2001:db8::2\nnameserver 192.0.2.1\nnameserver 192.0.2.4\n"

    assert parsers.parse_resolv_conf(text).nameservers == ["192.0.2.3", "2001:db8::2", "192.0.2.1", "192.0.2.4"]


def test_duplicate_nameservers_accumulate():
    result = parsers.parse_resolv_conf("nameserver 192.0.2.1\nnameserver 192.0.2.1\n")

    assert result.nameservers == ["192.0.2.1", "192.0.2.1"]


def test_ipv6_scope_is_kept_for_a_valid_interface_name():
    result = parsers.parse_resolv_conf("nameserver fe80::1%eth0\n")

    assert result.nameservers == ["fe80::1%eth0"]
    assert result.rejected_nameserver_count == 0


@pytest.mark.parametrize("value", [
    "192.0.2.1%eth0", "fe80::1%", "fe80::1%-x", "fe80::1%..", "fe80::1%eth0%eth1",
    "fe80::1%aaaaaaaaaaaaaaaa", "fe80::1%e\x1bth",
])
def test_invalid_scopes_are_rejected_and_counted(value):
    result = parsers.parse_resolv_conf(f"nameserver {value}\n")

    assert result.nameservers == []
    assert result.rejected_nameserver_count == 1


def test_nameserver_uses_only_its_first_value():
    result = parsers.parse_resolv_conf("nameserver 192.0.2.1 not-an-address extra\n")

    assert result.nameservers == ["192.0.2.1"]
    assert result.rejected_nameserver_count == 0


@pytest.mark.parametrize("line", [
    "nameserver", "nameserver ", "nameserver example.org", "nameserver 999.0.0.1", "nameserver 1.2.3",
    "nameserver 192.0.2.1/24", "nameserver [2001:db8::1]", "nameserver 192.0.2.1:53", "nameserver evil\x1b[31m",
    "nameserver ‮1.1.1.1", "nameserver ::g",
])
def test_invalid_nameserver_lines_are_counted(line):
    result = parsers.parse_resolv_conf(line + "\nnameserver 192.0.2.9\n")

    assert result.nameservers == ["192.0.2.9"]
    assert result.rejected_nameserver_count == 1


def test_search_domains_are_collected_in_order():
    result = parsers.parse_resolv_conf("search example.org corp.example.\n")

    assert result.search_domains == ["example.org", "corp.example."]
    assert result.rejected_search_count == 0


def test_domain_sets_a_single_search_domain_and_ignores_extra_values():
    result = parsers.parse_resolv_conf("domain example.org other.example\n")

    assert result.search_domains == ["example.org"]


def test_last_search_wins_over_earlier_search():
    result = parsers.parse_resolv_conf("search a.example\nsearch b.example c.example\n")

    assert result.search_domains == ["b.example", "c.example"]


def test_last_domain_wins_over_earlier_domain():
    result = parsers.parse_resolv_conf("domain a.example\ndomain b.example\n")

    assert result.search_domains == ["b.example"]


def test_domain_after_search_replaces_it():
    result = parsers.parse_resolv_conf("search a.example b.example\ndomain c.example\n")

    assert result.search_domains == ["c.example"]


def test_search_after_domain_replaces_it():
    result = parsers.parse_resolv_conf("domain c.example\nsearch a.example b.example\n")

    assert result.search_domains == ["a.example", "b.example"]


def test_search_dot_means_no_search_domains():
    result = parsers.parse_resolv_conf("search a.example\nsearch .\n")

    assert result.search_domains == []
    assert result.rejected_search_count == 0


def test_search_dot_among_other_domains_is_skipped():
    result = parsers.parse_resolv_conf("search a.example . b.example\n")

    assert result.search_domains == ["a.example", "b.example"]
    assert result.rejected_search_count == 0


@pytest.mark.parametrize("line", ["search", "search ", "search \t "])
def test_bare_search_is_counted_and_keeps_the_earlier_list(line):
    result = parsers.parse_resolv_conf("search a.example\n" + line + "\n")

    assert result.search_domains == ["a.example"]
    assert result.rejected_search_count == 1


def test_bare_search_without_an_earlier_list_is_counted():
    result = parsers.parse_resolv_conf("search\n")

    assert result.search_domains == []
    assert result.rejected_search_count == 1


def test_invalid_search_values_are_counted_and_valid_ones_kept():
    result = parsers.parse_resolv_conf("search good.example bad..example -bad.example ex\x1b.org\n")

    assert result.search_domains == ["good.example"]
    assert result.rejected_search_count == 3


@pytest.mark.parametrize("line", ["domain", "domain bad..example", "domain -x.example", "domain ex\x1b.org"])
def test_invalid_domain_is_counted_and_does_not_replace_the_search_list(line):
    result = parsers.parse_resolv_conf("search keep.example\n" + line + "\n")

    assert result.search_domains == ["keep.example"]
    assert result.rejected_search_count == 1


def test_blank_lines_and_comments_are_ignored():
    text = (
        "\n   \n# nameserver 10.0.0.1\n; nameserver 10.0.0.2\n   # indented comment\n"
        "\t; tab comment\n#search hidden.example\nnameserver 192.0.2.1\n\n"
    )

    result = parsers.parse_resolv_conf(text)

    assert result.nameservers == ["192.0.2.1"]
    assert result.search_domains == []
    assert result.rejected_nameserver_count == 0


def test_spaces_and_tabs_separate_tokens():
    result = parsers.parse_resolv_conf("nameserver\t192.0.2.1  \nsearch\ta.example \t b.example\n")

    assert result.nameservers == ["192.0.2.1"]
    assert result.search_domains == ["a.example", "b.example"]


@pytest.mark.parametrize("line", [
    " nameserver 192.0.2.1", "\tnameserver 192.0.2.1", "  \t nameserver 192.0.2.1",
    " search a.example", "\tdomain a.example",
])
def test_a_line_starting_with_space_or_tab_is_ignored(line):
    result = parsers.parse_resolv_conf(line + "\n")

    assert result.nameservers == []
    assert result.search_domains == []
    assert result.rejected_nameserver_count == 0
    assert result.rejected_search_count == 0


@pytest.mark.parametrize("separator", ["\x0b", "\x0c", "\xa0", "\u2028", "\x85", "\u3000"])
def test_other_whitespace_does_not_split_tokens(separator):
    result = parsers.parse_resolv_conf(f"nameserver 192.0.2.1{separator}192.0.2.2\n")

    assert result.nameservers == []
    assert result.rejected_nameserver_count == 1


@pytest.mark.parametrize("separator", ["\x0b", "\x0c", "\xa0", "\u2028", "\x85"])
def test_other_whitespace_does_not_split_lines(separator):
    text = f"nameserver 192.0.2.1{separator}nameserver 192.0.2.2\n"

    result = parsers.parse_resolv_conf(text)

    assert result.nameservers == []
    assert result.rejected_nameserver_count == 1


@pytest.mark.parametrize("separator", ["\x0b", "\xa0", "\u2028"])
def test_other_whitespace_does_not_split_a_keyword(separator):
    result = parsers.parse_resolv_conf(f"nameserver{separator}192.0.2.1\n")

    assert result.nameservers == []
    assert result.rejected_nameserver_count == 0


@pytest.mark.parametrize("separator", ["\x0b", "\xa0", "\u2028"])
def test_other_whitespace_inside_a_search_value_makes_it_invalid(separator):
    result = parsers.parse_resolv_conf(f"search a.example{separator}b.example\n")

    assert result.search_domains == []
    assert result.rejected_search_count == 1


def test_only_a_newline_ends_a_line():
    result = parsers.parse_resolv_conf("nameserver 192.0.2.1\nnameserver 192.0.2.2")

    assert result.nameservers == ["192.0.2.1", "192.0.2.2"]


def test_unknown_directives_options_and_sortlist_are_ignored():
    text = (
        "options edns0 trust-ad attempts:5\nsortlist 130.155.160.0/255.255.240.0\nlookup file bind\n"
        "something else entirely\nnameserver\x00 192.0.2.1\nnameserver 192.0.2.2\n"
    )

    result = parsers.parse_resolv_conf(text)

    assert result.nameservers == ["192.0.2.2"]
    assert result.search_domains == []
    assert result.rejected_nameserver_count == 0
    assert result.rejected_search_count == 0


def test_directive_names_are_case_sensitive():
    result = parsers.parse_resolv_conf("NAMESERVER 192.0.2.1\nSearch a.example\n")

    assert result.nameservers == []
    assert result.search_domains == []


@pytest.mark.parametrize("text", ["", "\n", "   \n\t\n", "# only a comment\n"])
def test_empty_file_gives_empty_lists_not_none(text):
    result = parsers.parse_resolv_conf(text)

    assert result.nameservers == []
    assert result.search_domains == []
    assert result.rejected_nameserver_count == 0
    assert result.rejected_search_count == 0
    assert result.global_servers is None
    assert result.link_servers is None
    assert result.resolv_conf_source is None


def test_a_realistic_systemd_stub_file():
    text = (
        "# This is /run/systemd/resolve/stub-resolv.conf managed by man:systemd-resolved(8).\n"
        "# Do not edit.\n\nnameserver 127.0.0.53\noptions edns0 trust-ad\nsearch home.arpa\n"
    )

    result = parsers.parse_resolv_conf(text)

    assert result.nameservers == ["127.0.0.53"]
    assert result.search_domains == ["home.arpa"]


def test_loopback_nameservers_are_plain_addresses():
    result = parsers.parse_resolv_conf("nameserver 127.0.0.53\nnameserver 127.0.0.1\nnameserver ::1\n")

    assert result.nameservers == ["127.0.0.53", "127.0.0.1", "::1"]
    assert result.resolv_conf_source is None
    assert result.global_servers is None


# --- resolvectl parser ---------------------------------------------------------------


def test_global_and_link_servers_are_parsed():
    global_servers, links, unsupported = parsers.parse_resolvectl_dns(RESOLVECTL_OUTPUT)

    assert global_servers == ["9.9.9.9"]
    pairs = []
    for link in links:
        pairs.append((link.interface_index, link.interface_name, link.servers))
    assert pairs == [
        (2, "enp3s0", ["192.168.1.1", "2001:db8::53"]),
        (3, "wlan0", []),
    ]
    assert unsupported == 0


@pytest.mark.parametrize("output", ["", "\n\n", "  \n"])
def test_empty_resolvectl_output_is_an_empty_result(output):
    assert parsers.parse_resolvectl_dns(output) == ([], [], 0)


def test_empty_global_list():
    assert parsers.parse_resolvectl_dns("Global:\n") == ([], [], 0)


def test_empty_link_list_is_kept_as_a_link():
    global_servers, links, unsupported = parsers.parse_resolvectl_dns("Link 4 (docker0):\n")

    assert global_servers == []
    pairs = []
    for link in links:
        pairs.append((link.interface_index, link.interface_name, link.servers))
    assert pairs == [(4, "docker0", [])]
    assert unsupported == 0


def test_repeated_global_lines_accumulate():
    global_servers, _, _ = parsers.parse_resolvectl_dns("Global: 9.9.9.9\nGlobal: 1.1.1.1\n")

    assert global_servers == ["9.9.9.9", "1.1.1.1"]


def test_link_servers_keep_their_order_and_scope():
    _, links, _ = parsers.parse_resolvectl_dns("Link 2 (eth0): fe80::1%eth0 192.0.2.7 2001:DB8::1\n")

    assert links[0].servers == ["fe80::1%eth0", "192.0.2.7", "2001:db8::1"]


@pytest.mark.parametrize("token", [
    "1.1.1.1#dns.quad9.net", "[2001:db8::1]:53", "1.1.1.1:53", "2001:db8::1#name", "192.0.2.1%eth0",
    "example.org", "fe80::1%",
])
def test_unsupported_tokens_are_counted_and_other_servers_kept(token):
    global_servers, links, unsupported = parsers.parse_resolvectl_dns(
        f"Global: 9.9.9.9 {token}\nLink 2 (eth0): {token} 192.0.2.1\n"
    )

    assert global_servers == ["9.9.9.9"]
    assert links[0].servers == ["192.0.2.1"]
    assert unsupported == 2


@pytest.mark.parametrize("output", [
    "garbage\n",
    "Global\n",
    "global: 1.1.1.1\n",
    "  Global: 1.1.1.1\n",
    "Link\n",
    "Link 2 eth0: 1.1.1.1\n",
    "Link 2 (eth0) 1.1.1.1\n",
    "Link x (eth0): 1.1.1.1\n",
    "Link -1 (eth0): 1.1.1.1\n",
    "Link 2 (eth0 eth1): 1.1.1.1\n",
    "Link 2 (): 1.1.1.1\n",
    "Global: 9.9.9.9\nunexpected line\n",
    "Current DNS Server: 1.1.1.1\n",
])
def test_unknown_lines_raise_parsing_error(output):
    with pytest.raises(ParsingError):
        parsers.parse_resolvectl_dns(output)


@pytest.mark.parametrize("index", ["٣", "²", "３", "१"])
def test_unicode_digits_in_the_link_index_raise_parsing_error(index):
    with pytest.raises(ParsingError):
        parsers.parse_resolvectl_dns(f"Link {index} (eth0): 1.1.1.1\n")


@pytest.mark.parametrize("index", ["0", "00", "2147483648", "99999999999999999999"])
def test_invalid_link_indexes_raise_parsing_error(index):
    with pytest.raises(ParsingError):
        parsers.parse_resolvectl_dns(f"Link {index} (eth0): 1.1.1.1\n")


def test_largest_valid_link_index_is_accepted():
    _, links, _ = parsers.parse_resolvectl_dns("Link 2147483647 (eth0): 1.1.1.1\n")

    assert links[0].interface_index == 2147483647


def test_smallest_valid_link_index_is_accepted():
    _, links, _ = parsers.parse_resolvectl_dns("Link 1 (lo):\n")

    assert links[0].interface_index == 1


def test_duplicate_link_index_raises_parsing_error():
    with pytest.raises(ParsingError):
        parsers.parse_resolvectl_dns("Link 2 (eth0): 1.1.1.1\nLink 2 (eth1): 8.8.8.8\n")


def test_same_name_with_another_index_is_accepted():
    _, links, _ = parsers.parse_resolvectl_dns("Link 2 (eth0):\nLink 3 (eth0):\n")

    interface_indexs = []
    for link in links:
        interface_indexs.append(link.interface_index)
    assert interface_indexs == [2, 3]


@pytest.mark.parametrize("name", ["aaaaaaaaaaaaaaaa", "-eth", "..", ".", "e\x1bth", "ethé", "eth/0"])
def test_invalid_link_names_raise_parsing_error(name):
    with pytest.raises(ParsingError):
        parsers.parse_resolvectl_dns(f"Link 2 ({name}): 1.1.1.1\n")


def test_resolvectl_parsing_error_does_not_contain_the_output():
    secret = "SECRET-LINE-192.0.2.77"

    with pytest.raises(ParsingError) as caught:
        parsers.parse_resolvectl_dns(secret + "\n")

    assert "SECRET" not in str(caught.value)


# --- Safe file reading ---------------------------------------------------------------


def test_regular_file_is_read_with_its_path(resolv_files):
    path, _ = resolv_files
    path.write_text("nameserver 192.0.2.1\n", encoding="utf-8")

    text, source = system_info.read_resolv_conf()

    assert text == "nameserver 192.0.2.1\n"
    assert source == str(path)


def test_empty_file_is_read_as_empty_text(resolv_files):
    path, _ = resolv_files
    path.write_bytes(b"")

    assert system_info.read_resolv_conf() == ("", str(path))


def test_missing_file_raises_file_not_found(resolv_files):
    with pytest.raises(FileNotFoundError):
        system_info.read_resolv_conf()


def test_symlink_to_an_accepted_target_is_followed_once(resolv_files):
    path, target = resolv_files
    target.write_text("nameserver 127.0.0.53\n", encoding="utf-8")
    path.symlink_to(target)

    text, source = system_info.read_resolv_conf()

    assert text == "nameserver 127.0.0.53\n"
    assert source == str(target)


def test_relative_symlink_to_an_accepted_target_is_followed(resolv_files):
    path, target = resolv_files
    target.write_text("nameserver 127.0.0.53\n", encoding="utf-8")
    path.symlink_to("../run/stub-resolv.conf")

    assert system_info.read_resolv_conf() == ("nameserver 127.0.0.53\n", str(target))


def test_relative_symlink_with_extra_segments_is_normalized(resolv_files):
    path, target = resolv_files
    target.write_text("nameserver 127.0.0.53\n", encoding="utf-8")
    path.symlink_to("../etc/../run/./stub-resolv.conf")

    assert system_info.read_resolv_conf()[1] == str(target)


def test_symlink_to_a_file_that_is_not_accepted_is_unsafe(resolv_files, tmp_path):
    path, _ = resolv_files
    other = tmp_path / "other.conf"
    other.write_text("nameserver 192.0.2.1\n", encoding="utf-8")
    path.symlink_to(other)

    with pytest.raises(system_info.UnsafeFileError):
        system_info.read_resolv_conf()


def test_symlink_to_an_accepted_name_with_extra_segments_elsewhere_is_unsafe(resolv_files, tmp_path):
    path, _ = resolv_files
    other_dir = tmp_path / "other"
    other_dir.mkdir()
    (other_dir / "stub-resolv.conf").write_text("nameserver 192.0.2.1\n", encoding="utf-8")
    path.symlink_to("../other/stub-resolv.conf")

    with pytest.raises(system_info.UnsafeFileError):
        system_info.read_resolv_conf()


def test_broken_symlink_to_an_accepted_target_is_file_not_found(resolv_files):
    path, target = resolv_files
    path.symlink_to(target)

    with pytest.raises(FileNotFoundError):
        system_info.read_resolv_conf()


def test_symlink_chain_is_not_followed_a_second_time(resolv_files, tmp_path):
    path, target = resolv_files
    real = tmp_path / "real.conf"
    real.write_text("nameserver 192.0.2.1\n", encoding="utf-8")
    target.symlink_to(real)
    path.symlink_to(target)

    with pytest.raises(system_info.UnsafeFileError):
        system_info.read_resolv_conf()


def test_fifo_is_rejected_without_blocking(resolv_files):
    path, _ = resolv_files
    os.mkfifo(path)

    with pytest.raises(system_info.UnsafeFileError):
        system_info.read_resolv_conf()


def test_fifo_as_an_accepted_link_target_is_rejected_without_blocking(resolv_files):
    path, target = resolv_files
    os.mkfifo(target)
    path.symlink_to(target)

    with pytest.raises(system_info.UnsafeFileError):
        system_info.read_resolv_conf()


def test_directory_is_rejected(resolv_files):
    path, _ = resolv_files
    path.mkdir()

    with pytest.raises(system_info.UnsafeFileError):
        system_info.read_resolv_conf()


def test_exactly_the_size_limit_is_accepted(resolv_files):
    path, _ = resolv_files
    text = "#" * (MAX_BYTES - 1) + "\n"
    path.write_text(text, encoding="utf-8")

    assert system_info.read_resolv_conf()[0] == text


def test_one_byte_over_the_size_limit_is_rejected(resolv_files):
    path, _ = resolv_files
    path.write_bytes(b"#" * (MAX_BYTES + 1))

    with pytest.raises(system_info.FileSizeLimitError):
        system_info.read_resolv_conf()


@pytest.mark.parametrize("data", [b"\xff\xfe", b"nameserver 192.0.2.1\n\xc3\x28\n", b"\x80"])
def test_invalid_utf8_raises_unicode_decode_error(resolv_files, data):
    path, _ = resolv_files
    path.write_bytes(data)

    with pytest.raises(UnicodeDecodeError):
        system_info.read_resolv_conf()


def test_non_ascii_utf8_text_is_decoded(resolv_files):
    path, _ = resolv_files
    path.write_text("# kommentti ääkköset\nnameserver 192.0.2.1\n", encoding="utf-8")

    assert "ääkköset" in system_info.read_resolv_conf()[0]


def test_file_replaced_by_a_link_after_the_check_is_not_followed(resolv_files, tmp_path, monkeypatch):
    path, _ = resolv_files
    other = tmp_path / "other.conf"
    other.write_text("nameserver 192.0.2.1\n", encoding="utf-8")
    path.write_text("nameserver 192.0.2.2\n", encoding="utf-8")
    real_open_regular = system_info._open_regular

    def swap_then_open(file_path):
        # The target changes between the path check and the open call.
        os.unlink(file_path)
        os.symlink(other, file_path)
        return real_open_regular(file_path)

    monkeypatch.setattr(system_info, "_open_regular", swap_then_open)

    with pytest.raises(system_info.UnsafeFileError):
        system_info.read_resolv_conf()


def test_descriptor_check_closes_the_descriptor_when_fstat_says_not_regular(resolv_files, monkeypatch):
    path, _ = resolv_files
    path.write_text("x\n", encoding="utf-8")
    directory_stat = os.stat(path.parent)
    seen = []

    class FakeOs:
        """Only the names that _open_regular uses; the real os module stays untouched."""

        O_RDONLY = os.O_RDONLY
        O_NOFOLLOW = os.O_NOFOLLOW
        O_NOCTTY = os.O_NOCTTY
        O_NONBLOCK = os.O_NONBLOCK
        O_CLOEXEC = os.O_CLOEXEC
        lstat = staticmethod(os.lstat)
        open = staticmethod(os.open)

        @staticmethod
        def fstat(descriptor):
            seen.append(descriptor)
            return directory_stat

        close = staticmethod(os.close)

    monkeypatch.setattr(system_info, "os", FakeOs)
    before = open_descriptors()

    with pytest.raises(system_info.UnsafeFileError):
        system_info._open_regular(str(path))

    assert len(seen) == 1
    assert open_descriptors() == before


def _make_ok(path, target):
    path.write_text("nameserver 192.0.2.1\n", encoding="utf-8")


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


def _make_good_link(path, target):
    target.write_text("nameserver 192.0.2.1\n", encoding="utf-8")
    path.symlink_to(target)


def _make_missing(path, target):
    return None


@pytest.mark.parametrize("prepare", [
    _make_ok, _make_too_large, _make_bad_utf8, _make_fifo, _make_directory, _make_bad_link,
    _make_broken_link, _make_good_link, _make_missing,
])
def test_no_descriptor_is_left_open_on_any_path(resolv_files, prepare):
    path, target = resolv_files
    prepare(path, target)
    before = open_descriptors()

    try:
        system_info.read_resolv_conf()
    except (OSError, UnicodeDecodeError, system_info.UnsafeFileError, system_info.FileSizeLimitError):
        pass

    assert open_descriptors() == before


def test_read_and_close_returns_text_and_closes_the_descriptor():
    read_end, write_end = os.pipe()
    os.write(write_end, "päivää".encode("utf-8"))
    os.close(write_end)

    assert system_info._read_and_close(read_end, 100) == "päivää"

    with pytest.raises(OSError):
        os.fstat(read_end)


def test_read_and_close_accepts_exactly_max_bytes_and_rejects_one_more():
    read_end, write_end = os.pipe()
    os.write(write_end, b"12345")
    os.close(write_end)
    assert system_info._read_and_close(read_end, 5) == "12345"

    read_end, write_end = os.pipe()
    os.write(write_end, b"123456")
    os.close(write_end)
    with pytest.raises(system_info.FileSizeLimitError):
        system_info._read_and_close(read_end, 5)
    with pytest.raises(OSError):
        os.fstat(read_end)


def test_read_and_close_closes_the_descriptor_after_a_decode_error():
    read_end, write_end = os.pipe()
    os.write(write_end, b"\xff")
    os.close(write_end)

    with pytest.raises(UnicodeDecodeError):
        system_info._read_and_close(read_end, 10)

    with pytest.raises(OSError):
        os.fstat(read_end)


def test_read_and_close_of_empty_input_is_an_empty_text():
    read_end, write_end = os.pipe()
    os.close(write_end)

    assert system_info._read_and_close(read_end, 10) == ""


def test_read_and_close_collects_several_chunks(monkeypatch):
    chunks = [b"ab", b"cd", b""]
    closed = []

    class FakeOs:
        """Only the names that _read_and_close uses; the real os module stays untouched."""

        @staticmethod
        def read(descriptor, count):
            return chunks.pop(0)

        @staticmethod
        def close(descriptor):
            closed.append(descriptor)

    monkeypatch.setattr(system_info, "os", FakeOs)

    assert system_info._read_and_close(77, 10) == "abcd"
    assert closed == [77]


def test_error_aliases_keep_their_old_names():
    assert system_info._UnsafeFile is system_info.UnsafeFileError
    assert system_info._SizeLimitExceeded is system_info.FileSizeLimitError


def test_os_release_reading_uses_the_shared_reader_with_its_own_limit(monkeypatch, tmp_path):
    system = tmp_path / "os-release"
    vendor = tmp_path / "vendor-os-release"
    system.write_text('ID=ubuntu\nNAME="Ubuntu"\n', encoding="utf-8")
    monkeypatch.setattr(system_info, "SYSTEM_OS_RELEASE", system)
    monkeypatch.setattr(system_info, "VENDOR_OS_RELEASE", vendor)

    assert system_info._read_os_release() == 'ID=ubuntu\nNAME="Ubuntu"\n'

    system.write_bytes(b"#" * (system_info.MAX_OS_RELEASE_BYTES + 1))
    with pytest.raises(system_info.FileSizeLimitError):
        system_info._read_os_release()


def test_os_release_limit_is_independent_of_the_resolv_conf_limit():
    assert system_info.MAX_OS_RELEASE_BYTES == MAX_BYTES
    assert system_info.MAX_RESOLV_CONF_BYTES == MAX_BYTES


# --- File error mapping --------------------------------------------------------------


@pytest.mark.parametrize("error, code", [
    (FileNotFoundError(errno.ENOENT, "missing"), "file_missing"),
    (PermissionError(errno.EACCES, "denied"), "file_permission_denied"),
    (system_info.UnsafeFileError(), "file_unsafe"),
    (system_info.FileSizeLimitError(), "file_too_large"),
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

    configuration = dns.get_dns_configuration()

    assert configuration.resolv_conf_error_code == code
    assert configuration.resolv_conf_source is None
    assert configuration.nameservers is None
    assert configuration.search_domains is None
    assert configuration.global_servers is None
    assert calls == []


def test_file_error_code_helper_matches_the_mapping():
    assert dns._file_error_code(FileNotFoundError()) == "file_missing"
    assert dns._file_error_code(RuntimeError()) == "file_read_failed"


def test_programming_errors_from_the_reader_propagate(monkeypatch):
    install_resolv_conf(monkeypatch, KeyError("bug"))

    with pytest.raises(KeyError):
        dns.get_dns_configuration()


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

    configuration = dns.get_dns_configuration()

    assert configuration.resolv_conf_error_code == code
    assert calls == []


def test_permission_error_gives_file_permission_denied(resolv_files, monkeypatch):
    path, _ = resolv_files
    path.write_text("nameserver 192.0.2.1\n", encoding="utf-8")

    def denied(file_path):
        raise PermissionError(errno.EACCES, "denied")

    monkeypatch.setattr(system_info, "_open_regular", denied)

    assert dns.get_dns_configuration().resolv_conf_error_code == "file_permission_denied"


def test_symlink_loop_error_from_the_open_call_gives_file_unsafe(resolv_files, monkeypatch):
    path, _ = resolv_files
    path.write_text("nameserver 192.0.2.1\n", encoding="utf-8")

    def loop(file_path):
        raise OSError(errno.ELOOP, "too many levels of symbolic links")

    monkeypatch.setattr(system_info, "_open_regular", loop)

    assert dns.get_dns_configuration().resolv_conf_error_code == "file_unsafe"


def test_other_os_error_from_the_open_call_gives_file_read_failed(resolv_files, monkeypatch):
    path, _ = resolv_files
    path.write_text("nameserver 192.0.2.1\n", encoding="utf-8")

    def broken(file_path):
        raise OSError(errno.EIO, "I/O error")

    monkeypatch.setattr(system_info, "_open_regular", broken)

    assert dns.get_dns_configuration().resolv_conf_error_code == "file_read_failed"


# --- Collector -----------------------------------------------------------------------


def test_static_file_does_not_run_resolvectl(monkeypatch):
    install_resolv_conf(monkeypatch, "nameserver 192.0.2.1\nsearch a.example\n", STATIC)
    calls = install_resolvectl(monkeypatch, RESOLVECTL_OUTPUT)

    configuration = dns.get_dns_configuration()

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

    configuration = dns.get_dns_configuration()

    assert calls == []
    assert configuration.resolv_conf_source == source
    assert configuration.global_servers is None


@pytest.mark.parametrize("source", SYSTEMD_RESOLVED_FILES)
def test_systemd_resolved_files_run_the_fixed_resolvectl_form(monkeypatch, source):
    install_resolv_conf(monkeypatch, "nameserver 127.0.0.53\n", source)
    calls = install_resolvectl(monkeypatch, RESOLVECTL_OUTPUT)

    configuration = dns.get_dns_configuration()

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

    configuration = dns.get_dns_configuration()

    assert configuration.nameservers == [nameserver]
    assert configuration.global_servers is None
    assert calls == []


def test_resolvectl_receives_the_deadline(monkeypatch):
    install_resolv_conf(monkeypatch, "nameserver 127.0.0.53\n")
    calls = install_resolvectl(monkeypatch, RESOLVECTL_OUTPUT)

    dns.get_dns_configuration(deadline=1234.5)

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
        dns.get_dns_configuration()


def test_missing_resolvectl_through_the_runner(monkeypatch):
    install_resolv_conf(monkeypatch, "nameserver 127.0.0.53\n")

    def not_found(name):
        raise CommandNotFoundError("not found")

    monkeypatch.setattr(command_runner, "_resolve_executable", not_found)

    configuration = dns.get_dns_configuration()

    assert configuration.resolver_servers_error_code == "command_not_found"
    assert configuration.nameservers == ["127.0.0.53"]


def test_failing_resolvectl_exit_code_through_the_runner(monkeypatch, subprocess_run):
    install_resolv_conf(monkeypatch, "nameserver 127.0.0.53\n")
    subprocess_run.side_effect = None
    subprocess_run.return_value = subprocess.CompletedProcess(["resolvectl", "dns"], 1, "", "boom")

    configuration = dns.get_dns_configuration()

    assert configuration.resolver_servers_error_code == "command_execution_failed"
    assert configuration.nameservers == ["127.0.0.53"]


def test_resolvectl_output_through_the_runner(monkeypatch, subprocess_run):
    install_resolv_conf(monkeypatch, "nameserver 127.0.0.53\n")
    subprocess_run.side_effect = None
    subprocess_run.return_value = subprocess.CompletedProcess(["resolvectl", "dns"], 0, RESOLVECTL_OUTPUT, "")

    configuration = dns.get_dns_configuration()

    assert configuration.global_servers == ["9.9.9.9"]
    assert subprocess_run.call_args.args[0] == ["resolvectl", "dns"]


def test_real_files_and_a_systemd_target_through_the_collector(resolv_files, monkeypatch):
    path, target = resolv_files
    target.write_text("nameserver 127.0.0.53\nsearch lan\n", encoding="utf-8")
    path.symlink_to(target)
    monkeypatch.setattr(dns, "SYSTEMD_RESOLVED_FILES", (str(target),))
    calls = install_resolvectl(monkeypatch, RESOLVECTL_OUTPUT)

    configuration = dns.get_dns_configuration()

    assert configuration.resolv_conf_source == str(target)
    assert configuration.nameservers == ["127.0.0.53"]
    assert configuration.global_servers == ["9.9.9.9"]
    assert len(calls) == 1


def test_real_static_file_through_the_collector(resolv_files, monkeypatch):
    path, _ = resolv_files
    path.write_text("nameserver 192.0.2.1\n", encoding="utf-8")
    calls = install_resolvectl(monkeypatch, RESOLVECTL_OUTPUT)

    configuration = dns.get_dns_configuration()

    assert configuration.resolv_conf_source == str(path)
    assert configuration.global_servers is None
    assert calls == []


def test_the_collector_reads_the_file_only_once(monkeypatch):
    reads = install_resolv_conf(monkeypatch, "nameserver 127.0.0.53\n")
    install_resolvectl(monkeypatch, RESOLVECTL_OUTPUT)

    dns.get_dns_configuration()

    assert len(reads) == 1


def test_resolvectl_is_not_run_when_systemd_resolved_is_not_running(monkeypatch):
    install_resolv_conf(monkeypatch, "nameserver 127.0.0.53\nsearch a.example\n")
    calls = install_resolvectl(monkeypatch, RESOLVECTL_OUTPUT)
    monkeypatch.setattr(system_info, "is_systemd_resolved_running", Mock(return_value=False))

    configuration = dns.get_dns_configuration()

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
    monkeypatch.setattr(system_info, "is_systemd_resolved_running", running_check)

    configuration = dns.get_dns_configuration()

    running_check.assert_called_once_with()
    assert configuration.resolver_servers_error_code == "dependency_unavailable"


@pytest.mark.parametrize("source", sorted(set(RESOLV_CONF_SOURCES) - set(SYSTEMD_RESOLVED_FILES)))
def test_the_running_check_is_not_made_for_other_files(monkeypatch, source):
    install_resolv_conf(monkeypatch, "nameserver 192.0.2.1\n", source)
    install_resolvectl(monkeypatch, RESOLVECTL_OUTPUT)

    def must_not_be_called():
        raise AssertionError("The process table must not be scanned")

    monkeypatch.setattr(system_info, "is_systemd_resolved_running", must_not_be_called)

    configuration = dns.get_dns_configuration()

    assert configuration.resolver_servers_error_code is None


def test_the_running_check_is_not_made_when_resolv_conf_cannot_be_read(monkeypatch):
    install_resolv_conf(monkeypatch, FileNotFoundError(errno.ENOENT, "x"))

    def must_not_be_called():
        raise AssertionError("The process table must not be scanned")

    monkeypatch.setattr(system_info, "is_systemd_resolved_running", must_not_be_called)

    assert dns.get_dns_configuration().resolv_conf_error_code == "file_missing"


def test_a_stopped_resolved_gives_a_partial_snapshot_result(monkeypatch):
    monkeypatch.setattr(system_info, "is_systemd_resolved_running", Mock(return_value=False))
    snapshot = collect(monkeypatch, "nameserver 127.0.0.53\n")

    result = snapshot.dns_configuration
    assert result.status is S.PARTIAL
    assert issue_pairs(result) == [("dependency_unavailable", "resolver_servers")]
    assert result.value.nameservers == ["127.0.0.53"]
    assert result.value.global_servers is None
    assert result.value.link_servers is None
    assert result.value.resolver_servers_error_code is None


def test_a_stopped_resolved_does_not_start_any_command_through_the_runner(monkeypatch, subprocess_run):
    monkeypatch.setattr(system_info, "is_systemd_resolved_running", Mock(return_value=False))
    install_resolv_conf(monkeypatch, "nameserver 127.0.0.53\n")

    configuration = dns.get_dns_configuration()

    assert configuration.resolver_servers_error_code == "dependency_unavailable"
    subprocess_run.assert_not_called()


def test_v2_export_of_a_stopped_resolved(monkeypatch):
    monkeypatch.setattr(system_info, "is_systemd_resolved_running", Mock(return_value=False))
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


def test_the_partial_model_accepts_dependency_unavailable_for_resolver_servers():
    value = make_systemd_configuration(global_servers=None, link_servers=None)

    make_result(value, S.PARTIAL, (issue("resolver_servers", "dependency_unavailable"),))


# --- is_systemd_resolved_running (fake /proc) ---------------------------------------


@pytest.fixture
def fake_proc(monkeypatch, tmp_path):
    proc = tmp_path / "proc"
    proc.mkdir()
    monkeypatch.setattr(system_info, "_PROC_PATH", str(proc))
    # The autouse fixture replaced the function; use the real one here.
    monkeypatch.setattr(system_info, "is_systemd_resolved_running", REAL_IS_RUNNING)
    return proc


REAL_IS_RUNNING = system_info.is_systemd_resolved_running


def add_process(proc, pid, comm):
    directory = proc / str(pid)
    directory.mkdir()
    if isinstance(comm, str):
        comm = comm.encode("utf-8")
    (directory / "comm").write_bytes(comm)


def test_the_default_proc_path_is_proc():
    assert system_info._PROC_PATH == "/proc"


def test_running_resolved_is_found(fake_proc):
    add_process(fake_proc, 100, "bash\n")
    add_process(fake_proc, 200, "systemd-resolve\n")

    assert system_info.is_systemd_resolved_running() is True


def test_comm_without_a_newline_is_found(fake_proc):
    add_process(fake_proc, 200, "systemd-resolve")

    assert system_info.is_systemd_resolved_running() is True


def test_no_resolved_process_gives_false(fake_proc):
    add_process(fake_proc, 100, "bash\n")
    add_process(fake_proc, 101, "systemd\n")

    assert system_info.is_systemd_resolved_running() is False


def test_an_empty_proc_gives_false(fake_proc):
    assert system_info.is_systemd_resolved_running() is False


def test_a_missing_proc_gives_false(fake_proc, tmp_path, monkeypatch):
    monkeypatch.setattr(system_info, "_PROC_PATH", str(tmp_path / "no-such-proc"))

    assert system_info.is_systemd_resolved_running() is False


def test_a_proc_path_that_is_a_file_gives_false(fake_proc, tmp_path, monkeypatch):
    plain = tmp_path / "plain"
    plain.write_text("x", encoding="utf-8")
    monkeypatch.setattr(system_info, "_PROC_PATH", str(plain))

    assert system_info.is_systemd_resolved_running() is False


@pytest.mark.parametrize("comm", [
    "systemd-resolved\n", "xsystemd-resolve\n", "systemd-resolv\n", "Systemd-Resolve\n", "systemd-resolve x\n",
    "", "\n",
])
def test_only_the_exact_process_name_matches(fake_proc, comm):
    add_process(fake_proc, 100, comm)

    assert system_info.is_systemd_resolved_running() is False


def test_non_numeric_entries_are_ignored(fake_proc):
    add_process(fake_proc, "self", "systemd-resolve\n")
    add_process(fake_proc, "sys", "systemd-resolve\n")
    add_process(fake_proc, "1a", "systemd-resolve\n")

    assert system_info.is_systemd_resolved_running() is False


def test_a_plain_file_entry_in_proc_is_ignored(fake_proc):
    (fake_proc / "123").write_text("not a directory", encoding="utf-8")
    add_process(fake_proc, 200, "systemd-resolve\n")

    assert system_info.is_systemd_resolved_running() is True


def test_an_entry_without_a_comm_file_is_skipped(fake_proc):
    (fake_proc / "50").mkdir()
    add_process(fake_proc, 200, "systemd-resolve\n")

    assert system_info.is_systemd_resolved_running() is True


def test_a_comm_that_is_a_directory_is_skipped(fake_proc):
    (fake_proc / "50").mkdir()
    (fake_proc / "50" / "comm").mkdir()
    add_process(fake_proc, 200, "systemd-resolve\n")

    assert system_info.is_systemd_resolved_running() is True


def test_an_oversized_comm_is_skipped_and_not_matched(fake_proc):
    add_process(fake_proc, 100, "systemd-resolve" + "x" * 200)
    add_process(fake_proc, 101, "systemd-resolve\n" + " " * 200)

    assert system_info.is_systemd_resolved_running() is False


def test_an_oversized_comm_does_not_hide_a_later_match(fake_proc):
    add_process(fake_proc, 100, "x" * 1000)
    add_process(fake_proc, 200, "systemd-resolve\n")

    assert system_info.is_systemd_resolved_running() is True


def test_an_invalid_utf8_comm_is_skipped(fake_proc):
    add_process(fake_proc, 100, b"\xff\xfe\n")
    add_process(fake_proc, 200, "systemd-resolve\n")

    assert system_info.is_systemd_resolved_running() is True


def test_an_unreadable_comm_is_skipped(fake_proc, monkeypatch):
    add_process(fake_proc, 100, "systemd-resolve\n")
    real_read_and_close = system_info._read_and_close
    attempts = []

    def unreadable(descriptor, max_bytes):
        real_read_and_close(descriptor, max_bytes)
        attempts.append(descriptor)
        raise PermissionError(errno.EACCES, "denied")

    monkeypatch.setattr(system_info, "_read_and_close", unreadable)
    before = open_descriptors()

    assert system_info.is_systemd_resolved_running() is False
    assert len(attempts) == 1
    assert open_descriptors() == before


def test_the_scan_leaves_no_descriptor_open(fake_proc):
    add_process(fake_proc, 100, "bash\n")
    add_process(fake_proc, 101, "x" * 1000)
    add_process(fake_proc, 102, b"\xff")
    (fake_proc / "103").mkdir()
    (fake_proc / "104").mkdir()
    (fake_proc / "104" / "comm").mkdir()
    add_process(fake_proc, 200, "systemd-resolve\n")
    before = open_descriptors()

    assert system_info.is_systemd_resolved_running() is True
    assert open_descriptors() == before


def test_the_scan_only_reads_it_does_not_change_the_fake_proc(fake_proc):
    add_process(fake_proc, 200, "systemd-resolve\n")
    paths_before = []
    for path in fake_proc.rglob("*"):
        paths_before.append(str(path))

    system_info.is_systemd_resolved_running()

    paths_after = []
    for path in fake_proc.rglob("*"):
        paths_after.append(str(path))
    assert sorted(paths_after) == sorted(paths_before)
    assert (fake_proc / "200" / "comm").read_bytes() == b"systemd-resolve\n"


# --- Command policy ------------------------------------------------------------------


def test_the_resolvectl_policy():
    policy = command_runner.COMMAND_POLICIES["resolvectl"]

    assert policy.max_timeout == 10
    assert policy.max_stdout_bytes == 256 * 1024
    assert policy.argument_forms == (("dns",),)


def test_the_dns_form_is_allowed(subprocess_run):
    subprocess_run.side_effect = None
    subprocess_run.return_value = subprocess.CompletedProcess([], 0, "Global:\n", "")

    result = command_runner.run_command(["resolvectl", "dns"])

    assert result.stdout == "Global:\n"
    assert subprocess_run.call_args.args[0] == ["resolvectl", "dns"]


def test_a_longer_timeout_than_the_policy_is_rejected(subprocess_run):
    with pytest.raises(ValidationError):
        command_runner.run_command(["resolvectl", "dns"], timeout=11)

    subprocess_run.assert_not_called()


@pytest.mark.parametrize("arguments", [
    ["resolvectl"],
    ["resolvectl", "dns", "eth0"],
    ["resolvectl", "dns", "eth0", "1.1.1.1"],
    ["resolvectl", "flush-caches"],
    ["resolvectl", "revert", "eth0"],
    ["resolvectl", "reset-server-features"],
    ["resolvectl", "status"],
    ["resolvectl", "domain"],
    ["resolvectl", "--json=short", "dns"],
    ["resolvectl", "DNS"],
    ["resolvectl", "dns", ""],
    ["resolvectl", "query", "example.org"],
    ["resolvectl", "dnsovertls", "eth0", "yes"],
])
def test_other_resolvectl_forms_are_rejected_before_resolution(arguments, monkeypatch, subprocess_run):
    resolve = Mock()
    monkeypatch.setattr(command_runner, "_resolve_executable", resolve)

    with pytest.raises(ValidationError):
        command_runner.run_command(arguments)

    resolve.assert_not_called()
    subprocess_run.assert_not_called()


def test_the_collector_asks_only_for_the_dns_listing(monkeypatch):
    install_resolv_conf(monkeypatch, "nameserver 127.0.0.53\n")
    calls = install_resolvectl(monkeypatch, RESOLVECTL_OUTPUT)

    dns.get_dns_configuration()

    values = []
    for arguments, options in calls:
        values.append(arguments)
    assert values == [["resolvectl", "dns"]]


# --- Service API ---------------------------------------------------------------------


def test_service_returns_the_configuration_and_passes_no_deadline_by_default(monkeypatch):
    seen = []

    def fake(**options):
        seen.append(options)
        return DnsConfiguration(resolv_conf_source=STATIC)

    monkeypatch.setattr(dns, "get_dns_configuration", fake)

    result = diagnostic_service.get_dns_configuration()

    assert result.resolv_conf_source == STATIC
    assert seen == [{}]


def test_service_passes_the_deadline(monkeypatch):
    collector = Mock(return_value=DnsConfiguration())
    monkeypatch.setattr(dns, "get_dns_configuration", collector)

    diagnostic_service.get_dns_configuration(deadline=55.5)

    collector.assert_called_once_with(deadline=55.5)


def test_service_deadline_is_keyword_only():
    with pytest.raises(TypeError):
        diagnostic_service.get_dns_configuration(5.0)


def test_service_collects_without_sending_dns_queries(monkeypatch):
    install_resolv_conf(monkeypatch, "nameserver 192.0.2.1\n", STATIC)
    install_resolvectl(monkeypatch, RESOLVECTL_OUTPUT)

    result = diagnostic_service.get_dns_configuration()

    assert result.nameservers == ["192.0.2.1"]


# --- Snapshot: request flag ----------------------------------------------------------


def test_default_request_does_not_collect_dns_configuration(monkeypatch):
    monkeypatch.setattr(diagnostic_service, "_is_linux", Mock(return_value=True))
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
    monkeypatch.setattr(diagnostic_service, "_is_linux", Mock(return_value=True))
    reads = install_resolv_conf(monkeypatch, "nameserver 192.0.2.1\n")
    monkeypatch.setattr(diagnostic_service, "get_routing_snapshot", Mock(return_value=None))
    monkeypatch.setattr(diagnostic_service, "get_network_interfaces", Mock(return_value=[]))
    monkeypatch.setattr(diagnostic_service, "get_listening_ports", Mock(return_value=None))

    snapshot = diagnostic_service.collect_diagnostic_snapshot(
        ping_targets=(), address_hostnames=(), include_dns_query=False, include_dns_latency=False,
    )

    assert snapshot.dns_configuration.status is S.NOT_COLLECTED
    assert reads == []


@pytest.mark.parametrize("flag", [1, 0, "yes", None, [], 1.0])
def test_the_include_flag_must_be_a_bool(flag, monkeypatch):
    monkeypatch.setattr(diagnostic_service, "_is_linux", Mock(return_value=True))
    reads = install_resolv_conf(monkeypatch, "nameserver 192.0.2.1\n")

    with pytest.raises(ValidationError):
        diagnostic_service.collect_diagnostic_snapshot(**dict(DNS_ONLY, include_dns_configuration=flag))

    assert reads == []


def test_unsupported_platform_does_not_read_the_file(monkeypatch):
    monkeypatch.setattr(diagnostic_service, "_is_linux", Mock(return_value=False))
    reads = install_resolv_conf(monkeypatch, "nameserver 192.0.2.1\n")
    calls = install_resolvectl(monkeypatch, RESOLVECTL_OUTPUT)

    snapshot = diagnostic_service.collect_diagnostic_snapshot(**DNS_ONLY)

    assert snapshot.dns_configuration.status is S.UNSUPPORTED
    assert issue_pairs(snapshot.dns_configuration) == [("unsupported_platform", None)]
    assert reads == []
    assert calls == []


def test_dns_configuration_is_collected_after_local_addresses_and_before_pings(monkeypatch):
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
    monkeypatch.setattr(diagnostic_service, "get_dns_configuration", label("dns_configuration", None))
    monkeypatch.setattr(diagnostic_service, "run_ping_diagnostic", label("ping", None))

    diagnostic_service.collect_diagnostic_snapshot(
        ping_targets=("internet",), address_hostnames=(), include_dns_query=False, include_dns_latency=False,
        include_local_addresses=True, include_dns_configuration=True,
    )

    assert order == ["routing", "interfaces", "sockets", "local", "dns_configuration", "ping"]


def test_dns_configuration_can_be_requested_without_local_addresses(monkeypatch):
    snapshot = collect(monkeypatch, "nameserver 192.0.2.1\n")

    assert snapshot.dns_configuration.status is S.COMPLETED
    assert snapshot.local_addresses.status is S.NOT_COLLECTED


# --- Snapshot: results and issues ----------------------------------------------------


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


def test_resolvectl_error_with_unsupported_counter_reports_the_error_code_once():
    legacy = make_systemd_configuration(
        global_servers=None, link_servers=None, resolver_servers_error_code="command_not_found",
    )
    outcome = diagnostic_service._interpret_dns_configuration(legacy)

    assert outcome[0] is S.PARTIAL
    pairs = []
    for item in outcome[2]:
        pairs.append((item.code, item.field))
    assert pairs == [("command_not_found", "resolver_servers")]


@pytest.mark.parametrize("error, status, code", [
    (FileNotFoundError(errno.ENOENT, "x"), S.UNAVAILABLE, "file_missing"),
    (PermissionError(errno.EACCES, "x"), S.FAILED, "file_permission_denied"),
    (system_info.UnsafeFileError(), S.FAILED, "file_unsafe"),
    (system_info.FileSizeLimitError(), S.FAILED, "file_too_large"),
    (UnicodeDecodeError("utf-8", b"\xff", 0, 1, "x"), S.FAILED, "file_invalid_encoding"),
    (OSError(errno.ELOOP, "x"), S.FAILED, "file_unsafe"),
    (OSError(errno.EIO, "x"), S.FAILED, "file_read_failed"),
])
def test_resolv_conf_errors_give_a_failure_status_with_one_unfielded_issue(monkeypatch, error, status, code):
    install_resolv_conf(monkeypatch, error)
    calls = install_resolvectl(monkeypatch, RESOLVECTL_OUTPUT)
    monkeypatch.setattr(diagnostic_service, "_is_linux", Mock(return_value=True))

    result = diagnostic_service.collect_diagnostic_snapshot(**DNS_ONLY).dns_configuration

    assert result.status is status
    assert issue_pairs(result) == [(code, None)]
    assert result.value is None
    assert calls == []


def test_real_missing_file_in_a_snapshot_is_unavailable(resolv_files, monkeypatch):
    monkeypatch.setattr(diagnostic_service, "_is_linux", Mock(return_value=True))

    result = diagnostic_service.collect_diagnostic_snapshot(**DNS_ONLY).dns_configuration

    assert result.status is S.UNAVAILABLE
    assert issue_pairs(result) == [("file_missing", None)]


def test_real_static_file_in_a_snapshot(resolv_files, monkeypatch):
    path, _ = resolv_files
    path.write_text("nameserver 192.0.2.1\nsearch a.example\n", encoding="utf-8")
    monkeypatch.setattr(diagnostic_service, "_is_linux", Mock(return_value=True))
    monkeypatch.setattr(models, "RESOLV_CONF_SOURCES", (str(path),) + RESOLV_CONF_LINK_TARGETS)

    result = diagnostic_service.collect_diagnostic_snapshot(**DNS_ONLY).dns_configuration

    assert result.status is S.COMPLETED
    assert result.value.resolv_conf_source == str(path)
    assert result.value.nameservers == ["192.0.2.1"]


def test_real_systemd_link_in_a_snapshot(resolv_files, monkeypatch):
    path, target = resolv_files
    target.write_text("nameserver 127.0.0.53\n", encoding="utf-8")
    path.symlink_to(target)
    monkeypatch.setattr(diagnostic_service, "_is_linux", Mock(return_value=True))
    monkeypatch.setattr(dns, "SYSTEMD_RESOLVED_FILES", (str(target),))
    monkeypatch.setattr(models, "SYSTEMD_RESOLVED_FILES", (str(target),))
    monkeypatch.setattr(models, "RESOLV_CONF_SOURCES", (str(target),))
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


def test_programming_errors_are_not_caught_by_the_snapshot(monkeypatch):
    monkeypatch.setattr(diagnostic_service, "_is_linux", Mock(return_value=True))
    monkeypatch.setattr(diagnostic_service, "get_dns_configuration", Mock(side_effect=KeyError("missing")))

    with pytest.raises(KeyError):
        diagnostic_service.collect_diagnostic_snapshot(**DNS_ONLY)


# --- Snapshot: interpretation of invalid legacy objects ------------------------------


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
    monkeypatch.setattr(diagnostic_service, "_is_linux", Mock(return_value=True))
    monkeypatch.setattr(diagnostic_service, "get_dns_configuration", Mock(return_value=legacy))

    result = diagnostic_service.collect_diagnostic_snapshot(**DNS_ONLY).dns_configuration

    assert result.status is S.FAILED
    assert result.value is None
    assert issue_pairs(result) == [("invalid_result", None)]


def test_a_legacy_unsupported_count_without_servers_becomes_invalid_result(monkeypatch):
    legacy = make_configuration(unsupported_server_count=2)
    monkeypatch.setattr(diagnostic_service, "_is_linux", Mock(return_value=True))
    monkeypatch.setattr(diagnostic_service, "get_dns_configuration", Mock(return_value=legacy))

    result = diagnostic_service.collect_diagnostic_snapshot(**DNS_ONLY).dns_configuration

    assert issue_pairs(result) == [("invalid_result", None)]


def test_the_collected_value_is_a_detached_copy(monkeypatch):
    legacy = make_systemd_configuration(
        nameservers=["127.0.0.53"], global_servers=["9.9.9.9"],
        link_servers=[LinkDnsServers(2, "eth0", ["192.0.2.1"])],
    )
    monkeypatch.setattr(diagnostic_service, "_is_linux", Mock(return_value=True))
    monkeypatch.setattr(diagnostic_service, "get_dns_configuration", Mock(return_value=legacy))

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
    assert diagnostic_service._interpret_dns_configuration(DnsConfiguration(resolv_conf_error_code="bogus")) is None


def test_interpret_accepts_a_time_budget_code_for_the_resolver_part():
    legacy = make_systemd_configuration(
        global_servers=None, link_servers=None, resolver_servers_error_code="time_budget_exhausted",
    )

    outcome = diagnostic_service._interpret_dns_configuration(legacy)

    assert outcome[0] is S.PARTIAL
    pairs = []
    for item in outcome[2]:
        pairs.append((item.code, item.field))
    assert pairs == [("time_budget_exhausted", "resolver_servers")]


# --- Snapshot: time budget -----------------------------------------------------------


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
    monkeypatch.setattr(diagnostic_service, "_monotonic", clock.monotonic)
    monkeypatch.setattr(diagnostic_service, "_is_linux", Mock(return_value=True))
    monkeypatch.setattr(system_info, "read_resolv_conf", read)
    return clock, started, reads


def test_budget_exhausted_before_the_section_reads_nothing(monkeypatch):
    clock, started, reads = install_clock(monkeypatch, 1.0)

    def slow_system_info():
        clock.now += 6.0
        return SystemInfo(operating_system="Linux")

    monkeypatch.setattr(diagnostic_service, "get_system_info", slow_system_info)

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


# --- Model validation ----------------------------------------------------------------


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
    monkeypatch.setattr(diagnostic_service, "_is_linux", Mock(return_value=True))
    snapshot = diagnostic_service.collect_diagnostic_snapshot(**dict(DNS_ONLY, include_dns_configuration=False))

    old_style = replace(snapshot, dns_configuration=None)
    old_style.validate()

    assert old_style.dns_configuration is None


def test_snapshot_rejects_a_dns_configuration_section_with_the_wrong_operation(monkeypatch):
    snapshot = collect(monkeypatch, "nameserver 192.0.2.1\n")

    with pytest.raises(ValueError):
        replace(snapshot, dns_configuration=snapshot.routing)


def test_snapshot_rejects_a_dns_configuration_section_with_the_wrong_value_type(monkeypatch):
    snapshot = collect(monkeypatch, "nameserver 192.0.2.1\n")
    section = snapshot.dns_configuration

    with pytest.raises(ValueError):
        replace(snapshot, dns_configuration=replace(section, value=LocalIpConfiguration()))


# --- Export --------------------------------------------------------------------------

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
    (system_info.UnsafeFileError(), "failed", "file_unsafe"),
    (system_info.FileSizeLimitError(), "failed", "file_too_large"),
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


# --- Privacy -------------------------------------------------------------------------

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


@pytest.mark.parametrize("hostile", ["evil\x1b[31m", "evil\x07bell", "evil‮rtl", "evil\x00nul", "evil​zero"])
def test_hostile_resolv_conf_values_are_counted_not_collected(hostile):
    result = parsers.parse_resolv_conf(f"nameserver {hostile}\nsearch {hostile}\ndomain {hostile}\n")

    assert result.nameservers == []
    assert result.search_domains == []
    assert result.rejected_nameserver_count == 1
    assert result.rejected_search_count == 2


@pytest.mark.parametrize("hostile", ["evil\x1b[31m", "evil‮rtl", "evil\x00nul"])
def test_hostile_resolvectl_names_and_servers_never_reach_the_output(hostile):
    with pytest.raises(ParsingError):
        parsers.parse_resolvectl_dns(f"Link 2 ({hostile}): 1.1.1.1\n")

    _, _, unsupported = parsers.parse_resolvectl_dns(f"Global: {hostile}\n")
    assert unsupported == 1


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
