"""Tests for phase 14C.5: local DNS configuration (resolv.conf and `resolvectl dns`)."""

import errno
import os
from unittest.mock import Mock

import pytest

from network_diagnostic import diagnostic_service
from network_diagnostic.common.exceptions import ParsingError
from network_diagnostic.diagnostics.dns import collector as dns_collector
from network_diagnostic.diagnostics.dns import parser as dns_parser
from network_diagnostic.diagnostics.dns.models import (
    DnsConfiguration, LinkDnsServers, RESOLV_CONF_LINK_TARGETS, RESOLV_CONF_PATH,
    RESOLV_CONF_SOURCES, SYSTEMD_RESOLVED_FILES, is_valid_search_domain,
)
from network_diagnostic.diagnostics.system import collector as system_collector
from network_diagnostic.infrastructure import file_reader


STATIC = "/etc/resolv.conf"


NETWORK_MANAGER = "/run/NetworkManager/resolv.conf"


MAX_BYTES = 64 * 1024


RESOLVECTL_OUTPUT = (
    "Global: 9.9.9.9\n"
    "Link 2 (enp3s0): 192.168.1.1 2001:db8::53\n"
    "Link 3 (wlan0):\n"
)


def open_descriptors():
    return sorted(os.listdir("/proc/self/fd"))


@pytest.fixture(autouse=True)
def resolved_is_running(monkeypatch):
    """By default systemd-resolved is running; tests of the other case patch it again."""
    monkeypatch.setattr(dns_collector, "is_systemd_resolved_running", Mock(return_value=True))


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
    assert dns_collector.MAX_RESOLV_CONF_BYTES == MAX_BYTES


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


def test_one_ipv4_nameserver():
    result = dns_parser.parse_resolv_conf("nameserver 192.0.2.1\n")

    assert result.nameservers == ["192.0.2.1"]
    assert result.search_domains == []
    assert result.rejected_nameserver_count == 0


def test_one_ipv6_nameserver_is_normalized():
    result = dns_parser.parse_resolv_conf("nameserver 2001:DB8:0:0::1\n")

    assert result.nameservers == ["2001:db8::1"]


def test_multiple_nameservers_keep_their_order_and_all_are_kept():
    text = "nameserver 192.0.2.3\nnameserver 2001:db8::2\nnameserver 192.0.2.1\nnameserver 192.0.2.4\n"

    assert dns_parser.parse_resolv_conf(text).nameservers == ["192.0.2.3", "2001:db8::2", "192.0.2.1", "192.0.2.4"]


def test_duplicate_nameservers_accumulate():
    result = dns_parser.parse_resolv_conf("nameserver 192.0.2.1\nnameserver 192.0.2.1\n")

    assert result.nameservers == ["192.0.2.1", "192.0.2.1"]


def test_ipv6_scope_is_kept_for_a_valid_interface_name():
    result = dns_parser.parse_resolv_conf("nameserver fe80::1%eth0\n")

    assert result.nameservers == ["fe80::1%eth0"]
    assert result.rejected_nameserver_count == 0


@pytest.mark.parametrize("value", [
    "192.0.2.1%eth0", "fe80::1%", "fe80::1%-x", "fe80::1%..", "fe80::1%eth0%eth1",
    "fe80::1%aaaaaaaaaaaaaaaa", "fe80::1%e\x1bth",
])
def test_invalid_scopes_are_rejected_and_counted(value):
    result = dns_parser.parse_resolv_conf(f"nameserver {value}\n")

    assert result.nameservers == []
    assert result.rejected_nameserver_count == 1


def test_nameserver_uses_only_its_first_value():
    result = dns_parser.parse_resolv_conf("nameserver 192.0.2.1 not-an-address extra\n")

    assert result.nameservers == ["192.0.2.1"]
    assert result.rejected_nameserver_count == 0


@pytest.mark.parametrize("line", [
    "nameserver", "nameserver ", "nameserver example.org", "nameserver 999.0.0.1", "nameserver 1.2.3",
    "nameserver 192.0.2.1/24", "nameserver [2001:db8::1]", "nameserver 192.0.2.1:53", "nameserver evil\x1b[31m",
    "nameserver ‮1.1.1.1", "nameserver ::g",
])
def test_invalid_nameserver_lines_are_counted(line):
    result = dns_parser.parse_resolv_conf(line + "\nnameserver 192.0.2.9\n")

    assert result.nameservers == ["192.0.2.9"]
    assert result.rejected_nameserver_count == 1


def test_search_domains_are_collected_in_order():
    result = dns_parser.parse_resolv_conf("search example.org corp.example.\n")

    assert result.search_domains == ["example.org", "corp.example."]
    assert result.rejected_search_count == 0


def test_domain_sets_a_single_search_domain_and_ignores_extra_values():
    result = dns_parser.parse_resolv_conf("domain example.org other.example\n")

    assert result.search_domains == ["example.org"]


def test_last_search_wins_over_earlier_search():
    result = dns_parser.parse_resolv_conf("search a.example\nsearch b.example c.example\n")

    assert result.search_domains == ["b.example", "c.example"]


def test_last_domain_wins_over_earlier_domain():
    result = dns_parser.parse_resolv_conf("domain a.example\ndomain b.example\n")

    assert result.search_domains == ["b.example"]


def test_domain_after_search_replaces_it():
    result = dns_parser.parse_resolv_conf("search a.example b.example\ndomain c.example\n")

    assert result.search_domains == ["c.example"]


def test_search_after_domain_replaces_it():
    result = dns_parser.parse_resolv_conf("domain c.example\nsearch a.example b.example\n")

    assert result.search_domains == ["a.example", "b.example"]


def test_search_dot_means_no_search_domains():
    result = dns_parser.parse_resolv_conf("search a.example\nsearch .\n")

    assert result.search_domains == []
    assert result.rejected_search_count == 0


def test_search_dot_among_other_domains_is_skipped():
    result = dns_parser.parse_resolv_conf("search a.example . b.example\n")

    assert result.search_domains == ["a.example", "b.example"]
    assert result.rejected_search_count == 0


@pytest.mark.parametrize("line", ["search", "search ", "search \t "])
def test_bare_search_is_counted_and_keeps_the_earlier_list(line):
    result = dns_parser.parse_resolv_conf("search a.example\n" + line + "\n")

    assert result.search_domains == ["a.example"]
    assert result.rejected_search_count == 1


def test_bare_search_without_an_earlier_list_is_counted():
    result = dns_parser.parse_resolv_conf("search\n")

    assert result.search_domains == []
    assert result.rejected_search_count == 1


def test_invalid_search_values_are_counted_and_valid_ones_kept():
    result = dns_parser.parse_resolv_conf("search good.example bad..example -bad.example ex\x1b.org\n")

    assert result.search_domains == ["good.example"]
    assert result.rejected_search_count == 3


@pytest.mark.parametrize("line", ["domain", "domain bad..example", "domain -x.example", "domain ex\x1b.org"])
def test_invalid_domain_is_counted_and_does_not_replace_the_search_list(line):
    result = dns_parser.parse_resolv_conf("search keep.example\n" + line + "\n")

    assert result.search_domains == ["keep.example"]
    assert result.rejected_search_count == 1


def test_blank_lines_and_comments_are_ignored():
    text = (
        "\n   \n# nameserver 10.0.0.1\n; nameserver 10.0.0.2\n   # indented comment\n"
        "\t; tab comment\n#search hidden.example\nnameserver 192.0.2.1\n\n"
    )

    result = dns_parser.parse_resolv_conf(text)

    assert result.nameservers == ["192.0.2.1"]
    assert result.search_domains == []
    assert result.rejected_nameserver_count == 0


def test_spaces_and_tabs_separate_tokens():
    result = dns_parser.parse_resolv_conf("nameserver\t192.0.2.1  \nsearch\ta.example \t b.example\n")

    assert result.nameservers == ["192.0.2.1"]
    assert result.search_domains == ["a.example", "b.example"]


@pytest.mark.parametrize("line", [
    " nameserver 192.0.2.1", "\tnameserver 192.0.2.1", "  \t nameserver 192.0.2.1",
    " search a.example", "\tdomain a.example",
])
def test_a_line_starting_with_space_or_tab_is_ignored(line):
    result = dns_parser.parse_resolv_conf(line + "\n")

    assert result.nameservers == []
    assert result.search_domains == []
    assert result.rejected_nameserver_count == 0
    assert result.rejected_search_count == 0


@pytest.mark.parametrize("separator", ["\x0b", "\x0c", "\xa0", "\u2028", "\x85", "\u3000"])
def test_other_whitespace_does_not_split_tokens(separator):
    result = dns_parser.parse_resolv_conf(f"nameserver 192.0.2.1{separator}192.0.2.2\n")

    assert result.nameservers == []
    assert result.rejected_nameserver_count == 1


@pytest.mark.parametrize("separator", ["\x0b", "\x0c", "\xa0", "\u2028", "\x85"])
def test_other_whitespace_does_not_split_lines(separator):
    text = f"nameserver 192.0.2.1{separator}nameserver 192.0.2.2\n"

    result = dns_parser.parse_resolv_conf(text)

    assert result.nameservers == []
    assert result.rejected_nameserver_count == 1


@pytest.mark.parametrize("separator", ["\x0b", "\xa0", "\u2028"])
def test_other_whitespace_does_not_split_a_keyword(separator):
    result = dns_parser.parse_resolv_conf(f"nameserver{separator}192.0.2.1\n")

    assert result.nameservers == []
    assert result.rejected_nameserver_count == 0


@pytest.mark.parametrize("separator", ["\x0b", "\xa0", "\u2028"])
def test_other_whitespace_inside_a_search_value_makes_it_invalid(separator):
    result = dns_parser.parse_resolv_conf(f"search a.example{separator}b.example\n")

    assert result.search_domains == []
    assert result.rejected_search_count == 1


def test_only_a_newline_ends_a_line():
    result = dns_parser.parse_resolv_conf("nameserver 192.0.2.1\nnameserver 192.0.2.2")

    assert result.nameservers == ["192.0.2.1", "192.0.2.2"]


def test_unknown_directives_options_and_sortlist_are_ignored():
    text = (
        "options edns0 trust-ad attempts:5\nsortlist 130.155.160.0/255.255.240.0\nlookup file bind\n"
        "something else entirely\nnameserver\x00 192.0.2.1\nnameserver 192.0.2.2\n"
    )

    result = dns_parser.parse_resolv_conf(text)

    assert result.nameservers == ["192.0.2.2"]
    assert result.search_domains == []
    assert result.rejected_nameserver_count == 0
    assert result.rejected_search_count == 0


def test_directive_names_are_case_sensitive():
    result = dns_parser.parse_resolv_conf("NAMESERVER 192.0.2.1\nSearch a.example\n")

    assert result.nameservers == []
    assert result.search_domains == []


@pytest.mark.parametrize("text", ["", "\n", "   \n\t\n", "# only a comment\n"])
def test_empty_file_gives_empty_lists_not_none(text):
    result = dns_parser.parse_resolv_conf(text)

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

    result = dns_parser.parse_resolv_conf(text)

    assert result.nameservers == ["127.0.0.53"]
    assert result.search_domains == ["home.arpa"]


def test_loopback_nameservers_are_plain_addresses():
    result = dns_parser.parse_resolv_conf("nameserver 127.0.0.53\nnameserver 127.0.0.1\nnameserver ::1\n")

    assert result.nameservers == ["127.0.0.53", "127.0.0.1", "::1"]
    assert result.resolv_conf_source is None
    assert result.global_servers is None


def test_global_and_link_servers_are_parsed():
    global_servers, links, unsupported = dns_parser.parse_resolvectl_dns(RESOLVECTL_OUTPUT)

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
    assert dns_parser.parse_resolvectl_dns(output) == ([], [], 0)


def test_empty_global_list():
    assert dns_parser.parse_resolvectl_dns("Global:\n") == ([], [], 0)


def test_empty_link_list_is_kept_as_a_link():
    global_servers, links, unsupported = dns_parser.parse_resolvectl_dns("Link 4 (docker0):\n")

    assert global_servers == []
    pairs = []
    for link in links:
        pairs.append((link.interface_index, link.interface_name, link.servers))
    assert pairs == [(4, "docker0", [])]
    assert unsupported == 0


def test_repeated_global_lines_accumulate():
    global_servers, _, _ = dns_parser.parse_resolvectl_dns("Global: 9.9.9.9\nGlobal: 1.1.1.1\n")

    assert global_servers == ["9.9.9.9", "1.1.1.1"]


def test_link_servers_keep_their_order_and_scope():
    _, links, _ = dns_parser.parse_resolvectl_dns("Link 2 (eth0): fe80::1%eth0 192.0.2.7 2001:DB8::1\n")

    assert links[0].servers == ["fe80::1%eth0", "192.0.2.7", "2001:db8::1"]


@pytest.mark.parametrize("token", [
    "1.1.1.1#dns.quad9.net", "[2001:db8::1]:53", "1.1.1.1:53", "2001:db8::1#name", "192.0.2.1%eth0",
    "example.org", "fe80::1%",
])
def test_unsupported_tokens_are_counted_and_other_servers_kept(token):
    global_servers, links, unsupported = dns_parser.parse_resolvectl_dns(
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
        dns_parser.parse_resolvectl_dns(output)


@pytest.mark.parametrize("index", ["٣", "²", "３", "१"])
def test_unicode_digits_in_the_link_index_raise_parsing_error(index):
    with pytest.raises(ParsingError):
        dns_parser.parse_resolvectl_dns(f"Link {index} (eth0): 1.1.1.1\n")


@pytest.mark.parametrize("index", ["0", "00", "2147483648", "99999999999999999999"])
def test_invalid_link_indexes_raise_parsing_error(index):
    with pytest.raises(ParsingError):
        dns_parser.parse_resolvectl_dns(f"Link {index} (eth0): 1.1.1.1\n")


def test_largest_valid_link_index_is_accepted():
    _, links, _ = dns_parser.parse_resolvectl_dns("Link 2147483647 (eth0): 1.1.1.1\n")

    assert links[0].interface_index == 2147483647


def test_smallest_valid_link_index_is_accepted():
    _, links, _ = dns_parser.parse_resolvectl_dns("Link 1 (lo):\n")

    assert links[0].interface_index == 1


def test_duplicate_link_index_raises_parsing_error():
    with pytest.raises(ParsingError):
        dns_parser.parse_resolvectl_dns("Link 2 (eth0): 1.1.1.1\nLink 2 (eth1): 8.8.8.8\n")


def test_same_name_with_another_index_is_accepted():
    _, links, _ = dns_parser.parse_resolvectl_dns("Link 2 (eth0):\nLink 3 (eth0):\n")

    interface_indexs = []
    for link in links:
        interface_indexs.append(link.interface_index)
    assert interface_indexs == [2, 3]


@pytest.mark.parametrize("name", ["aaaaaaaaaaaaaaaa", "-eth", "..", ".", "e\x1bth", "ethé", "eth/0"])
def test_invalid_link_names_raise_parsing_error(name):
    with pytest.raises(ParsingError):
        dns_parser.parse_resolvectl_dns(f"Link 2 ({name}): 1.1.1.1\n")


def test_resolvectl_parsing_error_does_not_contain_the_output():
    secret = "SECRET-LINE-192.0.2.77"

    with pytest.raises(ParsingError) as caught:
        dns_parser.parse_resolvectl_dns(secret + "\n")

    assert "SECRET" not in str(caught.value)


def test_regular_file_is_read_with_its_path(resolv_files):
    path, _ = resolv_files
    path.write_text("nameserver 192.0.2.1\n", encoding="utf-8")

    text, source = dns_collector.read_resolv_conf()

    assert text == "nameserver 192.0.2.1\n"
    assert source == str(path)


def test_empty_file_is_read_as_empty_text(resolv_files):
    path, _ = resolv_files
    path.write_bytes(b"")

    assert dns_collector.read_resolv_conf() == ("", str(path))


def test_missing_file_raises_file_not_found(resolv_files):
    with pytest.raises(FileNotFoundError):
        dns_collector.read_resolv_conf()


def test_symlink_to_an_accepted_target_is_followed_once(resolv_files):
    path, target = resolv_files
    target.write_text("nameserver 127.0.0.53\n", encoding="utf-8")
    path.symlink_to(target)

    text, source = dns_collector.read_resolv_conf()

    assert text == "nameserver 127.0.0.53\n"
    assert source == str(target)


def test_relative_symlink_to_an_accepted_target_is_followed(resolv_files):
    path, target = resolv_files
    target.write_text("nameserver 127.0.0.53\n", encoding="utf-8")
    path.symlink_to("../run/stub-resolv.conf")

    assert dns_collector.read_resolv_conf() == ("nameserver 127.0.0.53\n", str(target))


def test_relative_symlink_with_extra_segments_is_normalized(resolv_files):
    path, target = resolv_files
    target.write_text("nameserver 127.0.0.53\n", encoding="utf-8")
    path.symlink_to("../etc/../run/./stub-resolv.conf")

    assert dns_collector.read_resolv_conf()[1] == str(target)


def test_symlink_to_a_file_that_is_not_accepted_is_unsafe(resolv_files, tmp_path):
    path, _ = resolv_files
    other = tmp_path / "other.conf"
    other.write_text("nameserver 192.0.2.1\n", encoding="utf-8")
    path.symlink_to(other)

    with pytest.raises(file_reader.UnsafeFileError):
        dns_collector.read_resolv_conf()


def test_symlink_to_an_accepted_name_with_extra_segments_elsewhere_is_unsafe(resolv_files, tmp_path):
    path, _ = resolv_files
    other_dir = tmp_path / "other"
    other_dir.mkdir()
    (other_dir / "stub-resolv.conf").write_text("nameserver 192.0.2.1\n", encoding="utf-8")
    path.symlink_to("../other/stub-resolv.conf")

    with pytest.raises(file_reader.UnsafeFileError):
        dns_collector.read_resolv_conf()


def test_broken_symlink_to_an_accepted_target_is_file_not_found(resolv_files):
    path, target = resolv_files
    path.symlink_to(target)

    with pytest.raises(FileNotFoundError):
        dns_collector.read_resolv_conf()


def test_symlink_chain_is_not_followed_a_second_time(resolv_files, tmp_path):
    path, target = resolv_files
    real = tmp_path / "real.conf"
    real.write_text("nameserver 192.0.2.1\n", encoding="utf-8")
    target.symlink_to(real)
    path.symlink_to(target)

    with pytest.raises(file_reader.UnsafeFileError):
        dns_collector.read_resolv_conf()


def test_fifo_is_rejected_without_blocking(resolv_files):
    path, _ = resolv_files
    os.mkfifo(path)

    with pytest.raises(file_reader.UnsafeFileError):
        dns_collector.read_resolv_conf()


def test_fifo_as_an_accepted_link_target_is_rejected_without_blocking(resolv_files):
    path, target = resolv_files
    os.mkfifo(target)
    path.symlink_to(target)

    with pytest.raises(file_reader.UnsafeFileError):
        dns_collector.read_resolv_conf()


def test_directory_is_rejected(resolv_files):
    path, _ = resolv_files
    path.mkdir()

    with pytest.raises(file_reader.UnsafeFileError):
        dns_collector.read_resolv_conf()


def test_exactly_the_size_limit_is_accepted(resolv_files):
    path, _ = resolv_files
    text = "#" * (MAX_BYTES - 1) + "\n"
    path.write_text(text, encoding="utf-8")

    assert dns_collector.read_resolv_conf()[0] == text


def test_one_byte_over_the_size_limit_is_rejected(resolv_files):
    path, _ = resolv_files
    path.write_bytes(b"#" * (MAX_BYTES + 1))

    with pytest.raises(file_reader.FileSizeLimitError):
        dns_collector.read_resolv_conf()


@pytest.mark.parametrize("data", [b"\xff\xfe", b"nameserver 192.0.2.1\n\xc3\x28\n", b"\x80"])
def test_invalid_utf8_raises_unicode_decode_error(resolv_files, data):
    path, _ = resolv_files
    path.write_bytes(data)

    with pytest.raises(UnicodeDecodeError):
        dns_collector.read_resolv_conf()


def test_non_ascii_utf8_text_is_decoded(resolv_files):
    path, _ = resolv_files
    path.write_text("# kommentti ääkköset\nnameserver 192.0.2.1\n", encoding="utf-8")

    assert "ääkköset" in dns_collector.read_resolv_conf()[0]


def test_file_replaced_by_a_link_after_the_check_is_not_followed(resolv_files, tmp_path, monkeypatch):
    path, _ = resolv_files
    other = tmp_path / "other.conf"
    other.write_text("nameserver 192.0.2.1\n", encoding="utf-8")
    path.write_text("nameserver 192.0.2.2\n", encoding="utf-8")
    real_open_regular = file_reader.open_regular

    def swap_then_open(file_path):
        # The target changes between the path check and the open call.
        os.unlink(file_path)
        os.symlink(other, file_path)
        return real_open_regular(file_path)

    monkeypatch.setattr(dns_collector, "open_regular", swap_then_open)

    with pytest.raises(file_reader.UnsafeFileError):
        dns_collector.read_resolv_conf()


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

    monkeypatch.setattr(file_reader, "os", FakeOs)
    before = open_descriptors()

    with pytest.raises(file_reader.UnsafeFileError):
        file_reader.open_regular(str(path))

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
        dns_collector.read_resolv_conf()
    except (OSError, UnicodeDecodeError, file_reader.UnsafeFileError, file_reader.FileSizeLimitError):
        pass

    assert open_descriptors() == before


def test_os_release_limit_is_independent_of_the_resolv_conf_limit():
    assert system_collector.MAX_OS_RELEASE_BYTES == MAX_BYTES
    assert dns_collector.MAX_RESOLV_CONF_BYTES == MAX_BYTES


def test_file_error_code_helper_matches_the_mapping():
    assert dns_collector._file_error_code(FileNotFoundError()) == "file_missing"
    assert dns_collector._file_error_code(RuntimeError()) == "file_read_failed"


def test_permission_error_gives_file_permission_denied(resolv_files, monkeypatch):
    path, _ = resolv_files
    path.write_text("nameserver 192.0.2.1\n", encoding="utf-8")

    def denied(file_path):
        raise PermissionError(errno.EACCES, "denied")

    monkeypatch.setattr(dns_collector, "open_regular", denied)

    assert dns_collector.get_dns_configuration().resolv_conf_error_code == "file_permission_denied"


def test_symlink_loop_error_from_the_open_call_gives_file_unsafe(resolv_files, monkeypatch):
    path, _ = resolv_files
    path.write_text("nameserver 192.0.2.1\n", encoding="utf-8")

    def loop(file_path):
        raise OSError(errno.ELOOP, "too many levels of symbolic links")

    monkeypatch.setattr(dns_collector, "open_regular", loop)

    assert dns_collector.get_dns_configuration().resolv_conf_error_code == "file_unsafe"


def test_other_os_error_from_the_open_call_gives_file_read_failed(resolv_files, monkeypatch):
    path, _ = resolv_files
    path.write_text("nameserver 192.0.2.1\n", encoding="utf-8")

    def broken(file_path):
        raise OSError(errno.EIO, "I/O error")

    monkeypatch.setattr(dns_collector, "open_regular", broken)

    assert dns_collector.get_dns_configuration().resolv_conf_error_code == "file_read_failed"


@pytest.fixture
def fake_proc(monkeypatch, tmp_path):
    proc = tmp_path / "proc"
    proc.mkdir()
    monkeypatch.setattr(dns_collector, "_PROC_PATH", str(proc))
    # The autouse fixture replaced the function; use the real one here.
    monkeypatch.setattr(dns_collector, "is_systemd_resolved_running", REAL_IS_RUNNING)
    return proc


REAL_IS_RUNNING = dns_collector.is_systemd_resolved_running


def add_process(proc, pid, comm):
    directory = proc / str(pid)
    directory.mkdir()
    if isinstance(comm, str):
        comm = comm.encode("utf-8")
    (directory / "comm").write_bytes(comm)


def test_the_default_proc_path_is_proc():
    assert dns_collector._PROC_PATH == "/proc"


def test_running_resolved_is_found(fake_proc):
    add_process(fake_proc, 100, "bash\n")
    add_process(fake_proc, 200, "systemd-resolve\n")

    assert dns_collector.is_systemd_resolved_running() is True


def test_comm_without_a_newline_is_found(fake_proc):
    add_process(fake_proc, 200, "systemd-resolve")

    assert dns_collector.is_systemd_resolved_running() is True


def test_no_resolved_process_gives_false(fake_proc):
    add_process(fake_proc, 100, "bash\n")
    add_process(fake_proc, 101, "systemd\n")

    assert dns_collector.is_systemd_resolved_running() is False


def test_an_empty_proc_gives_false(fake_proc):
    assert dns_collector.is_systemd_resolved_running() is False


def test_a_missing_proc_gives_false(fake_proc, tmp_path, monkeypatch):
    monkeypatch.setattr(dns_collector, "_PROC_PATH", str(tmp_path / "no-such-proc"))

    assert dns_collector.is_systemd_resolved_running() is False


def test_a_proc_path_that_is_a_file_gives_false(fake_proc, tmp_path, monkeypatch):
    plain = tmp_path / "plain"
    plain.write_text("x", encoding="utf-8")
    monkeypatch.setattr(dns_collector, "_PROC_PATH", str(plain))

    assert dns_collector.is_systemd_resolved_running() is False


@pytest.mark.parametrize("comm", [
    "systemd-resolved\n", "xsystemd-resolve\n", "systemd-resolv\n", "Systemd-Resolve\n", "systemd-resolve x\n",
    "", "\n",
])
def test_only_the_exact_process_name_matches(fake_proc, comm):
    add_process(fake_proc, 100, comm)

    assert dns_collector.is_systemd_resolved_running() is False


def test_non_numeric_entries_are_ignored(fake_proc):
    add_process(fake_proc, "self", "systemd-resolve\n")
    add_process(fake_proc, "sys", "systemd-resolve\n")
    add_process(fake_proc, "1a", "systemd-resolve\n")

    assert dns_collector.is_systemd_resolved_running() is False


def test_a_plain_file_entry_in_proc_is_ignored(fake_proc):
    (fake_proc / "123").write_text("not a directory", encoding="utf-8")
    add_process(fake_proc, 200, "systemd-resolve\n")

    assert dns_collector.is_systemd_resolved_running() is True


def test_an_entry_without_a_comm_file_is_skipped(fake_proc):
    (fake_proc / "50").mkdir()
    add_process(fake_proc, 200, "systemd-resolve\n")

    assert dns_collector.is_systemd_resolved_running() is True


def test_a_comm_that_is_a_directory_is_skipped(fake_proc):
    (fake_proc / "50").mkdir()
    (fake_proc / "50" / "comm").mkdir()
    add_process(fake_proc, 200, "systemd-resolve\n")

    assert dns_collector.is_systemd_resolved_running() is True


def test_an_oversized_comm_is_skipped_and_not_matched(fake_proc):
    add_process(fake_proc, 100, "systemd-resolve" + "x" * 200)
    add_process(fake_proc, 101, "systemd-resolve\n" + " " * 200)

    assert dns_collector.is_systemd_resolved_running() is False


def test_an_oversized_comm_does_not_hide_a_later_match(fake_proc):
    add_process(fake_proc, 100, "x" * 1000)
    add_process(fake_proc, 200, "systemd-resolve\n")

    assert dns_collector.is_systemd_resolved_running() is True


def test_an_invalid_utf8_comm_is_skipped(fake_proc):
    add_process(fake_proc, 100, b"\xff\xfe\n")
    add_process(fake_proc, 200, "systemd-resolve\n")

    assert dns_collector.is_systemd_resolved_running() is True


def test_an_unreadable_comm_is_skipped(fake_proc, monkeypatch):
    add_process(fake_proc, 100, "systemd-resolve\n")
    real_read_and_close = file_reader.read_and_close
    attempts = []

    def unreadable(descriptor, max_bytes):
        real_read_and_close(descriptor, max_bytes)
        attempts.append(descriptor)
        raise PermissionError(errno.EACCES, "denied")

    monkeypatch.setattr(dns_collector, "read_and_close", unreadable)
    before = open_descriptors()

    assert dns_collector.is_systemd_resolved_running() is False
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

    assert dns_collector.is_systemd_resolved_running() is True
    assert open_descriptors() == before


def test_the_scan_only_reads_it_does_not_change_the_fake_proc(fake_proc):
    add_process(fake_proc, 200, "systemd-resolve\n")
    paths_before = []
    for path in fake_proc.rglob("*"):
        paths_before.append(str(path))

    dns_collector.is_systemd_resolved_running()

    paths_after = []
    for path in fake_proc.rglob("*"):
        paths_after.append(str(path))
    assert sorted(paths_after) == sorted(paths_before)
    assert (fake_proc / "200" / "comm").read_bytes() == b"systemd-resolve\n"


def test_service_returns_the_configuration_and_passes_no_deadline_by_default(monkeypatch):
    seen = []

    def fake(**options):
        seen.append(options)
        return DnsConfiguration(resolv_conf_source=STATIC)

    monkeypatch.setattr(dns_collector, "get_dns_configuration", fake)

    result = diagnostic_service.get_dns_configuration()

    assert result.resolv_conf_source == STATIC
    assert seen == [{}]


def test_service_passes_the_deadline(monkeypatch):
    collector = Mock(return_value=DnsConfiguration())
    monkeypatch.setattr(dns_collector, "get_dns_configuration", collector)

    diagnostic_service.get_dns_configuration(deadline=55.5)

    collector.assert_called_once_with(deadline=55.5)


def test_service_deadline_is_keyword_only():
    with pytest.raises(TypeError):
        diagnostic_service.get_dns_configuration(5.0)


@pytest.mark.parametrize("hostile", ["evil\x1b[31m", "evil\x07bell", "evil‮rtl", "evil\x00nul", "evil​zero"])
def test_hostile_resolv_conf_values_are_counted_not_collected(hostile):
    result = dns_parser.parse_resolv_conf(f"nameserver {hostile}\nsearch {hostile}\ndomain {hostile}\n")

    assert result.nameservers == []
    assert result.search_domains == []
    assert result.rejected_nameserver_count == 1
    assert result.rejected_search_count == 2


@pytest.mark.parametrize("hostile", ["evil\x1b[31m", "evil‮rtl", "evil\x00nul"])
def test_hostile_resolvectl_names_and_servers_never_reach_the_output(hostile):
    with pytest.raises(ParsingError):
        dns_parser.parse_resolvectl_dns(f"Link 2 ({hostile}): 1.1.1.1\n")

    _, _, unsupported = dns_parser.parse_resolvectl_dns(f"Global: {hostile}\n")
    assert unsupported == 1
