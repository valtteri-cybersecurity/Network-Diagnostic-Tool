from contextlib import contextmanager
from pathlib import Path

import pytest

from network_diagnostic.common.exceptions import ParsingError
from network_diagnostic.common.models import ExecutionStatus
from network_diagnostic.diagnostics.dns import parser as dns_parser
from network_diagnostic.diagnostics.dns.models import DnsLatencyResult
from network_diagnostic.diagnostics.dns.parser import parse_getent_family_addresses


FIXTURES = Path(__file__).parents[3] / "fixtures"


DNS_FIXTURES = FIXTURES / "dns"


@contextmanager
def parsing_error(message):
    with pytest.raises(ParsingError) as caught:
        yield
    assert str(caught.value) == message


@pytest.mark.parametrize("output, expected", [
    ("192.0.2.10      example.com\n", "192.0.2.10"),
    ("\n2001:db8::10    example.com\n192.0.2.10 example.com\n", "2001:db8::10"),
    ("192.0.2.10 example.com alias.example.com\n192.0.2.20 example.com\n", "192.0.2.10"),
    ("", None),
    (" \n\t\n", None),
])
def test_parse_getent_hosts_returns_first_valid_address_or_none(output, expected):
    assert dns_parser.parse_getent_hosts(output) == expected


def test_parse_getent_hosts_reads_fixture():
    output = (DNS_FIXTURES / "getent_hosts.txt").read_text(encoding="utf-8")

    assert dns_parser.parse_getent_hosts(output) == "2001:db8::10"


@pytest.mark.parametrize("output", [
    "not-an-address example.com\n",
    "192.0.2.10 example.com\n999.1.2.3 example.com\n",
    "2001:db8::zz example.com\n",
    "0x7f.0.0.1 example.com\n",
    "\u0661\u0669\u0662.0.2.1 example.com\n",
])
def test_parse_getent_hosts_rejects_invalid_addresses(output):
    with parsing_error("Invalid address in getent output"):
        dns_parser.parse_getent_hosts(output)


def test_parse_getent_addresses_filters_family_invalid_and_duplicate_lines():
    ipv4 = (DNS_FIXTURES / "getent_ahostsv4.txt").read_text(encoding="utf-8")
    ipv6 = (DNS_FIXTURES / "getent_ahostsv6.txt").read_text(encoding="utf-8")
    noisy = "\ninvalid STREAM\n999.1.2.3 DGRAM\n2001:db8::10 STREAM\n192.0.2.10 STREAM\n192.0.2.10 RAW\n"

    assert dns_parser.parse_getent_addresses(ipv4, 4) == ["192.0.2.10", "192.0.2.20"]
    assert dns_parser.parse_getent_addresses(ipv6, 6) == ["2001:db8::10", "2001:db8::20"]
    assert dns_parser.parse_getent_addresses(noisy, 4) == ["192.0.2.10"]
    assert dns_parser.parse_getent_addresses(noisy, 6) == ["2001:db8::10"]
    assert dns_parser.parse_getent_addresses("", 4) == []


@pytest.mark.parametrize("fixture_name, status, latency, answers, resolved", [
    ("dig_noerror.txt", "NOERROR", 12.0, 2, True),
    ("dig_nxdomain.txt", "NXDOMAIN", 4.0, 0, False),
    ("dig_servfail.txt", "SERVFAIL", 8.0, 0, False),
])
def test_parse_dig_output_keeps_response_code_separate_from_query_time(
    fixture_name, status, latency, answers, resolved,
):
    output = (DNS_FIXTURES / fixture_name).read_text(encoding="utf-8")

    result = dns_parser.parse_dig_output(output, "example.com")

    assert result == DnsLatencyResult(
        hostname="example.com", execution_status=ExecutionStatus.COMPLETED,
        dns_status=status, resolved=resolved, dns_latency_ms=latency, answer_count=answers,
    )


@pytest.mark.parametrize("old_text, new_text, latency, answers, resolved", [
    (";; Query time: 12 msec", "", None, 2, True),
    ("ANSWER: 2", "RECORDS: 2", 12.0, None, None),
    ("ANSWER: 2", "ANSWER: 0", 12.0, 0, False),
    ("Query time: 12 msec", "Query time: 0 msec", 0.0, 2, True),
    ("Query time: 12 msec", "Query time: 0.125 msec", 0.125, 2, True),
])
def test_parse_dig_output_keeps_missing_values_as_none_and_zero_as_zero(old_text, new_text, latency, answers, resolved):
    output = (DNS_FIXTURES / "dig_noerror.txt").read_text(encoding="utf-8").replace(old_text, new_text)

    result = dns_parser.parse_dig_output(output, "example.com")

    assert result.execution_status is ExecutionStatus.COMPLETED
    assert result.dns_latency_ms == latency
    assert result.answer_count == answers
    assert result.resolved is resolved


def test_parse_dig_output_fast_nxdomain_is_not_resolution():
    output = (DNS_FIXTURES / "dig_nxdomain.txt").read_text(encoding="utf-8").replace("Query time: 4 msec", "Query time: 0 msec")

    result = dns_parser.parse_dig_output(output, "missing.example.com")

    assert result.dns_latency_ms == 0.0
    assert result.dns_status == "NXDOMAIN"
    assert result.resolved is False


@pytest.mark.parametrize("output", ["", " \n", "unrecognized dig output\n", ";; Query time: 12 msec\n"])
def test_parse_dig_output_requires_response_status(output):
    with parsing_error("Unable to parse DNS response status"):
        dns_parser.parse_dig_output(output, "example.com")


@pytest.mark.parametrize("old_text, new_text, error", [
    ("status: NOERROR", "status: noerror", "Invalid DNS response status"),
    ("status: NOERROR", "status: ", "Invalid DNS response status"),
    ("status: NOERROR", "status: 1NOERROR", "Invalid DNS response status"),
    ("ANSWER: 2", "ANSWER: invalid", "Invalid DNS answer count"),
    ("ANSWER: 2", "ANSWER: -1", "Invalid DNS answer count"),
    ("ANSWER: 2", "ANSWER: 2.5", "Invalid DNS answer count"),
    ("Query time: 12 msec", "Query time: -5 msec", "Invalid DNS query time"),
    ("Query time: 12 msec", "Query time: nan msec", "Invalid DNS query time"),
    ("Query time: 12 msec", "Query time: inf msec", "Invalid DNS query time"),
    ("Query time: 12 msec", "Query time: 1e3 msec", "Invalid DNS query time"),
    ("Query time: 12 msec", "Query time: 12 sec", "Invalid DNS query time"),
    ("Query time: 12 msec", "Query time: 12", "Invalid DNS query time"),
    ("Query time: 12 msec", "Query time: 12 msec extra", "Invalid DNS query time"),
    ("Query time: 12 msec", "Query time: 12. msec", "Invalid DNS query time"),
    ("Query time: 12 msec", "Query time: 1.2.3 msec", "Invalid DNS query time"),
    ("Query time: 12 msec", "Query time: .5 msec", "Invalid DNS query time"),
])
def test_parse_dig_output_rejects_invalid_field_values(old_text, new_text, error):
    output = (DNS_FIXTURES / "dig_noerror.txt").read_text(encoding="utf-8").replace(old_text, new_text)

    with parsing_error(error):
        dns_parser.parse_dig_output(output, "example.com")


@pytest.mark.parametrize("extra, error", [
    (";; ->>HEADER<<- opcode: QUERY, status: SERVFAIL, id: 2\n", "Conflicting DNS response status values"),
    (";; flags: qr; QUERY: 1, ANSWER: 3, AUTHORITY: 0\n", "Conflicting DNS answer count values"),
    (";; Query time: 13 msec\n", "Conflicting DNS query time values"),
])
def test_parse_dig_output_rejects_conflicting_repeated_fields(extra, error):
    output = (DNS_FIXTURES / "dig_noerror.txt").read_text(encoding="utf-8") + extra

    with parsing_error(error):
        dns_parser.parse_dig_output(output, "example.com")


def test_parse_dig_output_accepts_identical_repeated_fields():
    output = (DNS_FIXTURES / "dig_noerror.txt").read_text(encoding="utf-8")

    result = dns_parser.parse_dig_output(output + ";; Query time: 12 msec\n", "example.com")

    assert result.dns_latency_ms == 12.0


def test_parse_getent_addresses_skips_ipv4_mapped_ipv6_addresses():
    # getent ahostsv6 uses AI_V4MAPPED, so an IPv4-only name returns mapped addresses.
    output = "::ffff:192.0.2.10 STREAM example.com\n::ffff:192.0.2.10 DGRAM\n2001:db8::10 STREAM\n"

    assert dns_parser.parse_getent_addresses(output, 6) == ["2001:db8::10"]
    assert dns_parser.parse_getent_addresses("::ffff:192.0.2.10 STREAM example.com\n", 6) == []


@pytest.mark.parametrize("digits", [129, 5000])
def test_parse_dig_output_rejects_oversized_answer_count(digits):
    answer = "0" * (digits - 1) + "1"
    output = f";; status: NOERROR,\n;; ANSWER: {answer},\n;; Query time: 0 msec\n"

    with parsing_error("Invalid DNS answer count"):
        dns_parser.parse_dig_output(output, "example.com")


def test_parse_dig_output_accepts_answer_count_length_boundary():
    answer = "0" * 127 + "1"
    output = f";; status: NOERROR,\n;; ANSWER: {answer},\n;; Query time: 0 msec\n"

    result = dns_parser.parse_dig_output(output, "example.com")

    assert result.answer_count == 1
    assert result.resolved is True


@pytest.mark.parametrize("token", ["9" * 309, "0." + "0" * 1023], ids=["infinite", "overlong"])
def test_parse_dig_output_rejects_overflowing_or_oversized_query_time(token):
    output = f";; status: NOERROR,\n;; ANSWER: 1,\n;; Query time: {token} msec\n"

    with parsing_error("Invalid DNS query time"):
        dns_parser.parse_dig_output(output, "example.com")


def test_parse_dig_output_accepts_query_time_length_boundary():
    zero = "0." + "0" * 1022
    output = f";; status: NOERROR,\n;; ANSWER: 1,\n;; Query time: {zero} msec\n"

    result = dns_parser.parse_dig_output(output, "example.com")

    assert result.dns_latency_ms == 0.0
    assert result.answer_count == 1


def test_strict_family_parser_skips_ipv4_mapped_addresses_only_for_ipv6():
    assert parse_getent_family_addresses("::ffff:192.0.2.1 STREAM\n2001:db8::1 STREAM\n", 6) == ["2001:db8::1"]
    with pytest.raises(ParsingError):
        parse_getent_family_addresses("::ffff:192.0.2.1 STREAM\n", 4)
