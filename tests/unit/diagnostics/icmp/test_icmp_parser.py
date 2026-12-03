from contextlib import contextmanager
from pathlib import Path

import pytest

from network_diagnostic.common.exceptions import ParsingError
from network_diagnostic.common.models import ExecutionStatus
from network_diagnostic.diagnostics.icmp import parser as icmp_parser
from network_diagnostic.diagnostics.icmp.models import PingResult


FIXTURES = Path(__file__).parents[3] / "fixtures"


PING_FIXTURES = FIXTURES / "ping"


SUMMARY = "3 packets transmitted, 3 received, 0% packet loss, time 2002ms\n"


RTT = "rtt min/avg/max/mdev = 10.000/12.500/15.000/2.041 ms\n"


@contextmanager
def parsing_error(message):
    with pytest.raises(ParsingError) as caught:
        yield
    assert str(caught.value) == message


@pytest.mark.parametrize("fixture_name, received, loss, average, maximum, deviation", [
    ("success.txt", 3, 0.0, 12.5, 15.0, 2.041),
    ("partial_loss.txt", 2, 33.3333, 15.0, 20.0, 5.0),
])
def test_parse_ping_statistics_reads_successful_measurements(fixture_name, received, loss, average, maximum, deviation):
    output = (PING_FIXTURES / fixture_name).read_text(encoding="utf-8")

    result = icmp_parser.parse_ping_statistics(output, "example.com")

    assert result == PingResult(
        target="example.com", execution_status=ExecutionStatus.COMPLETED,
        packets_sent=3, packets_received=received, packet_loss_percent=loss,
        min_rtt_ms=10.0, avg_rtt_ms=average, max_rtt_ms=maximum, mdev_ms=deviation,
        reachable=True, raw_output=output, address_family=4,
    )


def test_parse_ping_statistics_accepts_round_trip_statistics():
    output = (PING_FIXTURES / "success.txt").read_text(encoding="utf-8")
    output = output.replace("rtt min/avg/max/mdev", "round-trip min/avg/max/stddev")

    result = icmp_parser.parse_ping_statistics(output, "example.com")

    assert result == PingResult(
        target="example.com", execution_status=ExecutionStatus.COMPLETED,
        packets_sent=3, packets_received=3, packet_loss_percent=0.0,
        min_rtt_ms=10.0, avg_rtt_ms=12.5, max_rtt_ms=15.0, mdev_ms=2.041,
        reachable=True, raw_output=output, address_family=4,
    )


def test_parse_ping_statistics_reports_total_loss_as_completed_measurement_without_rtt():
    output = (PING_FIXTURES / "total_loss.txt").read_text(encoding="utf-8")

    result = icmp_parser.parse_ping_statistics(output, "internet")

    assert result == PingResult(
        target="internet", execution_status=ExecutionStatus.COMPLETED,
        packets_sent=3, packets_received=0, packet_loss_percent=100.0,
        reachable=False, raw_output=output, icmp_errors=3, address_family=4,
    )
    # Missing RTT values stay None; they are not zero.
    assert result.min_rtt_ms is None
    assert result.avg_rtt_ms is None
    assert result.max_rtt_ms is None
    assert result.mdev_ms is None


def test_parse_ping_statistics_preserves_zero_rtt_values():
    output = SUMMARY + "rtt min/avg/max/mdev = 0.000/0.000/0.000/0.000 ms\n"

    result = icmp_parser.parse_ping_statistics(output, "localhost")

    assert result.execution_status is ExecutionStatus.COMPLETED
    assert result.reachable is True
    assert (result.min_rtt_ms, result.avg_rtt_ms, result.max_rtt_ms, result.mdev_ms) == (0.0, 0.0, 0.0, 0.0)


@pytest.mark.parametrize("rtt_line, values", [
    ("rtt min/avg/max/mdev = 10.000/10.000/10.000/0.000 ms", (10.0, 10.0, 10.0, 0.0)),
    ("rtt min/avg/max/mdev = 10/12.5/15/2 ms", (10.0, 12.5, 15.0, 2.0)),
])
def test_parse_ping_statistics_accepts_equal_and_integer_rtt_values(rtt_line, values):
    result = icmp_parser.parse_ping_statistics(SUMMARY + rtt_line, "internet")

    assert (result.min_rtt_ms, result.avg_rtt_ms, result.max_rtt_ms, result.mdev_ms) == values


def test_parse_ping_statistics_accepts_iputils_pipe_suffix_on_rtt_line():
    # Phase 16.9: iputils appends ", pipe N" when replies overlap (RTT above the
    # one-second interval). The measurement is valid and must not become a parsing failure.
    rtt_line = "rtt min/avg/max/mdev = 1500.000/1600.000/1700.000/81.000 ms, pipe 2"

    result = icmp_parser.parse_ping_statistics(SUMMARY + rtt_line, "internet")

    assert (result.min_rtt_ms, result.avg_rtt_ms, result.max_rtt_ms, result.mdev_ms) == (
        1500.0, 1600.0, 1700.0, 81.0
    )


@pytest.mark.parametrize("rtt_line", [
    "rtt min/avg/max/mdev = 10.000/12.500/15.000/2.041 ms,",
    "rtt min/avg/max/mdev = 10.000/12.500/15.000/2.041 ms, pipe",
    "rtt min/avg/max/mdev = 10.000/12.500/15.000/2.041 ms, pipe x",
    "rtt min/avg/max/mdev = 10.000/12.500/15.000/2.041 ms, pipe -2",
    "rtt min/avg/max/mdev = 10.000/12.500/15.000/2.041 ms, pipe 2 3",
    "rtt min/avg/max/mdev = 10.000/12.500/15.000/2.041 ms, pipe 2, pipe 3",
    "rtt min/avg/max/mdev = 10.000/12.500/15.000/2.041 ms, ipg/ewma 1.0/2.0 ms",
    "rtt min/avg/max/mdev = 10.000/12.500/15.000/2.041 ms, pipe ٢",
])
def test_parse_ping_statistics_rejects_unknown_rtt_suffix(rtt_line):
    with parsing_error("Unable to parse latency statistics"):
        icmp_parser.parse_ping_statistics(SUMMARY + rtt_line, "internet")


@pytest.mark.parametrize("summary, received, loss", [
    ("3 packets transmitted, 2 received, 33.3333% packet loss", 2, 33.3333),
    ("3 packets transmitted, 1 received, 66.6667% packet loss", 1, 66.6667),
    ("3 packets transmitted, 2 received, 33.3% packet loss", 2, 33.3),
    ("3 packets transmitted, 2 packets received, 33% packet loss", 2, 33.0),
    ("3 packets transmitted, 1 packets received, 66% packet loss", 1, 66.0),
    ("7 packets transmitted, 6 received, 14.2857% packet loss", 6, 14.2857),
    ("3 packets transmitted, 3 received, +2 duplicates, 0% packet loss", 3, 0.0),
    ("3 packets transmitted, 2 received, +1 errors, 33.3333% packet loss, time 2003ms", 2, 33.3333),
])
def test_parse_ping_statistics_accepts_rounded_loss_duplicates_and_errors(summary, received, loss):
    result = icmp_parser.parse_ping_statistics(summary + "\n" + RTT, "internet")

    assert result.execution_status is ExecutionStatus.COMPLETED
    assert result.packets_received == received
    assert result.packet_loss_percent == loss


@pytest.mark.parametrize("output", [
    "", " \n", "PING example.com (192.0.2.10) 56(84) bytes of data.\n", RTT,
])
def test_parse_ping_statistics_rejects_missing_packet_statistics(output):
    with parsing_error("No packet statistics found"):
        icmp_parser.parse_ping_statistics(output, "internet")


@pytest.mark.parametrize("output", [
    "3 packets transmitted, 3 received", "3 packets transmitted, 0% packet loss", "3 packets transmitted",
    "3 packets transmitted, , 0% packet loss",
])
def test_parse_ping_statistics_rejects_incomplete_packet_statistics(output):
    with parsing_error("Incomplete packet statistics"):
        icmp_parser.parse_ping_statistics(output, "internet")


@pytest.mark.parametrize("output", [
    "invalid packets transmitted, 3 received, 0% packet loss",
    "3.5 packets transmitted, 3 received, 0% packet loss",
    "3 packets transmitted, invalid received, 0% packet loss",
    "3 packets transmitted, 3 received, invalid% packet loss",
    "3 packets transmitted, 3 received, 0 packet loss",
    "3 packets transmitted, 3 received, 1e1% packet loss",
    "3 packets transmitted, 3 received, inf% packet loss",
    "-3 packets transmitted, 3 received, 0% packet loss",
    "\u0663 packets transmitted, 3 received, 0% packet loss",
])
def test_parse_ping_statistics_rejects_invalid_packet_numbers(output):
    with parsing_error("Unable to parse packet statistics"):
        icmp_parser.parse_ping_statistics(output, "internet")


@pytest.mark.parametrize("summary, error", [
    ("0 packets transmitted, 0 received, 0% packet loss", "Invalid packet statistics: no packets transmitted"),
    ("3 packets transmitted, 4 received, 0% packet loss",
     "Invalid packet statistics: more packets received than transmitted"),
    ("3 packets transmitted, 3 received, 100.1% packet loss",
     "Invalid packet statistics: packet loss outside 0-100%"),
    ("3 packets transmitted, 3 received, 1% packet loss",
     "Invalid packet statistics: packet loss does not match packet counts"),
    ("3 packets transmitted, 2 received, 34.5% packet loss",
     "Invalid packet statistics: packet loss does not match packet counts"),
    ("3 packets transmitted, 0 received, 0% packet loss",
     "Invalid packet statistics: packet loss does not match packet counts"),
])
def test_parse_ping_statistics_rejects_contradictory_packet_statistics(summary, error):
    with parsing_error(error):
        icmp_parser.parse_ping_statistics(summary + "\n" + RTT, "internet")


def test_parse_ping_statistics_requires_rtt_after_received_packets():
    with parsing_error("No latency data available"):
        icmp_parser.parse_ping_statistics(SUMMARY, "internet")


@pytest.mark.parametrize("rtt_line", [
    "rtt min/avg/max/mdev 10.000/12.500/15.000/2.041 ms",
    "rtt min/avg/max/mdev = 10.000/12.500/15.000 ms",
    "rtt min/avg/max/mdev = 10.000/12.500/15.000/2.041/99 ms",
    "rtt min/avg/max/mdev = invalid/12.500/15.000/2.041 ms",
    "rtt min/avg/max/mdev = 10.000/invalid/15.000/2.041 ms",
    "rtt min/avg/max/mdev = 10.000/12.500/invalid/2.041 ms",
    "rtt min/avg/max/mdev = 10.000/12.500/15.000/invalid ms",
    "rtt min/avg/max/mdev = ",
    "rtt min/avg/max/mdev = -1.000/12.500/15.000/2.041 ms",
    "rtt min/avg/max/mdev = 10.000/12.500/15.000/-2.041 ms",
    "rtt min/avg/max/mdev = nan/nan/nan/nan ms",
    "rtt min/avg/max/mdev = 10.000/inf/inf/2.041 ms",
    "rtt min/avg/max/mdev = 1e1/1e1/1e1/0 ms",
    "rtt min/avg/max/mdev = 10,000/12,500/15,000/2,041 ms",
    "rtt min/avg/max/mdev = 10.000//15.000/2.041 ms",
])
def test_parse_ping_statistics_rejects_malformed_or_invalid_rtt(rtt_line):
    with parsing_error("Unable to parse latency statistics"):
        icmp_parser.parse_ping_statistics(SUMMARY + rtt_line, "internet")


@pytest.mark.parametrize("rtt_line", [
    "rtt min/avg/max/mdev = 20.000/12.500/10.000/2.041 ms",
    "rtt min/avg/max/mdev = 13.000/12.500/15.000/2.041 ms",
    "rtt min/avg/max/mdev = 10.000/15.001/15.000/2.041 ms",
])
def test_parse_ping_statistics_rejects_inconsistent_rtt_order(rtt_line):
    with parsing_error("Invalid latency statistics: expected min <= avg <= max"):
        icmp_parser.parse_ping_statistics(SUMMARY + rtt_line, "internet")


def test_parse_ping_statistics_rejects_rtt_without_received_packets():
    output = "3 packets transmitted, 0 received, 100% packet loss\n" + RTT

    with parsing_error("Invalid latency statistics: latency reported without received packets"):
        icmp_parser.parse_ping_statistics(output, "internet")


def test_parse_ping_statistics_reports_malformed_rtt_before_reachability_conflict():
    output = "3 packets transmitted, 0 received, 100% packet loss\nrtt invalid\n"

    with parsing_error("Unable to parse latency statistics"):
        icmp_parser.parse_ping_statistics(output, "internet")


@pytest.mark.parametrize("output, error", [
    (SUMMARY + SUMMARY + RTT, "Multiple packet statistics found"),
    (SUMMARY + RTT + RTT, "Multiple latency statistics found"),
])
def test_parse_ping_statistics_rejects_repeated_statistics(output, error):
    with parsing_error(error):
        icmp_parser.parse_ping_statistics(output, "internet")


def test_parse_ping_statistics_ignores_target_names_that_contain_summary_words():
    output = (
        "PING transmitted.received.example (192.0.2.10) 56(84) bytes of data.\n"
        "64 bytes from transmitted.received.example (192.0.2.10): icmp_seq=1 ttl=64 time=10.0 ms\n"
        "\n--- transmitted.received.example ping statistics ---\n" + SUMMARY + RTT
    )

    result = icmp_parser.parse_ping_statistics(output, "internet")

    assert result.execution_status is ExecutionStatus.COMPLETED
    assert result.packets_sent == 3


def test_parse_ping_statistics_is_deterministic_and_does_not_modify_input():
    output = (PING_FIXTURES / "success.txt").read_text(encoding="utf-8")
    original = str(output)

    first = icmp_parser.parse_ping_statistics(output, "internet")
    second = icmp_parser.parse_ping_statistics(output, "internet")

    assert first == second
    assert first is not second
    assert output == original


def test_parse_ping_statistics_reports_icmp_error_count():
    output = (PING_FIXTURES / "total_loss.txt").read_text(encoding="utf-8")

    result = icmp_parser.parse_ping_statistics(output, "gateway")

    assert result.icmp_errors == 3
    assert result.reachable is False
    assert result.execution_status is ExecutionStatus.COMPLETED


def test_parse_ping_statistics_keeps_unreported_icmp_errors_as_none():
    result = icmp_parser.parse_ping_statistics(SUMMARY + RTT, "internet")

    assert result.icmp_errors is None


@pytest.mark.parametrize("errors", ["+x", "3", "+-1"])
def test_parse_ping_statistics_rejects_invalid_icmp_error_count(errors):
    summary = f"3 packets transmitted, 0 received, {errors} errors, 100% packet loss\n"

    with parsing_error("Unable to parse packet statistics"):
        icmp_parser.parse_ping_statistics(summary, "internet")


@pytest.mark.parametrize("field", ["sent", "received", "icmp_errors"])
@pytest.mark.parametrize("digits", [129, 5000])
def test_parse_ping_statistics_rejects_oversized_count_tokens(field, digits):
    values = {"sent": "3", "received": "3", "icmp_errors": "0"}
    values[field] = "0" * (digits - 1) + "3"
    summary = (
        f"{values['sent']} packets transmitted, {values['received']} received, "
        f"+{values['icmp_errors']} errors, 0% packet loss\n"
    )

    with parsing_error("Unable to parse packet statistics"):
        icmp_parser.parse_ping_statistics(summary + RTT, "internet")


def test_parse_ping_statistics_accepts_count_token_length_boundary():
    one = "0" * 127 + "1"
    zero = "0" * 128
    summary = f"{one} packets transmitted, {one} received, +{zero} errors, 0% packet loss\n"

    result = icmp_parser.parse_ping_statistics(summary + RTT, "internet")

    assert result.packets_sent == result.packets_received == 1
    assert result.icmp_errors == 0
    assert result.packet_loss_percent == 0.0


@pytest.mark.parametrize("position", [0, 1, 2, 3])
@pytest.mark.parametrize("token", ["9" * 309, "0." + "0" * 1023], ids=["infinite", "overlong"])
def test_parse_ping_statistics_rejects_overflowing_or_oversized_rtt(position, token):
    values = ["10", "12.5", "15", "2"]
    values[position] = token
    output = SUMMARY + "rtt min/avg/max/mdev = " + "/".join(values) + " ms\n"

    with parsing_error("Unable to parse latency statistics"):
        icmp_parser.parse_ping_statistics(output, "internet")


@pytest.mark.parametrize("token", ["9" * 309, "0." + "0" * 1023], ids=["infinite", "overlong"])
def test_parse_ping_statistics_rejects_overflowing_or_oversized_loss(token):
    summary = f"3 packets transmitted, 3 received, {token}% packet loss\n"

    with parsing_error("Unable to parse packet statistics"):
        icmp_parser.parse_ping_statistics(summary + RTT, "internet")


def test_parse_ping_statistics_accepts_decimal_token_length_boundary():
    zero = "0." + "0" * 1022
    summary = f"3 packets transmitted, 3 received, {zero}% packet loss\n"
    output = summary + f"rtt min/avg/max/mdev = {zero}/{zero}/{zero}/{zero} ms\n"

    result = icmp_parser.parse_ping_statistics(output, "localhost")

    assert result.packet_loss_percent == 0.0
    assert (result.min_rtt_ms, result.avg_rtt_ms, result.max_rtt_ms, result.mdev_ms) == (0.0, 0.0, 0.0, 0.0)


@pytest.mark.parametrize("header, expected", [
    ("PING example.com (2001:db8::1) 56 data bytes", 6),
    ("PING fe80::1%eth0(fe80::1%eth0) 56 data bytes", 6),
    ("PING ::1 56 data bytes", 6),
    ("PING 127.0.0.1 56(84) bytes of data.", 4),
    ("PING (2001:db8::1) 56 data bytes", None),
    ("PING example.com (fe80::1%invalid scope) 56 data bytes", None),
    ("PING example.com (::ffff:192.0.2.1) 56 data bytes", 6),
    ("PING example.com (192.0.2.1) 56(84) bytes of data.", 4),
    ("PING example.com 56 data bytes", None),
    ("PING example.com (2001:db8::1", None),
    ("PING ::1 56 data bytes\nPING 127.0.0.1 56 data bytes", None),
])
def test_ping_family_comes_from_one_numeric_destination(header, expected):
    result = icmp_parser.parse_ping_statistics(header + "\n" + SUMMARY + RTT, "google.com")

    assert result.address_family == expected
    assert result.packets_received == 3
    assert result.avg_rtt_ms is not None


def test_ipv6_total_loss_with_more_error_events_than_lost_probes():
    text = "PING example.com (2001:db8::1) 56 data bytes\n"
    text += "3 packets transmitted, 0 received, +5 errors, 100% packet loss\n"

    result = icmp_parser.parse_ping_statistics(text, "google.com")

    assert result.address_family == 6
    assert result.icmp_errors == 5
    assert result.packets_received == 0
    assert result.packet_loss_percent == 100
    assert result.avg_rtt_ms is None


@pytest.mark.parametrize("field", ["+2 errors, +3 errors", "+2 errors extra", "+9007199254740992 errors"])
def test_ipv6_rejects_malformed_or_out_of_range_error_totals(field):
    text = "PING example.com (2001:db8::1) 56 data bytes\n"
    text += f"3 packets transmitted, 0 received, {field}, 100% packet loss\n"

    with parsing_error("Unable to parse packet statistics"):
        icmp_parser.parse_ping_statistics(text, "google.com")


@pytest.mark.parametrize("received, loss, rtt, failure", [
    (1, 100, RTT, "Invalid packet statistics: packet loss does not match packet counts"),
    (1, 66.667, "", "No latency data available"),
    (0, 100, RTT, "Invalid latency statistics: latency reported without received packets"),
])
def test_ipv6_rejects_contradictory_summaries(received, loss, rtt, failure):
    header = "PING example.com (2001:db8::1) 56 data bytes\n"
    summary = f"3 packets transmitted, {received} received, {loss}% packet loss\n"

    with parsing_error(failure):
        icmp_parser.parse_ping_statistics(header + summary + rtt, "google.com")
