"""Parser for ping (iputils) statistics."""

from ipaddress import ip_address

from network_diagnostic.common.exceptions import ParsingError
from network_diagnostic.common.models import ExecutionStatus
from network_diagnostic.common.parsing import parse_count, parse_non_negative_number
from network_diagnostic.common.validation import is_ascii_digits
from network_diagnostic.diagnostics.icmp.models import PingResult

# Ping prints loss rounded (%g in iputils, %.1f on macOS) or truncated to an
# integer (BusyBox). Any difference below one percentage point is rounding.
LOSS_TOLERANCE_PERCENT = 1.0


def _destination_family(header: str) -> int | None:
    """Read the numeric destination in iputils headers, including scoped IPv6."""
    destination, separator, parenthesized = header[5:].partition("(")
    words = destination.split()
    if not words:
        return None
    address = words[0]
    if separator and len(words) == 1:
        address, closing, _ = parenthesized.partition(")")
        if not closing or len(address.split()) != 1 or address.strip() != address:
            return None
    try:
        return ip_address(address).version
    except ValueError:
        return None


def parse_ping_statistics(output: str, target: str) -> PingResult:
    """Return validated packet and RTT statistics from ping output."""
    lines = output.splitlines()
    # Hostnames cannot contain spaces, so a target such as "transmitted.example"
    # in the PING header is not mistaken for the summary line.
    summaries = []
    rtt_lines = []
    headers = []
    for line in lines:
        if line.startswith("PING "):
            headers.append(line)
        if "packets transmitted" in line:
            summaries.append(line)
        if line.startswith("rtt ") or line.startswith("round-trip "):
            rtt_lines.append(line)

    if not summaries:
        raise ParsingError("No packet statistics found")
    if len(summaries) > 1:
        raise ParsingError("Multiple packet statistics found")
    if len(rtt_lines) > 1:
        raise ParsingError("Multiple latency statistics found")

    sent = None
    received = None
    loss = None
    errors = None
    family = None
    if len(headers) == 1:
        family = _destination_family(headers[0])
    # Other fields, such as "+1 duplicates" and "time", are ignored.
    # Duplicate replies are reported separately and are not part of "received".
    for action in summaries[0].split(","):
        words = action.split()
        if "transmitted" in action:
            sent = parse_count(words[0])
        elif "received" in action:
            received = parse_count(words[0])
        elif "errors" in action:
            if errors is not None or len(words) != 2 or words[1] != "errors" or not words[0].startswith("+"):
                raise ParsingError("Unable to parse packet statistics")
            errors = parse_count(words[0][1:])
            if errors > 2**53 - 1:
                raise ParsingError("Unable to parse packet statistics")
        elif "packet loss" in action:
            if not words[0].endswith("%"):
                raise ParsingError("Unable to parse packet statistics")
            loss = parse_non_negative_number(words[0][:-1], "Unable to parse packet statistics")

    if sent is None or received is None or loss is None:
        raise ParsingError("Incomplete packet statistics")
    if sent == 0:
        raise ParsingError("Invalid packet statistics: no packets transmitted")
    if received > sent:
        raise ParsingError("Invalid packet statistics: more packets received than transmitted")
    if loss > 100:
        raise ParsingError("Invalid packet statistics: packet loss outside 0-100%")
    expected_loss = (sent - received) * 100 / sent
    if abs(loss - expected_loss) >= LOSS_TOLERANCE_PERCENT:
        raise ParsingError("Invalid packet statistics: packet loss does not match packet counts")

    report = PingResult(
        target=target, execution_status=ExecutionStatus.COMPLETED,
        packets_sent=sent, packets_received=received, packet_loss_percent=loss,
        reachable=received > 0, raw_output=output, icmp_errors=errors, address_family=family,
    )

    if not rtt_lines:
        # Complete loss without an RTT summary is a valid measurement.
        if received == 0:
            return report
        raise ParsingError("No latency data available")

    rtt_line = rtt_lines[0]
    if "=" not in rtt_line:
        raise ParsingError("Unable to parse latency statistics")
    statistics = rtt_line.split("=", 1)[1]
    # iputils appends ", pipe N" when several replies were outstanding at once
    # (RTT above the interval). It is the only accepted suffix.
    statistics, separator, suffix = statistics.partition(",")
    if separator:
        suffix_words = suffix.split()
        if len(suffix_words) != 2 or suffix_words[0] != "pipe" or not is_ascii_digits(suffix_words[1]):
            raise ParsingError("Unable to parse latency statistics")
    values = statistics.replace(" ms", "").strip().split("/")
    if len(values) != 4:
        raise ParsingError("Unable to parse latency statistics")
    parsed_values = []
    for value in values:
        parsed_values.append(parse_non_negative_number(value, "Unable to parse latency statistics"))
    minimum, average, maximum, deviation = parsed_values

    if received == 0:
        raise ParsingError("Invalid latency statistics: latency reported without received packets")
    if not minimum <= average <= maximum:
        raise ParsingError("Invalid latency statistics: expected min <= avg <= max")

    report.min_rtt_ms = minimum
    report.avg_rtt_ms = average
    report.max_rtt_ms = maximum
    report.mdev_ms = deviation
    return report
