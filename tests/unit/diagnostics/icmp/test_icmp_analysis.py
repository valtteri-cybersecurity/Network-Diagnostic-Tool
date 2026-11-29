import pytest

from network_diagnostic.diagnostics.dns import analysis as dns_analysis
from network_diagnostic.diagnostics.dns.models import DnsLatencyResult
from network_diagnostic.diagnostics.icmp import analysis as icmp_analysis
from network_diagnostic.diagnostics.icmp.models import PacketLossStatus, PingResult


@pytest.mark.parametrize("latency, expected_status", [
    (0, "Excellent"),
    (0.999, "Excellent"),
    (1, "Good"),
    (1.001, "Good"),
    (9.999, "Good"),
    (10, "OK"),
    (10.001, "OK"),
    (29.999, "OK"),
    (30, "Warning"),
    (30.001, "Warning"),
    (59.999, "Warning"),
    (60, "Poor"),
    (60.001, "Poor"),
    (1000, "Poor"),
])
def test_ping_latency_analyzation_thresholds(latency, expected_status):
    result = icmp_analysis.ping_latency_analyzation(PingResult(avg_rtt_ms=latency))

    assert result == expected_status


def test_ping_latency_analyzation_with_missing_average():
    with pytest.raises(TypeError):
        icmp_analysis.ping_latency_analyzation(PingResult())


@pytest.mark.parametrize("latency", [None, "10"])
def test_ping_latency_analyzation_with_non_numeric_average(latency):
    with pytest.raises(TypeError):
        icmp_analysis.ping_latency_analyzation(PingResult(avg_rtt_ms=latency))


@pytest.mark.parametrize("minimum, maximum, expected_status", [
    (10, 10, "Excellent"),
    (10, 14.999, "Excellent"),
    (10, 15, "Good"),
    (10, 15.001, "Good"),
    (10, 29.999, "Good"),
    (10, 30, "Warning"),
    (10, 30.001, "Warning"),
    (10, 59.999, "Warning"),
    (10, 60, "Unstable"),
    (10, 60.001, "Unstable"),
    (10, 1010, "Unstable"),
])
def test_analyze_jitter_uses_rtt_range(minimum, maximum, expected_status):
    result = icmp_analysis.analyze_jitter(minimum, maximum)

    assert result == expected_status


@pytest.mark.parametrize("minimum, maximum", [(None, 10), (0, None), ("0", 10)])
def test_analyze_jitter_with_non_numeric_measurements(minimum, maximum):
    with pytest.raises(TypeError):
        icmp_analysis.analyze_jitter(minimum, maximum)


@pytest.mark.parametrize("loss, expected", [
    (None, PacketLossStatus.UNAVAILABLE),
    (0, PacketLossStatus.NO_LOSS),
    (0.0001, PacketLossStatus.PARTIAL_LOSS),
    (33.3333, PacketLossStatus.PARTIAL_LOSS),
    (99.9999, PacketLossStatus.PARTIAL_LOSS),
    (100, PacketLossStatus.TOTAL_LOSS),
    (-1, PacketLossStatus.INVALID),
    (101, PacketLossStatus.INVALID),
    (float("nan"), PacketLossStatus.INVALID),
])
def test_analyze_packet_loss_preserves_existing_classification_rules(loss, expected):
    result = icmp_analysis.analyze_packet_loss(loss)

    assert result is expected


@pytest.mark.parametrize("value", [-1, -0.001, float("nan"), float("inf"), float("-inf")])
def test_latency_classifiers_reject_negative_or_non_finite_measurements(value):
    with pytest.raises(ValueError) as caught_error:
        dns_analysis.dns_latency_analyzation(DnsLatencyResult(dns_latency_ms=value))
    assert 'latency must be a finite non-negative number' in str(caught_error.value)
    with pytest.raises(ValueError) as caught_error_2:
        icmp_analysis.ping_latency_analyzation(PingResult(avg_rtt_ms=value))
    assert 'latency must be a finite non-negative number' in str(caught_error_2.value)


@pytest.mark.parametrize("minimum, maximum, message", [
    (20, 10, "RTT range requires minimum <= maximum"),
    (-1, 10, "latency must be a finite non-negative number"),
    (0, float("inf"), "latency must be a finite non-negative number"),
    (float("nan"), 10, "latency must be a finite non-negative number"),
])
def test_analyze_jitter_rejects_reversed_negative_or_non_finite_measurements(minimum, maximum, message):
    with pytest.raises(ValueError) as caught_error_3:
        icmp_analysis.analyze_jitter(minimum, maximum)
    assert message in str(caught_error_3.value)
