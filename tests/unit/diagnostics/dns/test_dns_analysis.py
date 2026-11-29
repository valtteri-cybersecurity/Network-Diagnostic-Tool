import pytest

from network_diagnostic.diagnostics.dns import analysis as dns_analysis
from network_diagnostic.diagnostics.dns.models import DnsLatencyResult, LatencyAnalysis


@pytest.mark.parametrize("latency, expected_status", [
    (0, "EXCELLENT"),
    (19.999, "EXCELLENT"),
    (20, "GOOD"),
    (20.001, "GOOD"),
    (49.999, "GOOD"),
    (50, "SLOW"),
    (50.001, "SLOW"),
    (1000, "SLOW"),
])
def test_dns_latency_analyzation_thresholds(latency, expected_status):
    data = DnsLatencyResult(dns_latency_ms=latency)

    result = dns_analysis.dns_latency_analyzation(data)

    assert result == LatencyAnalysis(latency_ms=latency, status=expected_status)


def test_dns_latency_analyzation_with_missing_measurement():
    with pytest.raises(TypeError):
        dns_analysis.dns_latency_analyzation(DnsLatencyResult())


@pytest.mark.parametrize("latency", [None, "20"])
def test_dns_latency_analyzation_with_non_numeric_measurement(latency):
    with pytest.raises(TypeError):
        dns_analysis.dns_latency_analyzation(DnsLatencyResult(dns_latency_ms=latency))
