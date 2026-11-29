"""DNS response time analysis."""

from network_diagnostic.common.validation import check_latency
from network_diagnostic.diagnostics.dns.models import DnsLatencyResult, LatencyAnalysis

def dns_latency_analyzation(latency_data: DnsLatencyResult) -> LatencyAnalysis:
    latency = latency_data.dns_latency_ms
    check_latency(latency)

    if latency < 20:
        status = "EXCELLENT"
    elif latency < 50:
        status = "GOOD"
    else:
        status = "SLOW"

    return LatencyAnalysis(latency_ms=latency, status=status)
