from network_diagnostic.common.models import ExecutionStatus
from network_diagnostic.diagnostics.dns.models import (
    DnsAddressResult, DnsLatencyResult, DnsQueryResult,
)


def test_dns_models_keep_unknown_values_separate_from_negative_answers():
    query = DnsQueryResult(hostname="example.com")
    latency = DnsLatencyResult(hostname="example.com")
    negative = DnsLatencyResult(
        hostname="missing.example.com", execution_status=ExecutionStatus.COMPLETED,
        dns_status="NXDOMAIN", resolved=False, dns_latency_ms=0.0, answer_count=0,
    )

    assert query.hostname == "example.com"
    assert query.resolved is None
    assert query.ip_address is None
    assert query.error is None
    assert query.execution_status is ExecutionStatus.FAILED
    assert latency.dns_latency_ms is None
    assert latency.answer_count is None
    assert latency.dns_status is None
    assert latency.resolved is None
    assert latency.error is None
    assert negative.execution_status is ExecutionStatus.COMPLETED
    assert negative.resolved is False
    assert negative.dns_status == "NXDOMAIN"
    assert negative.answer_count == 0
    assert negative.dns_latency_ms == 0.0


def test_address_lists_are_independent_between_results_and_address_families():
    first = DnsAddressResult(hostname="first.example.com")
    second = DnsAddressResult(hostname="second.example.com")

    first.ipv4_addresses.append("192.0.2.10")
    first.ipv6_addresses.append("2001:db8::10")

    assert first.ipv4_addresses == ["192.0.2.10"]
    assert first.ipv6_addresses == ["2001:db8::10"]
    assert second.ipv4_addresses == []
    assert second.ipv6_addresses == []
    assert second.error is None
