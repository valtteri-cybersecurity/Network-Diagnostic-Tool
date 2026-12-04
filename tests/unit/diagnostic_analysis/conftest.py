"""Snapshot builders shared by the analysis rule and report builder tests."""

from datetime import datetime, timedelta, timezone

import pytest

from network_diagnostic.common.models import ExecutionStatus
from network_diagnostic.diagnostic_analysis.context import build_analysis_context
from network_diagnostic.diagnostics.dns.models import DnsLatencyResult, DnsQueryResult
from network_diagnostic.diagnostics.icmp.models import PacketLossStatus, PingResult
from network_diagnostic.diagnostics.routing.models import RoutingSnapshot
from network_diagnostic.snapshot.models import CollectionIssue, CollectionResult, DiagnosticSnapshot
from network_diagnostic.snapshot.status import COLLECTION_ISSUE_MESSAGES, COLLECTION_SOURCES, CollectionStatus

S = CollectionStatus
T0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
SNAPSHOT_ID = "3f2b8c1e-9d4a-4b6e-8f10-2a7c5d9e1b34"


def build_result(operation_id, status, value=None, issues=(), target=None):
    """A validated CollectionResult; issues are (code, field) pairs."""
    kind = operation_id
    if operation_id.startswith("ping."):
        kind = "ping"
        target = operation_id[len("ping."):]
    elif operation_id.startswith("dns.addresses:"):
        kind = "dns.addresses"
        target = operation_id[len("dns.addresses:"):]
    elif operation_id in ("dns.query", "dns.latency") and target is None:
        target = "example.com"
    issue_objects = []
    for code, field in issues:
        issue_objects.append(CollectionIssue(code=code, message=COLLECTION_ISSUE_MESSAGES[code], field=field))
    timing = {"started_at": T0, "finished_at": T0 + timedelta(seconds=1), "duration_seconds": 1.0}
    if status in (S.NOT_COLLECTED, S.UNSUPPORTED):
        timing = {}
    return CollectionResult(
        operation_id=operation_id, source=COLLECTION_SOURCES[kind], target=target, status=status,
        value=value, issues=tuple(issue_objects), **timing,
    )


def build_ping(target, sent=4, received=4, loss=0.0, reachable=True, icmp_errors=None,
               loss_status=PacketLossStatus.NO_LOSS, address_family=None):
    """A COMPLETED ping result with the given values (None keeps a value missing)."""
    value = PingResult(
        target=target, execution_status=ExecutionStatus.COMPLETED, packets_sent=sent, packets_received=received,
        packet_loss_percent=loss, reachable=reachable, packet_loss_status=loss_status, icmp_errors=icmp_errors,
        address_family=address_family,
    )
    return build_result("ping." + target, S.COMPLETED, value)


def default_sections():
    """Every mandatory section COMPLETED; no pings or address lookups."""
    return {
        "routing": build_result("routing", S.COMPLETED, RoutingSnapshot(
            hostname="host", interface="eth0", ip_address="192.0.2.10", gateway="192.0.2.1",
            routes=["default via 192.0.2.1 dev eth0"],
        )),
        "interfaces": build_result("interfaces", S.COMPLETED, []),
        "listening_sockets": build_result("listening_sockets", S.COMPLETED, []),
        "pings": (),
        "dns_query": build_result("dns.query", S.COMPLETED, DnsQueryResult(
            hostname="example.com", execution_status=ExecutionStatus.COMPLETED, resolved=True, ip_address="192.0.2.80",
        )),
        "dns_latency": build_result("dns.latency", S.COMPLETED, DnsLatencyResult(
            hostname="example.com", execution_status=ExecutionStatus.COMPLETED, dns_status="NOERROR",
            resolved=True, dns_latency_ms=10.0, answer_count=1,
        )),
        "dns_addresses": (),
    }


def build_context(**changes):
    values = {
        "schema_version": 1, "snapshot_id": SNAPSHOT_ID, "started_at": T0,
        "finished_at": T0 + timedelta(seconds=5), "duration_seconds": 5.0,
    }
    values.update(default_sections())
    values.update(changes)
    return build_analysis_context(DiagnosticSnapshot(**values))


@pytest.fixture
def make_result():
    return build_result


@pytest.fixture
def make_ping():
    return build_ping


@pytest.fixture
def make_context():
    return build_context
