"""Deterministic fixtures for Netrivux GUI tests: no commands and no network."""

import os
from datetime import datetime, timedelta, timezone

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest

from network_diagnostic.common.models import ExecutionStatus
from network_diagnostic.diagnostic_analysis.report_builder import analyze_snapshot
from network_diagnostic.diagnostic_jobs import JobResult, JobState, JobStatus
from network_diagnostic.diagnostics.dns.models import (
    AddressFamilyResult, DnsAddressResult, DnsConfiguration, DnsLatencyResult, DnsQueryResult,
)
from network_diagnostic.diagnostics.icmp.models import PacketLossStatus, PingResult
from network_diagnostic.diagnostics.interfaces.models import (
    InterfaceAddresses, InterfaceStatistics, InterfaceStatisticsReport, LocalAddress, LocalIpConfiguration,
    NetworkInterface, TrafficCounters,
)
from network_diagnostic.diagnostics.routing.models import RoutingSnapshot
from network_diagnostic.diagnostics.sockets.models import ListeningSocket
from network_diagnostic.diagnostics.system.models import SystemInfo
from network_diagnostic.gui.state import RunState
from network_diagnostic.snapshot.models import CollectionIssue, CollectionResult, DiagnosticSnapshot
from network_diagnostic.snapshot.status import (
    COLLECTION_ISSUE_MESSAGES, COLLECTION_SOURCES, CollectionStatus,
)

MOMENT = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
SNAPSHOT_ID = "3f2b8c1e-9d4a-4b6e-8f10-2a7c5d9e1b34"


def make_result(operation_id, status, value=None, issues=(), target=None):
    kind = operation_id
    resolved_target = target
    if operation_id.startswith("ping."):
        kind = "ping"
        resolved_target = operation_id[len("ping."):]
    elif operation_id.startswith("dns.addresses:"):
        kind = "dns.addresses"
        resolved_target = operation_id[len("dns.addresses:"):]
    elif operation_id in ("dns.query", "dns.latency"):
        kind = operation_id
        if resolved_target is None:
            resolved_target = "example.com"
    issue_objects = []
    for issue in issues:
        field = None
        code = issue
        if type(issue) is tuple:
            code, field = issue
        issue_objects.append(CollectionIssue(code=code, message=COLLECTION_ISSUE_MESSAGES[code], field=field))
    timing = {}
    if status not in (CollectionStatus.NOT_COLLECTED, CollectionStatus.UNSUPPORTED):
        timing = {
            "started_at": MOMENT, "finished_at": MOMENT + timedelta(seconds=1), "duration_seconds": 1.0,
        }
    return CollectionResult(
        operation_id=operation_id, source=COLLECTION_SOURCES[kind], target=resolved_target,
        status=status, value=value, issues=tuple(issue_objects), **timing,
    )


def build_snapshot(partial=False):
    routing_value = RoutingSnapshot(
        hostname="test-host", interface="eth0", ip_address="192.0.2.10", gateway="192.0.2.1",
        routes=["default via 192.0.2.1 dev eth0", "192.0.2.0/24 dev eth0"],
    )
    routing_status = CollectionStatus.COMPLETED
    routing_issues = ()
    if partial:
        routing_status = CollectionStatus.PARTIAL
        routing_value = RoutingSnapshot(
            hostname="test-host", interface="eth0", routes=["192.0.2.0/24 dev eth0"],
            errors={"gateway": "No default gateway observed"},
            error_codes={"gateway": "measurement_failed"},
        )
        routing_issues = (("measurement_failed", "gateway"),)
    return DiagnosticSnapshot(
        schema_version=1,
        snapshot_id=SNAPSHOT_ID,
        started_at=MOMENT,
        finished_at=MOMENT + timedelta(seconds=12),
        duration_seconds=12.0,
        routing=make_result("routing", routing_status, routing_value, routing_issues),
        interfaces=make_result("interfaces", CollectionStatus.COMPLETED, [
            NetworkInterface("eth0", "ethernet", "connected", "Wired connection 1"),
            NetworkInterface("lo", "loopback", "connected (externally)", None),
        ]),
        listening_sockets=make_result("listening_sockets", CollectionStatus.COMPLETED, [
            ListeningSocket("tcp", "LISTEN", "127.0.0.1", "5355", None, None),
        ]),
        local_addresses=make_result("local_addresses", CollectionStatus.COMPLETED, LocalIpConfiguration(
            interfaces=[
                InterfaceAddresses(2, "eth0", [LocalAddress(4, "192.0.2.10", 24, "global"), LocalAddress(6, "2001:db8::1", 64, "global", ("dynamic",))]),
                InterfaceAddresses(1, "lo", [LocalAddress(4, "127.0.0.1", 8, "host")]),
            ],
        )),
        dns_configuration=make_result("dns_configuration", CollectionStatus.COMPLETED, DnsConfiguration(
            resolv_conf_source="/run/systemd/resolve/stub-resolv.conf",
            nameservers=["192.0.2.53", "2001:db8::53"], search_domains=["example.test"],
            global_servers=["192.0.2.53"], link_servers=[], unsupported_server_count=0,
        )),
        interface_statistics=make_result("interface_statistics", CollectionStatus.COMPLETED, InterfaceStatisticsReport(
            interfaces=[
                InterfaceStatistics(
                    2, "eth0", 1500, "UP", True, True,
                    TrafficCounters(1000, 20, 0, 0), TrafficCounters(900, 18, 0, 0), "stats64", 0,
                ),
            ],
        )),
        pings=(
            make_result("ping.localhost", CollectionStatus.COMPLETED, PingResult(
                target="localhost", execution_status=ExecutionStatus.COMPLETED, packets_sent=4,
                packets_received=4, packet_loss_percent=0.0, reachable=True,
                packet_loss_status=PacketLossStatus.NO_LOSS, latency_analysis="OK", rtt_range_analysis="Good",
            )),
            make_result("ping.gateway", CollectionStatus.COMPLETED, PingResult(
                target="gateway", execution_status=ExecutionStatus.COMPLETED, packets_sent=4,
                packets_received=3, packet_loss_percent=25.0, reachable=True,
                packet_loss_status=PacketLossStatus.PARTIAL_LOSS, icmp_errors=0, address_family=4,
            )),
        ),
        dns_query=make_result("dns.query", CollectionStatus.COMPLETED, DnsQueryResult(
            hostname="example.com", execution_status=ExecutionStatus.COMPLETED, resolved=True,
            ip_address="192.0.2.80",
        )),
        dns_latency=make_result("dns.latency", CollectionStatus.COMPLETED, DnsLatencyResult(
            hostname="example.com", execution_status=ExecutionStatus.COMPLETED, dns_status="NOERROR",
            resolved=True, dns_latency_ms=12.0, answer_count=1,
        )),
        dns_addresses=(
            make_result("dns.addresses:example.com", CollectionStatus.COMPLETED, DnsAddressResult(
                hostname="example.com", execution_status=ExecutionStatus.COMPLETED,
                ipv4_addresses=["192.0.2.80"], ipv6_addresses=["2001:db8::80"],
                ipv4=AddressFamilyResult(4, ExecutionStatus.COMPLETED, ["192.0.2.80"]),
                ipv6=AddressFamilyResult(6, ExecutionStatus.COMPLETED, ["2001:db8::80"]),
            ), target="example.com"),
        ),
        system_info=SystemInfo(
            operating_system="Linux", distribution_name="Test Linux", distribution_id="testlinux",
            distribution_version="1.0 (Test)", distribution_version_id="1.0", distribution_id_like=("test",),
            kernel_release="6.1.0-test", kernel_version="#1 SMP", architecture="x86_64",
            hostname="test-host", python_version="3.12.0",
        ),
        time_budget_seconds=30.0,
        time_budget_exhausted=False,
    )


class FakeSettings:
    def __init__(self, organization, application) -> None:
        self.values = {}
        self.saved = []

    def value(self, key, default=None, type=None):
        if key in self.values:
            return self.values[key]
        return default

    def setValue(self, key, value) -> None:
        self.values[key] = value
        self.saved.append((key, value))


class FakeDiagnosticJob:
    """A deterministic stand-in for the public DiagnosticJob controller seam."""

    def __init__(self) -> None:
        self.status = JobStatus(JobState.IDLE)
        self.result = None
        self.result_taken = False
        self.start_options = []
        self.cancel_called = False
        self.close_called = False
        self.failure = None

    def start(self, **options) -> None:
        if self.failure is not None:
            raise self.failure
        self.start_options.append(options)
        self.result_taken = False
        self.status = JobStatus(JobState.COLLECTING)

    def poll(self) -> JobStatus:
        return self.status

    def cancel(self) -> bool:
        self.cancel_called = True
        self.status = JobStatus(JobState.CANCELLING)
        return True

    def close(self) -> None:
        self.close_called = True
        if self.status.state in (JobState.COLLECTING, JobState.ANALYZING, JobState.CANCELLING):
            self.status = JobStatus(JobState.CANCELLING)

    def wait(self, timeout=0) -> bool:
        return self.status.state not in (JobState.COLLECTING, JobState.ANALYZING, JobState.CANCELLING)

    def take_result(self):
        if self.result is None or self.result_taken:
            return None
        self.result_taken = True
        return self.result

    def finish(self, state, result=None, error_code=None) -> None:
        self.status = JobStatus(state, error_code)
        if result is not None:
            self.result = result


@pytest.fixture
def result_factory():
    return make_result


@pytest.fixture
def snapshot():
    return build_snapshot()


@pytest.fixture
def partial_snapshot():
    return build_snapshot(partial=True)


@pytest.fixture
def job_result(snapshot):
    return JobResult(snapshot, analyze_snapshot(snapshot))


@pytest.fixture
def partial_job_result(partial_snapshot):
    return JobResult(partial_snapshot, analyze_snapshot(partial_snapshot))


@pytest.fixture
def rich_job_result(snapshot):
    from network_diagnostic.diagnostic_analysis.models import (
        AnalysisReport, CorrelationDecision, CorrelationEvaluation, DiagnosticConclusion,
        DiagnosticFinding, EvaluationStatus, Evidence, EvidenceStrength, RuleEvaluation, Severity,
    )

    critical = DiagnosticFinding(
        finding_id="SEC_001.1", rule_id="SEC_001", category="security", severity=Severity.CRITICAL,
        title="Synthetic critical socket observation", description="Deterministic GUI-only finding",
        target="tcp:127.0.0.1:22", evidence=(
            Evidence("listening_sockets", "local_port", "22", "tcp:127.0.0.1:22", "port"),
        ),
    )
    informational = DiagnosticFinding(
        finding_id="NET_099.1", rule_id="NET_099", category="network", severity=Severity.INFO,
        title="Synthetic informational observation", description="Second deterministic finding",
        evidence=(Evidence("ping.localhost", "packets_sent", 4),),
    )
    conclusion = DiagnosticConclusion(
        conclusion_id="CORR_TEST", description="Synthetic bounded correlation",
        evidence_strength=EvidenceStrength.SUPPORTED, supporting_findings=(critical.finding_id,),
        possible_causes=("Synthetic possible cause",), limitations=("Synthetic correlation limitation",),
    )
    report = AnalysisReport(
        snapshot_id=snapshot.snapshot_id, ruleset_version="0.9.0",
        findings=(critical, informational),
        evaluations=(
            RuleEvaluation(critical.rule_id, EvaluationStatus.MATCHED, critical.target),
            RuleEvaluation(informational.rule_id, EvaluationStatus.MATCHED),
        ),
        conclusions=(conclusion,), limitations=("Synthetic report limitation",),
        correlation_evaluations=(
            CorrelationEvaluation("CORR_TEST", CorrelationDecision.FORMED, finding_ids=(critical.finding_id,)),
        ),
    )
    return JobResult(snapshot, report)


@pytest.fixture
def fake_settings(monkeypatch):
    from network_diagnostic.gui import main_window

    settings = FakeSettings("NetworkDiagnosticTool", "Netrivux")

    def settings_factory(organization, application):
        return settings

    monkeypatch.setattr(main_window, "QSettings", settings_factory)
    return settings


@pytest.fixture
def app_state():
    from network_diagnostic.gui.state import ApplicationState

    return ApplicationState()


@pytest.fixture
def main_window(qtbot, app_state, fake_settings):
    from network_diagnostic.gui.controller import DiagnosticController
    from network_diagnostic.gui.main_window import MainWindow

    window = MainWindow(app_state, DiagnosticController(app_state, FakeDiagnosticJob()))
    qtbot.addWidget(window)
    yield window

    fake_job = window.controller.job
    if window.controller.active:
        fake_job.finish(JobState.CANCELLED)
        window.controller.poll()
    window.controller.request_close()
    window.controller._timer.stop()
    window.deleteLater()
    from PySide6.QtWidgets import QApplication

    QApplication.processEvents()


@pytest.fixture
def publish_result(app_state):
    def publish(result, run_state=RunState.COMPLETED):
        app_state.generation = 1
        return app_state.publish(1, run_state, result=result)
    return publish
