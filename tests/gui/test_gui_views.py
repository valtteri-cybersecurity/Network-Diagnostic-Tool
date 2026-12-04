"""Populated, empty, partial and tool-mode view tests with synthetic models."""

from types import SimpleNamespace
from unittest.mock import Mock

from PySide6.QtCore import Qt

from network_diagnostic.common.models import ExecutionStatus
from network_diagnostic.diagnostic_analysis.models import FindingKey
from network_diagnostic.diagnostic_jobs import JobState
from network_diagnostic.diagnostics.dns.models import DnsAddressResult
from network_diagnostic.diagnostics.interfaces.models import InterfaceAddresses, NetworkInterface
from network_diagnostic.gui.state import RunState
from network_diagnostic.snapshot.status import CollectionStatus


def publish_view_result(window, result):
    window.state.generation += 1
    window.state.publish(window.state.generation, RunState.COMPLETED, result=result)


def test_network_tool_modes_emit_only_backend_shaped_requests(qtbot, app_state):
    from network_diagnostic.gui.views.network import NetworkToolsView

    view = NetworkToolsView(app_state)
    qtbot.addWidget(view)
    requests = []
    view.run_requested.connect(requests.append)
    view.dns_hostname.setText("one.example")
    view.hostnames.setText("one.example, , two.example")
    for index in range(view.operation.count()):
        view.operation.setCurrentIndex(index)
        view.run_button.click()
        options = requests[-1]
        assert options["time_budget"] == 30
        if index == 0:
            assert options["ping_targets"] == (view.ping_target.currentData(),)
        elif index == 1:
            assert options["include_dns_query"] is True
            assert options["dns_hostname"] == "one.example"
        elif index == 2:
            assert options["include_dns_latency"] is True
        elif index == 3:
            assert options["address_hostnames"] == ("one.example", "two.example")
        else:
            assert options["include_routing"] is True
            assert options["include_interface_statistics"] is True
            assert options["include_dns_query"] is False
    assert len(requests) == 5


def test_rich_report_updates_analysis_reports_home_and_security(qtbot, main_window, rich_job_result):
    publish_view_result(main_window, rich_job_result)
    analysis = main_window.views["analysis"]
    analysis.severity.setCurrentIndex(1)
    analysis.severity.setCurrentIndex(0)
    analysis.search.clear()
    analysis.table.selectRow(0)
    detail = analysis.detail.toPlainText()
    assert "FindingKey.rule_id: SEC_001" in detail
    assert "Highest severity is shown first" in analysis.overview.text()
    assert "OBSERVED MEANING" in analysis.finding_summary.toPlainText()
    assert "EVIDENCE-BOUNDED NEXT STEPS" in analysis.finding_summary.toPlainText()
    assert "Synthetic possible cause" in analysis.finding_summary.toPlainText()
    assert analysis.detail.isHidden()
    analysis.details_toggle.setChecked(True)
    assert not analysis.detail.isHidden()
    assert analysis.details_toggle.text() == "Hide technical details"
    analysis.details_toggle.setChecked(False)
    assert analysis.detail.isHidden()
    assert "Evaluation status: Matched" in detail
    assert "port" in detail
    assert "tcp:127.0.0.1:22" in detail
    assert analysis.conclusion_model.rowCount() == 1
    conclusion_text = analysis.conclusion_model.data(analysis.conclusion_model.index(0, 3))
    assert "Synthetic possible cause" in conclusion_text
    assert "Synthetic correlation limitation" in conclusion_text
    assert "Synthetic report limitation" in analysis.limitations.toPlainText()

    preview = main_window.views["reports"].preview.toPlainText()
    assert "CONCLUSIONS & EVIDENCE STRENGTH" in preview
    assert "Possible causes: Synthetic possible cause" in preview
    assert "Limitations: Synthetic correlation limitation" in preview
    assert "Synthetic report limitation" in preview
    assert "Formed correlations: 1" in main_window.views["home"].correlation_label.text()
    home = main_window.views["home"]
    assert home.network_metrics["Local addresses"].value.text() == "3"
    assert home.network_metrics["Link records"].value.text() == "1"
    assert home.network_metrics["Listening sockets"].value.text() == "1"
    assert home.network_metrics["DNS answers"].value.text() == "2"
    assert main_window.views["security"].finding_model.rowCount() == 1
    assert main_window.views["about"].identity.values["Analysis ruleset"].text() == "0.9.0"
    assert main_window.statusBar().currentMessage() == "Diagnostic result updated: completed."

    from network_diagnostic.diagnostic_analysis.models import EvaluationStatus

    finding = rich_job_result.report.findings[0]
    limited_evaluation = SimpleNamespace(status=EvaluationStatus.INSUFFICIENT_DATA)
    next_steps = analysis._next_steps(finding, limited_evaluation)
    assert "Resolve the reported collection limitation" in next_steps
    assert "CORR_TEST" in next_steps


def test_analysis_selection_and_filter_messages_survive_refresh(qtbot, main_window, rich_job_result):
    publish_view_result(main_window, rich_job_result)
    analysis = main_window.views["analysis"]
    analysis.table.selectRow(1)
    selected_key = analysis._selected_key
    assert selected_key == rich_job_result.report.findings[1].key
    main_window.navigate("home")
    main_window.navigate("analysis")
    assert analysis._selected_key == selected_key
    assert "preserved" in analysis.empty_note.text()

    analysis.search.setText("no-matching-finding")
    assert analysis.proxy.rowCount() == 0
    assert "No findings match the active filters" in analysis.empty_note.text()
    assert "Only findings matching the active filters" in analysis.overview.text()


def test_analysis_selection_empty_unknown_and_missing_evaluation(qtbot, main_window, rich_job_result, monkeypatch):
    from network_diagnostic.gui.views import analysis as analysis_module

    publish_view_result(main_window, rich_job_result)
    view = main_window.views["analysis"]
    view.table.clearSelection()
    view._selection_changed()
    assert view._selected_key is None
    view._selected_key = FindingKey("MISSING")
    view._refresh_detail()
    assert "Select a finding" in view.detail.toPlainText()

    view._selected_key = rich_job_result.report.findings[0].key
    monkeypatch.setattr(analysis_module, "evaluation_for_finding", Mock(return_value=None))
    view._refresh_detail()
    assert "Evaluation status:" not in view.detail.toPlainText()


def test_analysis_selection_with_no_finding_data(qtbot, main_window, rich_job_result, monkeypatch):
    publish_view_result(main_window, rich_job_result)
    view = main_window.views["analysis"]
    monkeypatch.setattr(view.table.selectionModel(), "selectedRows", Mock(return_value=[view.proxy.index(0, 0)]))
    monkeypatch.setattr(view.proxy, "data", Mock(return_value=None))
    view._selection_changed()
    assert view._selected_key is None
    assert "Select a finding" in view.detail.toPlainText()


def test_network_views_render_failed_measurements_and_missing_families(
    qtbot, main_window, snapshot, rich_job_result, result_factory,
):
    snapshot.pings = (
        result_factory("ping.localhost", CollectionStatus.FAILED, issues=("measurement_failed",)),
    )
    snapshot.dns_query = result_factory(
        "dns.query", CollectionStatus.FAILED, issues=("measurement_failed",),
    )
    snapshot.dns_latency = result_factory(
        "dns.latency", CollectionStatus.FAILED, issues=("measurement_failed",),
    )
    family_free_value = SimpleNamespace(ipv4=None, ipv6=None, ipv4_addresses=[], ipv6_addresses=[])
    snapshot.dns_addresses = (
        SimpleNamespace(
            operation_id="dns.addresses:example.com", target="example.com",
            status=CollectionStatus.COMPLETED, value=family_free_value, issues=(), duration_seconds=0.0,
        ),
        result_factory(
            "dns.addresses:failed.example", CollectionStatus.FAILED, issues=("measurement_failed",),
        ),
    )
    result = SimpleNamespace(snapshot=snapshot, report=rich_job_result.report)
    publish_view_result(main_window, result)
    tools = main_window.views["tools"]
    assert tools.model.rowCount() == 5
    dns = main_window.views["dns"]
    assert dns.measurement_model.rowCount() == 2
    assert dns.address_model.rowCount() == 1
    assert "measurement_failed" in dns.address_model.data(dns.address_model.index(0, 4))


def test_interfaces_empty_addresses_missing_counters_and_routes(qtbot, main_window, snapshot, rich_job_result):
    snapshot.local_addresses.value.interfaces.append(InterfaceAddresses(9, "empty0", []))
    statistics = snapshot.interface_statistics.value.interfaces[0]
    statistics.rx = None
    statistics.tx = None
    snapshot.routing.value.routes = None
    result = SimpleNamespace(snapshot=snapshot, report=rich_job_result.report)
    publish_view_result(main_window, result)
    interfaces = main_window.views["interfaces"]
    assert interfaces.address_model.rowCount() == 4
    last_address = interfaces.address_model.index(3, 3)
    assert interfaces.address_model.data(last_address) == "No addresses observed"
    statistics_text = interfaces.statistics_model.data(interfaces.statistics_model.index(0, 5))
    assert statistics_text == "Not reported"
    assert main_window.views["routing"].model.rowCount() == 0


def test_home_report_and_optional_observation_fallbacks(qtbot, snapshot, result_factory):
    from network_diagnostic.gui.state import ApplicationState
    from network_diagnostic.gui.views.home import HomeView

    snapshot.system_info = None
    snapshot.local_addresses = None
    snapshot.interface_statistics = None
    snapshot.dns_addresses = ()
    snapshot.listening_sockets = result_factory(
        "listening_sockets", CollectionStatus.FAILED, issues=("measurement_failed",),
    )
    snapshot.routing = result_factory("routing", CollectionStatus.FAILED, issues=("measurement_failed",))
    snapshot.interfaces = result_factory("interfaces", CollectionStatus.FAILED, issues=("measurement_failed",))
    snapshot.dns_configuration.value.nameservers = None
    state = ApplicationState()
    state.generation = 1
    result = SimpleNamespace(snapshot=snapshot, report=None)
    state.publish(1, RunState.COMPLETED, result=result)
    home = HomeView(state)
    qtbot.addWidget(home)
    assert home.status_values.values["Analysis"].text() == "Not available"
    assert home.latest_values.values["Ruleset version"].text() == "—"
    assert home.system_metrics["OS"].value.text() == "Not collected"
    assert home.network_metrics["Host"].value.text() == "Not available"
    assert home.network_metrics["Gateway"].value.text() == "Not available"
    assert home.network_metrics["DNS Servers"].value.text() == "Not collected"
    assert home.network_metrics["Local addresses"].value.text() == "Not collected"
    assert home.network_metrics["Link records"].value.text() == "Not available"
    assert home.network_metrics["Listening sockets"].value.text() == "Not available"
    assert home.network_metrics["DNS answers"].value.text() == "0"


def test_home_interface_state_variants_and_direct_diagnostics_start(qtbot, main_window, job_result):
    snapshot = job_result.snapshot
    snapshot.interfaces.value.append(NetworkInterface("down0", "ethernet", "disconnected", None))
    snapshot.interfaces.value.append(NetworkInterface("unknown0", "ethernet", None, None))
    publish_view_result(main_window, job_result)
    main_window.views["home"].run_button.click()
    assert main_window.controller.job.start_options
    main_window.controller.job.finish(JobState.CANCELLED)
    main_window.controller.poll()


def test_partial_routing_issues_are_visible(qtbot, main_window, partial_job_result):
    publish_view_result(main_window, partial_job_result)
    routing = main_window.views["routing"]
    assert "gateway: measurement_failed" in routing.summary.values["Controlled errors"].text()
    diagnostics = main_window.views["diagnostics"]
    assert diagnostics.model.rowCount() > 0
