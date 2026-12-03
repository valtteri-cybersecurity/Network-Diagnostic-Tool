"""Analysis findings, evaluations, correlations and limitations view."""

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QComboBox, QGridLayout, QHBoxLayout, QLabel, QLineEdit, QPushButton, QTabWidget, QVBoxLayout, QWidget,
)

from network_diagnostic.diagnostic_analysis.models import CorrelationDecision, Severity
from network_diagnostic.gui.findings_model import FindingFilterProxyModel, FindingTableModel
from network_diagnostic.gui.presentation import enum_text, evaluation_for_finding, safe_join, safe_text
from network_diagnostic.gui.table_model import RowsTableModel
from network_diagnostic.gui.widgets import Card, DataTable, MetricCard, SafeTextBrowser, ViewPage


class AnalysisView(ViewPage):
    def __init__(self, state, parent=None) -> None:
        super().__init__(
            "Analysis",
            "Structured evidence, exact FindingKey identities and explicit evaluation limitations. No new analysis rules.",
            parent,
        )
        self.state = state
        self._selected_key = None
        metrics = QGridLayout()
        self.metrics = {}
        for index, label in enumerate(("Findings", "Rule evaluations", "Formed correlations", "Limitations")):
            metric = MetricCard(label)
            self.metrics[label] = metric
            metrics.addWidget(metric, 0, index)
        self.layout.addLayout(metrics)

        self.tabs = QTabWidget()
        self.layout.addWidget(self.tabs)
        findings_page = QWidget()
        findings_layout = QVBoxLayout(findings_page)
        filter_row = QHBoxLayout()
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search rule, target, title, description or category")
        self.search.setClearButtonEnabled(True)
        self.search.setAccessibleName("Findings search")
        self.severity = QComboBox()
        self.severity.addItem("All severities", None)
        for severity in Severity:
            self.severity.addItem(enum_text(severity), severity)
        self.severity.setAccessibleName("Severity filter")
        filter_row.addWidget(self.search, 1)
        filter_row.addWidget(self.severity)
        findings_layout.addLayout(filter_row)
        self.model = FindingTableModel(self)
        self.proxy = FindingFilterProxyModel(self)
        self.proxy.setSourceModel(self.model)
        self.table = DataTable()
        self.table.setModel(self.proxy)
        self.table.setColumnWidth(0, 100)
        self.table.setColumnWidth(1, 115)
        self.table.setColumnWidth(2, 250)
        self.table.selectionModel().selectionChanged.connect(self._selection_changed)
        findings_layout.addWidget(self.table, 1)
        self.detail = SafeTextBrowser()
        self.detail.setMinimumHeight(190)
        self.detail.setAccessibleName("Finding details")
        findings_layout.addWidget(self.detail)
        self.tabs.addTab(findings_page, "Findings")

        self.evaluation_table = DataTable()
        self.evaluation_model = RowsTableModel(("Rule ID", "Target", "Evaluation", "Reason code", "Reason"))
        self.evaluation_table.setModel(self.evaluation_model)
        self.tabs.addTab(self.evaluation_table, "Rule evaluations")

        correlation_page = QWidget()
        correlation_layout = QVBoxLayout(correlation_page)
        self.conclusion_table = DataTable()
        self.conclusion_model = RowsTableModel(("Conclusion", "Evidence strength", "Supporting", "Description"))
        self.conclusion_table.setModel(self.conclusion_model)
        correlation_layout.addWidget(self.conclusion_table)
        self.correlation_table = DataTable()
        self.correlation_model = RowsTableModel(("Correlation", "Decision", "Reason code", "Finding references"))
        self.correlation_table.setModel(self.correlation_model)
        correlation_layout.addWidget(self.correlation_table)
        correlation_note = QLabel("Correlation supports an inference within its stated scope; it does not prove a root cause by itself.")
        correlation_note.setWordWrap(True)
        correlation_layout.addWidget(correlation_note)
        self.tabs.addTab(correlation_page, "Correlations & conclusions")

        self.limitations = SafeTextBrowser()
        self.limitations.setAccessibleName("Analysis limitations")
        self.tabs.addTab(self.limitations, "Limitations")
        self.empty_note = QLabel("No result is loaded. An empty findings list never proves that a network is healthy.")
        self.empty_note.setWordWrap(True)
        self.empty_note.setObjectName("SecondaryText")
        self.layout.addWidget(self.empty_note)
        self.layout.addStretch(1)

        self.search.textChanged.connect(self.proxy.set_query)
        self.severity.currentIndexChanged.connect(self._severity_changed)
        self.refresh()

    def _severity_changed(self) -> None:
        self.proxy.set_severity(self.severity.currentData())

    def _selection_changed(self) -> None:
        indexes = self.table.selectionModel().selectedRows()
        if not indexes:
            self._selected_key = None
            self._refresh_detail()
            return
        finding = self.proxy.data(indexes[0], Qt.UserRole)
        if finding is not None:
            self._selected_key = finding.key
        self._refresh_detail()

    def _selected_finding(self):
        report = self.state.report
        if report is None or self._selected_key is None:
            return None
        for finding in report.findings:
            if finding.key == self._selected_key:
                return finding
        return None

    def _refresh_detail(self) -> None:
        finding = self._selected_finding()
        if finding is None:
            self.detail.setPlainText("Select a finding to inspect its exact key, evidence and evaluation.")
            return
        key = finding.key
        lines = [
            "Finding: " + safe_text(finding.title),
            "Description: " + safe_text(finding.description),
            "Severity: " + enum_text(finding.severity),
            "Rule ID: " + safe_text(finding.rule_id),
            "Report-local finding ID: " + safe_text(finding.finding_id),
            "FindingKey.rule_id: " + safe_text(key.rule_id),
            "FindingKey.target: " + safe_text(key.target),
            "FindingKey.discriminator: " + safe_text(key.discriminator),
            "Category: " + safe_text(finding.category),
        ]
        evaluation = evaluation_for_finding(self.state.report, finding)
        if evaluation is not None:
            lines.append("Evaluation status: " + enum_text(evaluation.status))
            lines.append("Evaluation reason code: " + enum_text(evaluation.reason_code))
            lines.append("Evaluation reason: " + safe_text(evaluation.reason))
        lines.append("")
        lines.append("Evidence observations:")
        for item in finding.evidence:
            line = f"• {safe_text(item.operation_id)} / {safe_text(item.field)} = {safe_text(item.value)}"
            if item.unit is not None:
                line += " " + safe_text(item.unit)
            if item.target is not None:
                line += " (target: " + safe_text(item.target) + ")"
            lines.append(line)
        self.detail.setPlainText("\n".join(lines))

    def refresh(self) -> None:
        report = self.state.report
        self.model.set_report(report)
        self._selected_key = None
        self._refresh_detail()
        if report is None:
            for metric in self.metrics.values():
                metric.set_value("—")
            self.evaluation_model.set_rows(())
            self.conclusion_model.set_rows(())
            self.correlation_model.set_rows(())
            self.limitations.setPlainText("No analysis report is loaded.")
            self.empty_note.setText("No result is loaded. An empty findings list never proves that a network is healthy.")
            return
        self.metrics["Findings"].set_value(len(report.findings))
        self.metrics["Rule evaluations"].set_value(len(report.evaluations))
        formed = 0
        for evaluation in report.correlation_evaluations:
            if evaluation.decision is CorrelationDecision.FORMED:
                formed += 1
        self.metrics["Formed correlations"].set_value(formed)
        self.metrics["Limitations"].set_value(len(report.limitations))
        evaluations = []
        for item in report.evaluations:
            evaluations.append((item.rule_id, item.target, enum_text(item.status), enum_text(item.reason_code), item.reason))
        self.evaluation_model.set_rows(evaluations)
        conclusions = []
        for item in report.conclusions:
            details = item.description
            if item.possible_causes:
                details += " Possible causes: " + safe_join(item.possible_causes, "; ")
            if item.limitations:
                details += " Limitations: " + safe_join(item.limitations, "; ")
            conclusions.append((item.conclusion_id, enum_text(item.evidence_strength), len(item.supporting_findings), details))
        self.conclusion_model.set_rows(conclusions)
        correlations = []
        for item in report.correlation_evaluations:
            correlations.append((item.correlation_id, enum_text(item.decision), enum_text(item.reason_code), safe_join(item.finding_ids)))
        self.correlation_model.set_rows(correlations)
        limitation_lines = [
            "Ruleset: " + safe_text(report.ruleset_version),
            "Snapshot: " + safe_text(report.snapshot_id),
            "Findings: " + str(len(report.findings)) + ". This count is not a network health score.",
            "",
        ]
        if report.limitations:
            for text in report.limitations:
                limitation_lines.append("• " + safe_text(text))
        else:
            limitation_lines.append("No report-level limitations were recorded. Missing per-rule evidence may still appear in evaluations.")
        self.limitations.setPlainText("\n".join(limitation_lines))
        if report.findings:
            self.empty_note.setText("Select a finding for details. Severity and evidence strength describe different properties.")
        else:
            self.empty_note.setText("No findings were emitted. This does not guarantee a healthy network; inspect evaluations and limitations.")
