"""Prioritized findings with readable summaries and expandable technical evidence."""

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QComboBox, QGridLayout, QHBoxLayout, QLabel, QLineEdit, QPushButton, QTabWidget, QVBoxLayout, QWidget,
)

from network_diagnostic.diagnostic_analysis.models import CorrelationDecision, EvaluationStatus, Severity
from network_diagnostic.gui.findings_model import FindingFilterProxyModel, FindingTableModel
from network_diagnostic.gui.presentation import enum_text, evaluation_for_finding, safe_join, safe_text
from network_diagnostic.gui.table_model import RowsTableModel
from network_diagnostic.gui.widgets import Card, DataTable, MetricCard, SafeLabel, SafeTextBrowser, ViewPage


class AnalysisView(ViewPage):
    def __init__(self, state, parent=None) -> None:
        super().__init__(
            "Analysis",
            "Findings are prioritized by severity. Read the observation first, then expand its technical evidence.",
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
        self.overview = SafeLabel("No analysis report is loaded.")
        self.overview.setObjectName("SectionTitle")
        self.layout.addWidget(self.overview)

        self.tabs = QTabWidget()
        self.layout.addWidget(self.tabs)
        findings_page = QWidget()
        findings_layout = QVBoxLayout(findings_page)
        filter_row = QHBoxLayout()
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search findings, targets, rules or categories")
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
        self.table.setColumnWidth(0, 105)
        self.table.setColumnWidth(1, 360)
        self.table.setColumnWidth(2, 250)
        self.table.setColumnWidth(3, 115)
        self.table.selectionModel().selectionChanged.connect(self._selection_changed)
        findings_layout.addWidget(self.table, 1)

        self.finding_summary = SafeTextBrowser()
        self.finding_summary.setObjectName("FindingSummary")
        self.finding_summary.setMaximumHeight(210)
        self.finding_summary.setAccessibleName("Finding meaning and next steps")
        findings_layout.addWidget(self.finding_summary)
        self.details_toggle = QPushButton("Show technical details")
        self.details_toggle.setCheckable(True)
        self.details_toggle.setAccessibleName("Toggle technical finding details")
        self.details_toggle.toggled.connect(self._set_details_visible)
        findings_layout.addWidget(self.details_toggle)
        self.detail = SafeTextBrowser()
        self.detail.setMinimumHeight(190)
        self.detail.setAccessibleName("Finding technical details")
        self.detail.setVisible(False)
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

        self.search.textChanged.connect(self._search_changed)
        self.severity.currentIndexChanged.connect(self._severity_changed)
        self.refresh()

    def _search_changed(self, query: str) -> None:
        self.proxy.set_query(query)
        self.refresh()

    def _severity_changed(self) -> None:
        self.proxy.set_severity(self.severity.currentData())
        self.refresh()

    def _set_details_visible(self, visible: bool) -> None:
        self.detail.setVisible(visible)
        if visible:
            self.details_toggle.setText("Hide technical details")
        else:
            self.details_toggle.setText("Show technical details")

    def _selection_changed(self) -> None:
        indexes = self.table.selectionModel().selectedRows()
        if not indexes:
            self._selected_key = None
            self._refresh_detail()
            return
        finding = self.proxy.data(indexes[0], Qt.UserRole)
        self._selected_key = None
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

    def _next_steps(self, finding, evaluation) -> str:
        steps = []
        if evaluation is not None and evaluation.status is EvaluationStatus.INSUFFICIENT_DATA:
            steps.append("Resolve the reported collection limitation before interpreting the missing evidence.")
        report = self.state.report
        for conclusion in report.conclusions:
            if finding.finding_id not in conclusion.supporting_findings:
                continue
            step = f"Review {conclusion.conclusion_id} with {conclusion.evidence_strength.value} evidence. "
            if conclusion.possible_causes:
                step += "Investigate these possibilities without treating them as confirmed causes: " + safe_join(conclusion.possible_causes) + ". "
            if conclusion.limitations:
                step += "Respect these limits: " + safe_join(conclusion.limitations) + "."
            steps.append(step)
        if not steps:
            steps.append(
                "Review the evidence below and compare it with the relevant Interfaces, Routing, DNS or Security view. "
                "Repeat diagnostics only when an updated observation is needed."
            )
        steps.append("No automatic remediation is inferred.")
        formatted = []
        for step in steps:
            formatted.append("• " + step)
        return "\n".join(formatted)

    def _refresh_detail(self) -> None:
        finding = self._selected_finding()
        if finding is None:
            self.finding_summary.setPlainText("Select a finding to read its meaning and evidence-bounded next steps.")
            self.detail.setPlainText("Select a finding to inspect technical evidence.")
            self.details_toggle.setEnabled(False)
            self.details_toggle.setChecked(False)
            return
        evaluation = evaluation_for_finding(self.state.report, finding)
        summary_lines = [
            safe_text(finding.title) + " — " + enum_text(finding.severity),
            "",
            "OBSERVED MEANING",
            safe_text(finding.description),
            "",
            "EVIDENCE-BOUNDED NEXT STEPS",
            self._next_steps(finding, evaluation),
        ]
        self.finding_summary.setPlainText("\n".join(summary_lines))
        self.details_toggle.setEnabled(True)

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

    def _row_for_key(self, key) -> int:
        if key is None:
            return -1
        for row in range(self.proxy.rowCount()):
            index = self.proxy.index(row, 0)
            if self.proxy.data(index, Qt.UserRole + 1) == key:
                return row
        return -1

    def _filters_active(self) -> bool:
        return bool(self.search.text().strip()) or self.severity.currentData() is not None

    def refresh(self) -> None:
        previous_key = self._selected_key
        report = self.state.report
        self.model.set_report(report)
        if report is None:
            self._selected_key = None
            self._refresh_detail()
            self.overview.set_safe_text("No analysis report is loaded.")
            for metric in self.metrics.values():
                metric.set_value("—")
            self.evaluation_model.set_rows(())
            self.conclusion_model.set_rows(())
            self.correlation_model.set_rows(())
            self.limitations.setPlainText("No analysis report is loaded.")
            self.empty_note.setText("No result is loaded. An empty findings list never proves that a network is healthy.")
            return
        critical_or_error = 0
        warning = 0
        for finding in report.findings:
            if finding.severity in (Severity.CRITICAL, Severity.ERROR):
                critical_or_error += 1
            elif finding.severity is Severity.WARNING:
                warning += 1
        formed = 0
        for evaluation in report.correlation_evaluations:
            if evaluation.decision is CorrelationDecision.FORMED:
                formed += 1
        ordering_text = "Highest severity is shown first."
        if self._filters_active():
            ordering_text = "Only findings matching the active filters are shown."
        self.overview.set_safe_text(
            f"{len(report.findings)} findings · {critical_or_error} critical/error · {warning} warnings · "
            f"{formed} formed correlations. {ordering_text}"
        )
        self.metrics["Findings"].set_value(len(report.findings))
        self.metrics["Rule evaluations"].set_value(len(report.evaluations))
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
        if not report.findings:
            self._selected_key = None
            self._refresh_detail()
            self.empty_note.setText("No findings were emitted. This does not guarantee a healthy network; inspect evaluations and limitations.")
            return
        if self.proxy.rowCount() == 0:
            self._selected_key = None
            self._refresh_detail()
            self.empty_note.setText("No findings match the active filters. This does not imply a healthy network.")
            return
        row = self._row_for_key(previous_key)
        preserved = row >= 0
        if row < 0:
            row = 0
        self.table.selectRow(row)
        if self._selected_key is None:
            self._selection_changed()
        if preserved:
            self.empty_note.setText("The selected FindingKey was preserved. Expand technical details only when needed.")
        elif self._filters_active():
            self.empty_note.setText("The first finding matching the active filters is selected.")
        else:
            self.empty_note.setText("The highest-severity finding is selected first. Expand technical details only when needed.")
