"""Current in-memory diagnostic report preview and explicit JSON export action."""

from PySide6.QtCore import Signal
from PySide6.QtWidgets import QHBoxLayout, QLabel, QPushButton

from network_diagnostic.gui.presentation import duration_text, enum_text, safe_join, safe_text, timestamp_text
from network_diagnostic.gui.widgets import Card, KeyValueList, SafeTextBrowser, ViewPage


class ReportsView(ViewPage):
    export_requested = Signal()

    def __init__(self, state, parent=None) -> None:
        super().__init__(
            "Reports",
            "Preview the current in-memory result. No raw diagnostics, report history, database or cloud storage is used.",
            parent,
        )
        self.state = state
        self.summary_card = Card("Current Diagnostic Report")
        self.summary = KeyValueList(("Snapshot", "Started", "Finished", "Duration", "Snapshot schema", "Ruleset", "Findings / evaluations"))
        self.summary_card.layout.addWidget(self.summary)
        row = QHBoxLayout()
        self.export_button = QPushButton("Export snapshot + analysis as JSON…")
        self.export_button.setObjectName("PrimaryButton")
        self.export_button.setToolTip("Choose a file and acknowledge the sensitive-network-data warning")
        row.addWidget(self.export_button)
        row.addStretch()
        self.summary_card.layout.addLayout(row)
        privacy = QLabel(
            "Exports may contain IP/MAC-derived information, gateways, DNS servers, listening addresses and ports, "
            "hostnames and system details. Exports are not anonymized. Nothing is saved automatically."
        )
        privacy.setWordWrap(True)
        privacy.setObjectName("SecondaryText")
        self.summary_card.layout.addWidget(privacy)
        self.layout.addWidget(self.summary_card)
        self.preview_card = Card("Structured Report Preview")
        self.preview = SafeTextBrowser()
        self.preview.setMinimumHeight(390)
        self.preview.setAccessibleName("Diagnostic report preview")
        self.preview_card.layout.addWidget(self.preview)
        self.layout.addWidget(self.preview_card)
        self.layout.addStretch(1)
        self.export_button.clicked.connect(self.export_requested.emit)
        self.refresh()

    def refresh(self) -> None:
        result = self.state.result
        self.export_button.setEnabled(
            result is not None and not self.state.active and not self.state.closing and not self.state.exporting
        )
        if result is None:
            for key in self.summary.values:
                self.summary.set_value(key, "—")
            self.preview.setPlainText("No diagnostic report is loaded. Run diagnostics before previewing or exporting a report.")
            return
        snapshot = result.snapshot
        report = result.report
        self.summary.set_value("Snapshot", snapshot.snapshot_id)
        self.summary.set_value("Started", timestamp_text(snapshot.started_at))
        self.summary.set_value("Finished", timestamp_text(snapshot.finished_at))
        self.summary.set_value("Duration", duration_text(snapshot.duration_seconds))
        self.summary.set_value("Snapshot schema", f"Captured schema {snapshot.schema_version}; JSON export schema 2")
        self.summary.set_value("Ruleset", report.ruleset_version)
        self.summary.set_value("Findings / evaluations", f"{len(report.findings)} / {len(report.evaluations)}")
        lines = [
            "NETRIVUX DIAGNOSTIC REPORT",
            "Snapshot: " + safe_text(report.snapshot_id),
            "Ruleset: " + safe_text(report.ruleset_version),
            "Findings: " + str(len(report.findings)),
            "Rule evaluations: " + str(len(report.evaluations)),
            "Conclusions: " + str(len(report.conclusions)),
            "Correlation evaluations: " + str(len(report.correlation_evaluations)),
            "",
            "FINDINGS",
        ]
        if not report.findings:
            lines.append("No findings emitted. This does not establish that the network is healthy.")
        for finding in report.findings:
            lines.append(
                f"• [{enum_text(finding.severity)}] {safe_text(finding.rule_id)} — {safe_text(finding.title)} "
                f"(target: {safe_text(finding.target)}; evidence: {len(finding.evidence)})"
            )
            lines.append("  " + safe_text(finding.description))
        lines.append("")
        lines.append("CONCLUSIONS & EVIDENCE STRENGTH")
        if not report.conclusions:
            lines.append("No conclusions formed. Absence of conclusions is not negative evidence.")
        for conclusion in report.conclusions:
            lines.append(f"• {safe_text(conclusion.conclusion_id)} [{enum_text(conclusion.evidence_strength)}]")
            lines.append("  " + safe_text(conclusion.description))
            if conclusion.possible_causes:
                lines.append("  Possible causes: " + safe_join(conclusion.possible_causes, "; "))
            if conclusion.limitations:
                lines.append("  Limitations: " + safe_join(conclusion.limitations, "; "))
        lines.append("")
        lines.append("REPORT LIMITATIONS")
        if not report.limitations:
            lines.append("No report-level limitations recorded. Per-evaluation limitations may still apply.")
        for limitation in report.limitations:
            lines.append("• " + safe_text(limitation))
        lines.append("")
        lines.append("JSON export uses backend snapshot schema 2 and analysis report schema 1 with field allowlists.")
        self.preview.setPlainText("\n".join(lines))
