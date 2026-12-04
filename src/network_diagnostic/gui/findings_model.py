"""Qt model/view adapters for structured findings and exact FindingKey identity."""

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QSortFilterProxyModel, Qt

from network_diagnostic.diagnostic_analysis.models import Severity
from network_diagnostic.gui.presentation import enum_text, safe_text

SEVERITY_ORDER = {Severity.INFO: 0, Severity.WARNING: 1, Severity.ERROR: 2, Severity.CRITICAL: 3}


def finding_sort_key(finding) -> tuple:
    """Prioritize severity, then use stable structured identity fields."""
    target = finding.target
    if target is None:
        target = ""
    discriminator = finding.discriminator
    if discriminator is None:
        discriminator = ""
    return (-SEVERITY_ORDER[finding.severity], finding.rule_id, target, discriminator, finding.finding_id)


class FindingTableModel(QAbstractTableModel):
    HEADERS = ("Severity", "Finding", "Target", "Rule ID")

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._findings = ()

    def set_report(self, report) -> None:
        self.beginResetModel()
        if report is None:
            self._findings = ()
        else:
            self._findings = tuple(sorted(report.findings, key=finding_sort_key))
        self.endResetModel()

    def rowCount(self, parent=QModelIndex()) -> int:
        if parent.isValid():
            return 0
        return len(self._findings)

    def columnCount(self, parent=QModelIndex()) -> int:
        if parent.isValid():
            return 0
        return len(self.HEADERS)

    def headerData(self, section, orientation, role=Qt.DisplayRole):
        if orientation == Qt.Horizontal and role == Qt.DisplayRole and 0 <= section < len(self.HEADERS):
            return self.HEADERS[section]
        return None

    def data(self, index, role=Qt.DisplayRole):
        if not index.isValid() or not 0 <= index.row() < len(self._findings):
            return None
        finding = self._findings[index.row()]
        if role == Qt.UserRole:
            return finding
        if role == Qt.UserRole + 1:
            return finding.key
        if role == Qt.ToolTipRole:
            return safe_text(finding.title + "\n" + finding.description)
        if role != Qt.DisplayRole:
            return None
        if index.column() == 0:
            return enum_text(finding.severity)
        if index.column() == 1:
            return safe_text(finding.title)
        if index.column() == 2:
            return safe_text(finding.target)
        if index.column() == 3:
            return safe_text(finding.rule_id)
        return None


class FindingFilterProxyModel(QSortFilterProxyModel):
    """Search and severity filtering without changing semantic finding identities."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.query = ""
        self.severity = None
        self.setDynamicSortFilter(True)
        self.setSortCaseSensitivity(Qt.CaseInsensitive)

    def set_query(self, query: str) -> None:
        self.query = query.strip().casefold()
        self.invalidate()

    def set_severity(self, severity) -> None:
        self.severity = severity
        self.invalidate()

    def filterAcceptsRow(self, source_row, source_parent) -> bool:
        model = self.sourceModel()
        finding = model._findings[source_row]
        if self.severity is not None and finding.severity is not self.severity:
            return False
        if not self.query:
            return True
        fields = (
            finding.rule_id, finding.target, finding.discriminator,
            finding.title, finding.description, finding.category,
        )
        for field in fields:
            if field is not None and self.query in field.casefold():
                return True
        return False

    def lessThan(self, left, right) -> bool:
        if left.column() == 0:
            left_finding = self.sourceModel()._findings[left.row()]
            right_finding = self.sourceModel()._findings[right.row()]
            return SEVERITY_ORDER[left_finding.severity] < SEVERITY_ORDER[right_finding.severity]
        left_value = self.sourceModel().data(left, Qt.DisplayRole)
        right_value = self.sourceModel().data(right, Qt.DisplayRole)
        return str(left_value).casefold() < str(right_value).casefold()
