"""Small generic read-only model for structured diagnostic rows."""

from PySide6.QtCore import QAbstractTableModel, QModelIndex, Qt

from network_diagnostic.gui.presentation import safe_text


class RowsTableModel(QAbstractTableModel):
    def __init__(self, headers, parent=None) -> None:
        super().__init__(parent)
        self._headers = tuple(headers)
        self._rows = []

    def set_rows(self, rows) -> None:
        self.beginResetModel()
        self._rows = list(rows)
        self.endResetModel()

    def rowCount(self, parent=QModelIndex()) -> int:
        if parent.isValid():
            return 0
        return len(self._rows)

    def columnCount(self, parent=QModelIndex()) -> int:
        if parent.isValid():
            return 0
        return len(self._headers)

    def headerData(self, section, orientation, role=Qt.DisplayRole):
        if orientation == Qt.Horizontal and role == Qt.DisplayRole and 0 <= section < len(self._headers):
            return self._headers[section]
        return None

    def data(self, index, role=Qt.DisplayRole):
        if not index.isValid() or not 0 <= index.row() < len(self._rows):
            return None
        row = self._rows[index.row()]
        if not 0 <= index.column() < len(row):
            return None
        if role in (Qt.DisplayRole, Qt.ToolTipRole):
            return safe_text(row[index.column()])
        return None
