"""User-initiated, worker-thread JSON export using the public serializers."""

import json

from PySide6.QtCore import QIODevice, QObject, QRunnable, QSaveFile, Signal

from network_diagnostic.diagnostic_service import report_to_dict, snapshot_to_dict


class ExportSignals(QObject):
    succeeded = Signal()
    failed = Signal(str)


class ExportWorker(QRunnable):
    """Capture and write one GUI-owned snapshot/report pair away from the UI thread."""

    def __init__(self, result, filename: str) -> None:
        super().__init__()
        self.result = result
        self.filename = filename
        self.signals = ExportSignals()

    def run(self) -> None:
        output = QSaveFile(self.filename)
        try:
            payload = {
                "format": "netrivux-diagnostic-report",
                "format_version": 1,
                "snapshot": snapshot_to_dict(self.result.snapshot, schema_version=2),
                "analysis_report": report_to_dict(self.result.report),
            }
            encoded = json.dumps(payload, ensure_ascii=True, allow_nan=False, indent=2).encode("utf-8")
            if not output.open(QIODevice.WriteOnly | QIODevice.Text):
                self.signals.failed.emit("export_open_failed")
                return
            if output.write(encoded) != len(encoded):
                output.cancelWriting()
                self.signals.failed.emit("export_write_failed")
                return
            if not output.commit():
                self.signals.failed.emit("export_commit_failed")
                return
        except (OSError, TypeError, ValueError):
            output.cancelWriting()
            self.signals.failed.emit("export_failed")
            return
        self.signals.succeeded.emit()
