"""Qt adapter around the accepted DiagnosticJob lifecycle and report export."""

from PySide6.QtCore import QObject, QThreadPool, QTimer, Signal

from network_diagnostic.common.exceptions import ValidationError
from network_diagnostic.diagnostic_jobs import DiagnosticJob, JobState
from network_diagnostic.gui.export import ExportWorker
from network_diagnostic.gui.presentation import has_partial_collection
from network_diagnostic.gui.state import ApplicationState, RunState


class DiagnosticController(QObject):
    """Poll the toolkit-independent job and update widgets only through Qt signals."""

    close_ready = Signal()
    export_finished = Signal(bool, str)

    def __init__(self, state: ApplicationState, job=None) -> None:
        super().__init__()
        self.state = state
        self.job = job
        if self.job is None:
            self.job = DiagnosticJob()
        self._timer = QTimer(self)
        self._timer.setInterval(100)
        self._timer.timeout.connect(self.poll)
        self._generation = 0
        self._handled_generation = 0
        self._closing = False
        self._exporting = False
        self._pool = QThreadPool(self)
        self._pool.setMaxThreadCount(1)

    @property
    def active(self) -> bool:
        return self.state.active

    @property
    def exporting(self) -> bool:
        return self._exporting

    def start(self, **options) -> bool:
        if self.active or self._closing or self._exporting:
            self.state.notice.emit("Another operation is still active.")
            return False
        try:
            self.job.start(**options)
        except ValidationError:
            self._generation += 1
            self.state.begin(self._generation)
            self.state.publish(self._generation, RunState.FAILED, error_code="invalid_request")
            self.state.notice.emit("The diagnostic request was rejected by backend validation.")
            return False
        except RuntimeError:
            self.state.notice.emit("The diagnostic controller is busy or closed.")
            return False
        self._generation += 1
        self.state.begin(self._generation)
        self._timer.start()
        self.poll()
        return True

    def cancel(self) -> bool:
        if not self.active:
            return False
        cancelled = self.job.cancel()
        if cancelled:
            self.state.set_running("cancelling")
        return cancelled

    def poll(self) -> None:
        status = self.job.poll()
        if status.state is JobState.COLLECTING:
            self.state.set_running("collection")
        elif status.state is JobState.ANALYZING:
            self.state.set_running("analysis")
        elif status.state is JobState.CANCELLING:
            self.state.set_running("cancelling")
        elif self._handled_generation != self._generation:
            self._handled_generation = self._generation
            self._finish(status)
        if not self.active and not self._closing:
            self._timer.stop()
        if self._closing:
            self._check_closed()

    def _finish(self, status) -> None:
        if status.state in (JobState.COMPLETED, JobState.TIMED_OUT):
            result = self.job.take_result()
            if result is None:
                self.state.publish(self._generation, RunState.FAILED, error_code="result_unavailable")
                return
            run_state = RunState.COMPLETED
            if status.state is JobState.TIMED_OUT:
                run_state = RunState.TIMEOUT
            elif has_partial_collection(result.snapshot):
                run_state = RunState.PARTIAL
            accepted = self.state.publish(self._generation, run_state, result=result)
            if not accepted:
                self.job.take_result()
            return
        if status.state is JobState.CANCELLED:
            self.job.take_result()
            self.state.publish(self._generation, RunState.CANCELLED)
            return
        if status.state is JobState.FAILED:
            self.state.publish(self._generation, RunState.FAILED, error_code=status.error_code)

    def export_result(self, filename: str) -> bool:
        result = self.state.result
        if result is None or self.active or self._closing or self._exporting:
            self.state.notice.emit("No completed result is available for export right now.")
            return False
        worker = ExportWorker(result, filename)
        worker.signals.succeeded.connect(self._export_succeeded)
        worker.signals.failed.connect(self._export_failed)
        self._exporting = True
        self.state.exporting = True
        self.state.run_changed.emit()
        self._pool.start(worker)
        return True

    def _export_succeeded(self) -> None:
        self._exporting = False
        self.state.exporting = False
        self.export_finished.emit(True, "")
        self.state.run_changed.emit()
        self._check_closed()

    def _export_failed(self, code: str) -> None:
        self._exporting = False
        self.state.exporting = False
        self.export_finished.emit(False, code)
        self.state.run_changed.emit()
        self._check_closed()

    def request_close(self) -> None:
        """Cooperatively close; never terminate a QThread or block the event loop."""
        if self._closing:
            return
        self._closing = True
        self.state.closing = True
        self.job.close()
        if self.active:
            self.state.set_running("cancelling")
        self._timer.start()
        self._check_closed()

    def _check_closed(self) -> None:
        if not self._closing or self._exporting:
            return
        if self.job.wait(0) and self._pool.waitForDone(0):
            self._timer.stop()
            self.close_ready.emit()
