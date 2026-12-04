"""Central GUI-owned application state; no collection or system operations."""

from enum import Enum

from PySide6.QtCore import QObject, Signal

from network_diagnostic.diagnostic_jobs import JobResult


class RunState(Enum):
    IDLE = "idle"
    RUNNING = "running"
    COMPLETED = "completed"
    PARTIAL = "partial"
    CANCELLED = "cancelled"
    TIMEOUT = "timeout"
    FAILED = "failed"


class ApplicationState(QObject):
    """Own the one current result on the GUI thread.

    The controller transfers each JobResult here at most once. Views receive
    read-only references to immutable reports and GUI-owned snapshots; no view
    starts work or mutates collection data.
    """

    run_changed = Signal()
    result_changed = Signal()
    notice = Signal(str)

    def __init__(self) -> None:
        super().__init__()
        self.run_state = RunState.IDLE
        self.phase = "idle"
        self.error_code = None
        self.generation = 0
        self._result = None
        self.closing = False
        self.exporting = False

    @property
    def result(self) -> JobResult | None:
        return self._result

    @property
    def snapshot(self):
        if self._result is None:
            return None
        return self._result.snapshot

    @property
    def report(self):
        if self._result is None:
            return None
        return self._result.report

    @property
    def active(self) -> bool:
        return self.run_state is RunState.RUNNING

    def begin(self, generation: int) -> None:
        self.generation = generation
        self._result = None
        self.error_code = None
        self.result_changed.emit()
        self.set_running("collection")

    def set_running(self, phase: str) -> None:
        self.phase = phase
        self.run_state = RunState.RUNNING
        self.run_changed.emit()

    def publish(self, generation: int, run_state: RunState, result=None, error_code=None) -> bool:
        """Accept only the current run; stale results are discarded by the caller."""
        if generation != self.generation:
            return False
        self.run_state = run_state
        self.phase = run_state.value
        self.error_code = error_code
        self._result = result
        self.result_changed.emit()
        self.run_changed.emit()
        return True

    def clear_result(self) -> None:
        self._result = None
        self.result_changed.emit()
