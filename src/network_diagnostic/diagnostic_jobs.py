"""Toolkit-independent ownership and lifecycle for one GUI diagnostic job."""

from dataclasses import dataclass
from enum import Enum
from threading import Lock, Thread

from network_diagnostic.common.deadline import MAX_TIME_BUDGET_SECONDS, validate_time_budget
from network_diagnostic.common.exceptions import CollectionCancelledError, ValidationError
from network_diagnostic.common.validation import MAX_DIAGNOSTIC_TARGETS
from network_diagnostic.diagnostic_service import (
    AnalysisReport, DiagnosticSnapshot, analyze_snapshot, collect_diagnostic_snapshot,
)


class JobState(Enum):
    IDLE = "idle"
    COLLECTING = "collecting"
    ANALYZING = "analyzing"
    CANCELLING = "cancelling"
    COMPLETED = "completed"
    TIMED_OUT = "timed_out"
    CANCELLED = "cancelled"
    FAILED = "failed"


_ACTIVE = (JobState.COLLECTING, JobState.ANALYZING, JobState.CANCELLING)


@dataclass(frozen=True)
class JobStatus:
    state: JobState
    error_code: str | None = None


@dataclass(frozen=True)
class JobResult:
    """The snapshot is transferred to one caller. The report is immutable."""

    snapshot: DiagnosticSnapshot
    report: AnalysisReport


def _capture_options(options: dict) -> dict:
    captured = {}
    for name, value in options.items():
        if name == "cancel_requested":
            raise ValidationError("the job owns collection cancellation")
        if name in ("ping_targets", "address_hostnames"):
            if type(value) not in (list, tuple):
                raise ValidationError("targets must be a list or tuple of strings")
            value = tuple(value[:MAX_DIAGNOSTIC_TARGETS + 1])
            if len(value) > MAX_DIAGNOSTIC_TARGETS:
                raise ValidationError("targets must contain at most four strings")
            for target in value:
                if type(target) is not str:
                    raise ValidationError("targets must contain at most four strings")
        elif type(value) not in (str, bool):
            raise ValidationError("snapshot options must be strings or booleans")
        captured[name] = value
    return captured


class DiagnosticJob:
    """Own one background worker per GUI session. Poll from the GUI thread.

    Cancellation is cooperative between collection operations and job phases.
    An in-flight operation owns its command cleanup and finite time budget. Once analysis has started,
    cancellation waits for it to finish and discards the result.
    """

    def __init__(self) -> None:
        self._lock = Lock()
        self._status = JobStatus(JobState.IDLE)
        self._worker: Thread | None = None
        self._result: JobResult | None = None
        self._closed = False

    def start(self, *, time_budget: float = 30, **snapshot_options) -> None:
        """Start a new job. Active or closed controllers reject the request."""
        validate_time_budget(time_budget)
        options = _capture_options(snapshot_options)
        with self._lock:
            if self._closed or self._status.state in _ACTIVE:
                raise RuntimeError("diagnostic job is closed or busy")
            self._result = None
            self._status = JobStatus(JobState.COLLECTING)
            worker = Thread(target=self._work, args=(time_budget, options), name="network-diagnostics", daemon=False)
            try:
                worker.start()
            except RuntimeError:
                self._worker = None
                self._status = JobStatus(JobState.FAILED, "worker_start_failed")
                return
            self._worker = worker

    def poll(self) -> JobStatus:
        """Return the current phase or terminal state without blocking on the worker."""
        with self._lock:
            return self._status

    def cancel(self) -> bool:
        """Request cancellation of an active run without waiting."""
        with self._lock:
            if self._status.state not in _ACTIVE:
                return False
            self._status = JobStatus(JobState.CANCELLING)
            return True

    def close(self) -> None:
        """Prevent future starts and request cancellation of any active run."""
        with self._lock:
            self._closed = True
            if self._status.state in _ACTIVE:
                self._status = JobStatus(JobState.CANCELLING)

    def wait(self, timeout: float = 0) -> bool:
        """Wait up to timeout seconds for the current worker. Zero only checks."""
        if type(timeout) not in (int, float) or not 0 <= timeout <= MAX_TIME_BUDGET_SECONDS:
            raise ValidationError("wait timeout must be between zero and 600 seconds")
        with self._lock:
            worker = self._worker
        if worker is None:
            return True
        worker.join(timeout)
        return not worker.is_alive()

    def take_result(self) -> JobResult | None:
        """Transfer a completed or budget-limited result at most once."""
        with self._lock:
            result = self._result
            self._result = None
            return result

    def _work(self, budget: float, options: dict) -> None:
        try:
            if self._at_boundary(JobState.COLLECTING):
                return
            snapshot = collect_diagnostic_snapshot(
                time_budget=budget, cancel_requested=self._cancel_requested, **options,
            )
            if self._at_boundary(JobState.ANALYZING):
                return
            report = analyze_snapshot(snapshot)
        except CollectionCancelledError:
            self._finish(JobStatus(JobState.CANCELLED))
            return
        except ValidationError:
            self._finish(JobStatus(JobState.FAILED, "invalid_request"))
            return
        except Exception:
            self._finish(JobStatus(JobState.FAILED, "diagnostic_failed"))
            return

        state = JobState.COMPLETED
        if snapshot.time_budget_exhausted:
            state = JobState.TIMED_OUT
        self._finish(JobStatus(state), JobResult(snapshot, report))

    def _cancel_requested(self) -> bool:
        with self._lock:
            return self._status.state is JobState.CANCELLING

    def _at_boundary(self, state: JobState) -> bool:
        with self._lock:
            if self._status.state is JobState.CANCELLING:
                self._status = JobStatus(JobState.CANCELLED)
                return True
            self._status = JobStatus(state)
            return False

    def _finish(self, status: JobStatus, result: JobResult | None = None) -> None:
        with self._lock:
            if self._status.state is JobState.CANCELLING:
                self._status = JobStatus(JobState.CANCELLED)
                return
            self._result = result
            self._status = status
