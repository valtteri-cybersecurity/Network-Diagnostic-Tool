"""Execution status shared by the diagnostic results."""

from enum import Enum

class ExecutionStatus(Enum):
    COMPLETED = "completed"
    FAILED = "failed"
    TIMEOUT = "timeout"
    # Not started because the shared time budget of a collection ran out.
    # Not a failed measurement.
    SKIPPED = "skipped"
