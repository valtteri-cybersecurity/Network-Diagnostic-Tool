"""Phase 14C.3 regression tests: snapshot time budget and partial completion."""

from datetime import datetime, timedelta, timezone
from unittest.mock import Mock

import pytest

from network_diagnostic import diagnostic_service
from network_diagnostic.common.exceptions import ValidationError
from network_diagnostic.common.models import ExecutionStatus
from network_diagnostic.snapshot import collector as snapshot_collector
from network_diagnostic.snapshot.models import (
    CollectionIssue, CollectionResult, MAX_SNAPSHOT_TIME_BUDGET_SECONDS, is_valid_time_budget,
)
from network_diagnostic.snapshot.status import (
    COLLECTION_ISSUE_MESSAGES, CollectionStatus, SKIPPED_ISSUE_CODES, TIMEOUT_ISSUE_CODES,
)


S = CollectionStatus


BASE_TIME = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)


EXHAUSTED = "time_budget_exhausted"


INTERRUPTED = "time_budget_interrupted"


def test_maximum_budget_constant_is_600_seconds():
    assert MAX_SNAPSHOT_TIME_BUDGET_SECONDS == 600


def test_invalid_budget_does_not_read_the_clock(monkeypatch):
    clock = Mock(return_value=1.0)
    monkeypatch.setattr(snapshot_collector, "_monotonic", clock)

    with pytest.raises(ValidationError):
        diagnostic_service.collect_diagnostic_snapshot(time_budget=0)

    clock.assert_not_called()


def test_budget_codes_have_messages_and_belong_to_their_groups():
    assert EXHAUSTED in COLLECTION_ISSUE_MESSAGES
    assert INTERRUPTED in COLLECTION_ISSUE_MESSAGES
    assert INTERRUPTED in TIMEOUT_ISSUE_CODES
    assert "command_timeout" in TIMEOUT_ISSUE_CODES
    assert EXHAUSTED in SKIPPED_ISSUE_CODES
    assert ExecutionStatus.SKIPPED.value == "skipped"


@pytest.mark.parametrize("value, valid", [
    (1, True), (600, True), (1e-9, True), (0, False), (601, False), (True, False), (None, False),
    (float("nan"), False), (float("inf"), False), ("5", False),
])
def test_is_valid_time_budget(value, valid):
    assert is_valid_time_budget(value) is valid


def collection_result(status, code, field=None, with_timing=True):
    timing = {}
    if with_timing:
        timing = {
            "started_at": BASE_TIME, "finished_at": BASE_TIME + timedelta(seconds=1), "duration_seconds": 1.0,
        }
    return CollectionResult(
        operation_id="dns.query", source="system_resolver", target="example.com", status=status,
        issues=(CollectionIssue(code, COLLECTION_ISSUE_MESSAGES[code], field),), **timing,
    )


@pytest.mark.parametrize("status, code, timing", [
    (S.NOT_COLLECTED, EXHAUSTED, False), (S.NOT_COLLECTED, "not_requested", False),
    (S.TIMEOUT, INTERRUPTED, True), (S.TIMEOUT, "command_timeout", True),
    (S.TIMEOUT, EXHAUSTED, True), (S.UNAVAILABLE, EXHAUSTED, True), (S.FAILED, EXHAUSTED, True),
    (S.FAILED, INTERRUPTED, True),
])
def test_collection_results_accept_the_budget_codes_for_their_statuses(status, code, timing):
    result = collection_result(status, code, with_timing=timing)

    assert result.status is status


@pytest.mark.parametrize("status, code, timing", [
    (S.COMPLETED, EXHAUSTED, True), (S.UNSUPPORTED, EXHAUSTED, False), (S.NOT_COLLECTED, INTERRUPTED, False),
    (S.UNAVAILABLE, INTERRUPTED, True),
])
def test_collection_results_reject_budget_codes_that_do_not_fit_the_status(status, code, timing):
    with pytest.raises(ValueError):
        collection_result(status, code, with_timing=timing)


def test_not_collected_results_never_have_timing():
    with pytest.raises(ValueError):
        collection_result(S.NOT_COLLECTED, EXHAUSTED, with_timing=True)
