"""Public GUI preparation interfaces exercise the real snapshot/report pipeline."""

from threading import Event
from unittest.mock import Mock

import pytest

from network_diagnostic import diagnostic_jobs, diagnostic_service
from network_diagnostic.common.exceptions import ValidationError
from network_diagnostic.diagnostic_jobs import DiagnosticJob, JobState

NO_COMMANDS = {
    "ping_targets": (), "address_hostnames": (), "include_routing": False, "include_interfaces": False,
    "include_listening_sockets": False, "include_dns_query": False, "include_dns_latency": False,
}


def test_background_job_exports_the_same_snapshot_and_report(subprocess_run):
    job = DiagnosticJob()
    assert job.poll().state is JobState.IDLE
    assert not job.cancel()
    assert job.wait()
    job.start(**NO_COMMANDS)
    assert job.wait(5)
    assert job.poll().state is JobState.COMPLETED
    result = job.take_result()
    assert result.report == diagnostic_service.analyze_snapshot(result.snapshot)
    report = diagnostic_service.report_to_dict(result.report)
    snapshot = diagnostic_service.snapshot_to_dict(result.snapshot, schema_version=2)
    assert report["snapshot_id"] == snapshot["snapshot_id"]
    assert job.take_result() is None
    subprocess_run.assert_not_called()


@pytest.mark.parametrize("phase", [JobState.COLLECTING, JobState.ANALYZING])
def test_cancellation_waits_for_the_owned_phase_and_discards_result(monkeypatch, phase):
    source = diagnostic_service.collect_diagnostic_snapshot(**NO_COMMANDS)
    report = diagnostic_service.analyze_snapshot(source)
    entered = Event()
    release = Event()

    def hold(value):
        entered.set()
        assert release.wait(5)
        return value

    def collect(**options):
        assert options["ping_targets"] == ()
        if phase is JobState.COLLECTING:
            return hold(source)
        return source

    def analyze(snapshot):
        assert snapshot is source
        if phase is JobState.ANALYZING:
            return hold(report)
        pytest.fail("analysis must not run after collection cancellation")

    monkeypatch.setattr(diagnostic_jobs, "collect_diagnostic_snapshot", collect)
    monkeypatch.setattr(diagnostic_jobs, "analyze_snapshot", analyze)
    job = DiagnosticJob()
    targets = []
    options = dict(NO_COMMANDS, ping_targets=targets)
    try:
        job.start(**options)
        targets.append("internet")
        assert entered.wait(5)
        assert job.poll().state is phase
        assert job.cancel()
        job.close()
        assert job.poll().state is JobState.CANCELLING
        assert not job.wait()
        with pytest.raises(RuntimeError):
            job.start()
    finally:
        release.set()
        assert job.wait(5)
    assert job.poll().state is JobState.CANCELLED
    assert job.take_result() is None


def test_active_job_cannot_be_replaced_and_finished_job_can_be_restarted(monkeypatch):
    entered = Event()
    release = Event()
    source = diagnostic_service.collect_diagnostic_snapshot(**NO_COMMANDS)

    def collect(**options):
        entered.set()
        assert release.wait(5)
        return source

    monkeypatch.setattr(diagnostic_jobs, "collect_diagnostic_snapshot", collect)
    job = DiagnosticJob()
    try:
        job.start()
        assert entered.wait(5)
        with pytest.raises(RuntimeError):
            job.start()
    finally:
        release.set()
        assert job.wait(5)
    assert job.take_result() is not None
    job.start()
    assert job.wait(5)
    assert job.poll().state is JobState.COMPLETED


def test_budget_exhaustion_publishes_partial_report(monkeypatch):
    source = diagnostic_service.collect_diagnostic_snapshot(**NO_COMMANDS, time_budget=1)
    source.time_budget_exhausted = True
    monkeypatch.setattr(diagnostic_jobs, "collect_diagnostic_snapshot", Mock(return_value=source))
    job = DiagnosticJob()
    job.start(time_budget=1)
    assert job.wait(5)
    assert job.poll().state is JobState.TIMED_OUT
    assert job.take_result().snapshot is source


@pytest.mark.parametrize("error, code", [(ValidationError("private"), "invalid_request"),
                                         (RuntimeError("private"), "diagnostic_failed")])
def test_worker_failures_expose_controlled_error_codes(monkeypatch, error, code):
    monkeypatch.setattr(diagnostic_jobs, "collect_diagnostic_snapshot", Mock(side_effect=error))
    job = DiagnosticJob()
    job.start()
    assert job.wait(5)
    assert job.poll() == diagnostic_jobs.JobStatus(JobState.FAILED, code)
    assert job.take_result() is None


def test_worker_start_failure(monkeypatch):
    thread = Mock()
    thread.start.side_effect = RuntimeError("thread unavailable")
    monkeypatch.setattr(diagnostic_jobs, "Thread", Mock(return_value=thread))
    job = DiagnosticJob()
    job.start()
    assert job.wait()
    assert job.poll() == diagnostic_jobs.JobStatus(JobState.FAILED, "worker_start_failed")


@pytest.mark.parametrize("options", [{"ping_targets": "localhost"}, {"ping_targets": ["localhost"] * 5},
                                    {"ping_targets": [None]}, {"include_routing": object()}, {"time_budget": None},
                                    {"cancel_requested": True}])
def test_invalid_options_cannot_start_a_worker(monkeypatch, options):
    worker = Mock()
    monkeypatch.setattr(diagnostic_jobs, "Thread", worker)
    with pytest.raises(ValidationError):
        DiagnosticJob().start(**options)
    worker.assert_not_called()


def test_wait_requires_a_small_finite_timeout():
    with pytest.raises(ValidationError):
        DiagnosticJob().wait(float("nan"))


def test_untrusted_display_values_are_plain_text_with_visible_controls():
    text = diagnostic_service.diagnostic_display_text("<b>Ä</b>\u202e\u200b\n\u2028\U000e0001\\u202E")
    assert text == "<b>Ä</b>\\u202E\\u200B\\u000A\\u2028\\U000E0001\\\\u202E"
    assert diagnostic_service.diagnostic_display_text("a" * 4097) == "a" * 4096 + "…"
    with pytest.raises(ValueError):
        diagnostic_service.diagnostic_display_text(object())


def test_cancel_requests_stop_following_operations_and_wait_for_active_command(monkeypatch, subprocess_run):
    from subprocess import CompletedProcess

    entered = Event()
    release = Event()

    def run(arguments, **options):
        if arguments == ["ip", "-4", "route"]:
            entered.set()
            assert release.wait(5)
        else:
            assert arguments == ["hostname"]
            return CompletedProcess(arguments, 0, "host\n", "")
        return CompletedProcess(arguments, 0, "", "")

    subprocess_run.side_effect = run
    options = dict(NO_COMMANDS, include_routing=True, include_interfaces=True)
    job = DiagnosticJob()
    try:
        job.start(**options)
        assert entered.wait(5)
        assert job.cancel()
        assert job.poll().state is JobState.CANCELLING
    finally:
        release.set()
        assert job.wait(5)
    assert job.poll().state is JobState.CANCELLED
    assert job.take_result() is None
    # Routing keeps its independent hostname read. The next operation (nmcli) never starts.
    assert subprocess_run.call_count == 2
    assert subprocess_run.call_args.args[0] == ["hostname"]


def test_snapshot_cancellation_before_any_operation(subprocess_run):
    with pytest.raises(diagnostic_service.CollectionCancelledError):
        diagnostic_service.collect_diagnostic_snapshot(cancel_requested=Mock(return_value=True), **NO_COMMANDS)
    subprocess_run.assert_not_called()


def test_invalid_snapshot_cancellation_callback(subprocess_run):
    with pytest.raises(ValidationError):
        diagnostic_service.collect_diagnostic_snapshot(cancel_requested=True, **NO_COMMANDS)
    subprocess_run.assert_not_called()


def test_job_cancelled_before_worker_entry_never_collects(monkeypatch):
    worker_factory = Mock()
    collect = Mock()
    monkeypatch.setattr(diagnostic_jobs, "Thread", worker_factory)
    monkeypatch.setattr(diagnostic_jobs, "collect_diagnostic_snapshot", collect)
    job = DiagnosticJob()
    job.start(ping_targets=["localhost"])
    assert job.cancel()
    worker = worker_factory.call_args.kwargs
    worker["target"](*worker["args"])
    assert job.poll().state is JobState.CANCELLED
    collect.assert_not_called()


def test_closing_an_idle_job_prevents_future_start():
    job = DiagnosticJob()
    job.close()
    with pytest.raises(RuntimeError):
        job.start()
