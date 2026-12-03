"""Controller rejection, polling, stale-result and cooperative-close branches."""

from unittest.mock import Mock

from network_diagnostic.diagnostic_jobs import JobState
from network_diagnostic.gui.state import RunState


def test_runtime_start_failure_and_inactive_cancel_are_controlled(qtbot, main_window):
    controller = main_window.controller
    fake_job = controller.job
    fake_job.failure = RuntimeError("closed")
    assert controller.start(time_budget=1) is False
    assert controller.cancel() is False
    assert main_window.state.run_state is RunState.IDLE


def test_cancel_rejection_and_cancelling_poll(qtbot, main_window):
    controller = main_window.controller
    main_window.state.set_running("collection")
    fake_job = controller.job
    fake_job.status = fake_job.status.__class__(JobState.COLLECTING)
    fake_job.cancel = Mock(return_value=False)
    assert controller.cancel() is False
    assert main_window.state.phase == "collection"

    fake_job.cancel = Mock(return_value=True)
    fake_job.status = fake_job.status.__class__(JobState.CANCELLING)
    assert controller.cancel() is True
    controller.poll()
    assert main_window.state.phase == "cancelling"
    fake_job.finish(JobState.CANCELLED)
    controller.poll()


def test_completed_without_owned_result_becomes_failed(qtbot, main_window):
    controller = main_window.controller
    assert controller.start(time_budget=1) is True
    controller.job.finish(JobState.COMPLETED)
    controller.poll()
    assert main_window.state.run_state is RunState.FAILED
    assert main_window.state.error_code == "result_unavailable"


def test_stale_result_is_discarded_without_overwriting_new_generation(qtbot, main_window, job_result):
    controller = main_window.controller
    assert controller.start(time_budget=1) is True
    main_window.state.generation = controller._generation + 1
    controller.job.finish(JobState.COMPLETED, result=job_result)
    controller.poll()
    assert main_window.state.result is None
    assert controller.job.result_taken is True
    main_window.state.generation = controller._generation
    controller.job.finish(JobState.CANCELLED)
    controller._handled_generation = 0
    controller.poll()


def test_export_rejections_and_failure_notification(qtbot, main_window):
    controller = main_window.controller
    notices = Mock()
    main_window.state.notice.connect(notices)
    assert controller.export_result("unused.json") is False
    notices.assert_called_once_with("No completed result is available for export right now.")

    finished = Mock()
    controller.export_finished.connect(finished)
    controller._export_failed("export_write_failed")
    finished.assert_called_once_with(False, "export_write_failed")
    assert controller.exporting is False


def test_close_is_idempotent_and_check_closed_handles_inactive_states(qtbot, app_state):
    from network_diagnostic.gui.controller import DiagnosticController
    from gui.conftest import FakeDiagnosticJob

    controller = DiagnosticController(app_state, FakeDiagnosticJob())
    close_ready = Mock()
    controller.close_ready.connect(close_ready)
    controller._check_closed()
    close_ready.assert_not_called()
    controller._closing = True
    controller._exporting = True
    controller._check_closed()
    close_ready.assert_not_called()
    controller._exporting = False
    controller._closing = False
    controller.request_close()
    controller.request_close()
    close_ready.assert_called_once_with()
    controller._timer.stop()
    controller._pool.waitForDone(1000)


def test_idle_terminal_poll_does_not_publish_a_result(qtbot, main_window):
    controller = main_window.controller
    controller._generation = 1
    controller.job.status = controller.job.status.__class__(JobState.IDLE)
    controller.poll()
    assert main_window.state.run_state is RunState.IDLE
    assert main_window.state.result is None
