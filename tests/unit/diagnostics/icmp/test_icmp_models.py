from network_diagnostic.common.models import ExecutionStatus
from network_diagnostic.diagnostics.icmp.models import PacketLossStatus, PingResult


def test_ping_result_preserves_measurement_fields_and_execution_status():
    result = PingResult(
        target="internet", execution_status=ExecutionStatus.COMPLETED,
        packets_sent=3, packets_received=2, packet_loss_percent=33.3333,
        min_rtt_ms=10.0, avg_rtt_ms=15.0, max_rtt_ms=20.0, mdev_ms=5.0,
        reachable=True, raw_output="ping output",
        packet_loss_status=PacketLossStatus.PARTIAL_LOSS,
        latency_analysis="OK", rtt_range_analysis="Good",
    )

    assert result.target == "internet"
    assert result.execution_status is ExecutionStatus.COMPLETED
    assert (result.packets_sent, result.packets_received, result.packet_loss_percent) == (3, 2, 33.3333)
    assert (result.min_rtt_ms, result.avg_rtt_ms, result.max_rtt_ms, result.mdev_ms) == (10.0, 15.0, 20.0, 5.0)
    assert result.reachable is True
    assert result.raw_output == "ping output"
    assert result.packet_loss_status is PacketLossStatus.PARTIAL_LOSS
    assert result.latency_analysis == "OK"
    assert result.rtt_range_analysis == "Good"
    assert result.error is None


def test_ping_result_defaults_do_not_invent_measurements_or_reachability():
    result = PingResult(target="gateway")

    assert result.execution_status is ExecutionStatus.FAILED
    assert (result.packets_sent, result.packets_received, result.packet_loss_percent) == (None, None, None)
    assert (result.min_rtt_ms, result.avg_rtt_ms, result.max_rtt_ms, result.mdev_ms) == (None, None, None, None)
    assert result.reachable is None
    assert result.raw_output == ""
    assert result.packet_loss_status is PacketLossStatus.UNAVAILABLE
    assert result.latency_analysis is None
    assert result.rtt_range_analysis is None
    assert result.error is None


def test_ping_result_distinguishes_zero_measurements_from_missing_values():
    result = PingResult(
        packets_sent=3, packets_received=0, packet_loss_percent=100.0,
        min_rtt_ms=0.0, avg_rtt_ms=0.0, max_rtt_ms=0.0, mdev_ms=0.0,
        execution_status=ExecutionStatus.COMPLETED, reachable=False,
    )

    assert result.packets_received == 0
    assert result.reachable is False
    assert result.min_rtt_ms == 0.0
    assert result.avg_rtt_ms == 0.0
    assert result.max_rtt_ms == 0.0
    assert result.mdev_ms == 0.0


def test_timeout_result_keeps_partial_output_without_claiming_completion():
    result = PingResult(
        target="internet", execution_status=ExecutionStatus.TIMEOUT,
        raw_output="partial reply", error="ping timed out",
    )

    assert result.execution_status is ExecutionStatus.TIMEOUT
    assert result.raw_output == "partial reply"
    assert result.error == "ping timed out"
    assert result.reachable is None
    assert result.packets_received is None
