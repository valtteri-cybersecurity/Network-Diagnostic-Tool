"""Packet loss, latency and jitter analysis of ping results."""

from typing import Optional

from network_diagnostic.common.validation import check_latency
from network_diagnostic.diagnostics.icmp.models import PacketLossStatus, PingResult

def ping_latency_analyzation(result: PingResult) -> str:
    average_latency = result.avg_rtt_ms
    check_latency(average_latency)

    if average_latency < 1:
        return "Excellent"
    elif average_latency < 10:
        return "Good"
    elif average_latency < 30:
        return "OK"
    elif average_latency < 60:
        return "Warning"
    else:
        return "Poor"


def analyze_packet_loss(loss: Optional[float]) -> PacketLossStatus:
    if loss is None:
        return PacketLossStatus.UNAVAILABLE
    if loss == 100:
        return PacketLossStatus.TOTAL_LOSS
    if loss == 0:
        return PacketLossStatus.NO_LOSS
    if 0 < loss < 100:
        return PacketLossStatus.PARTIAL_LOSS
    return PacketLossStatus.INVALID


def analyze_jitter(minimum, maximum):
    check_latency(minimum)
    check_latency(maximum)
    if minimum > maximum:
        raise ValueError("RTT range requires minimum <= maximum")

    rtt_range = maximum - minimum

    if rtt_range < 5:
        return "Excellent"
    elif rtt_range < 20:
        return "Good"
    elif rtt_range < 50:
        return "Warning"
    else:
        return "Unstable"
