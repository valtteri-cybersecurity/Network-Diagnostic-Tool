"""Ping results."""

from dataclasses import dataclass
from enum import Enum
from typing import Optional

from network_diagnostic.common.models import ExecutionStatus

class PacketLossStatus(Enum):
    UNAVAILABLE = "unavailable"
    NO_LOSS = "no_loss"
    PARTIAL_LOSS = "partial_loss"
    TOTAL_LOSS = "total_loss"
    INVALID = "invalid"


@dataclass
class PingResult:
    target: str = ""
    execution_status: ExecutionStatus = ExecutionStatus.FAILED
    packets_sent: Optional[int] = None
    packets_received: Optional[int] = None
    packet_loss_percent: Optional[float] = None
    min_rtt_ms: Optional[float] = None
    avg_rtt_ms: Optional[float] = None
    max_rtt_ms: Optional[float] = None
    mdev_ms: Optional[float] = None
    reachable: Optional[bool] = None
    error: Optional[str] = None
    raw_output: str = ""
    packet_loss_status: PacketLossStatus = PacketLossStatus.UNAVAILABLE
    latency_analysis: Optional[str] = None
    rtt_range_analysis: Optional[str] = None
    # Ping summary error events (`+N errors`), including ICMP and local errors.
    # None means the count is unavailable. The count is independent of Echo Reply loss.
    icmp_errors: Optional[int] = None
    # Controlled code (a COLLECTION_ISSUE_MESSAGES key) of a technical failure.
    # None for a completed measurement, including total packet loss.
    error_code: Optional[str] = None
    # IP version of the destination recorded by ping, or None when unknown.
    address_family: Optional[int] = None
