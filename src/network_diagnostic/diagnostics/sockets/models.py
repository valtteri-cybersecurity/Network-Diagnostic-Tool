"""Listening socket results."""

from dataclasses import dataclass, field
from typing import Optional

@dataclass
class ListeningSocket:
    protocol: Optional[str] = None
    state: Optional[str] = None
    local_address: Optional[str] = None
    local_port: Optional[str] = None
    peer_address: Optional[str] = None
    peer_port: Optional[str] = None


@dataclass
class SocketCounts:
    tcp_count: int = 0
    udp_count: int = 0


@dataclass
class ServiceInfo:
    protocol: Optional[str] = None
    local_address: Optional[str] = None
    port: Optional[int] = None
    service_name: Optional[str] = None


@dataclass
class ListeningPortReport:
    """Listening TCP and unconnected UDP sockets from one `ss` run."""
    sockets: list[ListeningSocket] = field(default_factory=list)
    counts: SocketCounts = field(default_factory=SocketCounts)
    services: list[ServiceInfo] = field(default_factory=list)
