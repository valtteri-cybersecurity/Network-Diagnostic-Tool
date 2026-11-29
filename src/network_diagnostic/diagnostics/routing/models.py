"""Routing results."""

from dataclasses import dataclass, field
from typing import Optional

@dataclass
class RoutingSnapshot:
    """Hostname and default-route details with errors of the parts that failed.

    `routes` is None when the routing table could not be read and an empty list
    when it has no routes. `errors` maps a field name to its error message; a
    field with an error, or one depending on an unavailable routing table, is None.
    `error_codes` maps the same field names to controlled error codes.
    """
    hostname: Optional[str] = None
    interface: Optional[str] = None
    ip_address: Optional[str] = None
    gateway: Optional[str] = None
    routes: Optional[list[str]] = None
    errors: dict[str, str] = field(default_factory=dict)
    error_codes: dict[str, str] = field(default_factory=dict)
