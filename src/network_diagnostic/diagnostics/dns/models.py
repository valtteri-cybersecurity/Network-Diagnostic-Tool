"""DNS query, latency, address lookup and resolver configuration results."""

from dataclasses import dataclass, field
from typing import Optional

from network_diagnostic.common.models import ExecutionStatus
from network_diagnostic.common.validation import ASCII_DIGITS, ASCII_LETTERS, has_only_characters

@dataclass
class DnsQueryResult:
    hostname: str = ""
    execution_status: ExecutionStatus = ExecutionStatus.FAILED
    resolved: Optional[bool] = None
    ip_address: Optional[str] = None
    error: Optional[str] = None
    error_code: Optional[str] = None


@dataclass
class DnsLatencyResult:
    hostname: str = ""
    execution_status: ExecutionStatus = ExecutionStatus.FAILED
    dns_status: Optional[str] = None
    resolved: Optional[bool] = None
    dns_latency_ms: Optional[float] = None
    answer_count: Optional[int] = None
    error: Optional[str] = None
    # Filled by the service layer only when a latency was measured.
    latency_analysis: Optional["LatencyAnalysis"] = None
    error_code: Optional[str] = None


@dataclass
class AddressFamilyResult:
    """The address lookup of one IP version (4 or 6), independent of the other.

    A COMPLETED lookup has an address list, which may be empty: an empty list
    is an observation, not a failure. A FAILED, TIMEOUT or SKIPPED (not started
    because the time budget ran out) lookup has addresses=None, a controlled
    error_code and optional legacy error text.
    """
    family: int = 4
    execution_status: ExecutionStatus = ExecutionStatus.FAILED
    addresses: Optional[list[str]] = None
    error_code: Optional[str] = None
    error: Optional[str] = None


@dataclass
class DnsAddressResult:
    """IPv4 and IPv6 addresses of one hostname.

    ipv4 and ipv6 hold the independent family results; None means that the
    family was not looked up (for example, a result built by older code).
    The legacy address lists contain the addresses of the completed families.
    execution_status is COMPLETED only when every looked-up family completed.
    """
    hostname: str = ""
    execution_status: ExecutionStatus = ExecutionStatus.FAILED
    ipv4_addresses: list[str] = field(default_factory=list)
    ipv6_addresses: list[str] = field(default_factory=list)
    error: Optional[str] = None
    error_code: Optional[str] = None
    ipv4: Optional[AddressFamilyResult] = None
    ipv6: Optional[AddressFamilyResult] = None


@dataclass
class LatencyAnalysis:
    latency_ms: float
    status: str


# resolv.conf (phase 14C.5). The program reads only RESOLV_CONF_PATH; when it
# is a symbolic link, only these well-known resolver files are accepted.
RESOLV_CONF_PATH = "/etc/resolv.conf"
RESOLV_CONF_LINK_TARGETS = (
    "/run/systemd/resolve/stub-resolv.conf",
    "/run/systemd/resolve/resolv.conf",
    "/usr/lib/systemd/resolv.conf",
    "/lib/systemd/resolv.conf",
    "/run/NetworkManager/resolv.conf",
    "/run/NetworkManager/no-stub-resolv.conf",
    "/run/resolvconf/resolv.conf",
    "/run/netconfig/resolv.conf",
    "/run/connman/resolv.conf",
)
RESOLV_CONF_SOURCES = (RESOLV_CONF_PATH,) + RESOLV_CONF_LINK_TARGETS
# Files written by systemd-resolved. Only then is `resolvectl dns` asked; the
# file alone does not prove that systemd-resolved is running.
SYSTEMD_RESOLVED_FILES = (
    "/run/systemd/resolve/stub-resolv.conf",
    "/run/systemd/resolve/resolv.conf",
    "/usr/lib/systemd/resolv.conf",
    "/lib/systemd/resolv.conf",
)


def is_valid_search_domain(value: object) -> bool:
    """Accept a resolver search domain: dot-separated labels, optional final dot.

    Labels may contain letters, digits, "-" and "_" (used by internal
    domains), 1–63 characters each, at most 253 characters in total. This is
    not the host validator: a search domain is a configuration value.
    """
    if type(value) is not str or not 0 < len(value) <= 254:
        return False
    name = value
    if name.endswith("."):
        name = name[:-1]
    if not name or len(name) > 253:
        return False
    for label in name.split("."):
        if not 1 <= len(label) <= 63:
            return False
        if label.startswith("-") or label.endswith("-"):
            return False
        if not has_only_characters(label, ASCII_LETTERS + ASCII_DIGITS + "_-"):
            return False
    return True


@dataclass
class LinkDnsServers:
    """DNS servers that systemd-resolved reports for one interface."""
    interface_index: int = 0
    interface_name: str = ""
    servers: list[str] = field(default_factory=list)


@dataclass
class DnsConfiguration:
    """Local DNS configuration: resolv.conf and, optionally, systemd-resolved servers.

    resolv_conf_source is the file that was read (RESOLV_CONF_SOURCES).
    nameservers keeps the file order (glibc uses at most the first three).
    search_domains is the effective search list ("search" and "domain"
    replace each other; the last one wins). Invalid entries are counted in
    rejected_nameserver_count and rejected_search_count.

    global_servers and link_servers come from `resolvectl dns`. They are None
    when it was not asked (resolv.conf is not a systemd-resolved file) or
    failed. They show what systemd-resolved reports, not which server a single
    query uses. unsupported_server_count counts server entries with syntax that
    is not supported (for example a port or a "#name" suffix).

    resolv_conf_error_code and resolver_servers_error_code hold the controlled
    error codes of the failed parts; the snapshot copies them into issues.
    """
    resolv_conf_source: Optional[str] = None
    nameservers: Optional[list[str]] = None
    search_domains: Optional[list[str]] = None
    rejected_nameserver_count: int = 0
    rejected_search_count: int = 0
    global_servers: Optional[list[str]] = None
    link_servers: Optional[list[LinkDnsServers]] = None
    unsupported_server_count: int = 0
    resolv_conf_error_code: Optional[str] = None
    resolver_servers_error_code: Optional[str] = None
