"""DNS queries, address lookups and the local resolver configuration."""

import errno
import os
import stat

from network_diagnostic.common.exceptions import (
    CommandError, CommandTimeoutError, ParsingError, TimeBudgetExhaustedError,
    diagnostic_error_code,
)
from network_diagnostic.common.models import ExecutionStatus
from network_diagnostic.common.validation import validate_host
from network_diagnostic.diagnostics.dns.models import (
    AddressFamilyResult, DnsAddressResult, DnsConfiguration, DnsLatencyResult, DnsQueryResult,
    RESOLV_CONF_LINK_TARGETS, RESOLV_CONF_PATH, SYSTEMD_RESOLVED_FILES,
)
from network_diagnostic.diagnostics.dns.parser import (
    parse_dig_output, parse_getent_addresses, parse_getent_family_addresses, parse_getent_hosts,
    parse_resolv_conf, parse_resolvectl_dns,
)
from network_diagnostic.infrastructure import file_reader
from network_diagnostic.infrastructure.command_runner import CommandResult, run_command
from network_diagnostic.infrastructure.file_reader import (
    FileSizeLimitError, UnsafeFileError, open_regular, read_and_close,
)

DEFAULT_DNS_HOSTNAME = "google.com"
ADDRESS_LOOKUP_HOSTNAMES = ("google.com", "wikipedia.com", "example.com", "yle.fi")


DIG_NO_REPLY = 9


def dns_run(site: str, deadline=None) -> CommandResult:
    validate_host(site)
    return run_command(
        ["getent", "hosts", site],
        allowed_codes=(0, 2), deadline=deadline,
    )


def ipv_check(site: str) -> DnsAddressResult:
    """Legacy all-or-nothing lookup: a failure of either family raises.

    Kept for existing callers. New code uses lookup_addresses(), which keeps
    the result of one family when the other fails.
    """
    validate_host(site)
    addresses = DnsAddressResult(hostname=site, execution_status=ExecutionStatus.COMPLETED)

    for address_list, database, version in (
        (addresses.ipv4_addresses, "ahostsv4", 4),
        (addresses.ipv6_addresses, "ahostsv6", 6),
    ):
        result = run_command(
            ["getent", database, site],
            allowed_codes=(0, 2)
        )

        if result.return_code != 0:
            continue

        address_list.extend(parse_getent_addresses(result.stdout, version))

    return addresses


def lookup_address_family(site: str, version: int, deadline=None) -> AddressFamilyResult:
    """Look up the addresses of one IP version (4 or 6) with getent.

    getent exit code 2 (name not found for this family) and empty output are a
    completed lookup with an empty list. They do not prove NXDOMAIN or an IPv6
    network problem. Expected command and parsing errors become a FAILED or
    TIMEOUT result with a controlled error_code; programming errors propagate.
    When the optional time.monotonic() deadline has passed before getent starts,
    the family is SKIPPED (not a failed lookup). The caller validates the
    hostname first.
    """
    database = "ahostsv4"
    if version == 6:
        database = "ahostsv6"

    try:
        result = run_command(["getent", database, site], allowed_codes=(0, 2), deadline=deadline)
        addresses = []
        if result.return_code == 0:
            addresses = parse_getent_family_addresses(result.stdout, version)
    except TimeBudgetExhaustedError as error:
        return AddressFamilyResult(
            family=version, execution_status=ExecutionStatus.SKIPPED,
            error_code=diagnostic_error_code(error), error=str(error),
        )
    except CommandTimeoutError as error:
        return AddressFamilyResult(
            family=version, execution_status=ExecutionStatus.TIMEOUT,
            error_code=diagnostic_error_code(error), error=str(error),
        )
    except (CommandError, ParsingError) as error:
        return AddressFamilyResult(
            family=version, execution_status=ExecutionStatus.FAILED,
            error_code=diagnostic_error_code(error), error=str(error),
        )

    return AddressFamilyResult(family=version, execution_status=ExecutionStatus.COMPLETED, addresses=addresses)


def lookup_addresses(site: str, deadline=None) -> DnsAddressResult:
    """Look up IPv4 and then IPv6 addresses; each family succeeds or fails on its own.

    The legacy address lists hold the addresses of the completed families.
    execution_status is COMPLETED when both families completed. Otherwise it
    is TIMEOUT when every failed family timed out and FAILED in other cases,
    and error and error_code describe the first failed family. Families that
    were SKIPPED because the time budget ran out do not count as failures: when
    every family that did not complete was SKIPPED, the status is SKIPPED, and
    the legacy lists still hold the addresses of a completed family.
    Raises ValidationError for an invalid hostname before any command runs.
    """
    validate_host(site)
    ipv4 = lookup_address_family(site, 4, deadline)
    ipv6 = lookup_address_family(site, 6, deadline)

    result = DnsAddressResult(hostname=site, execution_status=ExecutionStatus.COMPLETED, ipv4=ipv4, ipv6=ipv6)
    if ipv4.addresses is not None:
        result.ipv4_addresses = list(ipv4.addresses)
    if ipv6.addresses is not None:
        result.ipv6_addresses = list(ipv6.addresses)

    failed = []
    for family in (ipv4, ipv6):
        if family.execution_status is not ExecutionStatus.COMPLETED:
            failed.append(family)
    if not failed:
        return result

    attempted_failures = []
    for family in failed:
        if family.execution_status is not ExecutionStatus.SKIPPED:
            attempted_failures.append(family)

    if not attempted_failures:
        result.execution_status = ExecutionStatus.SKIPPED
    else:
        result.execution_status = ExecutionStatus.TIMEOUT
        for family in attempted_failures:
            if family.execution_status is not ExecutionStatus.TIMEOUT:
                result.execution_status = ExecutionStatus.FAILED
    result.error = failed[0].error
    result.error_code = failed[0].error_code
    return result


def dns_query(site: str, deadline=None) -> DnsQueryResult:
    result = dns_run(site, deadline)

    address = None
    if result.return_code == 0:
        try:
            address = parse_getent_hosts(result.stdout)
        except ParsingError as error:
            return DnsQueryResult(
                hostname=site, execution_status=ExecutionStatus.FAILED, error=str(error),
                error_code="parsing_failed",
            )

    return DnsQueryResult(
        hostname=site, execution_status=ExecutionStatus.COMPLETED,
        resolved=address is not None, ip_address=address,
    )


def dns_latency(site: str, deadline=None) -> DnsLatencyResult:
    validate_host(site)
    # -r stops dig from reading a .digrc file. -q makes dig treat valid
    # single-label names such as IN or A as the query name.
    # Exit code 9 means that no DNS server replied. It is a measurement result,
    # not a failure of dig itself, so the name's resolution remains unknown.
    result = run_command(
        ["dig", "-r", "+time=3", "+tries=1", "+stats", "-q", site],
        allowed_codes=(0, DIG_NO_REPLY), deadline=deadline,
    )

    if result.return_code == DIG_NO_REPLY:
        status = ExecutionStatus.FAILED
        # dig versions differ in whether this message goes to stdout or stderr.
        if "timed out" in result.stdout + result.stderr:
            status = ExecutionStatus.TIMEOUT
        # dns_no_response is a network observation, not a runner timeout,
        # although the legacy execution status may be TIMEOUT.
        return DnsLatencyResult(
            hostname=site, execution_status=status, error="No reply from DNS server",
            error_code="dns_no_response",
        )

    try:
        return parse_dig_output(result.stdout, site)
    except ParsingError as error:
        return DnsLatencyResult(
            hostname=site, execution_status=ExecutionStatus.FAILED, error=str(error),
            error_code="parsing_failed",
        )


# resolv.conf files are small; 64 KiB is far above normal use.
MAX_RESOLV_CONF_BYTES = 64 * 1024


def _resolv_conf_path() -> str:
    """Return the file to read: resolv.conf itself, or one accepted link target.

    Only one level of symbolic link is followed, and only to a well-known
    resolver file. The check is lexical (os.path.abspath): links in the parent
    directories of the target are followed, and only the final component is
    opened without following links.
    """
    path = RESOLV_CONF_PATH
    if not stat.S_ISLNK(os.lstat(path).st_mode):
        return path
    link = os.readlink(path)
    resolved = os.path.abspath(os.path.join(os.path.dirname(path), link))
    if resolved not in RESOLV_CONF_LINK_TARGETS:
        raise UnsafeFileError
    return resolved


# The kernel truncates process names (comm) to 15 characters.
_RESOLVED_PROCESS_NAME = "systemd-resolve"
_MAX_COMM_BYTES = 64
_PROC_PATH = "/proc"


def is_systemd_resolved_running() -> bool:
    """Return True when a process named systemd-resolved is visible in /proc.

    This only reads /proc and cannot start anything. It is checked before
    `resolvectl dns`, because a D-Bus call can activate a stopped
    systemd-resolved service, and a diagnostic must not change the system.
    A process outside the visible PID namespace (for example in a container)
    is not seen. Unreadable entries, including processes that exit during the
    scan, are skipped.
    """
    try:
        names = os.listdir(_PROC_PATH)
    except OSError:
        return False
    for name in names:
        if not name.isdigit():
            continue
        try:
            descriptor = os.open(os.path.join(_PROC_PATH, name, "comm"), os.O_RDONLY | os.O_CLOEXEC)
            comm = read_and_close(descriptor, _MAX_COMM_BYTES)
        except (OSError, FileSizeLimitError, UnicodeDecodeError):
            continue
        if comm.strip() == _RESOLVED_PROCESS_NAME:
            return True
    return False


def read_resolv_conf() -> tuple[str, str]:
    """Return (text, source path) of resolv.conf, read safely and bounded.

    The path is fixed by the program. Raises FileNotFoundError (also for a
    broken link), PermissionError, UnsafeFileError, FileSizeLimitError,
    UnicodeDecodeError or another OSError. The file is opened non-blocking and
    checked through its open descriptor, so a FIFO or device is rejected
    without waiting. The text is one bounded read of one descriptor; a file
    replaced during the read is not detected.
    """
    path = _resolv_conf_path()
    return read_and_close(open_regular(path), MAX_RESOLV_CONF_BYTES), path


def _file_error_code(error: Exception) -> str:
    """Return the controlled code of an expected error from reading resolv.conf."""
    if isinstance(error, FileNotFoundError):
        return "file_missing"
    if isinstance(error, PermissionError):
        return "file_permission_denied"
    if isinstance(error, file_reader.UnsafeFileError):
        return "file_unsafe"
    if isinstance(error, file_reader.FileSizeLimitError):
        return "file_too_large"
    if isinstance(error, UnicodeDecodeError):
        return "file_invalid_encoding"
    if isinstance(error, OSError) and error.errno == errno.ELOOP:
        return "file_unsafe"
    return "file_read_failed"


def get_dns_configuration(deadline=None) -> DnsConfiguration:
    """Return the local DNS configuration without sending any DNS query.

    resolv.conf is read first. Only when it is a systemd-resolved file and a
    systemd-resolved process is already running is `resolvectl dns` run, with
    the optional time.monotonic() deadline, so the diagnostic never starts the
    service through D-Bus activation. When the process is not seen, the code is
    "dependency_unavailable". A failure keeps the resolv.conf observations and
    is recorded in resolver_servers_error_code. A failed resolv.conf read is
    recorded in resolv_conf_error_code. Programming errors propagate.
    """
    try:
        text, source = read_resolv_conf()
    except (
        OSError, UnicodeDecodeError, file_reader.UnsafeFileError, file_reader.FileSizeLimitError,
    ) as error:
        return DnsConfiguration(resolv_conf_error_code=_file_error_code(error))

    configuration = parse_resolv_conf(text)
    configuration.resolv_conf_source = source
    if source not in SYSTEMD_RESOLVED_FILES:
        return configuration
    if not is_systemd_resolved_running():
        configuration.resolver_servers_error_code = "dependency_unavailable"
        return configuration

    try:
        result = run_command(["resolvectl", "dns"], deadline=deadline)
        global_servers, link_servers, unsupported = parse_resolvectl_dns(result.stdout)
    except (CommandError, ParsingError) as error:
        configuration.resolver_servers_error_code = diagnostic_error_code(error)
        return configuration

    configuration.global_servers = global_servers
    configuration.link_servers = link_servers
    configuration.unsupported_server_count = unsupported
    return configuration
