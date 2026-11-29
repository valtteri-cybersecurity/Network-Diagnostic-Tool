"""Bounded, local Linux system information with no external commands."""

import errno
import os
import platform
import stat
import sys

from network_diagnostic.diagnostics.system.models import (
    SystemInfo, SystemInfoIssue, is_valid_distribution_id, is_valid_system_text,
)
from network_diagnostic.diagnostics.system.parser import RELEASE_FIELDS, parse_os_release
from network_diagnostic.infrastructure.file_reader import (
    FileSizeLimitError, UnsafeFileError, open_regular, read_and_close,
)

SYSTEM_OS_RELEASE = "/etc/os-release"
VENDOR_OS_RELEASE = "/usr/lib/os-release"
MAX_OS_RELEASE_BYTES = 64 * 1024


def _is_linux() -> bool:
    return sys.platform.startswith("linux")


def _system_release_path() -> str:
    """Allow the conventional link to the vendor file, with no further links."""
    path = os.fspath(SYSTEM_OS_RELEASE)
    if not stat.S_ISLNK(os.lstat(path).st_mode):
        return path
    link = os.readlink(path)
    resolved = os.path.abspath(os.path.join(os.path.dirname(path), link))
    vendor_path = os.path.abspath(VENDOR_OS_RELEASE)
    if resolved != vendor_path:
        raise UnsafeFileError
    return vendor_path


def _release_descriptor() -> int:
    try:
        path = _system_release_path()
        return open_regular(path)
    except FileNotFoundError:
        return open_regular(os.fspath(VENDOR_OS_RELEASE))


def _read_os_release() -> str:
    return read_and_close(_release_descriptor(), MAX_OS_RELEASE_BYTES)


def _release_fields(values: dict, issues: list[SystemInfoIssue]) -> None:
    try:
        text = _read_os_release()
    except FileNotFoundError:
        issues.append(SystemInfoIssue("os_release", "source_missing"))
        return
    except PermissionError:
        issues.append(SystemInfoIssue("os_release", "permission_denied"))
        return
    except FileSizeLimitError:
        issues.append(SystemInfoIssue("os_release", "size_limit"))
        return
    except UnicodeDecodeError:
        issues.append(SystemInfoIssue("os_release", "invalid_encoding"))
        return
    except UnsafeFileError:
        issues.append(SystemInfoIssue("os_release", "unsafe_file"))
        return
    except OSError as error:
        code = "read_failed"
        if error.errno == errno.ELOOP:
            code = "unsafe_file"
        issues.append(SystemInfoIssue("os_release", code))
        return

    parsed, malformed = parse_os_release(text)
    if malformed:
        issues.append(SystemInfoIssue("os_release", "invalid_format"))

    for key, value in parsed.items():
        if not value:
            continue
        field = RELEASE_FIELDS[key]
        if not is_valid_system_text(value):
            issues.append(SystemInfoIssue(field, "invalid_value"))
            continue
        if key == "ID_LIKE":
            identifiers = tuple(value.split())
            valid_identifiers = bool(identifiers)
            for identifier in identifiers:
                if not is_valid_distribution_id(identifier):
                    valid_identifiers = False
                    break
            if not valid_identifiers:
                issues.append(SystemInfoIssue(field, "invalid_value"))
                continue
            values[field] = identifiers
        elif key == "ID" and not is_valid_distribution_id(value):
            issues.append(SystemInfoIssue(field, "invalid_value"))
        else:
            values[field] = value


def _set_system_field(values: dict, issues: list[SystemInfoIssue], field: str, value: str) -> None:
    if value == "":
        return
    if is_valid_system_text(value):
        values[field] = value
    else:
        issues.append(SystemInfoIssue(field, "invalid_value"))


def collect_system_info() -> SystemInfo:
    """Return Linux observations and bounded, structured errors for local sources."""
    if not _is_linux():
        return SystemInfo(issues=(SystemInfoIssue("system", "unsupported_platform"),))

    values: dict[str, str | tuple[str, ...]] = {}
    issues: list[SystemInfoIssue] = []
    try:
        uname = os.uname()
    except OSError:
        issues.append(SystemInfoIssue("uname", "read_failed"))
    else:
        _set_system_field(values, issues, "operating_system", uname.sysname)
        _set_system_field(values, issues, "kernel_release", uname.release)
        _set_system_field(values, issues, "kernel_version", uname.version)
        _set_system_field(values, issues, "architecture", uname.machine)
        _set_system_field(values, issues, "hostname", uname.nodename)

    _set_system_field(values, issues, "python_version", platform.python_version())
    _release_fields(values, issues)
    return SystemInfo(**values, issues=tuple(issues))
