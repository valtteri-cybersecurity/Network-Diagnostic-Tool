"""Collect bounded, local Linux system information with no external commands.

Also reads resolv.conf for the DNS configuration collector (phase 14C.5) with
the same safe file reading.
"""

import errno
import os
import platform
import stat
import sys

from network_diagnostic.core.models import (
    RESOLV_CONF_LINK_TARGETS, RESOLV_CONF_PATH, SystemInfo, SystemInfoIssue, is_valid_distribution_id,
    is_valid_system_text,
)
from network_diagnostic.core.validation import ASCII_DIGITS, has_only_characters


SYSTEM_OS_RELEASE = "/etc/os-release"
VENDOR_OS_RELEASE = "/usr/lib/os-release"
MAX_OS_RELEASE_BYTES = 64 * 1024
# resolv.conf files are small; 64 KiB is far above normal use.
MAX_RESOLV_CONF_BYTES = 64 * 1024

_RELEASE_FIELDS = {
    "NAME": "distribution_name",
    "ID": "distribution_id",
    "VERSION": "distribution_version",
    "VERSION_ID": "distribution_version_id",
    "VERSION_CODENAME": "distribution_codename",
    "ID_LIKE": "distribution_id_like",
}


def _is_release_key(key: str) -> bool:
    uppercase = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    if not key or key[0] not in uppercase:
        return False
    return has_only_characters(key, uppercase + ASCII_DIGITS + "_")


class UnsafeFileError(Exception):
    """The path is not a regular file, or a symbolic link points elsewhere than allowed."""


class FileSizeLimitError(Exception):
    """The file is larger than the allowed number of bytes."""


# Earlier private names, kept for readability of the os-release code.
_UnsafeFile = UnsafeFileError
_SizeLimitExceeded = FileSizeLimitError


def _is_linux() -> bool:
    return sys.platform.startswith("linux")


def _open_regular(path: str) -> int:
    if not stat.S_ISREG(os.lstat(path).st_mode):
        raise _UnsafeFile
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC)
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise _UnsafeFile
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor


def _system_release_path() -> str:
    """Allow the conventional link to the vendor file, with no further links."""
    path = os.fspath(SYSTEM_OS_RELEASE)
    if not stat.S_ISLNK(os.lstat(path).st_mode):
        return path
    link = os.readlink(path)
    resolved = os.path.abspath(os.path.join(os.path.dirname(path), link))
    vendor_path = os.path.abspath(VENDOR_OS_RELEASE)
    if resolved != vendor_path:
        raise _UnsafeFile
    return vendor_path


def _release_descriptor() -> int:
    try:
        path = _system_release_path()
        return _open_regular(path)
    except FileNotFoundError:
        return _open_regular(os.fspath(VENDOR_OS_RELEASE))


def _read_and_close(descriptor: int, max_bytes: int) -> str:
    """Read at most max_bytes as UTF-8 from an open descriptor, then close it.

    Raises FileSizeLimitError when the file is larger and UnicodeDecodeError
    for invalid UTF-8. The descriptor is always closed.
    """
    try:
        data = bytearray()
        while len(data) <= max_bytes:
            chunk = os.read(descriptor, max_bytes + 1 - len(data))
            if not chunk:
                return data.decode("utf-8")
            data.extend(chunk)
        raise FileSizeLimitError
    finally:
        os.close(descriptor)


def _read_os_release() -> str:
    return _read_and_close(_release_descriptor(), MAX_OS_RELEASE_BYTES)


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
            comm = _read_and_close(descriptor, _MAX_COMM_BYTES)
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
    return _read_and_close(_open_regular(path), MAX_RESOLV_CONF_BYTES), path


def _parse_value(value: str) -> str | None:
    """Read the existing assignment syntax without shell evaluation."""
    if value.startswith("'"):
        if len(value) < 2 or not value.endswith("'") or "'" in value[1:-1]:
            return None
        return value[1:-1]

    double_quoted = value.startswith('"')
    text = value
    if double_quoted:
        if len(value) < 2 or not value.endswith('"'):
            return None
        text = value[1:-1]

    characters = []
    position = 0
    while position < len(text):
        character = text[position]
        if character == "\\":
            position += 1
            if position == len(text) or text[position] == "\n":
                return None
            escaped_character = text[position]
            if double_quoted and escaped_character not in '\\$"`':
                characters.append("\\")
            characters.append(escaped_character)
        elif character == '"':
            return None
        elif not double_quoted and (character == "'" or character.isspace()):
            return None
        else:
            characters.append(character)
        position += 1
    return "".join(characters)


def _parse_os_release(text: str) -> tuple[dict[str, str], bool]:
    """Extract allowlisted assignments without shell evaluation."""
    values: dict[str, str] = {}
    malformed = False
    for line in text.split("\n"):
        line = line.strip(" \t")
        if not line or line.startswith("#"):
            continue
        key, separator, raw = line.partition("=")
        if not separator or not _is_release_key(key):
            malformed = True
            continue
        value = _parse_value(raw)
        if value is None:
            malformed = True
            values.pop(key, None)
        elif key in _RELEASE_FIELDS:
            values[key] = value
    return values, malformed


def _release_fields(values: dict, issues: list[SystemInfoIssue]) -> None:
    try:
        text = _read_os_release()
    except FileNotFoundError:
        issues.append(SystemInfoIssue("os_release", "source_missing"))
        return
    except PermissionError:
        issues.append(SystemInfoIssue("os_release", "permission_denied"))
        return
    except _SizeLimitExceeded:
        issues.append(SystemInfoIssue("os_release", "size_limit"))
        return
    except UnicodeDecodeError:
        issues.append(SystemInfoIssue("os_release", "invalid_encoding"))
        return
    except _UnsafeFile:
        issues.append(SystemInfoIssue("os_release", "unsafe_file"))
        return
    except OSError as error:
        code = "read_failed"
        if error.errno == errno.ELOOP:
            code = "unsafe_file"
        issues.append(SystemInfoIssue("os_release", code))
        return

    parsed, malformed = _parse_os_release(text)
    if malformed:
        issues.append(SystemInfoIssue("os_release", "invalid_format"))

    for key, value in parsed.items():
        if not value:
            continue
        field = _RELEASE_FIELDS[key]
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
