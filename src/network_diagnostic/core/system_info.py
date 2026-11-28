"""Collect bounded, local Linux system information with no external commands."""

import errno
import os
import platform
import re
import stat
import sys

from network_diagnostic.core.models import (
    SystemInfo, SystemInfoIssue, is_valid_distribution_id, is_valid_system_text,
)


SYSTEM_OS_RELEASE = "/etc/os-release"
VENDOR_OS_RELEASE = "/usr/lib/os-release"
MAX_OS_RELEASE_BYTES = 64 * 1024

_RELEASE_FIELDS = {
    "NAME": "distribution_name",
    "ID": "distribution_id",
    "VERSION": "distribution_version",
    "VERSION_ID": "distribution_version_id",
    "VERSION_CODENAME": "distribution_codename",
    "ID_LIKE": "distribution_id_like",
}
_UNAME_FIELDS = {
    "sysname": "operating_system",
    "release": "kernel_release",
    "version": "kernel_version",
    "machine": "architecture",
    "nodename": "hostname",
}
_RELEASE_KEY = re.compile(r"[A-Z][A-Z0-9_]*")
_SINGLE_QUOTED = re.compile(r"'([^']*)'")
_DOUBLE_QUOTED = re.compile(r'"((?:[^"\\]|\\.)*)"')
_BARE_VALUE = re.compile(r"""(?:[^'"\\\s]|\\.)*""")
_DOUBLE_ESCAPE = re.compile(r'\\([\\$"`])')
_BARE_ESCAPE = re.compile(r"\\(.)")


class _UnsafeFile(Exception):
    pass


class _SizeLimitExceeded(Exception):
    pass


def _is_linux() -> bool:
    return sys.platform.startswith("linux")


def _open_regular(path: str) -> int:
    if not stat.S_ISREG(os.lstat(path).st_mode):
        raise _UnsafeFile
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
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


def _read_os_release() -> str:
    descriptor = _release_descriptor()
    try:
        data = bytearray()
        while len(data) <= MAX_OS_RELEASE_BYTES:
            chunk = os.read(descriptor, MAX_OS_RELEASE_BYTES + 1 - len(data))
            if not chunk:
                return data.decode("utf-8")
            data.extend(chunk)
        raise _SizeLimitExceeded
    finally:
        os.close(descriptor)


def _parse_value(value: str) -> str | None:
    single = _SINGLE_QUOTED.fullmatch(value)
    if single is not None:
        return single[1]
    double = _DOUBLE_QUOTED.fullmatch(value)
    if double is not None:
        return _DOUBLE_ESCAPE.sub(r"\1", double[1])
    if _BARE_VALUE.fullmatch(value) is not None:
        return _BARE_ESCAPE.sub(r"\1", value)
    return None


def _parse_os_release(text: str) -> tuple[dict[str, str], bool]:
    """Extract allowlisted assignments without shell evaluation."""
    values: dict[str, str] = {}
    malformed = False
    for line in text.split("\n"):
        line = line.strip(" \t")
        if not line or line.startswith("#"):
            continue
        key, separator, raw = line.partition("=")
        if not separator or _RELEASE_KEY.fullmatch(key) is None:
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
        code = "unsafe_file" if error.errno == errno.ELOOP else "read_failed"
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
            if not identifiers or not all(is_valid_distribution_id(item) for item in identifiers):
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
        for source, field in _UNAME_FIELDS.items():
            _set_system_field(values, issues, field, getattr(uname, source))

    _set_system_field(values, issues, "python_version", platform.python_version())
    _release_fields(values, issues)
    return SystemInfo(**values, issues=tuple(issues))
