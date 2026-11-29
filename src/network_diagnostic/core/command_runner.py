"""Hardened execution of diagnostic commands.

Only commands in COMMAND_POLICIES can run. Each command is resolved to a real
file in a trusted system directory, started without a shell in its own session
with a minimal environment, and read with hard limits on time and output size.
"""

import math
import os
import selectors
import signal
import stat
import subprocess
import threading
import time
from dataclasses import dataclass
from typing import Callable, Optional

from network_diagnostic.core.exceptions import (
    CommandError, CommandExecutionError, CommandIncompleteOutputError, CommandNotFoundError, CommandOutputLimitError,
    CommandPermissionError, CommandStartError, CommandTimeoutError, CommandUntrustedError,
    TimeBudgetExhaustedError, TimeBudgetTimeoutError,
    ValidationError,
)
from network_diagnostic.core.models import CommandResult
from network_diagnostic.core.validation import (
    is_ascii_digits, validate_command_arguments, validate_host, validate_interface_name, validate_timeout,
)


# Directories searched for commands, in order. $PATH is never read. /usr/local and
# /opt are left out on purpose: a locally installed program must not replace a
# system tool without a deliberate change here.
TRUSTED_DIRECTORIES = ("/usr/bin", "/usr/sbin", "/bin", "/sbin")
# Only files and directories owned by root are trusted. There is no setting for this.
TRUSTED_OWNER_UIDS = (0,)
MAX_SYMLINKS = 16

MAX_STDERR_BYTES = 64 * 1024
# Hard memory ceiling for stdout and stderr together.
MAX_TOTAL_OUTPUT_BYTES = 4 * 1024 * 1024

# Seconds between SIGTERM and SIGKILL for the process group of a stopped command.
TERMINATE_GRACE_SECONDS = 1.0
# Seconds to wait for the main process after SIGKILL before a reaper thread takes over.
REAP_WAIT_SECONDS = 5.0
# Seconds to keep reading after the main process has exited but a pipe is still open.
DRAIN_SECONDS = 0.5
READ_CHUNK_BYTES = 65536
POLL_SLICE_SECONDS = 0.2

READ_DONE = "done"
READ_ORPHANED = "orphaned"
READ_TIMEOUT = "timeout"
READ_LIMIT = "limit"

MAX_ERROR_DETAIL_CHARS = 200
TRUNCATED_MARKER = "..."

def _validate_ping_number(value: str) -> None:
    # 1-999, without leading zeros: ping may treat zero as "no limit".
    if not 1 <= len(value) <= 3 or not is_ascii_digits(value) or value.startswith("0"):
        raise ValidationError("Ping count and reply wait must be integers from 1 to 999")


_ArgumentRule = str | Callable[[str], None]


@dataclass(frozen=True)
class CommandPolicy:
    """What one allowed command may be asked to do.

    max_timeout: largest timeout in seconds that a caller may request.
    max_stdout_bytes: stdout limit; reaching more stops the command.
    argument_forms: complete allowed argument forms after the command name.
        A string is an exact token, and a function validates a token at its position.
        An empty form allows the command name with no arguments.
    """

    max_timeout: float
    max_stdout_bytes: int
    argument_forms: tuple[tuple[_ArgumentRule, ...], ...]


COMMAND_POLICIES = {
    "ip": CommandPolicy(
        max_timeout=10, max_stdout_bytes=3 * 1024 * 1024,
        argument_forms=(
            ("-4", "route"),
            ("-4", "-o", "addr", "show", "dev", validate_interface_name),
            # Read-only JSON listing of all interface addresses (phase 14C.4).
            ("-j", "address", "show"),
            # Read-only JSON link details and traffic counters (phase 14C.6).
            ("-j", "-s", "link", "show"),
        ),
    ),
    "ss": CommandPolicy(
        max_timeout=10, max_stdout_bytes=3 * 1024 * 1024,
        argument_forms=(("-H", "-tuln"),),
    ),
    "nmcli": CommandPolicy(
        max_timeout=10, max_stdout_bytes=1024 * 1024,
        argument_forms=(
            ("-t", "-e", "yes", "-f", "DEVICE,TYPE,STATE,CONNECTION", "device", "status"),
            ("-t", "-e", "yes", "-f", "DEVICE,STATE", "device", "status"),
        ),
    ),
    "hostname": CommandPolicy(
        max_timeout=10, max_stdout_bytes=64 * 1024, argument_forms=((),),
    ),
    "ping": CommandPolicy(
        max_timeout=15, max_stdout_bytes=256 * 1024,
        argument_forms=(("-n", "-c", _validate_ping_number, "-W", _validate_ping_number, validate_host),),
    ),
    "getent": CommandPolicy(
        max_timeout=15, max_stdout_bytes=256 * 1024,
        argument_forms=(
            ("hosts", validate_host),
            ("ahostsv4", validate_host),
            ("ahostsv6", validate_host),
        ),
    ),
    # Read-only listing of the DNS servers that systemd-resolved reports
    # (phase 14C.5). No other resolvectl verb is allowed.
    "resolvectl": CommandPolicy(
        max_timeout=10, max_stdout_bytes=256 * 1024, argument_forms=(("dns",),),
    ),
    "dig": CommandPolicy(
        max_timeout=15, max_stdout_bytes=256 * 1024,
        argument_forms=(("-r", "+time=3", "+tries=1", "+stats", "-q", validate_host),),
    ),
}


@dataclass(frozen=True)
class _Violation:
    """A reason why a candidate file was not accepted. kind is "permission" or "untrusted"."""

    kind: str
    reason: str


def command_environment() -> dict[str, str]:
    """Return a new minimal environment. os.environ is never read."""
    return {"PATH": ":".join(TRUSTED_DIRECTORIES), "LC_ALL": "C", "LANG": "C"}


# --- Resolution of the executable ---


def _check_directory_chain(
    directory: str, trusted_uids: tuple[int, ...], stop_at: Optional[str],
) -> Optional[_Violation]:
    """Check a real directory and all its parents up to the root (or stop_at, excluded)."""
    current = directory
    while True:
        if stop_at is not None and current == stop_at:
            return None

        try:
            info = os.stat(current)
        except PermissionError as error:
            return _Violation("permission", f"cannot inspect {current}: {error.strerror}")
        except OSError as error:
            return _Violation("untrusted", f"cannot inspect {current}: {error.strerror}")

        if not stat.S_ISDIR(info.st_mode):
            return _Violation("untrusted", f"{current} is not a directory")
        if info.st_uid not in trusted_uids:
            return _Violation("untrusted", f"{current} is not owned by a trusted user")
        if info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            return _Violation("untrusted", f"{current} is writable by group or others")

        parent = os.path.dirname(current)
        if parent == current:
            return None
        current = parent


def _symlink_directories(candidate: str) -> Optional[list[str]]:
    """Return the real directory of every link in a symlink chain, or None if the chain is too long."""
    directories = []
    current = candidate
    for _ in range(MAX_SYMLINKS + 1):
        parent = os.path.realpath(os.path.dirname(current))
        directories.append(parent)
        current = os.path.join(parent, os.path.basename(current))

        if not os.path.islink(current):
            return directories

        target = os.readlink(current)
        if not os.path.isabs(target):
            target = os.path.join(parent, target)
        current = target

    return None


def _check_candidate(
    candidate: str, trusted_uids: tuple[int, ...], stop_at: Optional[str],
) -> tuple[Optional[str], Optional[_Violation]]:
    """Return (real_path, None) for a trusted file, or (None, violation)."""
    try:
        directories = _symlink_directories(candidate)
    except OSError as error:
        return None, _Violation("untrusted", f"cannot follow {candidate}: {error.strerror}")
    if directories is None:
        return None, _Violation("untrusted", f"too many symbolic links at {candidate}")

    real = os.path.realpath(candidate)
    directories.append(os.path.dirname(real))

    try:
        info = os.stat(real)
    except PermissionError as error:
        return None, _Violation("permission", f"cannot inspect {real}: {error.strerror}")
    except OSError as error:
        return None, _Violation("untrusted", f"cannot inspect {real}: {error.strerror}")

    if not stat.S_ISREG(info.st_mode):
        return None, _Violation("untrusted", f"{real} is not a regular file")
    if info.st_uid not in trusted_uids:
        return None, _Violation("untrusted", f"{real} is not owned by a trusted user")
    if info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        return None, _Violation("untrusted", f"{real} is writable by group or others")

    checked = []
    for directory in directories:
        if directory in checked:
            continue
        checked.append(directory)
        violation = _check_directory_chain(directory, trusted_uids, stop_at)
        if violation is not None:
            return None, violation

    # Effective ids, because the command is started with the effective user.
    if not os.access(real, os.X_OK, effective_ids=os.access in os.supports_effective_ids):
        return None, _Violation("permission", f"{real} is not executable by the current user")

    return real, None


def resolve_trusted_executable(
    name: str, directories: Optional[tuple[str, ...]] = None, *,
    trusted_uids: Optional[tuple[int, ...]] = None, stop_at: Optional[str] = None,
) -> str:
    """Return the real path of a trusted executable, or raise a CommandError.

    The first directory with a candidate that passes every check wins. A file must
    be a regular file, executable, owned by a trusted uid and not writable by group or
    others, and so must every directory above it, including those of symbolic links.
    directories and trusted_uids default to TRUSTED_DIRECTORIES and TRUSTED_OWNER_UIDS,
    read at call time. stop_at is for tests: the directory chain checks end there (excluded).
    The returned path is the real path, so a later change of a symbolic link has no effect.

    Raises CommandNotFoundError when no directory has the command,
    CommandPermissionError when a candidate cannot be executed and no other is
    trusted, and CommandUntrustedError when all candidates fail the trust checks.
    """
    if not name or "/" in name or name in (".", ".."):
        raise ValidationError("Command name must be a bare name")

    if directories is None:
        directories = TRUSTED_DIRECTORIES
    if trusted_uids is None:
        trusted_uids = TRUSTED_OWNER_UIDS

    real_stop_at = None
    if stop_at is not None:
        real_stop_at = os.path.realpath(stop_at)
    violations = []
    seen = []
    for directory in directories:
        real_directory = os.path.realpath(directory)
        if real_directory in seen:
            continue
        seen.append(real_directory)

        candidate = os.path.join(directory, name)
        try:
            os.lstat(candidate)
        except (FileNotFoundError, NotADirectoryError):
            continue
        except PermissionError as error:
            violations.append(_Violation("permission", f"cannot inspect {candidate}: {error.strerror}"))
            continue
        except OSError as error:
            violations.append(_Violation("untrusted", f"cannot inspect {candidate}: {error.strerror}"))
            continue

        real, violation = _check_candidate(candidate, trusted_uids, real_stop_at)
        if violation is not None:
            violations.append(violation)
            continue

        return real

    if not violations:
        searched = ", ".join(directories)
        raise CommandNotFoundError(
            f"Required command not found: {name}",
            reason=f"not found in trusted directories ({searched})",
        )

    for violation in violations:
        if violation.kind == "permission":
            raise CommandPermissionError(
                f"Could not execute {name}: {violation.reason}", reason=violation.reason,
            )

    reason = violations[0].reason
    raise CommandUntrustedError(f"Refusing to run {name}: {reason}", reason=reason)


def _resolve_executable(name: str) -> str:
    """Single point where run_command resolves a command; tests replace it."""
    return resolve_trusted_executable(name, TRUSTED_DIRECTORIES, trusted_uids=TRUSTED_OWNER_UIDS)


# --- Bounded execution ---


def _decode(data) -> str:
    return bytes(data).decode("utf-8", errors="replace")


def _signal_group(group_id: int, signal_number: int, process: subprocess.Popen) -> None:
    try:
        os.killpg(group_id, signal_number)
    except ProcessLookupError:
        pass
    except PermissionError:
        # Cleanup is best effort: at least stop the main process.
        try:
            process.kill()
        except OSError:
            pass


def _terminate_group(process: subprocess.Popen) -> None:
    """Stop the whole process group of a command and reap the main process.

    SIGTERM first, then SIGKILL after a short grace period (always, so that
    descendants that ignore SIGTERM also die, even if the wait is interrupted).
    Safe to call when the group is gone.
    """
    group_id = process.pid
    if group_id <= 1:
        # Never signal process group 0 (our own) or 1.
        process.kill()
        process.wait()
        return

    _signal_group(group_id, signal.SIGTERM, process)
    try:
        try:
            process.wait(timeout=TERMINATE_GRACE_SECONDS)
        except subprocess.TimeoutExpired:
            pass
    finally:
        _signal_group(group_id, signal.SIGKILL, process)

    try:
        process.wait(timeout=REAP_WAIT_SECONDS)
    except subprocess.TimeoutExpired:
        # An unkillable process (uninterruptible sleep): reap it later, leave no zombie.
        threading.Thread(target=process.wait, daemon=True).start()


def _read_streams(
    process: subprocess.Popen, selector: selectors.BaseSelector, deadline: float,
    buffers: dict[str, bytearray], limits: dict[str, int], max_total_bytes: int,
) -> tuple[str, str]:
    """Read stdout and stderr until both close, a limit is hit, or time runs out.

    Returns (status, reason). The status is READ_DONE, READ_ORPHANED (the main
    process ended but another process kept a pipe open), READ_TIMEOUT, or
    READ_LIMIT; only READ_LIMIT has a reason. Data is added to buffers as it is
    read, and never more than the limits allow is kept.
    """
    drain_deadline = None
    while selector.get_map():
        now = time.monotonic()
        if now >= deadline:
            return READ_TIMEOUT, ""

        wait = min(deadline - now, POLL_SLICE_SECONDS)
        if drain_deadline is not None:
            if now >= drain_deadline:
                return READ_ORPHANED, ""
            wait = min(wait, drain_deadline - now)

        for key, _ in selector.select(wait):
            name = key.data
            data = os.read(key.fd, READ_CHUNK_BYTES)
            if not data:
                selector.unregister(key.fileobj)
                continue

            buffer = buffers[name]
            total = len(buffers["stdout"]) + len(buffers["stderr"])
            keep = max(0, min(limits[name] - len(buffer), max_total_bytes - total))
            buffer += data[:keep]
            if len(data) > keep:
                if len(buffer) >= limits[name]:
                    return READ_LIMIT, f"{name} exceeded {limits[name]} bytes"
                return READ_LIMIT, f"total output exceeded {max_total_bytes} bytes"

        if drain_deadline is None and process.poll() is not None:
            drain_deadline = time.monotonic() + DRAIN_SECONDS

    return READ_DONE, ""


def _run_bounded(
    arguments: list[str], *, executable: str, timeout: float, env: dict[str, str],
    max_stdout_bytes: int, max_stderr_bytes: int, max_total_bytes: int,
) -> subprocess.CompletedProcess:
    """Run one process with hard limits and return a CompletedProcess with text output.

    The process runs without a shell, with no stdin, in "/" and in its own session,
    so that its whole process group can be stopped. The timeout covers everything
    after the start. Output is read in chunks and never kept beyond the limits.

    Raises subprocess.TimeoutExpired, CommandIncompleteOutputError,
    CommandOutputLimitError, or the OSError from starting the process.
    The process group is stopped on failure, including KeyboardInterrupt,
    and all pipes are closed.
    """
    selector = None
    buffers = {"stdout": bytearray(), "stderr": bytearray()}
    limits = {"stdout": max_stdout_bytes, "stderr": max_stderr_bytes}
    group_handled = False

    deadline = time.monotonic() + timeout
    process = subprocess.Popen(
        arguments, executable=executable, env=env, shell=False,
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        bufsize=0, close_fds=True, pass_fds=(), cwd="/", start_new_session=True,
    )
    try:
        selector = selectors.DefaultSelector()
        selector.register(process.stdout, selectors.EVENT_READ, "stdout")
        selector.register(process.stderr, selectors.EVENT_READ, "stderr")

        status, reason = _read_streams(
            process, selector, deadline, buffers, limits, max_total_bytes,
        )

        returncode = None
        if status in (READ_DONE, READ_ORPHANED):
            try:
                returncode = process.wait(timeout=max(0.0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                status = READ_TIMEOUT

        if status == READ_DONE:
            # The main process is reaped and both pipes are at EOF, so killpg is not
            # called: the process ID could already belong to another group. A
            # descendant that closed both pipes and stayed in the group survives.
            group_handled = True
            return subprocess.CompletedProcess(
                arguments, returncode, _decode(buffers["stdout"]), _decode(buffers["stderr"]),
            )

        _terminate_group(process)
        group_handled = True

        if status == READ_ORPHANED:
            reason = "output pipe remained open after the main process exited"
            raise CommandIncompleteOutputError(
                f"{arguments[0]} output incomplete: {reason}", arguments=arguments,
                reason=reason, return_code=returncode, stdout=_decode(buffers["stdout"]),
                stderr=_decode(buffers["stderr"]), timeout=timeout,
            )

        if status == READ_TIMEOUT:
            raise subprocess.TimeoutExpired(
                arguments, timeout, output=bytes(buffers["stdout"]), stderr=bytes(buffers["stderr"]),
            )

        raise CommandOutputLimitError(
            f"{arguments[0]} output limit exceeded: {reason}", arguments=arguments,
            reason=reason, stdout=_decode(buffers["stdout"]), stderr=_decode(buffers["stderr"]),
            timeout=timeout,
        )
    finally:
        # Also runs for KeyboardInterrupt, SystemExit and programming errors.
        try:
            if not group_handled:
                _terminate_group(process)
        finally:
            if selector is not None:
                selector.close()
            process.stdout.close()
            process.stderr.close()


# --- Validation ---


def _shown(value: str) -> str:
    shown = repr(value[:64])
    if len(value) > 64:
        shown += "..."
    return shown


def _validate_command_name(name: str) -> CommandPolicy:
    policy = COMMAND_POLICIES.get(name)
    if policy is None:
        raise ValidationError(f"Command is not allowed: {_shown(name)}")
    return policy


def _validate_command_grammar(arguments: list[str], policy: CommandPolicy) -> None:
    """Match a complete form before validating its variable tokens."""
    for form in policy.argument_forms:
        if len(form) != len(arguments) - 1:
            continue

        matches = True
        for index, rule in enumerate(form, start=1):
            if isinstance(rule, str) and arguments[index] != rule:
                matches = False
                break
        if not matches:
            continue

        for index, rule in enumerate(form, start=1):
            if not isinstance(rule, str):
                rule(arguments[index])
        return

    raise ValidationError(f"Unsupported argument form for {arguments[0]}")


def _validate_allowed_codes(allowed_codes: tuple[int, ...]) -> None:
    if not isinstance(allowed_codes, tuple) or not allowed_codes:
        raise ValidationError("allowed_codes must be a non-empty tuple of integers")
    for code in allowed_codes:
        if not isinstance(code, int) or isinstance(code, bool):
            raise ValidationError("allowed_codes must be a non-empty tuple of integers")


def _printable(text: str) -> str:
    """Replace non-printable characters (controls, bidi marks, ...) with escapes."""
    characters = []
    for character in text:
        if character.isprintable():
            characters.append(character)
        else:
            characters.append(character.encode("unicode_escape").decode("ascii"))
    return "".join(characters)


def _error_detail(stderr: str, return_code: int) -> str:
    """Return the first non-empty stderr line, escaped and shortened, or the exit code."""
    for line in stderr.splitlines():
        detail = _printable(line.strip())
        if detail:
            if len(detail) > MAX_ERROR_DETAIL_CHARS:
                return detail[:MAX_ERROR_DETAIL_CHARS] + TRUNCATED_MARKER
            return detail
    return f"exit code {return_code}"


def _complete(error: CommandError, arguments: list[str], timeout: float) -> None:
    """Fill in the caller's details on an error raised below run_command."""
    error.arguments = list(arguments)
    error.timeout = timeout


def _translate_start_error(error: Exception, arguments: list[str], timeout: float) -> CommandError:
    """Map an exception from starting the process to a CommandError."""
    if isinstance(error, FileNotFoundError):
        return CommandNotFoundError(
            f"Required command not found: {arguments[0]}",
            arguments=arguments, reason=str(error), timeout=timeout,
        )

    if isinstance(error, PermissionError):
        error_class = CommandPermissionError
    else:
        error_class = CommandStartError
    return error_class(
        f"Could not execute {arguments[0]}: {error}",
        arguments=arguments, reason=str(error), timeout=timeout,
    )


def _remaining_seconds(deadline: float) -> float:
    """Seconds left until a time.monotonic() deadline; zero or less when it has passed."""
    return deadline - time.monotonic()


def _validate_deadline(deadline) -> None:
    message = "deadline must be a finite time.monotonic() value"
    if isinstance(deadline, bool) or not isinstance(deadline, (int, float)):
        raise ValidationError(message)
    try:
        finite = math.isfinite(deadline)
    except OverflowError:
        # An int too large for a float.
        finite = False
    if not finite:
        raise ValidationError(message)


def run_command(
    arguments: list[str], allowed_codes: tuple[int, ...] = (0,), timeout: float = 10,
    *, deadline: Optional[float] = None,
) -> CommandResult:
    """Run one allowed command form and return its result.

    `deadline` is an optional time.monotonic() value shared by a whole
    collection. When it is given, the remaining time is checked right before the
    process starts: with no time left TimeBudgetExhaustedError is raised and
    nothing is started; otherwise the timeout is min(timeout, remaining time).
    A timeout at a limit shortened by the deadline raises TimeBudgetTimeoutError.
    """
    validate_command_arguments(arguments)
    arguments = list(arguments)
    policy = _validate_command_name(arguments[0])
    _validate_command_grammar(arguments, policy)
    validate_timeout(timeout)
    if timeout > policy.max_timeout:
        raise ValidationError(
            f"timeout for {arguments[0]} must be at most {policy.max_timeout} seconds"
        )
    _validate_allowed_codes(allowed_codes)
    if deadline is not None:
        _validate_deadline(deadline)

    try:
        executable = _resolve_executable(arguments[0])
    except CommandError as error:
        _complete(error, arguments, timeout)
        raise

    # The budget is checked after resolution, as close to the start as possible.
    limited_by_budget = False
    if deadline is not None:
        remaining = _remaining_seconds(deadline)
        if remaining <= 0:
            raise TimeBudgetExhaustedError(
                f"{arguments[0]} was not started: the time budget ran out",
                arguments=arguments, reason="time budget exhausted", timeout=timeout,
            )
        if remaining < timeout:
            # Never rounded up: the command gets only the time that is left.
            timeout = remaining
            limited_by_budget = True

    started = time.monotonic()
    try:
        # Output is decoded as UTF-8 regardless of the caller's locale. Invalid
        # bytes become U+FFFD instead of raising UnicodeDecodeError, which is not
        # a DiagnosticError. Parsers reject the replacement character in
        # validated fields.
        result = _run_bounded(
            arguments, executable=executable, timeout=timeout, env=command_environment(),
            max_stdout_bytes=policy.max_stdout_bytes, max_stderr_bytes=MAX_STDERR_BYTES,
            max_total_bytes=MAX_TOTAL_OUTPUT_BYTES,
        )
    except CommandError as error:
        _complete(error, arguments, timeout)
        raise
    except subprocess.TimeoutExpired as error:
        stdout = error.stdout or ""
        stderr = error.stderr or ""
        if isinstance(stdout, bytes):
            stdout = stdout.decode("utf-8", errors="replace")
        if isinstance(stderr, bytes):
            stderr = stderr.decode("utf-8", errors="replace")
        if limited_by_budget:
            raise TimeBudgetTimeoutError(
                f"{arguments[0]} was stopped when the time budget ran out after {timeout:.3f} seconds.",
                arguments=arguments, reason=str(error), stdout=stdout, stderr=stderr,
                timeout=timeout,
            ) from error
        raise CommandTimeoutError(
            f"{arguments[0]} timed out after {timeout} seconds.",
            arguments=arguments, reason=str(error), stdout=stdout, stderr=stderr,
            timeout=timeout,
        ) from error
    except (OSError, subprocess.SubprocessError) as error:
        raise _translate_start_error(error, arguments, timeout) from error

    duration = time.monotonic() - started
    if result.returncode not in allowed_codes:
        detail = _error_detail(result.stderr, result.returncode)
        raise CommandExecutionError(
            f"{arguments[0]} failed: {detail}", arguments=arguments,
            reason=detail, return_code=result.returncode,
            stdout=result.stdout, stderr=result.stderr, timeout=timeout,
        )

    return CommandResult(
        arguments=arguments, stdout=result.stdout, stderr=result.stderr,
        return_code=result.returncode, duration_seconds=duration,
    )
