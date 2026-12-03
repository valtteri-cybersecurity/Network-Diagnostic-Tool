"""Exceptions shared by the whole package and their structured error codes."""

from typing import Optional

class DiagnosticError(Exception):
    pass


class ValidationError(DiagnosticError):
    """Raised when an input is rejected before any command is executed."""


class CollectionCancelledError(DiagnosticError):
    """The caller cancelled between collection operations."""


class ParsingError(DiagnosticError):
    """Raised when command output is malformed, contradictory or implausible."""


class CommandError(DiagnosticError):
    def __init__(
        self, message: str, *, arguments: Optional[list[str]] = None,
        reason: Optional[str] = None, return_code: Optional[int] = None,
        stdout: str = "", stderr: str = "", timeout: Optional[float] = None,
    ):
        super().__init__(message)
        self.arguments = []
        if arguments is not None:
            self.arguments = list(arguments)
        self.reason = message
        if reason is not None:
            self.reason = reason
        self.return_code = return_code
        self.stdout = stdout
        self.stderr = stderr
        self.timeout = timeout


class CommandNotFoundError(CommandError):
    pass


class CommandTimeoutError(CommandError):
    pass


class CommandExecutionError(CommandError):
    pass


class CommandUntrustedError(CommandNotFoundError):
    """The command exists, but no candidate passed the trusted-location checks.

    Subclass of CommandNotFoundError so that it is reported as unavailable.
    """


class CommandPermissionError(CommandExecutionError):
    """The command could not be executed because of missing permission."""


class CommandStartError(CommandExecutionError):
    """The command could not be started for a reason other than a missing file or permission."""


class CommandOutputLimitError(CommandExecutionError):
    """The command produced more output than the runner allows; its process group was stopped."""


class CommandIncompleteOutputError(CommandExecutionError):
    """The main process finished, but a descendant kept an output pipe open."""


class TimeBudgetExhaustedError(CommandError):
    """The shared time budget of a collection ran out before the command started.

    No process was started. It is a CommandError so that existing handlers of
    command errors keep the results collected before it.
    """


class TimeBudgetTimeoutError(CommandTimeoutError):
    """The command timed out at a limit shortened by the remaining time budget."""


class DependencyUnavailableError(DiagnosticError):
    """A diagnostic needs an observation that does not exist, such as a default route."""


class CommandDependencyUnavailableError(CommandExecutionError, DependencyUnavailableError):
    """The command ran, but a required service or other dependency was unavailable."""


def diagnostic_error_code(error: DiagnosticError) -> str:
    """Return a stable, controlled code for an expected diagnostic error.

    The code depends only on the exception class, never on its message. The
    most specific classes are checked first, because for example
    CommandUntrustedError is also a CommandNotFoundError. Errors without a more
    specific class are reported as "measurement_failed".
    """
    if isinstance(error, TimeBudgetExhaustedError):
        return "time_budget_exhausted"
    if isinstance(error, TimeBudgetTimeoutError):
        return "time_budget_interrupted"
    if isinstance(error, CommandUntrustedError):
        return "command_untrusted"
    if isinstance(error, CommandNotFoundError):
        return "command_not_found"
    if isinstance(error, CommandTimeoutError):
        return "command_timeout"
    if isinstance(error, CommandPermissionError):
        return "command_permission_denied"
    if isinstance(error, CommandStartError):
        return "command_start_failed"
    if isinstance(error, CommandIncompleteOutputError):
        return "command_incomplete_output"
    if isinstance(error, CommandOutputLimitError):
        return "command_output_limit_exceeded"
    if isinstance(error, DependencyUnavailableError):
        return "dependency_unavailable"
    if isinstance(error, CommandError):
        return "command_execution_failed"
    if isinstance(error, ParsingError):
        return "parsing_failed"
    return "measurement_failed"


# Errors of an independent part that are recorded instead of raised.
PART_ERRORS = (CommandError, ParsingError, DependencyUnavailableError)
