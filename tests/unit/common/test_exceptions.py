import pytest

from network_diagnostic.common.exceptions import (
    CommandError, CommandExecutionError, CommandIncompleteOutputError, CommandNotFoundError,
    CommandOutputLimitError, CommandPermissionError, CommandStartError, CommandTimeoutError,
    CommandUntrustedError, DependencyUnavailableError, DiagnosticError, ParsingError,
    TimeBudgetExhaustedError, TimeBudgetTimeoutError, ValidationError, diagnostic_error_code,
)


@pytest.mark.parametrize("error_type", [
    CommandNotFoundError, CommandTimeoutError, CommandExecutionError,
    CommandUntrustedError, CommandPermissionError, CommandStartError, CommandOutputLimitError,
    CommandIncompleteOutputError,
])
def test_command_exceptions_inherit_shared_base_and_copy_arguments(error_type):
    arguments = ["ping", "example.com"]

    error = error_type("failed", arguments=arguments)
    arguments.append("changed")

    assert isinstance(error, CommandError)
    assert isinstance(error, DiagnosticError)
    assert isinstance(error, Exception)
    assert error.arguments == ["ping", "example.com"]
    assert error.reason == "failed"
    assert str(error) == "failed"


def test_command_error_can_be_created_with_message_only():
    error = CommandError("command failed")

    assert error.arguments == []
    assert error.reason == "command failed"
    assert error.return_code is None
    assert error.stdout == ""
    assert error.stderr == ""
    assert error.timeout is None


def test_untrusted_command_is_a_not_found_error_and_permission_is_not():
    assert issubclass(CommandUntrustedError, CommandNotFoundError)
    assert issubclass(CommandPermissionError, CommandExecutionError)
    assert not issubclass(CommandPermissionError, CommandNotFoundError)
    for error_type in (CommandPermissionError, CommandStartError, CommandOutputLimitError, CommandIncompleteOutputError):
        assert issubclass(error_type, CommandExecutionError)
        assert not issubclass(error_type, CommandTimeoutError)
    assert not issubclass(CommandUntrustedError, CommandExecutionError)


@pytest.mark.parametrize("error, code", [
    (CommandUntrustedError("x"), "command_untrusted"),
    (CommandNotFoundError("x"), "command_not_found"),
    (CommandTimeoutError("x"), "command_timeout"),
    (CommandPermissionError("x"), "command_permission_denied"),
    (CommandStartError("x"), "command_start_failed"),
    (CommandIncompleteOutputError("x"), "command_incomplete_output"),
    (CommandOutputLimitError("x"), "command_output_limit_exceeded"),
    (CommandExecutionError("x"), "command_execution_failed"),
    (CommandError("x"), "command_execution_failed"),
    (ParsingError("x"), "parsing_failed"),
    (DependencyUnavailableError("x"), "dependency_unavailable"),
    (ValidationError("x"), "measurement_failed"),
    (DiagnosticError("x"), "measurement_failed"),
])
def test_diagnostic_error_code_depends_on_the_exception_class(error, code):
    assert diagnostic_error_code(error) == code


@pytest.mark.parametrize("error_type, code", [
    (CommandStartError, "command_start_failed"),
    (CommandPermissionError, "command_permission_denied"),
    (CommandTimeoutError, "command_timeout"),
    (ParsingError, "parsing_failed"),
])
def test_diagnostic_error_code_ignores_the_message_text(error_type, code):
    error = error_type("timed out, not found, permission denied, untrusted")

    assert diagnostic_error_code(error) == code


def test_diagnostic_error_code_most_specific_class_wins_over_base_classes():
    assert issubclass(CommandUntrustedError, CommandNotFoundError)
    assert diagnostic_error_code(CommandUntrustedError("x")) == "command_untrusted"
    for error_type in (CommandPermissionError, CommandStartError, CommandOutputLimitError, CommandIncompleteOutputError):
        assert issubclass(error_type, CommandExecutionError)
        assert diagnostic_error_code(error_type("x")) != "command_execution_failed"


EXHAUSTED = "time_budget_exhausted"


INTERRUPTED = "time_budget_interrupted"


def test_budget_exceptions_extend_the_existing_command_errors():
    assert issubclass(TimeBudgetExhaustedError, CommandError)
    assert not issubclass(TimeBudgetExhaustedError, CommandTimeoutError)
    assert issubclass(TimeBudgetTimeoutError, CommandTimeoutError)


@pytest.mark.parametrize("error, code", [
    (TimeBudgetExhaustedError("x"), EXHAUSTED),
    (TimeBudgetTimeoutError("x"), INTERRUPTED),
    (CommandTimeoutError("x"), "command_timeout"),
])
def test_budget_error_codes_depend_only_on_the_class(error, code):
    assert diagnostic_error_code(error) == code
