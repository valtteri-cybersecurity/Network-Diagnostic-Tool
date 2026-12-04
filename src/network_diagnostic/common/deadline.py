"""Passing the optional snapshot deadline to a diagnostic operation."""

from time import monotonic

from network_diagnostic.common.exceptions import ValidationError

MAX_TIME_BUDGET_SECONDS = 600


def is_valid_time_budget(value: object) -> bool:
    """Accept an exact int or float greater than zero and at most 600 seconds."""
    return type(value) in (int, float) and 0 < value <= MAX_TIME_BUDGET_SECONDS


def validate_time_budget(value: object) -> None:
    if not is_valid_time_budget(value):
        raise ValidationError(f"time_budget must be a number above 0 and at most {MAX_TIME_BUDGET_SECONDS} seconds")


def deadline_from_budget(value: float) -> float:
    validate_time_budget(value)
    return monotonic() + value


def call_with_deadline(function, arguments, deadline):
    """Call function(*arguments), adding deadline=... only when a budget exists."""
    if deadline is None:
        return function(*arguments)
    return function(*arguments, deadline=deadline)
