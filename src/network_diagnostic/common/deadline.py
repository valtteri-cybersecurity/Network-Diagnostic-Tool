"""Passing the optional snapshot deadline to a diagnostic operation."""

def call_with_deadline(function, arguments, deadline):
    """Call function(*arguments), adding deadline=... only when a budget exists."""
    if deadline is None:
        return function(*arguments)
    return function(*arguments, deadline=deadline)
