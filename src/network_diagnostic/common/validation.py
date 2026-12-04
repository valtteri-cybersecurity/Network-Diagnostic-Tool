"""Input validators used before diagnostic commands are executed.

Each validator returns None for an accepted value and raises ValidationError
for a rejected value. Values are never converted or corrected silently.
"""

import ipaddress
import math

from network_diagnostic.common.exceptions import ValidationError

MAX_HOSTNAME_LENGTH = 253
MAX_DIAGNOSTIC_TARGETS = 4
MAX_TIMEOUT_SECONDS = 60
MAX_SHOWN_LENGTH = 64
MAX_ARGUMENTS = 32
MAX_ARGUMENT_LENGTH = 512


ASCII_DIGITS = "0123456789"
ASCII_LETTERS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
ASCII_HEX_DIGITS = ASCII_DIGITS + "ABCDEFabcdef"


def has_only_characters(value: str, allowed: str) -> bool:
    """Return whether a non-empty string contains only the given characters."""
    if not value:
        return False
    for character in value:
        if character not in allowed:
            return False
    return True


def is_ascii_digits(value: str) -> bool:
    return has_only_characters(value, ASCII_DIGITS)


def is_valid_dns_target_structure(value: object) -> bool:
    """Check the snapshot's bounded ASCII structure, not hostname semantics."""
    if type(value) is not str or not 1 <= len(value) <= 254:
        return False
    if value.startswith("-"):
        return False
    return has_only_characters(value, ASCII_LETTERS + ASCII_DIGITS + ".:-")


def _is_numeric_label(value: str) -> bool:
    # inet_aton also interprets decimal, octal and hexadecimal numeric labels.
    if value.startswith(("0x", "0X")):
        if len(value) == 2:
            return True
        return has_only_characters(value[2:], ASCII_HEX_DIGITS)
    return is_ascii_digits(value)


def _shown(value: str) -> str:
    """Return at most MAX_SHOWN_LENGTH characters of value with escaped control characters."""
    shown = repr(str.__getitem__(value, slice(MAX_SHOWN_LENGTH)))
    if str.__len__(value) > MAX_SHOWN_LENGTH:
        shown += "..."
    return shown


def _is_ipv4_address(value: str) -> bool:
    parts = value.split(".")
    if len(parts) != 4:
        return False

    for part in parts:
        if not 1 <= len(part) <= 3 or not is_ascii_digits(part):
            return False
        if len(part) > 1 and part.startswith("0"):
            return False
        if int(part) > 255:
            return False

    return True


def _is_ipv6_address(value: str) -> bool:
    # Rejects scope IDs, prefixes and brackets before ipaddress parses the value.
    if not has_only_characters(value, ASCII_HEX_DIGITS + ":."):
        return False

    try:
        ipaddress.IPv6Address(value)
    except ValueError:
        return False

    return True


def _is_hostname(value: str) -> bool:
    name = value
    if name.endswith("."):
        name = name[:-1]

    if not name or len(name) > MAX_HOSTNAME_LENGTH:
        return False

    labels = name.split(".")

    # Names made only of numeric parts, such as 999.1.2.3 or 0x7f.1, would be read
    # as alternative IPv4 forms by the resolver. They must be valid IPv4 literals.
    all_numeric = True
    for label in labels:
        if not _is_numeric_label(label):
            all_numeric = False
            break
    if all_numeric:
        return False

    for label in labels:
        if not 1 <= len(label) <= 63:
            return False
        if label.startswith("-") or label.endswith("-"):
            return False
        if not has_only_characters(label, ASCII_LETTERS + ASCII_DIGITS + "-"):
            return False

    return True


def validate_host(value: str) -> None:
    """Accept an IPv4 literal, an IPv6 literal without scope, or an ASCII hostname."""
    if type(value) is not str:
        if issubclass(type(value), str):
            raise ValidationError(f"Invalid host: {_shown(value)}")
        raise ValidationError("host must be a string")

    if value[:1] in ("-", "+", "@"):
        raise ValidationError(f"Invalid host: {_shown(value)} looks like a command option")

    if len(value) > MAX_HOSTNAME_LENGTH + 1:
        raise ValidationError(f"Invalid host: {_shown(value)}")

    if ":" in value:
        if _is_ipv6_address(value):
            return
    elif _is_ipv4_address(value) or _is_hostname(value):
        return

    raise ValidationError(f"Invalid host: {_shown(value)}")


def validate_ipv4_address(value: str) -> None:
    """Accept only a dotted-decimal IPv4 address with four parts."""
    if not isinstance(value, str):
        raise ValidationError("IPv4 address must be a string")

    if not _is_ipv4_address(value):
        raise ValidationError(f"Invalid IPv4 address: {_shown(value)}")


def validate_interface_name(value: str) -> None:
    """Accept a conservative ASCII network interface name of 1-15 characters."""
    if not isinstance(value, str):
        raise ValidationError("interface name must be a string")

    if (
        not 1 <= len(value) <= 15
        or not has_only_characters(value, ASCII_LETTERS + ASCII_DIGITS + "_.-")
        or value.startswith("-")
        or value in (".", "..")
    ):
        raise ValidationError(f"Invalid interface name: {_shown(value)}")


def validate_command_arguments(arguments: list[str]) -> None:
    """Accept a short non-empty list of strings whose first item names a program.

    Arguments must not contain control characters (including NUL) and are limited
    to MAX_ARGUMENTS items of at most MAX_ARGUMENT_LENGTH characters each.
    """
    if (
        not isinstance(arguments, list) or not arguments
    ):
        raise ValidationError("arguments must be a non-empty list of strings with a command name")

    for argument in arguments:
        if not isinstance(argument, str):
            raise ValidationError("arguments must be a non-empty list of strings with a command name")
    if not arguments[0]:
        raise ValidationError("arguments must be a non-empty list of strings with a command name")

    if len(arguments) > MAX_ARGUMENTS:
        raise ValidationError(f"arguments must contain at most {MAX_ARGUMENTS} items")

    for argument in arguments:
        if len(argument) > MAX_ARGUMENT_LENGTH:
            raise ValidationError(f"arguments must be at most {MAX_ARGUMENT_LENGTH} characters long")

        if "\0" in argument:
            raise ValidationError("arguments must not contain NUL characters")

        for character in argument:
            if 1 <= ord(character) <= 31 or ord(character) == 127:
                raise ValidationError("arguments must not contain control characters")


def validate_timeout(timeout: float) -> None:
    """Accept an int or float greater than 0 and at most MAX_TIMEOUT_SECONDS.

    Booleans are rejected. The comparison also rejects NaN, infinities and very
    large integers without converting them to float.
    """
    message = f"timeout must be a positive number of at most {MAX_TIMEOUT_SECONDS} seconds"
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise ValidationError(message)

    if not 0 < timeout <= MAX_TIMEOUT_SECONDS:
        raise ValidationError(message)


def check_latency(value: float) -> None:
    if not math.isfinite(value) or value < 0:
        raise ValueError("latency must be a finite non-negative number")
