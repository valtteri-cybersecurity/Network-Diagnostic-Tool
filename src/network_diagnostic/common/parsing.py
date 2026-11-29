"""Bounded number parsing shared by the command output parsers."""

import math
from typing import Callable

from network_diagnostic.common.exceptions import ParsingError, ValidationError
from network_diagnostic.common.validation import is_ascii_digits

# Bound numeric conversion work, including tokens padded with leading zeros.
MAX_COUNT_DIGITS = 128
MAX_DECIMAL_TOKEN_LENGTH = 1024


def _is_decimal_number(text: str) -> bool:
    whole, separator, fraction = text.partition(".")
    if not is_ascii_digits(whole):
        return False
    if separator and not is_ascii_digits(fraction):
        return False
    return True


def parse_count(text: str, message: str = "Unable to parse packet statistics") -> int:
    if len(text) > MAX_COUNT_DIGITS or not is_ascii_digits(text):
        raise ParsingError(message)
    return int(text)


def parse_non_negative_number(text: str, message: str) -> float:
    # Reject signs, exponents, NaN and infinity before float().
    if len(text) > MAX_DECIMAL_TOKEN_LENGTH or not _is_decimal_number(text):
        raise ParsingError(message)
    value = float(text)
    if not math.isfinite(value):
        raise ParsingError(message)
    return value


def validated(validator: Callable[[str], None], value: str, description: str) -> str:
    try:
        validator(value)
    except ValidationError as error:
        raise ParsingError(f"Invalid {description}: {error}") from error
    return value
