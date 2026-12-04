"""Bounded text for plain-text diagnostic presentation."""

from unicodedata import category

_MAX_DISPLAY_CHARACTERS = 4096


def diagnostic_display_text(value: str) -> str:
    """Expose invisible controls as escapes. Send the result to a plain-text widget.

    Markup characters remain literal. The caller must disable automatic rich
    text and link activation. Escape backslashes so input cannot imitate an
    escape introduced by this function.
    """
    if type(value) is not str:
        raise ValueError("display value must be text")
    parts = []
    for character in value[:_MAX_DISPLAY_CHARACTERS]:
        number = ord(character)
        if character == "\\":
            parts.append("\\\\")
        elif category(character) in ("Cc", "Cf", "Cs", "Zl", "Zp"):
            if number <= 0xFFFF:
                parts.append(f"\\u{number:04X}")
            else:
                parts.append(f"\\U{number:08X}")
        else:
            parts.append(character)
    if len(value) > _MAX_DISPLAY_CHARACTERS:
        parts.append("…")
    return "".join(parts)
