"""Parser for os-release files."""

from network_diagnostic.common.validation import ASCII_DIGITS, has_only_characters

RELEASE_FIELDS = {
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


def parse_os_release(text: str) -> tuple[dict[str, str], bool]:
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
        elif key in RELEASE_FIELDS:
            values[key] = value
    return values, malformed
