"""Local Linux system information results."""

from dataclasses import dataclass

from network_diagnostic.common.validation import ASCII_DIGITS, has_only_characters

def is_valid_system_text(value: object) -> bool:
    """Accept bounded, printable observations from local system sources."""
    return (
        type(value) is str
        and 0 < len(value) <= 1024
        and value.isprintable()
        and bool(value.strip())
        and "\ufffd" not in value
    )


def is_valid_distribution_id(value: object) -> bool:
    """Check an os-release ID or an ID_LIKE entry."""
    if not is_valid_system_text(value):
        return False
    return has_only_characters(value, "abcdefghijklmnopqrstuvwxyz" + ASCII_DIGITS + "._-")


# Largest number of identifiers in ID_LIKE and of characters when they are joined by
# single spaces. The collector reads one text of at most 1024 characters and splits it.
MAX_DISTRIBUTION_ID_LIKE_ITEMS = 512
MAX_DISTRIBUTION_ID_LIKE_TEXT = 1024

# Text fields that can have an invalid_value issue, and the issue codes of the sources.
_TEXT_FIELD_COUNT = 12
_SOURCE_ISSUE_CODES = {
    "uname": ("read_failed",),
    "system": ("unsupported_platform", "time_budget_exhausted"),
    "os_release": (
        "source_missing", "permission_denied", "read_failed",
        "invalid_encoding", "invalid_format", "size_limit", "unsafe_file",
    ),
}
# Issues are unique (field, code) pairs, so their number is bounded.
MAX_SYSTEM_INFO_ISSUES = _TEXT_FIELD_COUNT
for _codes in _SOURCE_ISSUE_CODES.values():
    MAX_SYSTEM_INFO_ISSUES += len(_codes)


@dataclass(frozen=True)
class SystemInfoIssue:
    """A controlled field or source name and an error code."""

    field: str
    code: str


@dataclass(frozen=True)
class SystemInfo:
    """Observations about the running Linux environment, without raw source data.

    None means information is unavailable. An issue distinguishes a failed
    source or invalid value from an optional field the source did not report.
    """

    operating_system: str | None = None
    distribution_name: str | None = None
    distribution_id: str | None = None
    distribution_version: str | None = None
    distribution_version_id: str | None = None
    distribution_codename: str | None = None
    distribution_id_like: tuple[str, ...] | None = None
    kernel_release: str | None = None
    kernel_version: str | None = None
    architecture: str | None = None
    hostname: str | None = None
    python_version: str | None = None
    issues: tuple[SystemInfoIssue, ...] = ()

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        """Reject invalid observations or uncontrolled source diagnostics."""
        text_values = {
            "operating_system": self.operating_system,
            "distribution_name": self.distribution_name,
            "distribution_id": self.distribution_id,
            "distribution_version": self.distribution_version,
            "distribution_version_id": self.distribution_version_id,
            "distribution_codename": self.distribution_codename,
            "kernel_release": self.kernel_release,
            "kernel_version": self.kernel_version,
            "architecture": self.architecture,
            "hostname": self.hostname,
            "python_version": self.python_version,
        }
        for value in text_values.values():
            if value is not None and not is_valid_system_text(value):
                raise ValueError("system observations must be bounded printable text")
        if self.distribution_id is not None and not is_valid_distribution_id(self.distribution_id):
            raise ValueError("distribution_id must be an os-release identifier")

        identifiers = self.distribution_id_like
        if identifiers is not None:
            if type(identifiers) is not tuple or not identifiers:
                raise ValueError("distribution_id_like must be a non-empty tuple of identifiers")
            if len(identifiers) > MAX_DISTRIBUTION_ID_LIKE_ITEMS:
                raise ValueError("distribution_id_like has too many identifiers")
            joined_length = len(identifiers) - 1
            for identifier in identifiers:
                if type(identifier) is not str:
                    raise ValueError("distribution_id_like must be a non-empty tuple of identifiers")
                joined_length += len(identifier)
                if joined_length > MAX_DISTRIBUTION_ID_LIKE_TEXT:
                    raise ValueError("distribution_id_like is too long")
            for identifier in identifiers:
                if not is_valid_distribution_id(identifier):
                    raise ValueError("distribution_id_like must be a non-empty tuple of identifiers")

        if type(self.issues) is not tuple:
            raise ValueError("system information issues must be a tuple")
        if len(self.issues) > MAX_SYSTEM_INFO_ISSUES:
            raise ValueError("system information has too many issues")
        text_values["distribution_id_like"] = identifiers
        seen_issues = set()
        for issue in self.issues:
            if type(issue) is not SystemInfoIssue or type(issue.field) is not str or type(issue.code) is not str:
                raise ValueError("system information issues require a controlled field and code")
            if issue.field in text_values:
                if issue.code != "invalid_value" or text_values[issue.field] is not None:
                    raise ValueError("field issues must describe invalid observations")
            elif issue.code not in _SOURCE_ISSUE_CODES.get(issue.field, ()):
                raise ValueError("unknown system information issue")
            if (issue.field, issue.code) in seen_issues:
                raise ValueError("system information issues must not repeat a field and code")
            seen_issues.add((issue.field, issue.code))
