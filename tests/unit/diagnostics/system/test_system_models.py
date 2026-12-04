import pytest

from network_diagnostic.diagnostics.system.models import (
    MAX_DISTRIBUTION_ID_LIKE_ITEMS, MAX_DISTRIBUTION_ID_LIKE_TEXT, MAX_SYSTEM_INFO_ISSUES, SystemInfo, SystemInfoIssue,
)


@pytest.mark.parametrize("fields, message", [
    ({"hostname": "\x1b[0m"}, "bounded printable text"),
    ({"distribution_id": "Not an identifier"}, "must be an os-release identifier"),
    ({"distribution_id_like": ("debian", "+other")}, "non-empty tuple"),
    ({"distribution_id_like": ["debian"]}, "non-empty tuple"),
    ({"distribution_id_like": ()}, "non-empty tuple"),
    ({"distribution_id_like": (None,)}, "non-empty tuple"),
    ({"issues": []}, "must be a tuple"),
    ({"issues": ("untyped",)}, "controlled field and code"),
    ({"issues": (SystemInfoIssue(False, "source_missing"),)}, "controlled field and code"),
    ({"issues": (SystemInfoIssue("os_release", False),)}, "controlled field and code"),
    ({"issues": (SystemInfoIssue("os_release", "unknown"),)}, "unknown system information issue"),
    ({"issues": (SystemInfoIssue("hostname", "source_missing"),)}, "invalid observations"),
    ({"hostname": "present", "issues": (SystemInfoIssue("hostname", "invalid_value"),)}, "invalid observations"),
])
def test_system_info_model_rejects_invalid_or_contradictory_observations(fields, message):
    with pytest.raises(ValueError) as caught:
        SystemInfo(**fields)
    assert message in str(caught.value)


EXHAUSTED = "time_budget_exhausted"


def test_system_info_accepts_the_budget_issue_only_for_the_system_source():
    SystemInfo(issues=(SystemInfoIssue("system", EXHAUSTED),)).validate()
    with pytest.raises(ValueError):
        SystemInfo(issues=(SystemInfoIssue("uname", EXHAUSTED),)).validate()
    with pytest.raises(ValueError):
        SystemInfo(issues=(SystemInfoIssue("os_release", EXHAUSTED),)).validate()


def test_distribution_id_like_accepts_the_item_and_text_limits():
    many = []
    for _ in range(MAX_DISTRIBUTION_ID_LIKE_ITEMS):
        many.append("a")
    assert SystemInfo(distribution_id_like=tuple(many)).distribution_id_like == tuple(many)
    # Two identifiers joined by one space are exactly the text limit.
    first = "a" * 512
    second = "b" * (MAX_DISTRIBUTION_ID_LIKE_TEXT - 513)
    SystemInfo(distribution_id_like=(first, second))


def test_distribution_id_like_rejects_one_identifier_more_than_the_limit():
    many = []
    for _ in range(MAX_DISTRIBUTION_ID_LIKE_ITEMS + 1):
        many.append("a")
    with pytest.raises(ValueError) as caught:
        SystemInfo(distribution_id_like=tuple(many))
    assert "too many identifiers" in str(caught.value)


def test_distribution_id_like_rejects_joined_text_over_the_limit():
    first = "a" * 512
    second = "b" * (MAX_DISTRIBUTION_ID_LIKE_TEXT - 512)
    with pytest.raises(ValueError) as caught:
        SystemInfo(distribution_id_like=(first, second))
    assert "too long" in str(caught.value)


def test_distribution_id_like_rejects_a_non_text_identifier_before_measuring_it():
    with pytest.raises(ValueError) as caught:
        SystemInfo(distribution_id_like=("debian", 5))
    assert "non-empty tuple" in str(caught.value)


def test_system_info_rejects_a_repeated_issue():
    issue = SystemInfoIssue("os_release", "invalid_format")
    with pytest.raises(ValueError) as caught:
        SystemInfo(issues=(issue, SystemInfoIssue("os_release", "invalid_format")))
    assert "must not repeat" in str(caught.value)


def test_system_info_issue_count_is_bounded_by_the_unique_pairs():
    issues = []
    for field in (
        "operating_system", "distribution_name", "distribution_id", "distribution_version",
        "distribution_version_id", "distribution_codename", "distribution_id_like", "kernel_release",
        "kernel_version", "architecture", "hostname", "python_version",
    ):
        issues.append(SystemInfoIssue(field, "invalid_value"))
    for source, codes in (
        ("uname", ("read_failed",)),
        ("system", ("unsupported_platform", "time_budget_exhausted")),
        ("os_release", (
            "source_missing", "permission_denied", "read_failed",
            "invalid_encoding", "invalid_format", "size_limit", "unsafe_file",
        )),
    ):
        for code in codes:
            issues.append(SystemInfoIssue(source, code))
    assert len(issues) == MAX_SYSTEM_INFO_ISSUES
    SystemInfo(issues=tuple(issues))
    issues.append(SystemInfoIssue("uname", "read_failed"))
    with pytest.raises(ValueError) as caught:
        SystemInfo(issues=tuple(issues))
    assert "too many issues" in str(caught.value)
