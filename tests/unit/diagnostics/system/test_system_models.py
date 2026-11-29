import pytest

from network_diagnostic.diagnostics.system.models import SystemInfo, SystemInfoIssue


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
