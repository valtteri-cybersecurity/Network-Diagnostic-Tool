import errno
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from network_diagnostic.diagnostics.system import collector as system_collector
from network_diagnostic.diagnostics.system.models import SystemInfo, SystemInfoIssue
from network_diagnostic.infrastructure import file_reader


def test_system_collector_uses_the_file_reader_errors():
    assert system_collector.UnsafeFileError is file_reader.UnsafeFileError
    assert system_collector.FileSizeLimitError is file_reader.FileSizeLimitError


def test_os_release_reading_uses_the_shared_reader_with_its_own_limit(monkeypatch, tmp_path):
    system = tmp_path / "os-release"
    vendor = tmp_path / "vendor-os-release"
    system.write_text('ID=ubuntu\nNAME="Ubuntu"\n', encoding="utf-8")
    monkeypatch.setattr(system_collector, "SYSTEM_OS_RELEASE", system)
    monkeypatch.setattr(system_collector, "VENDOR_OS_RELEASE", vendor)

    assert system_collector._read_os_release() == 'ID=ubuntu\nNAME="Ubuntu"\n'

    system.write_bytes(b"#" * (system_collector.MAX_OS_RELEASE_BYTES + 1))
    with pytest.raises(file_reader.FileSizeLimitError):
        system_collector._read_os_release()


FIXTURES = Path(__file__).parents[3] / "fixtures" / "system_info"


@pytest.fixture
def isolated_os(monkeypatch):
    # Replace only the references of the collector and the file reader, not the shared os module.
    isolated = SimpleNamespace(**vars(system_collector.os))
    monkeypatch.setattr(system_collector, "os", isolated)
    monkeypatch.setattr(file_reader, "os", isolated)


@pytest.fixture
def release_paths(monkeypatch, tmp_path, isolated_os):
    system = tmp_path / "etc" / "os-release"
    vendor = tmp_path / "usr" / "lib" / "os-release"
    system.parent.mkdir()
    vendor.parent.mkdir(parents=True)
    monkeypatch.setattr(system_collector, "SYSTEM_OS_RELEASE", system)
    monkeypatch.setattr(system_collector, "VENDOR_OS_RELEASE", vendor)
    monkeypatch.setattr(system_collector, "_is_linux", Mock(return_value=True))
    uname = SimpleNamespace(
        sysname="Linux", nodename="fixture-host", release="6.8.0-fixture",
        version="#1 SMP fixture", machine="x86_64",
    )
    monkeypatch.setattr(system_collector.os, "uname", Mock(return_value=uname))
    monkeypatch.setattr(system_collector, "platform", SimpleNamespace(python_version=Mock(return_value="3.12.3")))
    return system, vendor


@pytest.mark.parametrize(
    "fixture, name, os_id, version_id, codename, id_like",
    [
        ("ubuntu", "Ubuntu", "ubuntu", "24.04", "noble", ("debian",)),
        ("debian", "Debian GNU/Linux", "debian", "13", "trixie", None),
        ("mint", "Linux Mint", "linuxmint", "22.1", "xia", ("ubuntu", "debian")),
        ("rocky", "Rocky Linux", "rocky", "9.5", None, ("rhel", "centos", "fedora")),
        ("fedora", "Fedora Linux", "fedora", "42", None, None),
        ("unknown", "Example OS", "example-os", "rolling", None, None),
    ],
)
def test_linux_distribution_data_uses_observed_fields(
    release_paths, fixture, name, os_id, version_id, codename, id_like,
):
    system, vendor = release_paths
    system.write_bytes((FIXTURES / f"{fixture}.os-release").read_bytes())
    vendor.write_text("ID=unused-vendor\nVERSION_CODENAME=unused\n", encoding="utf-8")

    result = system_collector.collect_system_info()

    assert result.operating_system == "Linux"
    assert result.distribution_name == name
    assert result.distribution_id == os_id
    assert result.distribution_version_id == version_id
    assert result.distribution_codename == codename
    assert result.distribution_id_like == id_like
    assert result.kernel_release == "6.8.0-fixture"
    assert result.kernel_version == "#1 SMP fixture"
    assert result.architecture == "x86_64"
    assert result.hostname == "fixture-host"
    assert result.python_version == "3.12.3"
    assert result.issues == ()


def test_vendor_release_is_used_when_primary_is_missing(release_paths):
    _, vendor = release_paths
    vendor.write_text('ID=vendor\nNAME="Vendor Linux"\nVERSION="1.2 edge"\n', encoding="utf-8")

    result = system_collector.collect_system_info()

    assert result.distribution_name == "Vendor Linux"
    assert result.distribution_version == "1.2 edge"
    assert result.distribution_id == "vendor"
    assert result.issues == ()


def test_typical_relative_symlink_to_vendor_release_is_read(release_paths):
    system, vendor = release_paths
    vendor.write_text("ID=vendor\n", encoding="utf-8")
    system.symlink_to("../usr/lib/os-release")

    result = system_collector.collect_system_info()

    assert result.distribution_id == "vendor"
    assert result.issues == ()


def test_unrelated_symlink_is_ignored_and_does_not_use_fallback(release_paths):
    system, vendor = release_paths
    other = system.with_name("ordinary-file")
    other.write_text("ID=wrong-source\n", encoding="utf-8")
    system.symlink_to(other)
    vendor.write_text("ID=unused-vendor\n", encoding="utf-8")

    result = system_collector.collect_system_info()

    assert result.distribution_id is None
    assert result.issues == (SystemInfoIssue("os_release", "unsafe_file"),)


def test_non_regular_source_is_rejected(release_paths):
    system, _ = release_paths
    system.mkdir()

    result = system_collector.collect_system_info()

    assert result.distribution_id is None
    assert result.issues == (SystemInfoIssue("os_release", "unsafe_file"),)


def test_named_pipe_is_rejected_before_opening(release_paths, monkeypatch):
    system, _ = release_paths
    system_collector.os.mkfifo(system)
    open_file = Mock(side_effect=AssertionError("A named pipe must not be opened"))
    monkeypatch.setattr(system_collector.os, "open", open_file)

    result = system_collector.collect_system_info()

    assert result.distribution_id is None
    assert result.issues == (SystemInfoIssue("os_release", "unsafe_file"),)
    open_file.assert_not_called()


def test_vendor_release_symlink_is_rejected(release_paths):
    system, vendor = release_paths
    other = system.with_name("ordinary-file")
    other.write_text("ID=unexpected\n", encoding="utf-8")
    vendor.symlink_to(other)

    result = system_collector.collect_system_info()

    assert result.distribution_id is None
    assert result.issues == (SystemInfoIssue("os_release", "unsafe_file"),)


def test_unavailable_distribution_sources_keep_other_system_information(release_paths):
    result = system_collector.collect_system_info()

    assert result.distribution_id is None
    assert result.distribution_name is None
    assert result.kernel_release == "6.8.0-fixture"
    assert result.issues == (SystemInfoIssue("os_release", "source_missing"),)


@pytest.mark.parametrize("error, code", [(PermissionError(), "permission_denied"), (OSError(), "read_failed")])
def test_failed_primary_lookup_does_not_fall_back(release_paths, error, code, monkeypatch):
    system, vendor = release_paths
    system.write_text("ID=primary\n", encoding="utf-8")
    vendor.write_text("ID=vendor\n", encoding="utf-8")
    open_file = system_collector.os.open

    def open_with_unavailable_primary(path, *args, **kwargs):
        if Path(path) == system:
            raise error
        return open_file(path, *args, **kwargs)

    monkeypatch.setattr(system_collector.os, "open", open_with_unavailable_primary)

    result = system_collector.collect_system_info()

    assert result.distribution_id is None
    assert result.hostname == "fixture-host"
    assert result.issues == (SystemInfoIssue("os_release", code),)


def test_invalid_utf8_is_a_structured_error(release_paths):
    system, _ = release_paths
    system.write_bytes(b"ID=example\nNAME=\xff\n")

    result = system_collector.collect_system_info()

    assert result.distribution_id is None
    assert result.issues == (SystemInfoIssue("os_release", "invalid_encoding"),)


@pytest.mark.parametrize("excess", [0, 1])
def test_release_read_limit_includes_exact_boundary(release_paths, excess):
    system, _ = release_paths
    prefix = b"ID=example\n#"
    system.write_bytes(prefix + b"x" * (system_collector.MAX_OS_RELEASE_BYTES - len(prefix) + excess))

    result = system_collector.collect_system_info()

    if excess:
        assert result.distribution_id is None
        assert result.issues == (SystemInfoIssue("os_release", "size_limit"),)
    else:
        assert result.distribution_id == "example"
        assert result.issues == ()


def test_unsupported_platform_does_not_read_linux_sources(monkeypatch, isolated_os):
    monkeypatch.setattr(system_collector, "sys", SimpleNamespace(platform="darwin"))
    reader = Mock(side_effect=AssertionError("Unsupported platforms must not read Linux files"))
    uname = Mock(side_effect=AssertionError("Unsupported platforms must not call uname"))
    monkeypatch.setattr(system_collector.os, "open", reader)
    monkeypatch.setattr(system_collector.os, "uname", uname)

    result = system_collector.collect_system_info()

    assert result == SystemInfo(issues=(SystemInfoIssue("system", "unsupported_platform"),))
    reader.assert_not_called()
    uname.assert_not_called()


def test_uname_failure_has_its_own_reason_and_keeps_distribution(release_paths, monkeypatch):
    system, _ = release_paths
    system.write_text("ID=example\n", encoding="utf-8")
    monkeypatch.setattr(system_collector.os, "uname", Mock(side_effect=OSError("unavailable")))

    result = system_collector.collect_system_info()

    assert result.distribution_id == "example"
    assert result.kernel_version is None
    assert result.hostname is None
    assert result.python_version == "3.12.3"
    assert result.issues == (SystemInfoIssue("uname", "read_failed"),)


@pytest.mark.parametrize("data", ["", "# comment\n", 'UNRECOGNIZED_KEY="no observation"\n'])
def test_empty_or_unknown_fields_are_missing_without_inventing_values(release_paths, data):
    system, _ = release_paths
    system.write_text(data, encoding="utf-8")

    result = system_collector.collect_system_info()

    assert result.distribution_id is None
    assert result.distribution_name is None
    assert result.distribution_id_like is None
    assert result.issues == ()


def test_malformed_line_is_reported_without_losing_valid_fields(release_paths):
    system, _ = release_paths
    system.write_text('ID=example\nNAME="unterminated\nVERSION_ID=42\n', encoding="utf-8")

    result = system_collector.collect_system_info()

    assert result.distribution_id == "example"
    assert result.distribution_name is None
    assert result.distribution_version_id == "42"
    assert result.issues == (SystemInfoIssue("os_release", "invalid_format"),)


def test_invalid_fields_are_distinguished_from_missing_fields(release_paths):
    system, _ = release_paths
    system.write_text(
        'ID="contains spaces"\nNAME="name \x1b[2J"\nVERSION="1.2"\n',
        encoding="utf-8",
    )

    result = system_collector.collect_system_info()

    assert result.distribution_id is None
    assert result.distribution_name is None
    assert result.distribution_version == "1.2"
    assert result.distribution_codename is None
    assert set(result.issues) == {
        SystemInfoIssue("distribution_id", "invalid_value"),
        SystemInfoIssue("distribution_name", "invalid_value"),
    }


def test_release_values_and_unrecognized_variables_are_not_evaluated(release_paths, monkeypatch):
    system, _ = release_paths
    monkeypatch.setenv("PHASE14_LITERAL", "unsafe-expansion")
    system.write_text(
        'ID=example\nNAME="Literal ${PHASE14_LITERAL}"\nUNRECOGNIZED_KEY="ignored"\n',
        encoding="utf-8",
    )

    result = system_collector.collect_system_info()

    assert result.distribution_name == "Literal ${PHASE14_LITERAL}"
    assert result.issues == ()


def test_release_quoting_and_escaping_are_preserved_as_text(release_paths):
    system, _ = release_paths
    system.write_text(
        "NAME='A distribution'\n" r'VERSION="A \"quoted\" codename"' "\n"
        r"VERSION_CODENAME=blue\ sky" "\n",
        encoding="utf-8",
    )

    result = system_collector.collect_system_info()

    assert result.distribution_name == "A distribution"
    assert result.distribution_version == 'A "quoted" codename'
    assert result.distribution_codename == "blue sky"
    assert result.issues == ()


@pytest.mark.parametrize("line, expected", [
    (r'VERSION="keep \d and \$ and \` and \\"', "keep \\d and $ and ` and \\"),
    ("VERSION='no \\ escapes in single quotes'", "no \\ escapes in single quotes"),
    (r"VERSION=bare\'quote\\", "bare'quote\\"),
    ("VERSION=''", ""),
    ('VERSION=""', ""),
    ("VERSION=", ""),
])
def test_release_value_quoting_contract(release_paths, line, expected):
    system, _ = release_paths
    system.write_text(f"ID=example\n{line}\n", encoding="utf-8")

    result = system_collector.collect_system_info()

    assert result.issues == ()
    if expected == "":
        assert result.distribution_version is None
    else:
        assert result.distribution_version == expected


@pytest.mark.parametrize("line", [
    "VERSION='unterminated",
    "VERSION='",
    "VERSION='a'b'",
    'VERSION="unterminated',
    'VERSION="',
    'VERSION="a"b"',
    'VERSION="ends with backslash\\"',
    "VERSION=ends-with-backslash\\",
    'VERSION=a"b',
    "VERSION=a'b",
    "VERSION=two words",
    "VERSION=tab\tseparated",
    "=value",
    "version=lowercase",
    "1VERSION=digit-first",
    "VER-SION=dash",
])
def test_release_malformed_values_and_keys_are_rejected(release_paths, line):
    system, _ = release_paths
    system.write_text(f"ID=example\n{line}\n", encoding="utf-8")

    result = system_collector.collect_system_info()

    assert result.distribution_id == "example"
    assert result.distribution_version is None
    assert result.issues == (SystemInfoIssue("os_release", "invalid_format"),)


def test_malformed_assignments_and_empty_values_are_reported_separately(release_paths):
    system, _ = release_paths
    system.write_text('NAME=initial\nNAME="bad\nnot-an-assignment\nVERSION=\n', encoding="utf-8")

    result = system_collector.collect_system_info()

    assert result.distribution_name is None
    assert result.distribution_version is None
    assert result.issues == (SystemInfoIssue("os_release", "invalid_format"),)


@pytest.mark.parametrize("id_like", [" ", "debian +other"])
def test_invalid_distribution_family_list_does_not_remove_identity(release_paths, id_like):
    system, _ = release_paths
    system.write_text(f'ID=example\nID_LIKE="{id_like}"\n', encoding="utf-8")

    result = system_collector.collect_system_info()

    assert result.distribution_id == "example"
    assert result.distribution_id_like is None
    assert result.issues == (SystemInfoIssue("distribution_id_like", "invalid_value"),)


def test_empty_and_invalid_runtime_values_preserve_independent_observations(release_paths, monkeypatch):
    system, _ = release_paths
    system.write_text("ID=example\n", encoding="utf-8")
    uname = SimpleNamespace(
        sysname="Linux", nodename="fixture\x7fhost", release="",
        version="#1 SMP fixture", machine="x86_64",
    )
    monkeypatch.setattr(system_collector.os, "uname", Mock(return_value=uname))

    result = system_collector.collect_system_info()

    assert result.kernel_release is None
    assert result.hostname is None
    assert result.distribution_id == "example"
    assert result.issues == (SystemInfoIssue("hostname", "invalid_value"),)


def test_source_replaced_with_link_during_open_is_not_read(release_paths, monkeypatch):
    system, vendor = release_paths
    system.write_text("ID=original\n", encoding="utf-8")
    vendor.write_text("ID=unused\n", encoding="utf-8")
    open_file = system_collector.os.open

    def open_after_link_change(path, *args, **kwargs):
        if Path(path) == system:
            raise OSError(errno.ELOOP, "source changed")
        return open_file(path, *args, **kwargs)

    monkeypatch.setattr(system_collector.os, "open", open_after_link_change)

    result = system_collector.collect_system_info()

    assert result.distribution_id is None
    assert result.issues == (SystemInfoIssue("os_release", "unsafe_file"),)


def test_opened_non_regular_descriptor_is_closed(release_paths, monkeypatch):
    system, _ = release_paths
    system.write_text("ID=original\n", encoding="utf-8")
    fstat = Mock(return_value=system.parent.stat())
    monkeypatch.setattr(system_collector.os, "fstat", fstat)
    close = Mock(wraps=system_collector.os.close)
    monkeypatch.setattr(system_collector.os, "close", close)

    result = system_collector.collect_system_info()

    assert result.distribution_id is None
    assert result.issues == (SystemInfoIssue("os_release", "unsafe_file"),)
    fstat.assert_called_once()
    close.assert_called_once_with(fstat.call_args.args[0])
