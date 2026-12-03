import ast
import importlib
import network_diagnostic
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock, patch

import pytest


# Source files are read from the installed package, not from the repository.
PACKAGE_DIR = Path(network_diagnostic.__file__).parent


TESTS_DIR = Path(__file__).parents[1]


FIXTURES = TESTS_DIR / "fixtures"


# Present in a repository checkout; a copy of the tests outside it has no scripts.
SCRIPTS_DIR = TESTS_DIR.parent / ".github" / "scripts"


PACKAGE = "network_diagnostic"


SERVICE = "network_diagnostic.diagnostic_service"
JOBS = "network_diagnostic.diagnostic_jobs"
REPORT_EXPORT = "network_diagnostic.diagnostic_analysis.serialization"


CLI = "network_diagnostic.cli"

GUI = "network_diagnostic.gui"
GUI_VIEWS = f"{GUI}.views"


INFRASTRUCTURE = "network_diagnostic.infrastructure"


COMMON = "network_diagnostic.common"


DIAGNOSTICS = "network_diagnostic.diagnostics"


SNAPSHOT = "network_diagnostic.snapshot"
ANALYSIS = "network_diagnostic.diagnostic_analysis"
ANALYSIS_RULES = f"{ANALYSIS}.rules"
CORRELATION = f"{ANALYSIS}.correlation"
REPORT_BUILDER = f"{ANALYSIS}.report_builder"


RUNNER = f"{INFRASTRUCTURE}.command_runner"


FILE_READER = f"{INFRASTRUCTURE}.file_reader"


SERIALIZATION = f"{SNAPSHOT}.serialization"


DOMAINS = ("icmp", "dns", "interfaces", "routing", "sockets", "system")


# The files of each diagnostic area; analysis.py exists only where an area analyzes results.
DOMAIN_FILES = {
    "icmp": ("analysis", "collector", "models", "parser"),
    "dns": ("analysis", "collector", "models", "parser"),
    "interfaces": ("collector", "models", "parser"),
    "routing": ("collector", "models", "parser"),
    "sockets": ("analysis", "collector", "models", "parser"),
    "system": ("collector", "models", "parser"),
}


PACKAGE_MARKERS = [PACKAGE, CLI, INFRASTRUCTURE, COMMON, DIAGNOSTICS, SNAPSHOT, ANALYSIS, GUI, GUI_VIEWS]


for marker_domain in DOMAINS:
    PACKAGE_MARKERS.append(f"{DIAGNOSTICS}.{marker_domain}")


ENGINE_PACKAGES = (INFRASTRUCTURE, COMMON, DIAGNOSTICS, SNAPSHOT, ANALYSIS)


UI_MODULES = [CLI, f"{CLI}.main", f"{CLI}.output", "network_diagnostic.__main__", "PySide6"]


def domain_module(domain, kind):
    return f"{DIAGNOSTICS}.{domain}.{kind}"


def package_modules():
    """Return {module name: source path} for every module in the package."""
    modules = {}
    for path in sorted(PACKAGE_DIR.rglob("*.py")):
        parts = list(path.relative_to(PACKAGE_DIR.parent).with_suffix("").parts)
        if parts[-1] == "__init__":
            parts.pop()
        modules[".".join(parts)] = path
    return modules


def is_engine_module(name):
    for package in ENGINE_PACKAGES:
        if name == package or name.startswith(package + "."):
            return True
    return False


def engine_module_names():
    names = []
    for module in package_modules():
        if is_engine_module(module):
            names.append(module)
    return names


def imported_modules(module_name):
    """Return the full names of all modules imported by one package module."""
    known = package_modules()
    imported = set()
    tree = ast.parse(known[module_name].read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name)
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0, f"{module_name} uses a relative import"
            for alias in node.names:
                submodule = f"{node.module}.{alias.name}"
                if submodule in known:
                    imported.add(submodule)
                else:
                    imported.add(node.module)
    return imported


def package_imports(module_name):
    found = set()
    for module in imported_modules(module_name):
        if module.startswith(PACKAGE + "."):
            found.add(module)
    return found


def fresh_package_modules():
    """Remove the package from the module cache so that imports run again.

    Use inside patch.dict(sys.modules), which restores the original modules.
    """
    for name in list(sys.modules):
        if name == "network_diagnostic" or name.startswith("network_diagnostic."):
            del sys.modules[name]


def use_shared_seam(runner_module, seam):
    """Give a freshly imported command_runner the guarded seams that conftest.py gave the original.

    conftest.py patches the module object imported at collection time. A module
    imported again inside patch.dict(sys.modules) is a new object and would
    resolve and start real commands without this.
    """
    runner_module._run_bounded = seam
    runner_module._resolve_executable = fake_resolve_executable


def fake_resolve_executable(name):
    return f"/usr/bin/{name}"


def import_engine_modules():
    modules = {}
    for name in engine_module_names():
        modules[name] = importlib.import_module(name)
    return modules


def source_tree(module_name):
    return ast.parse(package_modules()[module_name].read_text(encoding="utf-8"))


def names_in(tree):
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            names.add(node.id)
    return names


def attributes_in(tree):
    attributes = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute):
            attributes.add(node.attr)
    return attributes


def block_ui_modules():
    for name in UI_MODULES:
        sys.modules[name] = None


def test_package_contains_expected_modules():
    expected = {
        PACKAGE, "network_diagnostic.__main__", SERVICE, JOBS, REPORT_EXPORT,
        CLI, f"{CLI}.main", f"{CLI}.output",
        INFRASTRUCTURE, RUNNER, FILE_READER,
        COMMON, f"{COMMON}.deadline", f"{COMMON}.exceptions", f"{COMMON}.models", f"{COMMON}.parsing",
        f"{COMMON}.presentation",
        f"{COMMON}.validation",
        DIAGNOSTICS,
        SNAPSHOT, f"{SNAPSHOT}.collector", f"{SNAPSHOT}.interpretation", f"{SNAPSHOT}.models",
        f"{SNAPSHOT}.section_validation", SERIALIZATION, f"{SNAPSHOT}.status",
        ANALYSIS, f"{ANALYSIS}.context", f"{ANALYSIS}.engine", f"{ANALYSIS}.evidence", f"{ANALYSIS}.models",
        REPORT_BUILDER, REPORT_EXPORT, ANALYSIS_RULES, f"{ANALYSIS_RULES}.dns", f"{ANALYSIS_RULES}.icmp",
        CORRELATION, f"{ANALYSIS}.route_observations", f"{ANALYSIS_RULES}.interface_ip", f"{ANALYSIS_RULES}.routing",
        f"{ANALYSIS_RULES}.sockets", f"{ANALYSIS_RULES}.statistics", f"{ANALYSIS_RULES}.system",
    }
    for domain, kinds in DOMAIN_FILES.items():
        expected.add(f"{DIAGNOSTICS}.{domain}")
        for kind in kinds:
            expected.add(domain_module(domain, kind))

    expected.update({
        GUI, "network_diagnostic.gui.__main__", f"{GUI}.app", f"{GUI}.controller", f"{GUI}.export",
        f"{GUI}.findings_model", f"{GUI}.launcher", f"{GUI}.main_window", f"{GUI}.presentation",
        f"{GUI}.resources", f"{GUI}.state", f"{GUI}.table_model", f"{GUI}.widgets",
        GUI_VIEWS, f"{GUI_VIEWS}.analysis", f"{GUI_VIEWS}.diagnostics", f"{GUI_VIEWS}.home",
        f"{GUI_VIEWS}.misc", f"{GUI_VIEWS}.network", f"{GUI_VIEWS}.reports",
    })

    assert set(package_modules()) == expected


@pytest.mark.parametrize("scenario", [
    "success", "total_loss", "technical_failure", "timeout",
])
def test_engine_imports_and_ping_diagnostic_work_without_ui_modules(
    scenario, monkeypatch, subprocess_run, system_command, capsys,
):
    read_input = Mock(side_effect=AssertionError("Engine must not request input"))
    monkeypatch.setattr("builtins.input", read_input)
    fixture_name = "success.txt"
    code = 0
    if scenario == "total_loss":
        fixture_name = "total_loss.txt"
        code = 1
    raw = (FIXTURES / "ping" / fixture_name).read_text(encoding="utf-8")
    subprocess_run.side_effect = None
    subprocess_run.return_value = subprocess.CompletedProcess([], code, raw, "")
    if scenario == "technical_failure":
        subprocess_run.return_value = subprocess.CompletedProcess([], 2, raw, "permission denied")
    elif scenario == "timeout":
        subprocess_run.side_effect = subprocess.TimeoutExpired(["ping"], 10, output=raw.encode())

    # Restore the original module cache afterwards, including original model types.
    with patch.dict(sys.modules):
        fresh_package_modules()
        block_ui_modules()
        sys.modules[SERVICE] = None

        modules = import_engine_modules()
        use_shared_seam(modules[RUNNER], subprocess_run)

        subprocess_run.assert_not_called()
        system_command.assert_not_called()
        captured = capsys.readouterr()
        assert captured.out == ""
        assert captured.err == ""

        result = modules[domain_module("icmp", "collector")].run_ping_diagnostic("internet")

        icmp_models = modules[domain_module("icmp", "models")]
        execution_status = modules[f"{COMMON}.models"].ExecutionStatus
        assert isinstance(result, icmp_models.PingResult)
        assert result.raw_output == raw
        if scenario == "success":
            assert result.execution_status is execution_status.COMPLETED
            assert result.reachable is True
            assert result.packet_loss_status is icmp_models.PacketLossStatus.NO_LOSS
            assert result.latency_analysis == "OK"
            assert result.rtt_range_analysis == "Good"
        elif scenario == "total_loss":
            assert result.execution_status is execution_status.COMPLETED
            assert result.reachable is False
            assert result.packet_loss_status is icmp_models.PacketLossStatus.TOTAL_LOSS
            assert result.latency_analysis is None
            assert result.rtt_range_analysis is None
        else:
            if scenario == "timeout":
                assert result.execution_status is execution_status.TIMEOUT
                assert result.error == "ping timed out after 10 seconds."
            else:
                assert result.execution_status is execution_status.FAILED
                assert result.error == "ping failed: permission denied"
            assert result.reachable is None
            assert result.packets_received is None
            assert result.latency_analysis is None
            assert result.rtt_range_analysis is None
        assert sys.modules[f"{CLI}.main"] is None
        assert sys.modules[f"{CLI}.output"] is None
        assert sys.modules[SERVICE] is None

    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == ""
    read_input.assert_not_called()
    subprocess_run.assert_called_once()
    system_command.assert_not_called()


def test_engine_rejects_invalid_input_without_commands_output_or_ui_modules(
    monkeypatch, subprocess_run, system_command, capsys,
):
    read_input = Mock(side_effect=AssertionError("Engine must not request input"))
    monkeypatch.setattr("builtins.input", read_input)
    subprocess_run.side_effect = None
    subprocess_run.return_value = subprocess.CompletedProcess([], 0, "default via -f dev enp3s0\n", "")

    with patch.dict(sys.modules):
        fresh_package_modules()
        block_ui_modules()
        sys.modules[SERVICE] = None

        modules = import_engine_modules()
        use_shared_seam(modules[RUNNER], subprocess_run)
        exceptions = modules[f"{COMMON}.exceptions"]
        validation_error = exceptions.ValidationError

        assert issubclass(validation_error, exceptions.DiagnosticError)
        assert not issubclass(validation_error, exceptions.CommandError)
        with pytest.raises(validation_error):
            modules[domain_module("dns", "collector")].dns_latency("+trace")
        with pytest.raises(validation_error):
            modules[RUNNER].run_command(["ping", "127.0.0.1\0"])
        subprocess_run.assert_not_called()

        result = modules[domain_module("icmp", "collector")].run_ping_diagnostic("gateway")

        assert isinstance(result, modules[domain_module("icmp", "models")].PingResult)
        assert result.execution_status is modules[f"{COMMON}.models"].ExecutionStatus.FAILED
        assert result.error == "Invalid default gateway: Invalid IPv4 address: '-f'"
        assert sys.modules[f"{CLI}.main"] is None
        assert sys.modules[f"{CLI}.output"] is None

    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == ""
    read_input.assert_not_called()
    subprocess_run.assert_called_once()
    assert subprocess_run.call_args.args[0] == ["ip", "-4", "route"]
    system_command.assert_not_called()


# Every parser imports only pure standard modules, the shared helpers and its own models.
PARSER_IMPORTS = {
    "icmp": {
        "ipaddress", f"{COMMON}.exceptions", f"{COMMON}.models", f"{COMMON}.parsing", f"{COMMON}.validation",
        domain_module("icmp", "models"),
    },
    "dns": {
        "ipaddress", "typing", f"{COMMON}.exceptions", f"{COMMON}.models", f"{COMMON}.parsing",
        f"{COMMON}.validation", domain_module("dns", "models"),
    },
    # json (phase 14C.4) only decodes iproute2 JSON output; it is pure.
    "interfaces": {
        "ipaddress", "json", "typing", f"{COMMON}.exceptions", f"{COMMON}.validation",
        domain_module("interfaces", "models"),
    },
    "routing": {"typing", f"{COMMON}.exceptions", f"{COMMON}.parsing", f"{COMMON}.validation"},
    "sockets": {
        "ipaddress", f"{COMMON}.exceptions", f"{COMMON}.parsing", f"{COMMON}.validation",
        domain_module("sockets", "models"),
    },
    "system": {f"{COMMON}.validation"},
}


def test_parsers_are_pure_and_independent_of_commands_and_ui(subprocess_run, system_command, monkeypatch, capsys):
    read_input = Mock(side_effect=AssertionError("Parsers must not request input"))
    monkeypatch.setattr("builtins.input", read_input)
    from network_diagnostic.common.exceptions import ParsingError
    from network_diagnostic.diagnostics.icmp import parser as icmp_parser

    raw = (FIXTURES / "ping" / "success.txt").read_text(encoding="utf-8")
    icmp_parser.parse_ping_statistics(raw, "internet")
    with pytest.raises(ParsingError):
        icmp_parser.parse_ping_statistics("", "internet")

    for domain, expected in PARSER_IMPORTS.items():
        assert imported_modules(domain_module(domain, "parser")) == expected, domain
    shared = imported_modules(f"{COMMON}.parsing")
    assert shared == {"math", "typing", f"{COMMON}.exceptions", f"{COMMON}.validation"}
    subprocess_run.assert_not_called()
    system_command.assert_not_called()
    read_input.assert_not_called()
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == ""


def test_service_layer_depends_only_on_engine_entry_points_and_models():
    imported = imported_modules(SERVICE)

    for module in imported:
        if module.startswith(PACKAGE + "."):
            allowed = (
                module.startswith(COMMON + ".") or module == f"{SNAPSHOT}.collector"
                or module.endswith(".collector") or module.endswith(".models") or module.endswith(".analysis")
                or module in (REPORT_BUILDER, REPORT_EXPORT, ANALYSIS_RULES, SERIALIZATION, f"{SNAPSHOT}.status")
            )
            assert allowed, f"service imports {module}"
            assert not module.startswith(INFRASTRUCTURE), f"service imports {module}"
        else:
            assert module == "typing", f"service imports {module}"
    for forbidden in (
        CLI, f"{CLI}.main", f"{CLI}.output", "PySide6", "subprocess", "os", RUNNER, FILE_READER,
    ):
        assert forbidden not in imported
    for domain in DOMAINS:
        assert domain_module(domain, "parser") not in imported


def test_jobs_use_only_the_synchronous_service_and_common_helpers():
    assert imported_modules(JOBS) == {
        "dataclasses", "enum", "threading", SERVICE,
        f"{COMMON}.deadline", f"{COMMON}.exceptions", f"{COMMON}.validation",
    }
    for module in engine_module_names() + [SERVICE]:
        assert JOBS not in imported_modules(module)


def test_service_layer_does_not_print_prompt_or_run_processes():
    tree = source_tree(SERVICE)
    names = names_in(tree)
    attributes = attributes_in(tree)

    assert not {"print", "input", "exec", "eval"} & names
    assert not {"run", "Popen", "system", "check_output"} & attributes
    for node in ast.walk(tree):
        assert not isinstance(node, ast.Global)


FORBIDDEN_PROCESS_CALLS = {
    "os": {"system", "popen", "execv", "execve", "execvp", "execl", "execlp", "spawnv", "spawnl", "fork", "posix_spawn"},
    "subprocess": {"run", "call", "check_call", "check_output", "getoutput", "getstatusoutput"},
}


FORBIDDEN_PROCESS_PATHS = set()


for process_module, process_functions in FORBIDDEN_PROCESS_CALLS.items():
    for process_function in process_functions:
        FORBIDDEN_PROCESS_PATHS.add(f"{process_module}.{process_function}")


def calls(module_name):
    found = []
    for node in ast.walk(source_tree(module_name)):
        if isinstance(node, ast.Call):
            found.append(node)
    return found


def is_hardcoded_false(node):
    return isinstance(node, ast.Constant) and node.value is False


def attribute_path(node):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def test_only_the_command_runner_imports_subprocess():
    for name in package_modules():
        imported = imported_modules(name)
        if name == RUNNER:
            assert "subprocess" in imported
        else:
            assert "subprocess" not in imported, f"{name} imports subprocess"


@pytest.mark.parametrize("name", engine_module_names())
def test_engine_sources_start_processes_only_through_the_hardened_runner(name):
    for call in calls(name):
        path = attribute_path(call.func)
        assert path not in FORBIDDEN_PROCESS_PATHS, f"{name} line {call.lineno} starts a process outside the runner"
        if name != RUNNER:
            assert not path.endswith("Popen"), f"{name} line {call.lineno} starts a process outside the runner"
        for keyword in call.keywords:
            if keyword.arg == "shell":
                assert is_hardcoded_false(keyword.value), f"{name} line {call.lineno} does not hardcode shell=False"


def test_runner_starts_one_process_with_fixed_safe_options():
    popen_calls = []
    for call in calls(RUNNER):
        if attribute_path(call.func) == "subprocess.Popen":
            popen_calls.append(call)

    assert len(popen_calls) == 1
    options = {}
    for keyword in popen_calls[0].keywords:
        options[keyword.arg] = keyword.value
    assert "preexec_fn" not in options
    assert None not in options, "Popen options must not be passed through **kwargs"
    for name, expected in {
        "shell": False, "close_fds": True, "start_new_session": True, "cwd": "/", "bufsize": 0,
    }.items():
        assert isinstance(options[name], ast.Constant) and options[name].value == expected, name
    assert attribute_path(options["stdin"]) == "subprocess.DEVNULL"
    assert attribute_path(options["stdout"]) == "subprocess.PIPE"
    assert attribute_path(options["stderr"]) == "subprocess.PIPE"
    assert "env" in options and "executable" in options
    for argument in popen_calls[0].args:
        assert not isinstance(argument, ast.Starred)


def test_trusted_resolution_is_called_only_from_the_default_resolver():
    callers = set()
    for function in ast.walk(source_tree(RUNNER)):
        if not isinstance(function, ast.FunctionDef):
            continue
        for node in ast.walk(function):
            if isinstance(node, ast.Call) and attribute_path(node.func) == "resolve_trusted_executable":
                callers.add(function.name)

    assert callers == {"_resolve_executable"}
    for name in package_modules():
        if name != RUNNER:
            assert "resolve_trusted_executable" not in package_modules()[name].read_text(encoding="utf-8")


def test_freshly_imported_runner_cannot_start_real_processes_or_signal_groups(subprocess_run):
    # Meta test for use_shared_seam: without it, a re-imported command_runner would
    # resolve real files (on a root-owned system) and start real commands.
    with patch.dict(sys.modules):
        fresh_package_modules()
        runner = importlib.import_module(RUNNER)

        assert runner._run_bounded is not subprocess_run
        use_shared_seam(runner, subprocess_run)

        assert runner._run_bounded is subprocess_run
        assert runner._resolve_executable("ping") == "/usr/bin/ping"
        with pytest.raises(AssertionError) as caught:
            runner.run_command(["hostname"])
        assert "forbidden" in str(caught.value)
        with pytest.raises(AssertionError) as caught:
            runner.subprocess.Popen(["hostname"])
        assert "Real processes are forbidden" in str(caught.value)
        with pytest.raises(AssertionError) as caught:
            runner.os.killpg(os.getpgrp(), 0)
        assert "forbidden" in str(caught.value)
        subprocess_run.assert_called_once()


def test_runner_never_reads_the_process_environment_or_current_directory():
    attribute_paths = set()
    for node in ast.walk(source_tree(RUNNER)):
        if isinstance(node, ast.Attribute):
            attribute_paths.add(attribute_path(node))

    assert not {"os.environ", "os.getenv", "os.getcwd", "os.putenv"} & attribute_paths


@pytest.mark.parametrize("name", engine_module_names())
def test_engine_depends_only_on_engine_and_standard_library(name):
    imported = imported_modules(name)

    for module in imported:
        if module.startswith("network_diagnostic"):
            assert is_engine_module(module), f"{name} imports {module}"
    assert SERVICE not in imported
    assert "PySide6" not in imported


def is_analysis_input_module(module):
    """Modules that the analysis context and evidence builders may import."""
    if module.startswith(COMMON + ".") or module.startswith(ANALYSIS + "."):
        return True
    if module in (f"{SNAPSHOT}.models", f"{SNAPSHOT}.status"):
        return True
    return module.startswith(DIAGNOSTICS + ".") and kind_of(module) == "models"


def kind_of(module):
    """Return the file kind of a diagnostics module (collector, parser, models, analysis)."""
    return module.rsplit(".", 1)[-1]


def test_correlation_depends_only_on_validated_analysis_inputs():
    assert imported_modules(CORRELATION) <= {
        "ipaddress", f"{COMMON}.exceptions", f"{COMMON}.validation",
        f"{ANALYSIS}.context", f"{ANALYSIS}.engine", f"{ANALYSIS}.models", f"{SNAPSHOT}.status",
    }
    for module in engine_module_names():
        if module != REPORT_BUILDER:
            assert CORRELATION not in package_imports(module)


@pytest.mark.parametrize("name", engine_module_names())
def test_package_dependency_directions(name):
    """infrastructure and common -> nothing above them; diagnostics -> no snapshot; pure files -> no collection."""
    imported = package_imports(name)

    if name.startswith(INFRASTRUCTURE) or name.startswith(COMMON):
        for module in imported:
            assert module.startswith(COMMON + "."), f"{name} imports {module}"
    # The analysis engine sits above the snapshot: nothing below it may import it.
    if not name.startswith(ANALYSIS):
        for module in imported:
            assert not module.startswith(ANALYSIS), f"{name} imports {module}"
    # Phase 15.1: the analysis models depend only on the shared common modules.
    if name == f"{ANALYSIS}.models":
        for module in imported:
            assert module.startswith(COMMON + "."), f"{name} imports {module}"
    # Phase 15.2: context and evidence read snapshot and diagnostic data models;
    # they never collect (no collectors, parsers, infrastructure or service).
    if name.startswith(ANALYSIS + ".") and name != f"{ANALYSIS}.models":
        for module in imported:
            assert is_analysis_input_module(module), f"{name} imports {module}"
    # Phase 15.4: the rules sit above the analysis core; the core never imports them.
    # Phase 15.5: only the report builder selects the production ruleset.
    # The rule modules are independent of each other.
    if name.startswith(ANALYSIS_RULES + "."):
        for module in imported:
            assert not module.startswith(ANALYSIS_RULES), f"{name} imports {module}"
    if not name.startswith(ANALYSIS_RULES) and name != REPORT_BUILDER:
        for module in imported:
            assert not module.startswith(ANALYSIS_RULES), f"{name} imports {module}"
    if name.startswith(DIAGNOSTICS + "."):
        for module in imported:
            assert not module.startswith(SNAPSHOT), f"{name} imports {module}"
        kind = kind_of(name)
        if kind in ("parser", "models", "analysis"):
            for module in imported:
                assert kind_of(module) != "collector", f"{name} imports {module}"
                assert not module.startswith(INFRASTRUCTURE), f"{name} imports {module}"
        if kind == "models":
            for module in imported:
                assert module.startswith(COMMON + "."), f"{name} imports {module}"
    if name.startswith(SNAPSHOT + ".") and name != f"{SNAPSHOT}.collector":
        for module in imported:
            assert kind_of(module) != "collector", f"{name} imports {module}"
            assert not module.startswith(INFRASTRUCTURE), f"{name} imports {module}"


def test_only_the_gateway_ping_crosses_diagnostic_areas():
    crossings = set()
    for name in engine_module_names():
        if not name.startswith(DIAGNOSTICS + "."):
            continue
        own_area = name.split(".")[2]
        for module in package_imports(name):
            if module.startswith(DIAGNOSTICS + ".") and module.split(".")[2] != own_area:
                crossings.add((name, module))

    # ping_gateway() reads the default route before pinging the gateway.
    assert crossings == {
        (domain_module("icmp", "collector"), domain_module("routing", "collector")),
        (domain_module("icmp", "collector"), domain_module("routing", "parser")),
    }


def test_cli_uses_service_layer_instead_of_engine_modules():
    assert imported_modules(f"{CLI}.main") == {SERVICE, f"{CLI}.output", f"{COMMON}.exceptions"}
    assert imported_modules(f"{CLI}.output") == {
        "os", "sys", "datetime", "typing", f"{COMMON}.models", domain_module("dns", "models"),
        domain_module("icmp", "models"), domain_module("interfaces", "models"), domain_module("sockets", "models"),
        f"{SNAPSHOT}.status",
    }


def test_cli_output_does_not_start_processes():
    for call in calls(f"{CLI}.output"):
        assert attribute_path(call.func) not in FORBIDDEN_PROCESS_PATHS


def test_entry_points_and_package_markers_import_only_the_cli_entry():
    assert imported_modules("network_diagnostic.__main__") == {f"{CLI}.main"}
    for name in PACKAGE_MARKERS:
        assert imported_modules(name) == set()


def test_package_has_no_circular_imports():
    known = set(package_modules())
    graph = {}
    for name in known:
        graph[name] = set()
        for module in imported_modules(name):
            if module in known:
                graph[name].add(module)

    # Depth-first search: reaching a module that is still on the path is a cycle.
    finished = set()

    def visit(name, path):
        assert name not in path, "Circular import: " + " -> ".join(path + [name])
        if name in finished:
            return
        for module in sorted(graph[name]):
            visit(module, path + [name])
        finished.add(name)

    for name in sorted(graph):
        visit(name, [])


def test_importing_every_package_module_has_no_side_effects(
    monkeypatch, subprocess_run, system_command, capsys,
):
    read_input = Mock(side_effect=AssertionError("Import must not request input"))
    monkeypatch.setattr("builtins.input", read_input)

    with patch.dict(sys.modules):
        fresh_package_modules()

        for name in package_modules():
            importlib.import_module(name)

    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == ""
    read_input.assert_not_called()
    subprocess_run.assert_not_called()
    system_command.assert_not_called()


def test_service_layer_import_runs_no_commands_and_works_without_ui_modules(
    monkeypatch, subprocess_run, system_command, capsys,
):
    read_input = Mock(side_effect=AssertionError("Service layer must not request input"))
    monkeypatch.setattr("builtins.input", read_input)
    subprocess_run.side_effect = None
    subprocess_run.return_value = subprocess.CompletedProcess(
        [], 0, "enp3s0:connected\nlo:connected (externally)\n", "",
    )

    with patch.dict(sys.modules):
        fresh_package_modules()
        block_ui_modules()

        service = importlib.import_module(SERVICE)
        use_shared_seam(sys.modules[RUNNER], subprocess_run)

        subprocess_run.assert_not_called()
        captured = capsys.readouterr()
        assert captured.out == ""
        assert captured.err == ""

        assert service.get_connection_status() is True
        with pytest.raises(sys.modules[f"{COMMON}.exceptions"].ValidationError):
            service.lookup_ip_addresses(["-f"])

    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == ""
    read_input.assert_not_called()
    subprocess_run.assert_called_once()
    system_command.assert_not_called()


def test_service_layer_exposes_the_public_functions():
    from network_diagnostic import diagnostic_service

    for name in (
        "get_connection_status", "run_ping_diagnostic", "run_dns_query", "run_dns_latency_test",
        "lookup_ip_addresses", "get_listening_ports", "get_routing_snapshot", "get_network_interfaces",
        "get_system_info", "get_local_ip_configuration", "get_dns_configuration", "get_interface_statistics",
        "collect_diagnostic_snapshot", "analyze_snapshot", "snapshot_to_dict", "report_to_dict",
        "diagnostic_display_text",
    ):
        assert callable(getattr(diagnostic_service, name))
        assert name in diagnostic_service.__all__


MODEL_IMPORTS = {
    f"{COMMON}.models": {"enum"},
    domain_module("icmp", "models"): {"dataclasses", "enum", "typing", f"{COMMON}.models"},
    domain_module("dns", "models"): {"dataclasses", "typing", f"{COMMON}.models", f"{COMMON}.validation"},
    domain_module("interfaces", "models"): {"dataclasses", "typing", f"{COMMON}.validation"},
    domain_module("routing", "models"): {"dataclasses", "typing"},
    domain_module("sockets", "models"): {"dataclasses", "typing"},
    domain_module("system", "models"): {"dataclasses", f"{COMMON}.validation"},
    f"{SNAPSHOT}.status": {"enum"},
    f"{ANALYSIS}.models": {"dataclasses", "enum", "math", "typing", "uuid", f"{COMMON}.validation"},
}


# ipaddress parses addresses without any I/O; the project rules require it over own parsers.
ANALYSIS_STANDARD_MODULES = {"copy", "dataclasses", "enum", "ipaddress", "math", "typing", "uuid"}


@pytest.mark.parametrize("name", [
    f"{ANALYSIS}.context", f"{ANALYSIS}.engine", f"{ANALYSIS}.evidence", f"{ANALYSIS}.models",
    CORRELATION, f"{ANALYSIS}.route_observations",
    REPORT_BUILDER, REPORT_EXPORT, ANALYSIS_RULES, f"{ANALYSIS_RULES}.dns", f"{ANALYSIS_RULES}.icmp",
    f"{ANALYSIS_RULES}.interface_ip", f"{ANALYSIS_RULES}.routing",
    f"{ANALYSIS_RULES}.sockets", f"{ANALYSIS_RULES}.statistics", f"{ANALYSIS_RULES}.system",
])
def test_analysis_modules_are_side_effect_free_inference(name):
    """Phase 15.3: no processes, files, network, time, randomness, threads or dynamic loading."""
    for module in imported_modules(name):
        if module.startswith(PACKAGE + "."):
            assert is_analysis_input_module(module), f"{name} imports {module}"
        else:
            assert module in ANALYSIS_STANDARD_MODULES, f"{name} imports {module}"


def not_requested_result(modules, operation_id, kind, target=None):
    status = modules[f"{SNAPSHOT}.status"]
    snapshot_models = modules[f"{SNAPSHOT}.models"]
    issue = snapshot_models.CollectionIssue(
        code="not_requested", message=status.COLLECTION_ISSUE_MESSAGES["not_requested"],
    )
    return snapshot_models.CollectionResult(
        operation_id=operation_id, source=status.COLLECTION_SOURCES[kind], target=target,
        status=status.CollectionStatus.NOT_COLLECTED, issues=(issue,),
    )


def test_analysis_interface_works_without_ui_service_collectors_or_command_execution(
    monkeypatch, subprocess_run, system_command, capsys,
):
    """Phase 15.5: analyze_snapshot imports and runs with every execution and UI module blocked."""
    read_input = Mock(side_effect=AssertionError("Analysis must not request input"))
    monkeypatch.setattr("builtins.input", read_input)
    blocked = [SERVICE, RUNNER, FILE_READER, f"{SNAPSHOT}.collector", f"{SNAPSHOT}.interpretation", SERIALIZATION]
    for domain in DOMAINS:
        blocked.append(domain_module(domain, "collector"))
        blocked.append(domain_module(domain, "parser"))

    with patch.dict(sys.modules):
        fresh_package_modules()
        block_ui_modules()
        for name in blocked:
            sys.modules[name] = None

        report_builder = importlib.import_module(REPORT_BUILDER)
        modules = {}
        for name in (f"{SNAPSHOT}.models", f"{SNAPSHOT}.status"):
            modules[name] = importlib.import_module(name)
        started = datetime(2026, 1, 1, tzinfo=timezone.utc)
        snapshot = modules[f"{SNAPSHOT}.models"].DiagnosticSnapshot(
            schema_version=1, snapshot_id="3f2b8c1e-9d4a-4b6e-8f10-2a7c5d9e1b34", started_at=started,
            finished_at=started + timedelta(seconds=1), duration_seconds=1.0,
            routing=not_requested_result(modules, "routing", "routing"),
            interfaces=not_requested_result(modules, "interfaces", "interfaces"),
            listening_sockets=not_requested_result(modules, "listening_sockets", "listening_sockets"),
            pings=(), dns_query=not_requested_result(modules, "dns.query", "dns.query", "example.com"),
            dns_latency=not_requested_result(modules, "dns.latency", "dns.latency", "example.com"),
            dns_addresses=(),
        )

        report = report_builder.analyze_snapshot(snapshot)

        assert type(report) is sys.modules[f"{ANALYSIS}.models"].AnalysisReport
        assert report.snapshot_id == snapshot.snapshot_id
        assert report.findings == ()

        interfaces = importlib.import_module(domain_module("interfaces", "models"))
        status = modules[f"{SNAPSHOT}.status"]
        snapshot.local_addresses = modules[f"{SNAPSHOT}.models"].CollectionResult(
            operation_id="local_addresses", source=status.COLLECTION_SOURCES["local_addresses"], target=None,
            status=status.CollectionStatus.COMPLETED, started_at=started, finished_at=started, duration_seconds=0.0,
            value=interfaces.LocalIpConfiguration(interfaces=[
                interfaces.InterfaceAddresses(2, "veth0", [interfaces.LocalAddress(6, "fe80::1", 64, "link")]),
            ]),
        )
        report = report_builder.analyze_snapshot(snapshot)
        finding, = report.findings
        assert finding.finding_id == "IP_002.2"

        routing = importlib.import_module(domain_module("routing", "models"))
        snapshot.routing = modules[f"{SNAPSHOT}.models"].CollectionResult(
            operation_id="routing", source=status.COLLECTION_SOURCES["routing"], target=None,
            status=status.CollectionStatus.COMPLETED, started_at=started, finished_at=started, duration_seconds=0.0,
            value=routing.RoutingSnapshot(interface="veth0", routes=["default dev veth0"]),
        )
        report = report_builder.analyze_snapshot(snapshot)
        address_finding, route_finding = report.findings
        assert address_finding.finding_id == "IP_002.2"
        assert route_finding.finding_id == "ROUTE_001.ipv4"

        snapshot.interface_statistics = modules[f"{SNAPSHOT}.models"].CollectionResult(
            operation_id="interface_statistics", source=status.COLLECTION_SOURCES["interface_statistics"], target=None,
            status=status.CollectionStatus.COMPLETED, started_at=started, finished_at=started, duration_seconds=0.0,
            value=interfaces.InterfaceStatisticsReport(interfaces=[
                interfaces.InterfaceStatistics(2, "veth0", operational_state="DOWN",
                                               administrative_up=True, lower_up=False),
            ]),
        )
        report = report_builder.analyze_snapshot(snapshot)
        conclusion, = report.conclusions
        assert conclusion.conclusion_id == "CORR_001.ipv4"
        assert conclusion.supporting_findings == ("ROUTE_001.ipv4", "IFACE_001.2")
        for name in blocked:
            assert sys.modules[name] is None

    subprocess_run.assert_not_called()
    system_command.assert_not_called()
    read_input.assert_not_called()
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == ""


def test_service_analysis_entry_point_is_the_report_builder_function():
    from network_diagnostic import diagnostic_service
    from network_diagnostic.diagnostic_analysis import report_builder

    assert diagnostic_service.analyze_snapshot is report_builder.analyze_snapshot


def test_snapshot_models_are_data_only_and_independent_of_execution_and_ui():
    snapshot_models = f"{SNAPSHOT}.models"
    model_modules = [snapshot_models, f"{SNAPSHOT}.section_validation"]
    for name, expected in MODEL_IMPORTS.items():
        assert imported_modules(name) == expected, name
        model_modules.append(name)

    # Snapshot models reuse the result models and validators, without a cycle.
    for name in model_modules:
        imported = imported_modules(name)
        for module in package_imports(name):
            assert (
                module.startswith(COMMON + ".") or module.endswith(".models") or module == f"{SNAPSHOT}.status"
                or module == f"{SNAPSHOT}.section_validation"
            ), f"{name} imports {module}"
        for forbidden in ("subprocess", "os", "socket", "http", "urllib", "ssl", "PySide6", CLI, RUNNER, FILE_READER):
            assert forbidden not in imported, f"{name} imports {forbidden}"
        tree = source_tree(name)
        names = names_in(tree)
        attributes = attributes_in(tree)
        assert not {"print", "input", "exec", "eval", "open", "__import__"} & names, name
        assert not {"run", "Popen", "system", "check_output", "call", "connect"} & attributes, name
    for validator in (f"{COMMON}.exceptions", f"{COMMON}.validation", f"{SNAPSHOT}.section_validation"):
        assert snapshot_models not in imported_modules(validator)


def test_snapshot_serialization_imports_only_models_and_pure_standard_modules():
    imported = imported_modules(SERIALIZATION)

    assert imported == {
        "datetime", "enum", "math", f"{COMMON}.models", domain_module("interfaces", "models"),
        f"{SNAPSHOT}.models", f"{SNAPSHOT}.status",
    }
    for forbidden in ("json", "os", "pathlib", "subprocess", "logging", "socket", "PySide6", CLI, SERVICE):
        assert forbidden not in imported
    assert SERIALIZATION in imported_modules(SERVICE)
    assert SERIALIZATION not in imported_modules(f"{SNAPSHOT}.models")
    assert SERIALIZATION not in imported_modules(f"{SNAPSHOT}.collector")


@pytest.mark.parametrize("module", [
    SERIALIZATION, SERVICE, f"{SNAPSHOT}.collector", f"{SNAPSHOT}.interpretation",
])
def test_snapshot_modules_have_no_file_writes_commands_or_remediation(module):
    tree = source_tree(module)
    names = names_in(tree)
    attributes = attributes_in(tree)

    assert not {"print", "input", "exec", "eval", "open", "__import__", "compile"} & names
    assert not {"run", "Popen", "system", "check_output", "write", "write_text", "write_bytes", "run_command"} & attributes
    assert not {"run_command", "subprocess", "os"} & names
    commands = ("sudo", "systemctl", "nmcli", "ifconfig", "resolvectl", "iptables", "dhclient")
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            assert node.value not in commands
            assert node.value.split(" ")[0] not in commands


def test_service_pre_validation_does_not_drift_from_the_model_rules():
    from network_diagnostic import diagnostic_service
    from network_diagnostic.snapshot import collector as snapshot_collector
    from network_diagnostic.snapshot import interpretation, status
    from network_diagnostic.snapshot import models as snapshot_models

    assert diagnostic_service.DEFAULT_PING_TARGETS is snapshot_collector.DEFAULT_PING_TARGETS
    assert snapshot_collector.DEFAULT_PING_TARGETS == status.PING_TARGETS
    assert interpretation._ROUTING_FIELDS == status.ROUTING_FIELDS
    assert snapshot_collector._MAX_TARGETS == 4

    # Both layers share the same bounded structure predicate; semantic host
    # validation still runs separately before commands.
    assert snapshot_collector.is_valid_dns_target_structure is snapshot_models.is_valid_dns_target_structure


@pytest.mark.parametrize("hostname, expected", [
    ("example.com", True), ("a", True), ("a" * 254, True), ("a" * 255, False), ("", False), ("-a", False),
    ("a-", True), ("a b", False), ("a\n", False), ("a/b", False), ("exämple.com", False), ("A.B-c.d", True),
    ("2001:db8::1", True), ("::", True), ("a_b", False), ("a..b", True), ("+a", False), ("a%eth0", False),
    ("1.2.3.4", True), ("a:b-c.d", True),
])
def test_service_host_structure_matches_the_model_dns_target_rule(hostname, expected):
    from datetime import datetime, timezone
    from network_diagnostic.common.models import ExecutionStatus
    from network_diagnostic.diagnostics.dns.models import DnsQueryResult
    from network_diagnostic.snapshot import collector as snapshot_collector
    from network_diagnostic.snapshot.models import CollectionResult
    from network_diagnostic.snapshot.status import CollectionStatus

    service_accepts = snapshot_collector.is_valid_dns_target_structure(hostname)
    moment = datetime(2026, 1, 1, tzinfo=timezone.utc)
    value = DnsQueryResult(hostname=hostname, execution_status=ExecutionStatus.COMPLETED)
    try:
        CollectionResult(
            "dns.query", "system_resolver", hostname, CollectionStatus.COMPLETED, value,
            started_at=moment, finished_at=moment, duration_seconds=0.0,
        )
        model_accepts = True
    except ValueError:
        model_accepts = False

    assert service_accepts is expected
    assert model_accepts is expected


FORBIDDEN_SYNTAX = (
    (ast.Lambda, "lambda function"),
    (ast.IfExp, "ternary operator"),
    (ast.ListComp, "list comprehension"),
    (ast.DictComp, "dictionary comprehension"),
    (ast.SetComp, "set comprehension"),
    (ast.GeneratorExp, "generator expression"),
    (ast.NamedExpr, "walrus operator"),
)


REGEX_MODULES = ("re", "regex", "sre_compile", "sre_parse", "sre_constants", "_sre")


REGEX_ASSERTIONS = ("assertRaisesRegex", "assertWarnsRegex", "assertRegex", "assertNotRegex")


# pytest.raises and pytest.warns treat match= as a regular expression.
REGEX_MATCH_FUNCTIONS = ("raises", "warns")


DYNAMIC_IMPORTS = ("__import__", "import_module")


def called_name(function):
    if isinstance(function, ast.Name):
        return function.id
    if isinstance(function, ast.Attribute):
        return function.attr
    return ""


def is_regex_module(name):
    return name.split(".")[0] in REGEX_MODULES


def style_violations(path, allow_dynamic_imports):
    """Return "path:line: rule" for every forbidden construct in one source file."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    violations = []
    for node in ast.walk(tree):
        for node_type, rule in FORBIDDEN_SYNTAX:
            if isinstance(node, node_type):
                violations.append(f"{path}:{node.lineno}: {rule}")
        if isinstance(node, ast.Import):
            for alias in node.names:
                if is_regex_module(alias.name):
                    violations.append(f"{path}:{node.lineno}: regex module import")
        elif isinstance(node, ast.ImportFrom):
            if node.module is not None and is_regex_module(node.module):
                violations.append(f"{path}:{node.lineno}: regex module import")
        elif isinstance(node, ast.Call):
            name = called_name(node.func)
            if name in ("eval", "exec"):
                violations.append(f"{path}:{node.lineno}: eval or exec")
            if name in REGEX_ASSERTIONS:
                violations.append(f"{path}:{node.lineno}: regex assertion")
            if name in REGEX_MATCH_FUNCTIONS:
                for keyword in node.keywords:
                    if keyword.arg == "match":
                        violations.append(f"{path}:{node.lineno}: regex match argument")
            if name in DYNAMIC_IMPORTS:
                if not allow_dynamic_imports:
                    violations.append(f"{path}:{node.lineno}: dynamic import")
                for argument in node.args:
                    if isinstance(argument, ast.Constant) and isinstance(argument.value, str):
                        if is_regex_module(argument.value):
                            violations.append(f"{path}:{node.lineno}: regex module import")
    return violations


def python_files(directory):
    return sorted(directory.rglob("*.py"))


def test_production_code_uses_only_simple_python():
    violations = []
    for path in python_files(PACKAGE_DIR):
        violations.extend(style_violations(path, allow_dynamic_imports=False))

    assert violations == []


def test_test_code_and_project_scripts_use_only_simple_python():
    # The architecture tests re-import package modules on purpose (importlib).
    paths = python_files(TESTS_DIR) + python_files(SCRIPTS_DIR)
    violations = []
    for path in paths:
        violations.extend(style_violations(path, allow_dynamic_imports=True))

    assert len(paths) > 1
    assert violations == []


def test_style_check_reports_file_line_and_rule(tmp_path):
    source = tmp_path / "sample.py"
    source.write_text(
        "import re\n"
        "from regex import compile\n"
        "first = lambda value: value\n"
        "second = 1 if first else 2\n"
        "third = [item for item in ()]\n"
        "fourth = {item: item for item in ()}\n"
        "fifth = {item for item in ()}\n"
        "sixth = sum(item for item in ())\n"
        "if (seventh := 1):\n"
        "    eval('1')\n"
        "pytest.raises(ValueError, match='x')\n"
        "self.assertRegex('a', 'a')\n"
        "importlib.import_module('re')\n",
        encoding="utf-8",
    )

    violations = style_violations(source, allow_dynamic_imports=False)

    for expected in (
        f"{source}:1: regex module import",
        f"{source}:2: regex module import",
        f"{source}:3: lambda function",
        f"{source}:4: ternary operator",
        f"{source}:5: list comprehension",
        f"{source}:6: dictionary comprehension",
        f"{source}:7: set comprehension",
        f"{source}:8: generator expression",
        f"{source}:9: walrus operator",
        f"{source}:10: eval or exec",
        f"{source}:11: regex match argument",
        f"{source}:12: regex assertion",
        f"{source}:13: dynamic import",
        f"{source}:13: regex module import",
    ):
        assert expected in violations
    assert len(violations) == 14
    assert style_violations(source, allow_dynamic_imports=True).count(f"{source}:13: dynamic import") == 0
