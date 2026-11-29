# Network Diagnostic Tool

[![CI](https://github.com/valtteri-cybersecurity/Network-Diagnostic-Tool/actions/workflows/ci.yml/badge.svg)](https://github.com/valtteri-cybersecurity/Network-Diagnostic-Tool/actions/workflows/ci.yml)

A Python command-line tool for basic network troubleshooting on Linux. It combines ping tests, hostname resolution, DNS response-time measurements, local socket inspection, and network snapshots in one menu.

## Features

- Ping localhost, the default IPv4 gateway, 8.8.8.8, or google.com.
- Display packet counts, packet loss, and minimum, average, and maximum round-trip times.
- Classify average latency and the round-trip time range.
- Resolve google.com using the system hostname resolver.
- Measure DNS response time with dig and display the DNS response code.
- Look up IPv4 and IPv6 addresses separately for several predefined hostnames.
- List listening TCP sockets and unconnected UDP sockets.
- Suggest common service names based on local port numbers.
- Display the hostname, default-route interface, IPv4 address, gateway, and IPv4 routing table.
- Display NetworkManager interface states and connection names.
- Collect all observations into one structured `DiagnosticSnapshot` and export it as
  JSON-compatible data (Python API, see [Diagnostic snapshot](#diagnostic-snapshot)).

## Version 1.0 collection scope

The version 1.0 collection scope is frozen at twelve logical capabilities: Linux
system information, connection status, ICMP diagnostics, DNS query, DNS latency,
address lookup, listening ports, routing, NetworkManager interfaces, local IP
configuration, DNS configuration, and interface statistics. New capabilities
require the owner's explicit approval. Analysis engine, GUI and release acceptance
are separate phases; a collection-layer acceptance does not declare a 1.0 release.

The explicit version 1.0 Python request keeps all existing defaults and enables
the four optional observations:

```python
from network_diagnostic.diagnostic_service import collect_diagnostic_snapshot

snapshot = collect_diagnostic_snapshot(
    include_system_info=True,
    include_local_addresses=True,
    include_dns_configuration=True,
    include_interface_statistics=True,
    time_budget=60,
)
```

This full request sends the existing ICMP and DNS measurements. For a local
request without external network probes, add `ping_targets=()`,
`address_hostnames=()`, `include_dns_query=False`, and `include_dns_latency=False`.
Local system services (NetworkManager and, when already running, systemd-resolved)
are still consulted. A finite budget is a cooperative deadline; synchronous file
reads, process start and safe cleanup can exceed it. Completed observations survive
exhaustion. Use `snapshot_to_dict(snapshot, schema_version=2)` for the new sections;
the export default remains v1. Connection status is represented by the interface
states in a snapshot; the separate `get_connection_status()` API returns a boolean.

## Requirements

- Linux with Python 3.11 or newer. Python 3.12 is the primary development version and the
  only version on which the test suite has been run locally (including the Docker development
  environment). The [CI pipeline](#continuous-integration) runs the tests on Python 3.11,
  3.12, 3.13, and 3.14.
- NetworkManager for interface status reporting.

The package uses only the Python standard library and has no runtime Python dependencies.
The diagnostics run the following Linux system tools, which are not Python packages and
are not installed by pip:

| Command | Package (Ubuntu/Debian) | Used for |
| --- | --- | --- |
| `ping` | iputils-ping | Ping diagnostics |
| `ip` | iproute2 | Routing table, interface, address, gateway |
| `ss` | iproute2 | Listening sockets |
| `nmcli` | network-manager | Connection status, interface states |
| `getent` | libc-bin | Hostname and address lookups |
| `dig` | dnsutils (bind9-dnsutils) | DNS response time |
| `hostname` | hostname | System snapshot |

On Ubuntu or Debian, install them from the distribution repositories with:

```bash
sudo apt update
sudo apt install python3 iputils-ping iproute2 network-manager dnsutils libc-bin hostname
```

Run the application as a normal user. The application itself does not require sudo.

## Installation

Install the package into a virtual environment, never into the system Python
environment and never with `sudo pip`. From the project directory:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install .
```

Building the package downloads the build backend (setuptools) from PyPI unless it
is already available. The package is not published to PyPI.

## Usage

Start the command-line interface with the installed command:

```bash
network-diagnostic
```

or with the module form, which uses the same entry point:

```bash
python -m network_diagnostic
```

Both call `network_diagnostic.cli.main.run()`. The command is available only while
the virtual environment that contains the package is active (or by its full path,
e.g. `.venv/bin/network-diagnostic`). The former `python3 main.py` start-up has been
replaced by these commands; there is no `main.py` in the project root anymore.

Choose a numbered action from the menu:

1. Ping diagnostics
2. DNS diagnostics
3. Port analysis
4. System snapshot
5. Exit program

Each submenu includes a return option. Invalid selections prompt for another input. Press Ctrl+C to close the application.

The current version uses predefined targets. To change them, edit the target definitions in `src/network_diagnostic/diagnostics/dns/collector.py` (DNS hostnames) and `src/network_diagnostic/diagnostics/icmp/collector.py` (ping targets).

## Error handling

Network and DNS commands have a 10-second execution limit. Ping also has a 10-second limit; it waits at most two seconds for a reply when none has arrived (`-W 2`), so complete packet loss is reported as a completed measurement instead of a timeout. DNS queries made with dig use a three-second query timeout and one attempt, within the overall execution limit. When no DNS server replies (dig exit code 9), the DNS latency test returns a `timeout` result (`failed` for other no-reply cases such as a refused connection) with the error `No reply from DNS server`.

Missing commands, command failures, and timeouts are reported to the user. Command output is decoded as UTF-8; invalid bytes are replaced with U+FFFD instead of stopping the program. The CLI shows non-printable characters in system and command text (such as connection names, route lines, and command error output) as escapes, for example `\x1b`, so that terminal control sequences are not executed. Network and DNS execution errors return to the main menu. The system snapshot and the IPv4 / IPv6 address test instead show the parts that succeeded together with the errors of the parts that failed (see [Service layer](#service-layer)). If NetworkManager status is unavailable, the main menu remains accessible. The main menu status reflects only NetworkManager: "NetworkManager reports no connected interface" can also appear when another service, such as systemd-networkd, manages the connection.

Inputs that are rejected before a command runs raise `ValidationError`. The CLI reports them like other expected errors and returns to the main menu; ping reports them as a failed `PingResult`.

A hostname not found by getent is reported as an unsuccessful lookup. getent uses the same exit code when the name does not exist and when no resolver answered, so an unsuccessful lookup does not prove that the name does not exist. DNS response codes such as NXDOMAIN are displayed separately from response time: a fast response does not necessarily mean that the requested name exists.

## Project structure

The project is an installable Python package with a `src` layout:

```
pyproject.toml              Package metadata, build system, pytest and coverage settings
requirements-dev.txt        Test dependencies
src/network_diagnostic/
    __init__.py             Package marker (no import-time side effects)
    __main__.py             python -m network_diagnostic
    diagnostic_service.py   Application interface (service layer)
    infrastructure/         Hardened command execution and safe file reading
    common/                 Exceptions, validation and helpers shared by several packages
    diagnostics/            One package per diagnostic area: icmp, dns, interfaces,
                            routing, sockets, system
    snapshot/               Snapshot collection, models and JSON export
    diagnostic_analysis/    Evidence-based analysis of a collected snapshot
    cli/                    Command-line interface
tests/
    unit/                   Unit tests, organized like the package
    integration/            Tests that combine several layers, and real local processes
    architecture/           Dependency, security and coding-standard rules
    fixtures/               Command-output and os-release fixtures
```

| Module (`network_diagnostic.`) | Responsibility |
| --- | --- |
| `cli.main` | Menu navigation, user choices, error display, and the `run()` entry point |
| `cli.output` | Menus, reports, error messages, and screen output |
| `diagnostic_service` | UI-independent application interface; delegates to the packages below |
| `infrastructure.command_runner` | Safe command execution, timeouts, execution timing, and `CommandResult` |
| `infrastructure.file_reader` | Bounded reads of small local files without following unexpected links |
| `common.exceptions` | Shared diagnostic, validation, parsing, and command exceptions and their error codes |
| `common.validation` | Input validation before commands are executed and ASCII character rules |
| `common.models` | `ExecutionStatus`, shared by the ping and DNS results |
| `common.parsing` | Bounded number parsing shared by the parsers |
| `common.deadline` | Passing the optional snapshot deadline to an operation |
| `diagnostics.<area>.collector` | Runs the commands or file reads of one area and builds its results |
| `diagnostics.<area>.parser` | Pure, validating parsers for the area's command output |
| `diagnostics.<area>.models` | Typed result models of the area |
| `diagnostics.<area>.analysis` | Classifications of the area's measurements (icmp, dns, sockets) |
| `snapshot.collector` | Coordinates the collectors under one shared time budget |
| `snapshot.interpretation` | Turns diagnostic results into detached snapshot section results |
| `snapshot.models` | `DiagnosticSnapshot`, `CollectionResult` and `CollectionIssue` |
| `snapshot.status` | Collection statuses, issue codes and section field names |
| `snapshot.section_validation` | Validation of the value stored in each snapshot section |
| `snapshot.serialization` | Allowlist-based conversion of a `DiagnosticSnapshot` to JSON-compatible data |
| `diagnostic_analysis.models` | `AnalysisReport`, `RuleEvaluation`, `DiagnosticFinding`, `Evidence` and the other analysis models |
| `diagnostic_analysis.context` / `.evidence` | Read-only access to a validated snapshot and the evidence taken from it |
| `diagnostic_analysis.engine` | Runs analysis rules in order and validates their results |
| `diagnostic_analysis.rules` | The production rules, `RULESET_VERSION` and the ruleset limitations |
| `diagnostic_analysis.report_builder` | `analyze_snapshot()`: runs the ruleset and assembles the `AnalysisReport` |

The diagnostic areas are `icmp` (ping), `dns` (queries, latency, address lookups and the
resolver configuration), `interfaces` (NetworkManager status, local addresses and interface
statistics), `routing` (default route, gateway and hostname), `sockets` (listening sockets and
service suggestions) and `system` (os-release and kernel information).

All imports are absolute package imports such as
`from network_diagnostic.diagnostics.icmp.models import PingResult`. Phase 14C.10 replaced the
earlier `network_diagnostic.core` package; its import paths no longer exist.

The engine packages (`infrastructure`, `common`, `diagnostics`, `snapshot`) execute
commands, parse their output, build result models, classify measurements and collect
snapshots. They never print, prompt, clear the screen, or import the CLI. Importing
modules runs no commands.

`main.py` owns input, navigation, diagnostic selection, and expected-error handling.
It calls only `diagnostic_service` and forwards the results to `output.py`, which only renders supplied data and
analyses. Output functions return no analysis data and do not modify result models
or run diagnostics. All print calls and terminal clearing remain in `output.py`.

Dependencies flow from the CLI to the service layer to the engine packages:

- `cli.main` calls `diagnostic_service` and `cli.output`; `cli.output` uses only result
  models, `snapshot.status` and standard-library formatting.
- `diagnostic_service` calls the area collectors, `diagnostics.dns.analysis`,
  `snapshot.collector` and `diagnostic_analysis.report_builder`, but never the CLI, the
  command runner, parsers or `subprocess`.
- `diagnostic_analysis` reads only snapshot and diagnostic models and `common`; it never
  uses a collector, parser, the infrastructure, the service layer or the CLI, and nothing
  below it imports it. Only `report_builder` selects the production rules.
- `snapshot.collector` coordinates the collectors; the other snapshot modules use only
  models, `snapshot.status` and `common`.
- A collector uses its own parser, models and analysis, the command runner or the file
  reader, and `common`. The only dependency between areas is the gateway ping, which reads
  the default route (`icmp.collector` uses `routing.collector` and `routing.parser`).
- Parsers, models and analysis never use a collector or the infrastructure; models depend
  only on `common`.
- `infrastructure` and `common` depend on nothing above them.

There are no engine-to-service, engine-to-CLI, or circular dependencies. A future GUI
can call the same service functions and render the same results without CLI imports.

## Service layer

`network_diagnostic.diagnostic_service` is the application interface for the CLI,
a future GUI, and direct Python use. It consists of plain synchronous functions without
state, so a GUI can call them from a worker thread. They never print or prompt and return
dataclasses from the `models` modules of `network_diagnostic.diagnostics` and
`network_diagnostic.snapshot`. Exceptions are defined in `network_diagnostic.common.exceptions`.

```python
from network_diagnostic.diagnostic_service import run_ping_diagnostic
from network_diagnostic.common.models import ExecutionStatus

result = run_ping_diagnostic("internet")
if result.execution_status is ExecutionStatus.COMPLETED:
    print(result.packet_loss_percent, result.avg_rtt_ms)
else:
    print(result.error)
```

Importing the package or the service layer runs no commands and does not load the CLI.

| Function | Returns | Errors raised |
| --- | --- | --- |
| `get_connection_status()` | `bool`: a non-loopback device is connected | `CommandError`, `ParsingError` |
| `run_ping_diagnostic(target, *, deadline=None)` | `PingResult` for `localhost`, `gateway`, `internet`, or `google.com` | none: failures are `FAILED`/`TIMEOUT` results |
| `run_dns_query(hostname="google.com")` | `DnsQueryResult` | `ValidationError`, `CommandError` |
| `run_dns_latency_test(hostname="google.com")` | `DnsLatencyResult` with `latency_analysis` when a latency was measured | `ValidationError`, `CommandError` |
| `lookup_ip_addresses(hostnames=ADDRESS_LOOKUP_HOSTNAMES)` | `list[DnsAddressResult]` in input order, with independent `ipv4` and `ipv6` family results | `ValidationError` (before any lookup) |
| `get_listening_ports(*, deadline=None)` | `ListeningPortReport(sockets, counts, services)` from one `ss` run | `CommandError`, `ParsingError` |
| `get_routing_snapshot(*, deadline=None)` | `RoutingSnapshot(hostname, interface, ip_address, gateway, routes, errors, error_codes)` | none for command or parsing failures |
| `get_network_interfaces(*, deadline=None)` | `list[NetworkInterface]` | `CommandError`, `ParsingError` |
| `get_local_ip_configuration(*, deadline=None)` | `LocalIpConfiguration` with the IPv4/IPv6 addresses and prefixes of every interface, see [Local IP configuration](#local-ip-configuration) | `CommandError`, `ParsingError` |
| `get_dns_configuration(*, deadline=None)` | `DnsConfiguration` from `/etc/resolv.conf` and, for systemd-resolved files, `resolvectl dns`; see [DNS configuration](#dns-configuration) | none for file or command failures: they are recorded as codes |
| `get_interface_statistics(*, deadline=None)` | `InterfaceStatisticsReport` with MTU, operational state, UP/LOWER_UP and cumulative RX/TX counters; see [Interface statistics](#interface-statistics) | `CommandError`, `ParsingError` |
| `get_system_info()` | `SystemInfo` with local Linux observations and structured issues | Expected source problems are returned in `issues` |
| `collect_diagnostic_snapshot(...)` | `DiagnosticSnapshot`, see [Diagnostic snapshot](#diagnostic-snapshot) | `ValidationError` (before any command) |
| `analyze_snapshot(snapshot)` | `AnalysisReport` for an already collected snapshot, see [Diagnostic analysis](#diagnostic-analysis) | `ValueError` for an invalid snapshot or rule result |

### Local Linux system information

`get_system_info()` collects the operating system, kernel release and version, CPU
architecture, hostname, Python version, and available distribution fields. It uses
`os.uname()`, `platform.python_version()`, and a bounded UTF-8 read of
`/etc/os-release`. The standard `/usr/lib/os-release` file is used when the primary
file is missing or points to that standard location. Distribution fields come from
the file without guessing missing values or relying on a list of known distributions.
No external command, network connection, or elevated permission is required.

A missing value is `None`. Invalid values and unavailable sources have structured
issues, and other available fields are retained. Raw file contents are not returned
as diagnostic errors. Treat the hostname as potentially identifying information.
The distribution identifies the running environment, which may be a container.
In a container the reported kernel can come from the host. The collector does not
identify the host distribution, container runtime, or hypervisor.

The same observation is available in memory through
`collect_diagnostic_snapshot(include_system_info=True)`. This option defaults to
`False`. It leaves the version 1 JSON layout unchanged. The new field, including
its hostname and issues, is outside both JSON exports (v1 and v2). This is an
intentional data-minimization decision from phase 14C.2. An in-process analysis
engine can use `snapshot.system_info`; an exported snapshot cannot reconstruct it.
Adding these fields to an export requires a separate schema and privacy decision.

Error contract:

- Caller input is validated before any command runs; invalid input raises
  `ValidationError`. Ping keeps its contract of returning a failed `PingResult`.
- A function based on one diagnostic operation lets `CommandError` and
  `ParsingError` propagate. Measurements, including negative results, are returned.
- A function based on independent operations returns the parts that succeeded.
  `lookup_ip_addresses()` looks up IPv4 and IPv6 separately for each name (see
  [Address families](#address-families)) and continues with the other names when a
  lookup fails.
  `get_routing_snapshot()` reads the routing table once; the hostname does not
  depend on it, while the interface, address, and gateway are read only when it is
  available. Failed parts stay `None`; their messages are stored in `errors` and their
  structured codes in `error_codes` (keys `routes`, `hostname`, `interface`,
  `ip_address`, `gateway`). `routes=None` means the routing table is unavailable;
  `[]` means it has no routes.
- `get_listening_ports()`, `get_network_interfaces()`, and `get_connection_status()`
  are all-or-nothing: an unrecognized `ss` or `nmcli` line raises `ParsingError` so
  that an incomplete list is never shown as complete.
- An unsupported default route (no single output interface, such as a multipath
  route) is recorded as a `ParsingError` message in `RoutingSnapshot.errors` for
  `interface`, `ip_address`, and `gateway`, and as a failed gateway `PingResult`.
- Only `CommandError` and `ParsingError` are caught. Programming errors propagate.
- The optional keyword `deadline` is a `time.monotonic()` value used by
  `collect_diagnostic_snapshot(time_budget=...)`; callers normally leave it out. A ping
  that cannot start before it is `SKIPPED` with `time_budget_exhausted`.
- `PingResult`, `DnsQueryResult`, `DnsLatencyResult`, `DnsAddressResult`, and
  `AddressFamilyResult` have an `error_code` field with a structured code (see
  [Structured error codes](#structured-error-codes)). It is `None` for completed
  measurements, including total packet loss and negative DNS answers. The fields are
  additive: existing code that ignores them keeps working.

### Structured error codes

The code of an expected error is derived once from its exception class by
`common.exceptions.diagnostic_error_code()`, never from the error text. The most specific
class wins (for example `CommandUntrustedError` before `CommandNotFoundError`).

| Code | Source | Snapshot status | Schema 1 code |
| --- | --- | --- | --- |
| `command_not_found` | `CommandNotFoundError` | `UNAVAILABLE` | `command_unavailable` |
| `command_untrusted` | `CommandUntrustedError` | `UNAVAILABLE` | `command_unavailable` |
| `command_timeout` | `CommandTimeoutError` | `TIMEOUT` | `command_timeout` |
| `command_permission_denied` | `CommandPermissionError` | `FAILED` | `command_failed` |
| `command_start_failed` | `CommandStartError` | `FAILED` | `command_failed` |
| `command_incomplete_output` | `CommandIncompleteOutputError` | `FAILED` | `command_failed` |
| `command_output_limit_exceeded` | `CommandOutputLimitError` | `FAILED` | `command_failed` |
| `command_execution_failed` | other `CommandError` (for example an unexpected exit code) | `FAILED` | `command_failed` |
| `parsing_failed` | `ParsingError` | `FAILED` | `parsing_failed` |
| `dependency_unavailable` | `DependencyUnavailableError` (no IPv4 default route or no gateway for the gateway ping); routing fields not attempted | `UNAVAILABLE` | `dependency_unavailable` |
| `dns_no_response` | `dig` exit code 9: no DNS server replied (a network observation, not a command timeout) | `FAILED` | `measurement_failed` |
| `unsupported_operation` | unknown ping target in `run_ping_diagnostic()` | not allowed in the snapshot (targets are validated first) | `measurement_failed` |
| `measurement_failed` | other expected `DiagnosticError`, or ping output with only an error message | `FAILED` | `measurement_failed` |
| `time_budget_interrupted` | `TimeBudgetTimeoutError`: a command was stopped at a limit shortened by the snapshot time budget | `TIMEOUT` | `command_timeout` |
| `time_budget_exhausted` | `TimeBudgetExhaustedError`: the snapshot time budget ran out before the command or operation started (nothing was run) | `NOT_COLLECTED` (no timing), or the cause of a part next to attempted parts | `dependency_unavailable` (`UNAVAILABLE`) |

The original codes `command_unavailable` and `command_failed` remain valid in the
in-memory model for existing callers. Total packet loss, NXDOMAIN, SERVFAIL, and
NOERROR without answers are completed observations, never error codes. A code does
not identify a root cause: `dns_no_response` or an empty address list does not prove
which resolver, link, or name failed.

### Address families

`lookup_ip_addresses()` (and the snapshot) runs `getent ahostsv4` and then
`getent ahostsv6` for each name, each with its own error handling. Each
`DnsAddressResult` has `ipv4` and `ipv6` `AddressFamilyResult` objects
(`family`, `execution_status`, `addresses`, `error_code`, `error`):

- A completed family has an address list. An empty list (getent exit code 2 or empty
  output) is an observation: it does not prove NXDOMAIN, a resolver fault, or an IPv6
  network problem. IPv4-mapped addresses in `ahostsv6` output are skipped.
- A failed family has `addresses=None` and an `error_code`. Malformed output (a line
  without a valid address of the requested version) fails that family with
  `parsing_failed`, even when other lines are valid. The legacy `diagnostics.dns.collector.ipv_check()` and
  `parse_getent_addresses()` keep their earlier lenient, all-or-nothing behavior.
- `ipv4_addresses` and `ipv6_addresses` contain the addresses of the completed families,
  so IPv4 addresses are kept when IPv6 fails and vice versa.
- `execution_status` is `COMPLETED` only when both families completed; otherwise it is
  `TIMEOUT` when every failed family timed out and `FAILED` in other cases, and `error`
  and `error_code` describe the first failed family.

In the snapshot both completed families give `COMPLETED`; one completed family gives
`PARTIAL` with the value and an issue whose `field` is `ipv4` or `ipv6`; two failed
families give no value, two fielded issues, and `TIMEOUT` (both timed out),
`UNAVAILABLE` (both unavailable), or `FAILED`.

## Diagnostic snapshot

A `DiagnosticSnapshot` (`network_diagnostic.snapshot.models`) records the observations of
one collection run: routing, interfaces, listening sockets, pings, the DNS query, the
DNS response time, and address lookups. It holds measured observations only; it does
not classify problems or suggest repairs. A future Analysis Engine can refer to a
snapshot by `snapshot_id` and to each operation by its `operation_id`.

```python
from network_diagnostic.diagnostic_service import collect_diagnostic_snapshot
from network_diagnostic.snapshot.serialization import snapshot_to_dict

# Local collection only: no pings, no DNS lookups.
snapshot = collect_diagnostic_snapshot(
    ping_targets=(), address_hostnames=(),
    include_dns_query=False, include_dns_latency=False,
)
print(snapshot.routing.status, snapshot.interfaces.status)
data = snapshot_to_dict(snapshot)  # fresh dict of JSON-compatible values
```

`collect_diagnostic_snapshot()` takes keyword arguments only:

| Parameter | Default | Meaning |
| --- | --- | --- |
| `ping_targets` | `DEFAULT_PING_TARGETS` (`localhost`, `gateway`, `internet`, `google.com`) | Up to four unique ping aliases, in the order given |
| `dns_hostname` | `DEFAULT_DNS_HOSTNAME` (`google.com`) | Name for the DNS query and DNS response-time measurement |
| `address_hostnames` | `ADDRESS_LOOKUP_HOSTNAMES` | Up to four unique names for IPv4/IPv6 address lookups |
| `include_routing`, `include_interfaces`, `include_listening_sockets`, `include_dns_query`, `include_dns_latency` | `True` | Collect the section (must be a real `bool`) |
| `include_system_info` | `False` | Collect local Linux system information in memory (must be a real `bool`) |
| `include_local_addresses` | `False` | Collect local interface addresses (`ip -j address show`, local only); off by default so the default request is unchanged |
| `include_dns_configuration` | `False` | Collect the local DNS configuration (no DNS query); off by default so the default request is unchanged |
| `include_interface_statistics` | `False` | Collect link details and traffic counters (`ip -j -s link show`, local only); off by default so the default request is unchanged |
| `time_budget` | `None` | Shared time limit in seconds for the whole request; `None` keeps the earlier behavior without a limit. See [Time budget](#time-budget) |

Targets are passed as a list or tuple; empty ones are allowed. The whole request is
validated (aliases, duplicates, counts, hostnames with the existing hostname validator,
flag types) and an invalid request raises `ValidationError` before any command runs.
Operations run one after another in a fixed order. On a platform other than Linux no
command runs.

The default request causes external network traffic: ICMP echo requests to `8.8.8.8`
(`internet`) and `google.com`, a `getent` and a `dig` query for `google.com`, and address
lookups for the four default names. The `gateway` ping reads the routing table again.
Empty target tuples and `include_dns_query=False`, `include_dns_latency=False` keep the
collection local.

Each section is a `CollectionResult` with `operation_id`, `source`, `target`, `status`,
`value`, `issues`, and per-operation `started_at`, `finished_at`, and
`duration_seconds`. Snapshot and operation timestamps are UTC wall-clock times;
durations come from a monotonic clock, so a wall-clock change never makes them negative.

| Status | Meaning | `value` | Timing |
| --- | --- | --- | --- |
| `COMPLETED` | Observation collected without collection errors | required | yes |
| `PARTIAL` | Usable observation, but identified routing fields or one address family failed | required | yes |
| `FAILED` | The command, parsing, measurement, or result validation failed, or parts failed for different reasons | `None` | yes |
| `TIMEOUT` | A command timed out | `None` | yes |
| `UNAVAILABLE` | A required command or observation (such as a default route) is not available | `None` | yes |
| `UNSUPPORTED` | Not a Linux system; nothing was run | `None` | no |
| `NOT_COLLECTED` | Not attempted: not requested (`not_requested`), or the time budget ran out before it started (`time_budget_exhausted`) | `None` | no |

Issues carry a controlled `code`, a fixed `message`, and the affected `field` (a
routing field, or `ipv4`/`ipv6` for address lookups). Error categories come only from
exception types, never from error texts. Ping, DNS and routing results carry the
structured code of the original exception, so a missing `ping` or `ip` command is
`UNAVAILABLE` with `command_not_found`. Only a legacy result without an `error_code`
falls back to `command_timeout` or `measurement_failed`. When the routing table cannot
be read but the hostname can, routing is `PARTIAL` with the code of the routing-table
error for `routes` and `dependency_unavailable` for `interface`, `ip_address`, and
`gateway`.

### Local IP configuration

`get_local_ip_configuration()` (and `include_local_addresses=True` in the snapshot) runs
one read-only command, `ip -j address show`, and decodes it with the standard `json`
module. It describes the addresses configured on the local interfaces; it is unrelated
to the DNS address lookups.

| Model | Fields |
| --- | --- |
| `LocalIpConfiguration` | `interfaces`, `rejected_interface_count` |
| `InterfaceAddresses` | `interface_index`, `interface_name`, `addresses`, `rejected_address_count`, `unrecognized_address_count` |
| `LocalAddress` | `family` (4 or 6), `address`, `prefix_length`, `scope` (`None` when not reported), `flags` |

- Loopback, physical and virtual interfaces, IPv6 link-local addresses and several
  addresses per interface are kept. An interface without addresses has `addresses=[]`.
- Each address is checked with `ipaddress`: it must match its family (`inet` → 4,
  `inet6` → 6), and the prefix length must be an `int` (not `bool`) from 0 to 32 or 0 to 128.
  Interface indexes must be positive integers, names must pass the interface-name
  validator, and scopes must be short lowercase tokens.
- Local addresses and DNS configuration servers use `str(ipaddress.ip_address(...))`
  normalization. The exact IPv4-mapped IPv6 spelling can differ between Python
  patch versions (`::ffff:c000:201` and `::ffff:192.0.2.1` are equivalent). The
  address remains IPv6, with its original prefix. Consumers should compare parsed
  addresses rather than assume a spelling across Python versions. Address lookup
  deduplicates normalized addresses; its existing AI_V4MAPPED filtering is unchanged.
- An invalid interface or address entry is counted (`rejected_interface_count`,
  `rejected_address_count`) instead of guessed or silently dropped; the valid entries
  are kept. In the snapshot this gives `PARTIAL` with `parsing_failed` for the field
  `interfaces` or `addresses`. Malformed JSON is a `ParsingError` (`FAILED`).
- Both iproute2 JSON collectors reject more than 32 nested objects/arrays before
  decoding, including nesting in unknown fields. The top-level list counts as
  level 1. Strings and escaped quotes do not count as containers; `json.loads`
  still validates syntax. Observed address and statistics output uses four levels.
- Other address families are counted in `unrecognized_address_count` (not an error).
  Unknown JSON keys are ignored. A missing `addr_info` list rejects the interface: it
  is never reported as "no addresses".
- `flags` holds only the reported keys `dynamic`, `temporary`, `deprecated`,
  `tentative`, `dadfailed`, `secondary`, `noprefixroute`, and `mngtmpaddr`. `dynamic`
  means a limited lifetime; it does not prove DHCP.
- MAC addresses, broadcast addresses, MTU, and link flags are not collected.
- When every interface entry was rejected, nothing usable is left and the section is
  `FAILED` with `parsing_failed`. Empty JSON objects (printed by some iproute2 versions)
  are ignored.
- Command errors and the time budget behave as for the other sections.
- In schema 2, `"local_addresses"` is always a result object for collected snapshots
  (`not_collected` when not requested); `null` only means a snapshot built by older code.
- The routing section's single address (`get_ip()`) is unchanged; the two sections are
  collected at different moments and are not merged.

### DNS configuration

`get_dns_configuration()` (and `include_dns_configuration=True` in the snapshot)
describes the local resolver configuration. It sends no DNS query and is separate from
the DNS query, DNS latency and address lookup tests.

- **Source:** the fixed path `/etc/resolv.conf`. When it is a symbolic link, one link
  level to a well-known resolver file is accepted (`/run/systemd/resolve/stub-resolv.conf`,
  `/run/systemd/resolve/resolv.conf`, `/usr/lib/systemd/resolv.conf`,
  `/lib/systemd/resolv.conf`, `/run/NetworkManager/resolv.conf`,
  `/run/NetworkManager/no-stub-resolv.conf`, `/run/resolvconf/resolv.conf`,
  `/run/netconfig/resolv.conf`, `/run/connman/resolv.conf`). The file is
  opened non-blocking without following further links, checked through its open
  descriptor (regular files only, so a FIFO cannot block), read at most 64 KiB, and
  decoded as UTF-8; the descriptor is always closed. `resolv_conf_source` names the file
  that was read. The whole file is never stored.
- **resolv.conf rules** (resolv.conf(5) and the glibc reader): lines end only at a
  newline, the keyword must start in the first column, and values are separated by spaces
  and tabs only; `#` and `;` start comment lines; `nameserver`
  lines are kept in order (glibc uses at most the first three); `search` and `domain`
  replace each other and the last one wins (`domain X` means the search list `[X]`;
  `search .` means none). Other keywords (`options`, `sortlist`, unknown ones) are not
  collected. Invalid nameserver addresses and search domains are counted
  (`rejected_nameserver_count`, `rejected_search_count`) and give `PARTIAL`.
- **systemd-resolved:** only when the file is a systemd-resolved file *and* a
  `systemd-resolved` process is already visible in `/proc` is the read-only command
  `resolvectl dns` run. A D-Bus call could otherwise start a stopped service, and a
  diagnostic must not change the system. When the process is not seen, the result is
  `PARTIAL` with `dependency_unavailable` for `resolver_servers`. `global_servers` and `link_servers`
  (`interface_index`, `interface_name`, `servers`) are what systemd-resolved reports;
  they do not prove which server a single query uses. Entries with a port or a `#name`
  suffix are counted in `unsupported_server_count`. When `resolvectl` is missing,
  cannot reach systemd-resolved, fails, or the time budget runs out, the resolv.conf
  data is kept and the section is `PARTIAL` with an issue for `resolver_servers`.
- **Limits of "effective":** the search list ignores the `LOCALDOMAIN` and `RES_OPTIONS`
  environment variables and glibc's fallback to the host's domain; an empty nameserver
  list means glibc falls back to the local host. One invalid UTF-8 byte (even in a
  comment) makes the whole file `file_invalid_encoding`.
- **Privacy:** nameserver and resolver addresses, search domains (often internal domain
  names) and interface names are sensitive network inventory, like the other exported data.
- **No guessing:** a loopback nameserver (`127.0.0.53`, `127.0.0.1`, `::1`) is reported
  as an address. It is not taken as proof that systemd-resolved, or any other DNS
  software, is running.
- **File errors** have their own codes: `file_missing` (`UNAVAILABLE`, also for a broken
  link), `file_permission_denied`, `file_unsafe` (not a regular file, or a link to
  another place), `file_too_large`, `file_invalid_encoding`, `file_read_failed`
  (`FAILED`).

### Interface statistics

`get_interface_statistics()` (and `include_interface_statistics=True` in the snapshot)
runs one read-only command, `ip -j -s link show`, and decodes it with `json`.

| Model | Fields |
| --- | --- |
| `InterfaceStatisticsReport` | `interfaces`, `rejected_interface_count` |
| `InterfaceStatistics` | `interface_index`, `interface_name`, `mtu`, `operational_state`, `administrative_up`, `lower_up`, `rx`, `tx`, `statistics_source`, `invalid_field_count` |
| `TrafficCounters` | `bytes`, `packets`, `errors`, `dropped` |

- **Counters are cumulative** since they were last reset (usually since the interface
  was created or the system started). A single value does not show when traffic, errors
  or drops happened; no rate, delta or judgement is computed. Errors or drops above 0,
  `LOWER_UP`, `UNKNOWN` state or an MTU value are observations, not faults.
- **stats64** is used when present; otherwise the older 32-bit `stats` block (which can
  wrap around) is used. `statistics_source` tells which one; the two are never mixed.
- **Missing, invalid and zero are different:** a missing field, counter, direction or
  flags list is `None`; an invalid one (wrong type, `bool`, negative, larger than
  2^64−1, non-positive MTU, malformed state or flags) is `None` and counted in
  `invalid_field_count`, which makes the snapshot section `PARTIAL` (`parsing_failed`,
  field `fields`); 0 is a value. Invalid interface identities are counted in
  `rejected_interface_count` (field `interfaces`).
- **Flags:** from a valid list, `administrative_up` is whether `UP` is present and
  `lower_up` whether `LOWER_UP` is present. Without a flags list both are `None`.
- **Operational state** is kept as reported (`UP`, `DOWN`, `UNKNOWN`, `LOWERLAYERDOWN`,
  …); an unknown but well-formed value is kept, never turned into `DOWN`.
- **Collection time** is the section's `started_at`/`finished_at`. Interface
  statistics, local addresses and NetworkManager states are read by separate commands
  at different moments; they are not an atomic kernel snapshot and are not merged.
- MAC, broadcast and permanent addresses, queue details and other counters are not
  collected.

### Time budget

`collect_diagnostic_snapshot(..., time_budget=30)` limits the whole request. The
value must be an `int` or `float` above 0 and at most
`MAX_SNAPSHOT_TIME_BUDGET_SECONDS` (600); `bool`, NaN, infinities, strings and larger
numbers raise `ValidationError` before anything runs. This validation is separate from
the per-command timeout limit (at most 60 s, 10–15 s per command form).

- One `time.monotonic()` deadline (`start + time_budget`) is computed once per call and
  passed to every operation and every command; it is never stored globally. Wall-clock
  changes do not affect it.
- The collector checks the deadline before each operation. An operation that cannot
  start is `NOT_COLLECTED` with `time_budget_exhausted` and has no timing.
- `run_command(..., deadline=...)` checks the remaining time after resolving the
  executable, right before starting the process: with no time left nothing starts
  (`TimeBudgetExhaustedError`); otherwise the timeout is
  `min(command timeout, remaining time)`, never rounded up. A timeout at a limit that the
  budget shortened raises `TimeBudgetTimeoutError` (`time_budget_interrupted`). When
  both limits are equal, it is reported as the command's own timeout (`command_timeout`).
- Inside multi-command operations every command checks the deadline. For example,
  when IPv4 completes and the budget runs out before IPv6 starts, the address lookup is
  `PARTIAL`: the IPv4 addresses are kept and the IPv6 family is `skipped` with
  `time_budget_exhausted` (not a failed DNS lookup). The DNS latency test runs `dig` once;
  it has no repetitions, so there is no partial series.
- Completed results are never discarded. `snapshot.time_budget_seconds` holds the
  requested budget, and `snapshot.time_budget_exhausted` tells whether any operation was
  not started or was stopped because of it. `duration_seconds` is the actual collection time.
- Optional system information is read first; it is skipped only when the budget has
  already run out, and a started file read is not interrupted.
- The budget can be exceeded slightly: executable resolution, process start, and safe
  cleanup of a stopped command (SIGTERM, up to 1 s grace, SIGKILL, about 0.2 s polling,
  and up to 5 s more for an unkillable process) are not cut short. Safe cleanup takes
  priority over an exact deadline; there is no real-time guarantee.
- Running out of time budget is not a network problem.

Without a budget, the default request has a theoretical worst case of about 200 s of
command timeouts plus cleanup. A budget of about 60 s is a reasonable choice for an
interactive user interface; the Python default stays `None` for compatibility.

Negative network observations are collected results, not collection failures: total
packet loss, a name that is not resolved, NXDOMAIN or SERVFAIL from a received DNS
reply, 0 ms, empty lists, and a missing gateway or round-trip time are `COMPLETED`.

Every collected value is validated before it is stored (types, finite non-negative
numbers, loss 0–100, received ≤ sent, DNS answer count ≤ 65535, ports, IP syntax, the
ping alias and DNS name matching the operation target, IPv6 scopes as interface names,
no C0/C1 control characters, integers within 2**53 − 1).
A value that fails this check becomes `FAILED` with `invalid_result`. The snapshot holds
detached copies without legacy error texts, raw output, or analysis fields; it is a
mutable object owned by the caller, not tamper-proof evidence. `validate()` rechecks a
snapshot after changes.

### Serialization

`snapshot_to_dict(snapshot, schema_version=1)` revalidates the snapshot, including nested values, and
builds new dicts and lists from explicit per-model field lists. Enums become their
values, timestamps ISO 8601 strings, and tuples lists; `None` is kept. Non-finite numbers
and integers beyond 2**53 − 1 are rejected with `ValueError` instead of being changed,
so `json.dumps(data, allow_nan=False)` succeeds for every valid snapshot. Nothing is
written to disk, logged, or sent; there is no deserialization.

Export schemas:

| | Schema 1 (default) | Schema 2 (`schema_version=2`) |
| --- | --- | --- |
| `schema_version` field | `1` | `2` |
| Issue codes | The original nine codes; structured codes are mapped (see the table in [Structured error codes](#structured-error-codes)). A mapped code that schema 1 does not allow for the status becomes `measurement_failed`. | All structured codes |
| Issue `field` | Routing fields only | Routing fields, `ipv4`, `ipv6` |
| Address lookups | `COMPLETED` value `{hostname, execution_status, ipv4_addresses, ipv6_addresses}`. A partial or failed lookup is exported as a failure of the whole lookup with `value: null`, using the status and code of the first failed family, so the addresses of a completed family are not exported. | `PARTIAL` is supported. Value `{hostname, ipv4, ipv6}`, each family `{status, addresses, error_code}`; a completed empty family has `addresses: []`, a failed family `addresses: null`. |
| Other sections | unchanged | same fields as schema 1 |
| Local IP configuration | not exported | top-level `"local_addresses"` result (`null` when the snapshot has none) with value `{interfaces: [{interface_index, interface_name, addresses: [{family, address, prefix_length, scope, flags}], rejected_address_count, unrecognized_address_count}], rejected_interface_count}` |
| DNS configuration | not exported | top-level `"dns_configuration"` result (`null` when the snapshot has none) with value `{resolv_conf_source, nameservers, search_domains, rejected_nameserver_count, rejected_search_count, global_servers, link_servers: [{interface_index, interface_name, servers}], unsupported_server_count}` |
| Interface statistics | not exported | top-level `"interface_statistics"` result (`null` when the snapshot has none) with value `{interfaces: [{interface_index, interface_name, mtu, operational_state, administrative_up, lower_up, rx, tx, statistics_source, invalid_field_count}], rejected_interface_count}`; `rx`/`tx` are `{bytes, packets, errors, dropped}` with each counter as a **decimal string** (64-bit counters can exceed the JSON safe integer range) or `null` |
| Time budget | not exported; budget codes are mapped (`time_budget_interrupted` → `command_timeout`, `time_budget_exhausted` → `dependency_unavailable`); a requested operation that was not started is exported as `UNAVAILABLE`, never as completed or `not_requested`; a timed-out result that also has a part not started becomes `FAILED` with `measurement_failed` | top-level `"time_budget": {"requested_seconds": number or null, "exhausted": bool}`; family status `skipped`; the internal monotonic deadline is never exported |

Any other `schema_version` (including `"2"`, `2.0`, or `True`) raises `ValueError`.
Both schemas use the same field allowlists and privacy rules; local system information
is exported by neither. `DiagnosticSnapshot.schema_version` stays `1`: it versions the
in-memory model, while the export schema is chosen at export time.

Exported fields per model:

| Model | Fields |
| --- | --- |
| `RoutingSnapshot` | `hostname`, `interface`, `ip_address`, `gateway` |
| `NetworkInterface` | `device`, `interface_type`, `state`, `connection` |
| `ListeningSocket` | `protocol`, `state`, `local_address`, `local_port`, `peer_address`, `peer_port` (ports stay strings, `*` allowed) |
| `PingResult` | `target`, `execution_status`, `packets_sent`, `packets_received`, `packet_loss_percent`, `min_rtt_ms`, `avg_rtt_ms`, `max_rtt_ms`, `mdev_ms`, `reachable`, `icmp_errors` |
| `DnsQueryResult` | `hostname`, `execution_status`, `resolved`, `ip_address` |
| `DnsLatencyResult` | `hostname`, `execution_status`, `dns_status`, `resolved`, `dns_latency_ms`, `answer_count` |
| `DnsAddressResult` | `hostname`, `execution_status`, `ipv4_addresses`, `ipv6_addresses` |
| `CollectionIssue` | `code`, `message` (from the fixed message table), `field` |

Never exported: raw routing-table lines (`RoutingSnapshot.routes`, which stays in the
in-memory model), `errors`/`error` texts, `raw_output`, the analysis classifications
`packet_loss_status`, `latency_analysis`, and `rtt_range_analysis`, and suggested service
names. The exported snapshot therefore does not contain all information of the
in-memory `RoutingSnapshot`.

Synthetic example (shortened; routing table unreadable, `nmcli` missing, local
collection with one ping):

```json
{
  "schema_version": 1,
  "snapshot_id": "3f2b8c1e-6d4a-4f0b-9a7e-2c5d1e8f9a01",
  "started_at": "2026-11-26T12:00:00+00:00",
  "finished_at": "2026-11-26T12:00:09+00:00",
  "duration_seconds": 2.25,
  "routing": {
    "operation_id": "routing", "source": "linux_routing", "target": null,
    "status": "partial",
    "value": {"hostname": "example-host", "interface": null, "ip_address": null, "gateway": null},
    "issues": [
      {"code": "measurement_failed", "message": "Diagnostic measurement did not complete.", "field": "routes"},
      {"code": "dependency_unavailable", "message": "A required observation is unavailable.", "field": "interface"}
    ],
    "started_at": "2026-11-26T12:00:01+00:00", "finished_at": "2026-11-26T12:00:02+00:00",
    "duration_seconds": 0.25
  },
  "interfaces": {
    "operation_id": "interfaces", "source": "network_manager", "target": null,
    "status": "unavailable", "value": null,
    "issues": [{"code": "command_unavailable", "message": "Required diagnostic command is unavailable.", "field": null}],
    "started_at": "2026-11-26T12:00:03+00:00", "finished_at": "2026-11-26T12:00:04+00:00",
    "duration_seconds": 0.25
  },
  "pings": [
    {
      "operation_id": "ping.localhost", "source": "icmp_echo", "target": "localhost",
      "status": "completed",
      "value": {
        "target": "localhost", "execution_status": "completed",
        "packets_sent": 4, "packets_received": 4, "packet_loss_percent": 0.0,
        "min_rtt_ms": 0.04, "avg_rtt_ms": 0.05, "max_rtt_ms": 0.07, "mdev_ms": 0.01,
        "reachable": true, "icmp_errors": null
      },
      "issues": [],
      "started_at": "2026-11-26T12:00:07+00:00", "finished_at": "2026-11-26T12:00:08+00:00",
      "duration_seconds": 0.25
    }
  ],
  "dns_query": {
    "operation_id": "dns.query", "source": "system_resolver", "target": "google.com",
    "status": "not_collected", "value": null,
    "issues": [{"code": "not_requested", "message": "Diagnostic operation was not requested.", "field": null}],
    "started_at": null, "finished_at": null, "duration_seconds": null
  },
  "dns_addresses": []
}
```

Privacy and output safety:

- Serialization does not anonymize. IP addresses, hostnames, interface and connection
  names (often Wi-Fi SSIDs), the gateway, and listening sockets are sensitive network
  inventory; share exported snapshots only deliberately.
- JSON escaping does not make text safe for HTML, a GUI, logs, or a terminal. Text with
  C0/C1 control characters is rejected, but other untrusted text is kept as observed,
  including `<script>`, Unicode bidirectional controls, zero-width characters, and the
  line separators U+2028/U+2029; every consumer must escape for its own output context.

## Diagnostic analysis

`analyze_snapshot(snapshot)` (in `diagnostic_service` and
`diagnostic_analysis.report_builder`) analyses a `DiagnosticSnapshot` that was already
collected. It validates the snapshot, runs the fixed production ruleset through the rule
engine and returns an immutable `AnalysisReport`. It runs no command, reads no file, uses
no network and does not modify the snapshot. The snapshot is analysed in place: the caller
must not modify it (for example from another thread) until the call returns. Structural
validation does not authenticate a snapshot; analyse only snapshots from a trusted source.
The CLI does not use it yet.

```python
from network_diagnostic.diagnostic_service import analyze_snapshot, collect_diagnostic_snapshot

report = analyze_snapshot(collect_diagnostic_snapshot(ping_targets=("gateway",)))
for finding in report.findings:
    print(finding.severity.value, finding.title)
```

| Field | Content |
| --- | --- |
| `snapshot_id` | The `snapshot_id` of the analysed snapshot |
| `ruleset_version` | Version of the analysis rules (`0.1.0`), separate from the package and snapshot schema versions |
| `evaluations` | Every `RuleEvaluation` in rule order: `matched`, `not_matched`, `insufficient_data` and `not_applicable`, with a `reason` for the last two |
| `findings` | `DiagnosticFinding` items of the matched evaluations, with severity and the snapshot evidence |
| `conclusions` | Always empty: root cause correlation is not implemented |
| `limitations` | General analysis scope, the ruleset scope, then counts of what this snapshot is missing |

Ruleset 0.1.0 contains `SYS_001` (technical collection failures, one evaluation per
snapshot operation and one for the system information) and `NET_004` (no ICMP Echo
Reply from the gateway in a completed measurement). Missing data is reported as
`insufficient_data` or `not_applicable`, never as a negative result. No findings and empty
conclusions do not mean that the network is healthy or secure, and a finding is an
observation, not a confirmed cause. The same snapshot always gives an equal report, and
later changes to the snapshot do not change a report already built. Report texts written
by the rules are printable ASCII; evidence values are kept as observed, so a GUI must
escape them for its own output context.

## Command execution

Network, DNS, and ping diagnostics use the UI-independent `infrastructure.command_runner`.
`run_command(arguments, allowed_codes=(0,), timeout=10)` runs one allowed command
without a shell and returns `CommandResult` with `arguments` (a copy of the caller's
list), `stdout`, `stderr`, `return_code`, and `duration_seconds` measured with
`time.monotonic()`. Output is decoded as UTF-8 with invalid bytes replaced by U+FFFD.

### Execution model

- **Allowlist.** `arguments[0]` must be a bare name in `COMMAND_POLICIES`: `ip`, `ss`,
  `nmcli`, `hostname`, `ping`, `getent`, `dig`, `resolvectl`. Paths, other programs, and privilege tools
  such as `sudo` are rejected with `ValidationError`. The tool never raises privileges.
- **Argument grammar.** Each call must match one complete form listed below.
  All tokens are required, in the order shown. Arguments may not contain control
  characters, and there are at most 32 arguments of at most 512 characters.
- **Timeout and exit codes.** The timeout must be greater than 0 and at most the
  command's own maximum (10 s for `ip`, `ss`, `nmcli`, `hostname`, `resolvectl`; 15 s for `ping`,
  `getent`, `dig`), and never above 60 s. `allowed_codes` must be a non-empty tuple of
  integers. Invalid values raise `ValidationError` before anything is started.
- **Trusted directories.** The command is looked up only in `/usr/bin`, `/usr/sbin`,
  `/bin`, `/sbin`, in this order. `$PATH` is not read and `/usr/local`, `/opt`, and home
  directories are not searched. A candidate is accepted only if its real path (symbolic
  links resolved) is a regular, executable file owned by root and not writable by group
  or others, and every directory above it, including the directories of each symbolic
  link, is owned by root and not writable by group or others. If an earlier directory
  has an untrusted file, a later trusted one is still used. The check runs before every
  execution and nothing is cached. The command is started from its real path with the
  caller's name as `argv[0]`.
- **Environment.** The command gets only `PATH=/usr/bin:/usr/sbin:/bin:/sbin`,
  `LC_ALL=C`, and `LANG=C`. The caller's environment is not copied, so `LD_PRELOAD`,
  `HOSTALIASES`, `RES_OPTIONS`, `LOCALDOMAIN`, `HOME`, and similar variables have no
  effect. There is no `HOME`, so `dig` cannot read `~/.digrc`; the DNS latency test also
  passes `-r`, which stops `dig` from reading `.digrc` from any directory.
- **Process setup.** `shell=False`, standard input is `/dev/null`, the working directory
  is `/`, `close_fds=True`, no `preexec_fn`, and the command runs in its own session
  (`start_new_session=True`), so it has no controlling terminal and its whole process
  group can be stopped.

### Allowed command forms

Each line is a full allowed form. There are no optional flags. `HOST` and `IFACE`
are checked by `validate_host` and `validate_interface_name`. `COUNT` and `WAIT`
are decimal integers from 1 to 999 without leading zeros.

```text
ip -4 route
ip -4 -o addr show dev IFACE
ip -j address show
ip -j -s link show
ss -H -tuln
nmcli -t -e yes -f DEVICE,STATE device status
nmcli -t -e yes -f DEVICE,TYPE,STATE,CONNECTION device status
hostname
ping -n -c COUNT -W WAIT HOST
getent hosts HOST
getent ahostsv4 HOST
getent ahostsv6 HOST
resolvectl dns
dig -r +time=3 +tries=1 +stats -q HOST
```

### Output limits

stdout and stderr are read in chunks of at most 64 KiB while the command runs, so a
command cannot fill memory or block on a full pipe. Exactly the limit is allowed;
one byte more stops the command with `CommandOutputLimitError`, which carries the output
read so far (never more than the limits).

| Limit | Value | Reason |
| --- | --- | --- |
| stdout `ip`, `ss` | 3 MiB | about 30,000 route or socket lines |
| stdout `nmcli` | 1 MiB | terse output, one line per device |
| stdout `ping`, `getent`, `dig`, `resolvectl` | 256 KiB | bounded query and resolver output |
| stdout `hostname` | 64 KiB | output is under 256 bytes |
| stderr, every command | 64 KiB | diagnostic text |
| stdout and stderr together | 4 MiB | hard memory ceiling |

### Timeout and stopping

The timeout covers everything after the start (reading and waiting) and uses a monotonic
deadline. When it expires, a limit is exceeded, or the runner is interrupted
(`KeyboardInterrupt` and other exceptions), the whole process group receives `SIGTERM`,
and after a grace period of at most 1 second `SIGKILL`; the main process is then reaped.
`SIGKILL` is sent as soon as the main process has exited after `SIGTERM`, so descendants
may get less than 1 second, and it is also sent if the wait is interrupted. Pipes are
always closed. A timeout can take up to about 1 second longer than requested. After a
normal successful run (main process reaped, both pipes closed) no signal is sent, so the
process ID cannot be reused by mistake. If the main process ends while a descendant still holds an output pipe open,
the runner waits at most 0.5 seconds, stops the group, and raises
`CommandIncompleteOutputError` with bounded partial output. A process in
uninterruptible sleep that survives `SIGKILL` is reaped by a
background thread after 5 seconds.

### Errors

Technical failures are `CommandError` subclasses; they are never returned as a
`CommandResult`, so a failed measurement is not read as a network result. `CommandError`
keeps `arguments`, `reason`, `return_code` when available, `stdout`, `stderr`, and
`timeout`. Original exceptions are chained. The message of a failed command, and
`reason`, contain the first non-empty stderr line with non-printable characters
(control and bidirectional characters) replaced by escapes such as `\x1b`, cut to 200
characters with a trailing `...`, or `exit code N` when stderr is empty. The full
(bounded) stderr stays in `CommandError.stderr`.

| Exception | Parent | Cause | Snapshot status |
| --- | --- | --- | --- |
| `ValidationError` | `DiagnosticError` | Rejected before any command started (unknown command, argument, timeout, `allowed_codes`) | not caught: programming error |
| `CommandNotFoundError` | `CommandError` | Not found in any trusted directory | `UNAVAILABLE`, `command_not_found` |
| `CommandUntrustedError` | `CommandNotFoundError` | Found, but every candidate fails the owner, mode, or type checks | `UNAVAILABLE`, `command_untrusted` |
| `CommandTimeoutError` | `CommandError` | Timeout; process group stopped | `TIMEOUT`, `command_timeout` |
| `CommandExecutionError` | `CommandError` | Exit code not in `allowed_codes` (also death by signal) | `FAILED`, `command_execution_failed` |
| `CommandPermissionError` | `CommandExecutionError` | Not executable by the current user | `FAILED`, `command_permission_denied` |
| `CommandStartError` | `CommandExecutionError` | Other `OSError` or `SubprocessError` at start (for example too many open files) | `FAILED`, `command_start_failed` |
| `CommandOutputLimitError` | `CommandExecutionError` | An output limit was exceeded; process group stopped | `FAILED`, `command_output_limit_exceeded` |
| `CommandIncompleteOutputError` | `CommandExecutionError` | An output pipe stayed open after the main process exited | `FAILED`, `command_incomplete_output` |
| `TimeBudgetExhaustedError` | `CommandError` | A `deadline` was given and no time was left; no process was started | `NOT_COLLECTED`, `time_budget_exhausted` |
| `TimeBudgetTimeoutError` | `CommandTimeoutError` | The command timed out at a limit shortened by the `deadline` | `TIMEOUT`, `time_budget_interrupted` |

Schema 1 exports map these codes to `command_unavailable` and `command_failed` as before.

`CommandError.arguments`, `stdout`, `stderr`, and `reason` can contain sensitive data
(host names, addresses, command output). Do not write them to logs or serialize them;
the diagnostic snapshot does not.

### Residual risks

- Time of check to time of use: the file is checked and then started a few milliseconds
  later. Replacing it in that window needs root, and then an attacker can do more
  directly. File system ACLs and mount options are not checked.
- Only files owned by uid 0 are trusted, and this is not configurable. In a user
  namespace or rootless container, system files can appear as owned by `nobody`; every
  command is then refused with `CommandUntrustedError` and reported as `UNAVAILABLE`.
- Commands installed only in `/usr/local` or `/opt` are not found.
- A descendant that creates its own session (`setsid`) or daemonizes escapes the process
  group stop. A descendant that closes both output pipes and stays in the group survives a
  successful run, because no signal is sent after a normal exit.
- When the main process has ended but a descendant keeps a pipe open, the group is
  signalled after the main process was reaped. If its group is empty and the process ID is
  reused within milliseconds, the signal could in theory reach an unrelated process group.
- Linux and other POSIX systems only (`killpg`, `start_new_session`).

## Input validation

`common/validation.py` provides validators that return `None` for an accepted value and
raise `ValidationError(DiagnosticError)` otherwise. They never modify the value.
`ValidationError` is not a `CommandError`: no command was executed.

| Validator | Accepts |
| --- | --- |
| `validate_host(value)` | IPv4 and IPv6 literals and ASCII hostnames (labels of 1-63 letters, digits, and inner hyphens; at most 253 characters, plus one optional trailing dot). Single-label names and punycode are allowed. |
| `validate_ipv4_address(value)` | Four-part dotted-decimal IPv4 addresses without leading zeros. |
| `validate_interface_name(value)` | 1-15 ASCII letters, digits, `_`, `.`, or `-`; not starting with `-` and not `.` or `..`. |
| `validate_command_arguments(arguments)` | A non-empty list of at most 32 strings of at most 512 characters, with a non-empty program name and no control characters (including NUL). |
| `validate_timeout(timeout)` | An `int` or `float` (not `bool`) greater than 0 and at most `MAX_TIMEOUT_SECONDS` (60). |

`validate_host` rejects empty values, whitespace and control characters, URIs,
CIDR prefixes, ports, brackets, IPv6 scope IDs, Unicode names, values starting
with `-`, `+`, or `@`, and names made only of decimal, octal, or hexadecimal
numeric labels that are not valid dotted-decimal IPv4 addresses (such as
`999.1.2.3`, `0x7f.0.0.1`, or `0x7f`). The resolver would read such names as
alternative IPv4 forms. Names with at least one other label, such as
`0xdeadbeef.example` or `3com`, are still accepted.

Error messages show at most the first 64 characters of a rejected value, with
control characters escaped and `...` marking a truncated value.

Validation happens immediately before each command: `dns_run()`, `ipv_check()`,
`lookup_addresses()`, and `dns_latency()` validate the host; `dns_latency()` passes it to dig after `-q`.
Ping validates its target, and the gateway read from the routing table must be an
IPv4 address. `get_ip()` runs `ip ... addr show dev` only with an interface name
that the route parser has validated. Command output is validated by the area parsers (`parser.py`)
(see [Output parsing](#output-parsing)).

The interface name rule is conservative: Linux allows some longer-looking or
non-ASCII names that are rejected here. The 60-second maximum is a general upper
bound; each command has a lower maximum timeout (see [Command execution](#command-execution)),
and the callers use 10 seconds.

Technical failures raise `CommandError` subclasses, described in
[Command execution](#command-execution). The runner does not print, prompt, analyze
diagnostics, or import UI modules.

Ping accepts return codes 0 and 1 for diagnostic interpretation. Code 2 and other
unexpected codes are technical failures even when stdout contains output. Getent
accepts codes 0 and 2, so a name not found remains a normal lookup result.

`output.clear_screen()` writes a fixed ANSI sequence only when stdout is an
interactive terminal with a supported `TERM` family. It starts no external process.

## Diagnostic results

Diagnostics return simple dataclasses from the area `models.py` modules. `ExecutionStatus`
separates technical execution (`COMPLETED`, `FAILED`, or `TIMEOUT`) from the
observed network condition. A completed measurement does not establish internet
access, and type hints do not perform runtime validation.

- `PingResult` holds packet counts, packet loss, minimum/average/maximum RTT,
  the separate `mdev_ms` value, ICMP reachability, an optional error, and raw
  stdout. `run_ping_diagnostic()` also fills `packet_loss_status` (a
  `PacketLossStatus` enum), `latency_analysis`, and `rtt_range_analysis` using the
  existing classification rules. Missing analyses remain `None`, with display
  wording chosen by the UI. Missing measurements remain `None`, including after a timeout.
  `reachable=True` means at least one reply was observed; `False` means a
  completed measurement received no replies; `None` means reachability is unknown.
  Complete packet loss is a completed measurement with 100% loss and no RTT data.
  `icmp_errors` holds ping's `+N errors` count (ICMP errors such as destination
  unreachable); it is `None` when ping reported no error count.
- `DnsQueryResult` describes system name resolution, `DnsLatencyResult` describes
  a DNS response and its timing, and `DnsAddressResult` holds separate IPv4/IPv6
  lists. An unsuccessful name lookup or empty address list can be a completed
  operation. NXDOMAIN and SERVFAIL are DNS response codes, not execution failures.
  Missing response time or answer count stays `None`; an indeterminate resolution
  result stays `None` instead of becoming a negative answer.
- `ListeningSocket`, `SocketCounts`, `ServiceInfo`, and `NetworkInterface` replace
  socket/interface dictionaries. Socket endpoint ports remain text so wildcard
  values such as `*` are preserved. Service names remain port-based suggestions;
  a service that uses only UDP or only TCP (for example DHCP or SSH) is not
  suggested for the other protocol.
- `LatencyAnalysis` retains the DNS latency classification's existing measurement
  and status together. Analysis remains in the area `analysis.py` modules, outside the data models.
  The service layer stores it in `DnsLatencyResult.latency_analysis` only when a
  latency was measured.
- `ListeningPortReport` and `RoutingSnapshot` combine the results of several engine
  functions for the service layer. A `DnsAddressResult` whose status is not
  `COMPLETED` has unknown, not empty, address lists, and the CLI shows them as
  `Unavailable` instead of `None found`.

Ping helpers return `CommandResult` or raise diagnostic exceptions. `ping_target()`
is the single boundary that converts those exceptions into `PingResult`, preserving
partial stdout and distinguishing timeouts. It does not parse error prefixes.
`run_ping_diagnostic(target)` replaces `handle_ping()` and returns the complete
`PingResult`: target selection, execution, parsing, and available analyses happen
without UI calls. The CLI passes this result to `output.display_ping_report(result)`;
`display_ping_result(result)` only renders raw output and errors and returns `None`.
The report renderer translates the supplied packet-loss status into explanatory
text; it does not classify packet-loss values itself.

Call the public function directly from Python without importing the CLI:

```python
from network_diagnostic.diagnostics.icmp.collector import run_ping_diagnostic
from network_diagnostic.common.models import ExecutionStatus

result = run_ping_diagnostic("localhost")
if result.execution_status is ExecutionStatus.COMPLETED:
    latency_ms = result.avg_rtt_ms
    latency_classification = result.latency_analysis
    rtt_range_classification = result.rtt_range_analysis
else:
    error_message = result.error
```

The call itself produces no terminal output and asks for no input. It executes
one normal three-packet ping; the same interface can supply a GUI. Supported target
keys remain `localhost`, `gateway`, `internet`, and `google.com`. `ping_target()`
and `diagnostics.icmp.parser.parse_ping_statistics()` provide measurements without the additional analyses.
DNS uses `dns_query()`, `dns_latency()`, and `lookup_addresses()` (legacy:
`ipv_check()`) for structured results;
the collectors, parsers and `analysis` modules of the other areas can likewise be called directly.

DNS and network command failures continue to raise shared `CommandError`
subclasses for the caller to handle. DNS result models describe returned data;
they do not replace the established exception contract. Unparseable or invalid
dig or getent output yields a failed `DnsLatencyResult` or `DnsQueryResult`,
while a known DNS response code can be completed even when timing or answer-count
information is unavailable.

Routing remains based on the current text output from `ip`; no route model is
introduced. `diagnostics.routing.parser.select_default_route()` selects the single IPv4 default route
the kernel prefers (lowest metric, missing metric = 0, first route on a tie, routes
marked `dead` skipped). The interface, IPv4 address, and gateway are all read from that
route. A selected default route without `dev`, such as a multipath route with indented
`nexthop` lines or a nexthop group (`nhid`), raises `ParsingError` because it has no
single gateway or interface. Gateway ping
reports separately when there is no IPv4 default route and when the default route
has no gateway (for example, a point-to-point link).

## Output parsing

The area parsers (`diagnostics/<area>/parser.py`) turn command output into validated values and result models. Parsers
are pure functions: they run no commands, use no network, print nothing, ask for no
input, and change no external state. Malformed, contradictory, or implausible output
raises `ParsingError(DiagnosticError)`. A missing optional measurement stays `None`
and is never reported as zero.

| Situation | Result |
| --- | --- |
| Input rejected before a command | `ValidationError` |
| Command could not run, failed, or timed out | `CommandError` subclass |
| Malformed or contradictory output | `ParsingError`; converted to a failed `PingResult`, `DnsQueryResult`, or `DnsLatencyResult` by `ping_target()`, `dns_query()`, and `dns_latency()`; raised by network functions |
| Optional value absent from valid output | Field is `None` |
| Valid measurement of a failure, such as 100% loss or NXDOMAIN | `COMPLETED` result |

A failed parse carries no partial measurement values; ping keeps the raw output.
`main.py` reports every `DiagnosticError` as an expected error and returns to the menu.

| Parser | Validation |
| --- | --- |
| `parse_ping_statistics(output, target)` | Packet counts are ASCII integers, at least one packet was sent, and received ≤ sent. Loss is 0-100% and within one percentage point of the counts (this covers iputils `%g`, macOS `%.1f`, and BusyBox integer rounding). RTT values are non-negative decimals (no NaN, infinity, or exponent) with min ≤ avg ≤ max. Duplicate replies (`+N duplicates`) are not counted as received. An `+N errors` count must be an integer and is returned as `icmp_errors`. Complete loss without an RTT line is a completed measurement with `None` RTT values; an RTT line without received packets, received packets without an RTT line, or repeated statistics lines are errors. Four RTT values are required. |
| `parse_getent_hosts(output)` | Every address must be a valid IPv4 or IPv6 address; returns the first one or `None`. |
| `parse_getent_addresses(output, version)` | Returns unique addresses of one version; invalid and other-version lines are skipped. IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) represent IPv4-only AI_V4MAPPED lookup results and are skipped in this IPv6 lookup. They remain IPv6 observations in Local IP Configuration. |
| `parse_dig_output(output, hostname)` | Requires a response code (`[A-Z][A-Z0-9]*`); the answer count is an integer and the query time a non-negative decimal in `msec`. A present but invalid value or conflicting repeated values are errors; an absent value is `None`. The response code and the query time stay separate. |
| `parse_ss_output(lines)` | Ports are `*` or 0-65535; addresses are `*`, IPv4, or IPv6, optionally with a `%interface` scope inside or after the brackets. Empty lines and a `Netid` header are skipped; any other line that does not match raises `ParsingError`, so a partial socket list is never shown as complete. |
| `parse_nmcli_output(lines)`, `parse_nmcli_states(output)` | Empty lines are skipped. A line with a wrong field count or an empty device or state raises `ParsingError("Unrecognized line in nmcli output")`. Empty type and connection fields are allowed. |
| `select_default_route(route_lines)` | Returns the fields of the default route with the lowest metric (missing = 0; first on a tie), or `None`. Incomplete lines that end with `via`, `dev`, `src`, or `metric` and routes marked `dead` are skipped. A metric must be an integer 0-4294967295. A selected route without `dev` (multipath or nexthop group) raises `ParsingError`. |
| `parse_default_gateway()`, `parse_default_source()`, `parse_default_interface()` | Read from the route chosen by `select_default_route()`. The `via` and `src` values must be IPv4 addresses and `dev` a valid interface name (phase 8 validators). |
| `parse_interface_ipv4_address(output)` | The first `inet` address must be a valid IPv4 address. |
| `parse_port(text)` | A decimal string in the range 0-65535. |

Analysis rejects implausible input: service suggestions only use ports 1-65535
(int or decimal string), and latency and RTT-range classifiers raise `ValueError`
for negative, non-finite, or reversed values.

DNS server configuration is collected separately by `parse_resolv_conf()` and
`parse_resolvectl_dns()`; it is not inferred from the dig response-time measurement.

## Measurement limits

- Ping tests ICMP reachability to a specific target. A failed ping does not prove that the entire internet connection is down; ICMP may be blocked.
- Each ping test sends three packets. This small sample does not establish long-term connection stability.
- The RTT range is the maximum minus the minimum measured round-trip time. It is not a dedicated jitter measurement.
- Latency classifications are simple project-defined thresholds, not universal quality standards.
- getent uses the system name-resolution configuration, including sources such as /etc/hosts. Its results are not necessarily obtained through a DNS network query.
- IPv4 and IPv6 lookups show addresses returned by the system resolver. They do not test connectivity over either address family, and results can depend on host configuration.
- DNS latency measures one query to the server in `/etc/resolv.conf`, often a local caching resolver such as systemd-resolved (127.0.0.53). A cached answer measures the local resolver, not the upstream DNS server. The CLI states this with the result. The default dig lookup requests an A record.
- Socket counts count rows, not unique port numbers. One port may appear on several addresses.
- Service names are port-based suggestions. They do not identify the actual application or prove external accessibility.
- The routing overview uses the IPv4 default route with the lowest metric in the main routing table. Policy routing rules (`ip rule`) are not evaluated. Routes marked `dead` are skipped. `linkdown` routes are kept, as the kernel uses them by default (`ignore_routes_with_linkdown=0`). Multipath default routes are reported as unsupported instead of choosing one next hop.
- A listening address is shown as reported by `ss`; the tool does not classify whether it is reachable only locally (loopback) or from other hosts.
- NetworkManager's `connected` and `connected (externally)` states do not prove internet access.

## Development

Create and activate a virtual environment, install the test dependencies, and install
the package in editable mode so that source changes take effect without reinstalling:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-dev.txt
python -m pip install -e .
```

The test dependencies (pytest, pytest-cov) are listed only in `requirements-dev.txt`.
They are not package metadata, and the Dockerfile installs them from that file.
pytest and coverage settings are in `pyproject.toml`.

### Coding standards

All Python in this project (package, tests, and `.github/scripts`) is kept deliberately
simple. Since phase 14C.8 the following are not used:

- regular expressions (the `re` module, third-party regex libraries, pytest's `match=`
  argument, regex assertion methods),
- lambda functions, conditional expressions (`a if condition else b`), list, dictionary
  and set comprehensions, generator expressions, and the walrus operator,
- `eval` and `exec`.

Use plain functions, `for`/`while` loops, `if`/`elif`/`else`, string methods (`split`,
`partition`, `strip`, `startswith`, ...), and the standard library. ASCII character rules
use `validation.has_only_characters` instead of `str.isdigit()` or `str.isalnum()`, which
also accept non-ASCII characters. Tests check error messages with plain string
comparisons and use `unittest.mock.Mock(return_value=...)` instead of lambdas.

`tests/architecture/test_architecture.py` enforces these rules with the `ast` module and reports the
file, line, and rule of every violation. The check is static: it does not see names built
at run time, and it does not inspect the standard library or other dependencies, which
may use regular expressions internally.

## Testing

Tests import the installed package (`network_diagnostic`). The `src` layout keeps the
project root free of importable modules, so the tests cannot accidentally use files from
the working directory; install the package first (see [Development](#development)).

Run all tests from the project root:

```bash
python -m pytest -v
```

Measure line and branch coverage for the whole package (the measured package and branch
coverage are configured in `pyproject.toml`):

```bash
python -m pytest --cov --cov-report=term-missing
```

## Building

Build a wheel into `dist/` without installing anything:

```bash
python -m pip wheel . --no-deps -w dist
```

Install the built wheel into another virtual environment with
`python -m pip install dist/network_diagnostic-0.1.0-py3-none-any.whl`. The wheel contains
only the `network_diagnostic` package and the `network-diagnostic` command; it does not
contain the tests or the Linux system tools.

## Continuous integration

GitHub Actions runs the workflow `.github/workflows/ci.yml` on every push, on pull requests
to `main`, on manual start (`workflow_dispatch`), and weekly on Monday at 04:17 UTC.
All jobs run on `ubuntu-24.04` with read-only repository access and no secrets.

| Job | What it checks |
| --- | --- |
| Tests (Python 3.11–3.14) | Full test suite on each version (`fail-fast: false`), editable install from `requirements-dev.txt` |
| Coverage (Python 3.12) | Line coverage ≥ 99 % and branch coverage ≥ 98 %, checked separately from the JSON report by `.github/scripts/check_coverage.py`; full suite again in reverse order |
| Package build and install | Builds the wheel, checks its contents and metadata against `pyproject.toml` (`.github/scripts/check_package.py`), installs it into a clean virtual environment, smoke-tests both entry points, and runs the tests against the installed wheel |
| Dependency audit | `pip-audit` (pinned in the workflow, CI only) checks the exact packages installed by the test jobs, including transitive dependencies and pip itself; fails on any known vulnerability or audit error |
| CI Quality Gate | Succeeds only when all jobs above succeeded; use it as the required status check |

Reports are kept as workflow artifacts for 14 days: JUnit test reports, installed
dependency lists, coverage reports (JSON, XML, HTML), the wheel, and the JSON audit reports.
Actions are pinned to full commit SHAs. Dependabot (`.github/dependabot.yml`) opens weekly
update pull requests for `requirements-dev.txt` and the actions; they are merged manually.
The pinned pip and pip-audit versions (`PIP_VERSION`, `PIP_AUDIT_VERSION` in the workflow)
are not covered by Dependabot and are updated manually.

Run the coverage and reverse-order checks locally:

```bash
python -m pytest --cov --cov-report=json:reports/coverage.json
python .github/scripts/check_coverage.py reports/coverage.json --min-line 99 --min-branch 98
PYTHONPATH=.github/scripts python -m pytest -p reverse_order
```

## Test design

Tests are in `tests/`, with reusable command output in `tests/fixtures/`.
System commands are mocked, so tests need no internet connection, real network
configuration, diagnostic command installations, or root privileges. Shared test
fixtures fail immediately if a test attempts an unmocked system command. Menu
tests use finite input sequences, and date-dependent output uses a fixed clock.
Architecture tests import a fresh engine with CLI modules unavailable and verify
silent ping success, complete packet loss, technical failure, and timeout handling.
They also check that each area parser imports only its own models, the shared `common` modules and
standard-library modules and runs without commands, input, or output, that the
package has no circular imports, and that importing any package module runs no
commands and produces no output. Architecture tests read the module sources from the
installed package. Parser tests in
`tests/unit/diagnostics/<area>/` call the parsers directly with realistic output, without
subprocess mocks.
Report tests check that rendering neither mutates data nor executes commands.
Service layer tests in `tests/unit/test_diagnostic_service.py` and snapshot tests in
`tests/unit/snapshot/` mock collector functions in the namespace that calls them and also
run a few end-to-end cases through mocked subprocess calls. Architecture tests check that
the service layer imports only collectors, models, analysis, the snapshot collector and `common`, never prints, prompts, or starts processes, and that neither the engine
imports the service layer nor the CLI imports engine modules directly.
Coding-standard tests parse every package, test, and CI helper script and fail on the
constructs listed in [Coding standards](#coding-standards).

## Validation

The automated tests cover parsing, analysis, input validation, command errors and
timeouts, CLI navigation, and report contents. Remaining limitations are listed in
[known issues](tests/KNOWN_ISSUES.md).

Mocked commands do not establish compatibility with every Linux installation or
verify real connectivity, DNS, or terminal rendering. Before relying on the tool,
exercise each menu action on the target machine with the network connected and disconnected.
CI also runs the tests in reverse order to detect order dependencies (see
[Continuous integration](#continuous-integration)).

## Known limitations

- The minimum version is Python 3.11. Locally the test suite has been run only on
  Python 3.12; CI runs it on 3.11–3.14, but compatibility is verified only once those CI
  runs have passed. CI runs on Ubuntu 24.04 with mocked system commands and does not test
  real network behaviour or other distributions.
- The Linux system tools listed in [Requirements](#requirements) are not installed by
  pip and must be installed separately.
- The Dockerfile installs the package in editable mode into `/opt/venv`.
  Run tests from `/app` with `python -m pytest`.
- The package is not published to PyPI, and building it requires setuptools, which pip
  downloads from PyPI when it is not already available.
- A diagnostic snapshot is collected sequentially and is not atomic; it cannot be
  cancelled as a whole. An optional `time_budget` supplies a shared deadline. Without
  one the default request can take about 200 seconds in command timeouts plus cleanup;
  this is an estimate, not a guaranteed upper bound. Synchronous reads, process start
  and safe cleanup can exceed a requested budget.
- Open diagnostic limitations are listed in [known issues](tests/KNOWN_ISSUES.md).
