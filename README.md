# Network Diagnostic Tool

[![CI](https://github.com/valtteri-cybersecurity/Network-Diagnostic-Tool/actions/workflows/ci.yml/badge.svg)](https://github.com/valtteri-cybersecurity/Network-Diagnostic-Tool/actions/workflows/ci.yml)

A security-focused Python application for Linux network diagnostics and troubleshooting. It collects, validates and analyzes network information to help users identify connectivity and configuration problems.

## Features

- Network connectivity and ICMP diagnostics
- DNS resolution and latency measurements
- IPv4 and IPv6 address inspection
- Listening ports and service identification based on port numbers
- Routing table and default gateway inspection
- Network interface status and traffic statistics
- Local IP and DNS configuration
- Linux system information
- Structured diagnostic snapshots with a versioned, JSON-compatible export
- Evidence-based diagnostic analysis

## Security

The application is designed with security and reliability in mind:

- No elevated privileges required by the application
- Restricted command execution without a shell
- Trusted executable paths
- Strict input and output validation
- Execution timeouts and resource limits
- Read-only system diagnostics
- No automatic network configuration changes

## Requirements

- Linux
- Python 3.11 or newer (CI runs the test suite on Python 3.11, 3.12, 3.13 and 3.14)
- Standard Linux networking utilities: `ping` (iputils), `ip` and `ss` (iproute2), `dig`, `getent` and `hostname`
- NetworkManager (`nmcli`) for interface status; without it that section is reported as unavailable

The application has no external Python runtime dependencies.

## Installation

Install the required system packages on Debian or Ubuntu:

```bash
sudo apt install python3 python3-venv iputils-ping iproute2 network-manager dnsutils libc-bin hostname
```

Clone and install the project:

```bash
git clone https://github.com/valtteri-cybersecurity/Network-Diagnostic-Tool.git
cd Network-Diagnostic-Tool

python3 -m venv .venv
source .venv/bin/activate
python -m pip install .
```

On RHEL-family systems the corresponding packages are `iputils`, `iproute`,
`bind-utils`, `glibc-common`, `hostname` and `NetworkManager`. This list has not
been verified on a live RHEL-family installation.

## Usage

Start the current command-line interface:

```bash
network-diagnostic
```

## Architecture

The application separates the user interface, service layer, diagnostic engine and system-level operations.
Commands run only through one restricted command runner. Snapshot collection,
analysis and the individual diagnostics are available from
`network_diagnostic.diagnostic_service` without the CLI; the current CLI uses
only the individual diagnostics.

This architecture allows new user interfaces to reuse the existing diagnostic and analysis functionality independently of the CLI.

### Python analysis API

`network_diagnostic.diagnostic_service.collect_diagnostic_snapshot(...)` collects a
`DiagnosticSnapshot`. Each operation has its own result with a structured status and
issue code; failed operations do not raise. Operations run one after another, and
the sections are not one atomic view of the system.

`network_diagnostic.diagnostic_service.analyze_snapshot(snapshot)` accepts a validated
`DiagnosticSnapshot` and returns an `AnalysisReport`. Invalid snapshots raise `ValueError`.
Analysis reads the supplied snapshot without modifying it or collecting new measurements.

To include kernel interface state and local IPv4 and IPv6 addresses, collect the snapshot
with `include_interface_statistics=True` and `include_local_addresses=True`. The analysis
reports observations such as a down interface with administrative `UP` and no
`LOWER_UP`, a link-local address and selected IPv6 address flags. Per-interface evaluations distinguish missing collection
data from an observed absence of addresses. Address presence alone leaves Internet
reachability undetermined. Configuration observations for the conventional interface
name `lo` and the loopback ICMP measurement have independent evaluations.

Routing analysis covers the captured IPv4 main table. It reports the presence or
absence of a recognized unicast default route, multiple default routes, and special
default route types. Route evidence includes the reported interface, gateway and
metric where available. Gatewayless routes can be intentional. The routing summary
is checked against the captured rows and its corroborated interface can be compared
with the optional local address inventory. The two sections can reflect different
network states. IPv6 routes, routing policy, other tables and multipath selection
are outside this snapshot's routing analysis. The observations leave route
selection and gateway reachability undetermined.

The report's `conclusions` link compatible findings by their `finding_id`.
Correlation covers the captured IPv4 default route and its reported link state,
the IPv4 loopback probe and its address assignment, same-name system lookup
and DNS results, and loss and errors from one ICMP measurement. Each conclusion
records the scope of its evidence. Separately collected sections can describe
different network states. An empty `conclusions` field leaves network health
undetermined.

The analysis ruleset version is `0.9.0` (`AnalysisReport.ruleset_version`). It contains
38 analysis rules (SYS, NET, DNS, LINK, SEC, IFACE, IP and ROUTE) and four correlation
rules. Interface counters are cumulative, so one snapshot does not show a current
error or drop rate. A listening socket does not show external reachability, firewall
behaviour or a vulnerability. The system lookup (`getent`, NSS) and the DNS query
(`dig`) are reported separately. Loopback configuration is recognized from the
interface name `lo`. The IPv4 loopback correlation requires an observed IPv4
ping destination. DNS correlation compares names without regard to ASCII case
and retains the original spelling in the evidence.

`network_diagnostic.snapshot.serialization.snapshot_to_dict()` returns a snapshot as
JSON-compatible Python containers (schema versions 1 and 2); it does not write files.
Schema 2 includes `address_family` (4 or 6) in a ping value when ping reports a
numeric destination. An unknown family leaves the field absent. Schema 1 keeps
its existing fields. The legacy `icmp_errors` counter records ping summary
error events, which may include local errors. Distinct lost probes are counted
from sent packets and Echo Replies. A stopped NetworkManager is collected as
`UNAVAILABLE / dependency_unavailable`, separately from a missing `nmcli`.

`AnalysisReport` is a Python object and has no serialization or JSON contract yet.

### Finding identity

An `AnalysisReport` uses four kinds of identifiers:

- `rule_id` (for example `DNS_008`) names an analysis rule. It is stable within a
  ruleset version.
- `finding_id` is a reference inside one report. Conclusions use it in
  `supporting_findings`. It is deterministic for the same snapshot, but it may contain
  list positions, so it is not comparable between reports.
- `finding.key` is a `FindingKey(rule_id, target, discriminator)` and is the semantic
  identity of a finding. Import it from `network_diagnostic.diagnostic_analysis.models`. `target` is the evaluated target exactly as the rule reports
  it: an interface name, a snapshot operation such as `ping.gateway` or
  `dns.addresses:<host>`, a socket `protocol:address:port`, `ipv4` for the routing
  table, or `None` for a snapshot-level finding. `discriminator` separates several
  findings of one rule for one target. The values are the collection issue code for
  SYS_001 to SYS_004, `no_nameserver` or `nameserver_limit` for DNS_004, and `ipv4`
  or `ipv6` for DNS_008. It is `None` for every other rule.
- `evidence` holds the validated snapshot observations that the finding is based on.

The key is unique within a report and is compared by exact field equality. It is not
converted to a digest, ordered or canonicalised. Python's `hash()` of a key is
process-local and must not be stored or compared between processes. Its value depends only on the rule and the observed
target. List positions, rule order, measured values, severity and texts do not
change it. The same snapshot gives the same keys in every run and Python process.
Reordering or adding unrelated interfaces, sockets, pings or address lookups with
distinct targets does not change the keys of other findings. Keys can be used as
dictionary keys. They are not orderable, so code that sorts them needs an explicit sort key.

A key is not the identity of a physical device, process, socket instance, machine
or boot. A renamed interface gets a new key. Two systems with an interface of the
same name give equal keys. Address texts are kept as reported, so `[::]` and `::`
are different targets. Keys are comparable between reports only for the same
`ruleset_version`. A key contains the same data as `finding.target`, such as
interface names, requested host names and socket addresses, so it is not anonymous.
A socket whose protocol contains `:` gets no target, because the joined target
would be ambiguous.

In this example, two address lookups are analysed in both orders. The report-local
`finding_id` follows the list position. The key stays the same. Only the DNS_008 findings
are shown, and `...` marks evidence lines left out:

```python
report = analyze_snapshot(snapshot)
for finding in report.findings:
    if finding.rule_id == "DNS_008":
        print(finding.finding_id, finding.key)
        for item in finding.evidence:
            print("   ", item.field, "=", item.value)
```

```text
# dns_addresses = (a.example, b.example)
DNS_008.1.ipv6 FindingKey(rule_id='DNS_008', target='dns.addresses:a.example', discriminator='ipv6')
    collection_status = completed
    ipv6.execution_status = completed
    ipv6.address_count = 0
DNS_008.2.ipv4 FindingKey(rule_id='DNS_008', target='dns.addresses:b.example', discriminator='ipv4')
    ...
# dns_addresses = (b.example, a.example)
DNS_008.1.ipv4 FindingKey(rule_id='DNS_008', target='dns.addresses:b.example', discriminator='ipv4')
    ...
DNS_008.2.ipv6 FindingKey(rule_id='DNS_008', target='dns.addresses:a.example', discriminator='ipv6')
    ...
```

## Development and Testing

```bash
python -m pip install -r requirements-dev.txt
python -m pip install -e .
python -m pytest
```

GitHub Actions provides automated testing, coverage checks, package validation and dependency security auditing.

## Project Status

The project is under active development.

- Diagnostic collection engine — Implemented
- Security hardening — Implemented
- Structured diagnostic snapshots — Implemented
- Diagnostic analysis engine and correlation — Implemented for the scope above (ruleset 0.9.0)
- Repair recommendations — Planned
- Analysis report serialization — Planned
- Graphical user interface — Planned
- Version 1.0 release — Planned

## Roadmap

1. Complete the diagnostic analysis engine.
2. Expand evidence-based problem identification.
3. Develop a graphical user interface.
4. Improve compatibility across Linux distributions.
5. Prepare the first stable release.

## Privacy and Limitations

Diagnostics may generate external ICMP and DNS traffic. Analysis itself runs no
commands and sends nothing. Exported snapshots and analysis reports may contain
sensitive network information: local IPv4 and IPv6 addresses (an EUI-64 IPv6 address
can reveal a MAC address), the gateway, DNS servers, listening addresses and ports,
looked-up addresses and, in a report, the kernel release, distribution and
architecture. The hostname, NetworkManager connection names and resolver search
domains are not turned into analysis evidence.

Linux compatibility: automated tests use recorded and synthetic command output. The
only live CI environment is the GitHub Ubuntu 24.04 runner. Debian, Ubuntu, Linux Mint
and RHEL-family distributions have not been accepted on live installations yet.
Interface status is read only from NetworkManager; systemd-networkd, Netplan and
ifupdown configuration is not read, although kernel interface state, addresses and
routes are collected on any system with iproute2. Routing covers the IPv4 main table
only. A ping that cannot run, for example without an IPv4 route, is reported as a
technical collection failure.

The application assists with network troubleshooting but does not guarantee network security or identify every possible network problem.
