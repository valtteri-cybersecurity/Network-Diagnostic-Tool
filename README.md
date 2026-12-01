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
- Structured diagnostic snapshots and JSON export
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
- Python 3.11 or newer
- Standard Linux networking utilities
- NetworkManager for NetworkManager-specific diagnostics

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

## Usage

Start the current command-line interface:

```bash
network-diagnostic
```

## Architecture

The application separates the user interface, service layer, diagnostic engine and system-level operations.

This architecture allows new user interfaces to reuse the existing diagnostic and analysis functionality independently of the CLI.

### Python analysis API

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
undetermined. The application currently exports snapshots to JSON. Analysis
reports are available through the Python API.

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
- Diagnostic analysis engine — In development
- Graphical user interface — Planned
- Version 1.0 release — Planned

## Roadmap

1. Complete the diagnostic analysis engine.
2. Expand evidence-based problem identification.
3. Develop a graphical user interface.
4. Improve compatibility across Linux distributions.
5. Prepare the first stable release.

## Privacy and Limitations

Diagnostics may generate external ICMP and DNS traffic. Exported diagnostic data may contain sensitive network information.

The application assists with network troubleshooting but does not guarantee network security or identify every possible network problem.
