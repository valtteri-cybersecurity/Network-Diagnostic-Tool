"""Diagnostic snapshot and its collection results."""

import math
from dataclasses import dataclass, fields
from datetime import datetime, timezone
from typing import Generic, Optional, TypeVar
from uuid import UUID

from network_diagnostic.common.models import ExecutionStatus
from network_diagnostic.common.validation import is_valid_dns_target_structure
from network_diagnostic.diagnostics.dns.models import (
    AddressFamilyResult, DnsAddressResult, DnsConfiguration, DnsLatencyResult, DnsQueryResult,
    LatencyAnalysis, LinkDnsServers,
)
from network_diagnostic.diagnostics.icmp.models import PacketLossStatus, PingResult
from network_diagnostic.diagnostics.interfaces.models import (
    InterfaceAddresses, InterfaceStatistics, InterfaceStatisticsReport, LocalAddress,
    LocalIpConfiguration, NetworkInterface, TrafficCounters,
)
from network_diagnostic.diagnostics.routing.models import RoutingSnapshot
from network_diagnostic.diagnostics.sockets.models import ListeningSocket
from network_diagnostic.diagnostics.system.models import SystemInfo, SystemInfoIssue
from network_diagnostic.snapshot.section_validation import (
    MAX_SAFE_INTEGER, validate_dns_addresses_value, validate_dns_configuration_value,
    validate_dns_latency_value, validate_dns_query_value, validate_interface_statistics_value,
    validate_interfaces_value, validate_local_addresses_value, validate_ping_value,
    validate_routing_value, validate_sockets_value,
)
from network_diagnostic.snapshot.status import (
    ADDRESS_FAMILY_FIELDS, COLLECTION_ISSUE_MESSAGES, COLLECTION_SOURCES, CollectionStatus,
    DNS_CONFIGURATION_FIELDS, INTERFACE_STATISTICS_FIELDS, LOCAL_ADDRESS_FIELDS, PING_TARGETS,
    ROUTING_FIELDS, STATUS_ISSUE_CODES,
)

# Largest accepted snapshot time budget in seconds (phase 14C.3). The default
# request has a theoretical worst case of about 200 s of command timeouts plus
# cleanup; 600 s leaves room for that and bounds an interactive collection.
MAX_SNAPSHOT_TIME_BUDGET_SECONDS = 600
_T = TypeVar("_T")


def is_valid_time_budget(value: object) -> bool:
    """Accept an int or float that is finite, above 0 and at most the maximum.

    Only exact int and float values are accepted, so booleans and numeric
    subclasses (which the export would reject) are refused. Comparing before
    any float conversion also rejects NaN, infinities and very large integers.
    """
    if type(value) not in (int, float):
        return False
    return 0 < value <= MAX_SNAPSHOT_TIME_BUDGET_SECONDS


def _validate_utc(value: datetime) -> None:
    # Only datetime.timezone.utc: a zero offset alone also matches zones such as
    # Europe/London in winter, which are not UTC.
    if type(value) is not datetime or value.tzinfo is not timezone.utc:
        raise ValueError("timestamps must be timezone-aware UTC datetimes")


def _validate_duration(value: float) -> None:
    if type(value) not in (int, float):
        raise ValueError("duration must be a finite non-negative number")
    try:
        valid = math.isfinite(value) and value >= 0
        if type(value) is int and value > MAX_SAFE_INTEGER:
            valid = False
    except OverflowError:
        valid = False
    if not valid:
        raise ValueError("duration must be a finite non-negative number")


@dataclass
class CollectionIssue:
    """Controlled collection error, without command output or exception objects."""

    code: str
    message: str
    field: Optional[str] = None

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        """Recheck mutable metadata; invalid model contracts raise ValueError."""
        if type(self.code) is not str or self.code not in COLLECTION_ISSUE_MESSAGES:
            raise ValueError("unknown collection issue code")
        if type(self.message) is not str or self.message != COLLECTION_ISSUE_MESSAGES[self.code]:
            raise ValueError("collection issue message must match its controlled code")
        if self.field is not None and (
            type(self.field) is not str
            or self.field not in ROUTING_FIELDS + ADDRESS_FAMILY_FIELDS + LOCAL_ADDRESS_FIELDS
            + DNS_CONFIGURATION_FIELDS + INTERFACE_STATISTICS_FIELDS
        ):
            raise ValueError("collection issue field must name a routing field or an address family")


@dataclass
class CollectionResult(Generic[_T]):
    """Caller-owned result envelope; values are not copied or deeply frozen.

    COMPLETED has a value and no issues. PARTIAL has a value and identified
    failed fields. All other statuses have no value and explanatory issues.
    Empty collections, zero and False are values, not missing observations.

    Attempted operations have all three timing fields; NOT_COLLECTED and
    UNSUPPORTED have none. UNAVAILABLE permits either complete timing or none.
    Wall-clock timestamps may reverse when the system clock changes; duration
    is supplied independently from a monotonic clock and is never inferred.

    Target checks enforce only bounded, non-option ASCII structure. A future
    collector must also use the existing semantic hostname/IP validation.
    """

    operation_id: str
    source: str
    target: Optional[str]
    status: CollectionStatus
    value: Optional[_T] = None
    issues: tuple[CollectionIssue, ...] = ()
    started_at: Optional[datetime] = None
    finished_at: Optional[datetime] = None
    duration_seconds: Optional[float] = None

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        """Validate the envelope and its non-None value against the operation kind."""
        if not isinstance(self.status, CollectionStatus):
            raise ValueError("status must be a CollectionStatus")
        if type(self.operation_id) is not str:
            raise ValueError("operation_id must identify a supported diagnostic operation")
        if self.operation_id in (
            "routing", "interfaces", "listening_sockets", "local_addresses", "dns_configuration",
            "interface_statistics",
        ):
            kind = self.operation_id
            if self.target is not None:
                raise ValueError("local diagnostic operations have no target")
        elif self.operation_id.startswith("ping."):
            kind = "ping"
            if type(self.target) is not str or self.target not in PING_TARGETS or self.operation_id != f"ping.{self.target}":
                raise ValueError("ping operation_id and predefined target must match")
        else:
            if not is_valid_dns_target_structure(self.target):
                raise ValueError("DNS target must have bounded non-option ASCII structure")
            if self.operation_id in ("dns.query", "dns.latency"):
                kind = self.operation_id
            elif self.operation_id == f"dns.addresses:{self.target}":
                kind = "dns.addresses"
            else:
                raise ValueError("operation_id must identify a supported diagnostic operation")
        if type(self.source) is not str or self.source != COLLECTION_SOURCES[kind]:
            raise ValueError("source must match the diagnostic operation")
        if not isinstance(self.issues, tuple):
            raise ValueError("issues must be a tuple of CollectionIssue objects")
        for issue in self.issues:
            if not isinstance(issue, CollectionIssue):
                raise ValueError("issues must be a tuple of CollectionIssue objects")
        seen_issues = set()
        for issue in self.issues:
            issue.validate()
            # Unique (code, field) pairs bound the tuple by the allowed codes
            # times the allowed fields of the operation; no global limit needed.
            if (issue.code, issue.field) in seen_issues:
                raise ValueError("duplicate collection issues are not allowed")
            seen_issues.add((issue.code, issue.field))
            if issue.code not in STATUS_ISSUE_CODES[self.status]:
                raise ValueError("collection issue code contradicts collection status")
            if issue.field is not None:
                if kind == "routing" and issue.field in ROUTING_FIELDS:
                    pass
                elif kind == "dns.addresses" and issue.field in ADDRESS_FAMILY_FIELDS:
                    pass
                elif kind == "local_addresses" and issue.field in LOCAL_ADDRESS_FIELDS:
                    pass
                elif kind == "dns_configuration" and issue.field in DNS_CONFIGURATION_FIELDS:
                    pass
                elif kind == "interface_statistics" and issue.field in INTERFACE_STATISTICS_FIELDS:
                    pass
                else:
                    raise ValueError("issue fields are defined only for routing fields and address families")
            if self.status is CollectionStatus.PARTIAL and issue.field is None:
                raise ValueError("partial results must identify failed fields")
        if self.status is CollectionStatus.COMPLETED:
            if self.value is None or self.issues:
                raise ValueError("completed results require a value and no issues")
        elif self.status is CollectionStatus.PARTIAL:
            if self.value is None or not self.issues:
                raise ValueError("partial results require a value and identified issues")
        elif self.value is not None or not self.issues:
            raise ValueError("unsuccessful or uncollected results require no value and explanatory issues")
        if self.value is not None:
            self._validate_value(kind)

        timing = (self.started_at, self.finished_at, self.duration_seconds)
        present_count = 0
        for value in timing:
            if value is not None:
                present_count += 1
        if present_count == 0:
            if self.status not in (
                CollectionStatus.UNAVAILABLE, CollectionStatus.UNSUPPORTED, CollectionStatus.NOT_COLLECTED,
            ):
                raise ValueError("attempted operations require all timing fields")
        else:
            if present_count != 3:
                raise ValueError("timing fields must be all present or all absent")
            if self.status in (CollectionStatus.UNSUPPORTED, CollectionStatus.NOT_COLLECTED):
                raise ValueError("unperformed operations must not have timing fields")
            _validate_utc(self.started_at)
            _validate_utc(self.finished_at)
            _validate_duration(self.duration_seconds)

    def _validate_value(self, kind: str) -> None:
        """Validate the observation against its operation, never transforming it."""
        if kind == "routing":
            validate_routing_value(self.value, self.status, self.issues)
        elif kind == "interfaces":
            validate_interfaces_value(self.value)
        elif kind == "listening_sockets":
            validate_sockets_value(self.value)
        elif kind == "local_addresses":
            validate_local_addresses_value(self.value, self.status, self.issues)
        elif kind == "dns_configuration":
            validate_dns_configuration_value(self.value, self.status, self.issues)
        elif kind == "interface_statistics":
            validate_interface_statistics_value(self.value, self.status, self.issues)
        elif kind == "ping":
            validate_ping_value(self.value, self.target)
        elif kind == "dns.query":
            validate_dns_query_value(self.value, self.target)
        elif kind == "dns.latency":
            validate_dns_latency_value(self.value, self.target)
        else:
            validate_dns_addresses_value(self.value, self.target, self.status, self.issues)


def _validate_snapshot_section(result, operation_id, value_type, item_type=None) -> None:
    if not isinstance(result, CollectionResult):
        raise ValueError("snapshot sections must be CollectionResult objects")
    result.validate()
    if result.operation_id != operation_id:
        raise ValueError("snapshot section has the wrong operation_id")
    if result.value is not None:
        if not isinstance(result.value, value_type):
            raise ValueError("snapshot section has the wrong observation type")
        if item_type is not None:
            for item in result.value:
                if not isinstance(item, item_type):
                    raise ValueError("snapshot list contains the wrong observation type")


@dataclass
class DiagnosticSnapshot:
    """Schema 1 observations over a collection interval, independent of any UI.

    UUID4 identifiers, UTC timestamps and monotonic durations are supplied by
    the caller, never generated by constructing this model. Wall-clock times
    may reverse. Results preserve requested order; targets must be unique.

    This is a mutable, caller-owned model, with no automatic defensive copies.
    A future collector must detach legacy results. A future serializer must
    revalidate the envelope and nested observation payloads, return fresh
    primitive containers, and reject non-finite measurements. Its explicit
    allowlist excludes legacy errors, raw_output, stdout/stderr, arguments,
    analysis fields and service-name guesses. This class is not an exporter,
    executable action or proof of deep immutability/integrity.
    """

    schema_version: int
    snapshot_id: str
    started_at: datetime
    finished_at: datetime
    duration_seconds: float
    routing: CollectionResult[RoutingSnapshot]
    interfaces: CollectionResult[list[NetworkInterface]]
    listening_sockets: CollectionResult[list[ListeningSocket]]
    pings: tuple[CollectionResult[PingResult], ...]
    dns_query: CollectionResult[DnsQueryResult]
    dns_latency: CollectionResult[DnsLatencyResult]
    dns_addresses: tuple[CollectionResult[DnsAddressResult], ...]
    # Optional local observation. It is not part of the schema 1 JSON export.
    system_info: SystemInfo | None = None
    # Requested shared time budget in seconds, or None for no budget, and
    # whether any operation was not started or was stopped because it ran out.
    time_budget_seconds: float | None = None
    time_budget_exhausted: bool = False
    # Local interface addresses (phase 14C.4). None in snapshots built by older
    # code; the collector always fills it. Not part of the schema 1 JSON export.
    local_addresses: CollectionResult[LocalIpConfiguration] | None = None
    # Local DNS configuration (phase 14C.5); same convention as local_addresses.
    dns_configuration: CollectionResult[DnsConfiguration] | None = None
    # Interface link details and counters (phase 14C.6); same convention.
    interface_statistics: CollectionResult[InterfaceStatisticsReport] | None = None

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        """Recheck schema and section contracts without reinterpreting observations."""
        if type(self.schema_version) is not int or self.schema_version != 1:
            raise ValueError("snapshot schema_version must be 1")
        if type(self.snapshot_id) is not str:
            raise ValueError("snapshot_id must be a canonical UUID4 string")
        try:
            identifier = UUID(self.snapshot_id)
        except ValueError as error:
            raise ValueError("snapshot_id must be a canonical UUID4 string") from error
        if identifier.version != 4 or str(identifier) != self.snapshot_id:
            raise ValueError("snapshot_id must be a canonical UUID4 string")
        _validate_utc(self.started_at)
        _validate_utc(self.finished_at)
        _validate_duration(self.duration_seconds)
        _validate_snapshot_section(self.routing, "routing", RoutingSnapshot)
        _validate_snapshot_section(self.interfaces, "interfaces", list, NetworkInterface)
        _validate_snapshot_section(self.listening_sockets, "listening_sockets", list, ListeningSocket)
        _validate_snapshot_section(self.dns_query, "dns.query", DnsQueryResult)
        _validate_snapshot_section(self.dns_latency, "dns.latency", DnsLatencyResult)
        if self.local_addresses is not None:
            _validate_snapshot_section(self.local_addresses, "local_addresses", LocalIpConfiguration)
        if self.dns_configuration is not None:
            _validate_snapshot_section(self.dns_configuration, "dns_configuration", DnsConfiguration)
        if self.interface_statistics is not None:
            _validate_snapshot_section(self.interface_statistics, "interface_statistics", InterfaceStatisticsReport)
        if self.time_budget_seconds is not None and not is_valid_time_budget(self.time_budget_seconds):
            raise ValueError("time_budget_seconds must be None or a valid time budget")
        if type(self.time_budget_exhausted) is not bool:
            raise ValueError("time_budget_exhausted must be a bool")
        if self.time_budget_exhausted and self.time_budget_seconds is None:
            raise ValueError("a snapshot without a time budget cannot exhaust it")
        if self.system_info is not None and type(self.system_info) is not SystemInfo:
            raise ValueError("system_info must be SystemInfo or None")
        if self.system_info is not None:
            self.system_info.validate()
        for results, kind, value_type in (
            (self.pings, "ping", PingResult),
            (self.dns_addresses, "dns.addresses", DnsAddressResult),
        ):
            if not isinstance(results, tuple) or len(results) > 4:
                raise ValueError("snapshot target groups must be tuples with at most four results")
            targets = []
            for result in results:
                if not isinstance(result, CollectionResult):
                    raise ValueError("snapshot target groups must contain CollectionResult objects")
                if kind == "ping":
                    operation_id = f"ping.{result.target}"
                else:
                    operation_id = f"dns.addresses:{result.target}"
                _validate_snapshot_section(result, operation_id, value_type)
                if result.target in targets:
                    raise ValueError("snapshot target groups must not contain duplicate targets")
                targets.append(result.target)


# Bound the whole graph, including legacy metadata omitted from JSON export.
# Count repeated references as separate visits so aliasing cannot amplify work.
_MAX_DEPTH = 16
_MAX_NODES = 250_000
_MAX_TEXT_CHARACTERS = 16 * 1024 * 1024


def _snapshot_model_fields() -> dict:
    by_type = {}
    for model in (
        DiagnosticSnapshot, CollectionResult, CollectionIssue, SystemInfo, SystemInfoIssue,
        AddressFamilyResult, DnsAddressResult, DnsConfiguration, DnsLatencyResult,
        DnsQueryResult, LatencyAnalysis, LinkDnsServers, PingResult,
        InterfaceAddresses, InterfaceStatistics, InterfaceStatisticsReport,
        LocalAddress, LocalIpConfiguration, NetworkInterface, TrafficCounters,
        RoutingSnapshot, ListeningSocket,
    ):
        names = set()
        for field in fields(model):
            names.add(field.name)
        by_type[id(model)] = names
    return by_type


_MODEL_FIELDS = _snapshot_model_fields()
_ATOMIC_TYPE_IDS = {id(type(None)), id(bool), id(float), id(CollectionStatus), id(ExecutionStatus), id(PacketLossStatus)}


def _copy_snapshot_for_analysis(snapshot: DiagnosticSnapshot) -> DiagnosticSnapshot:
    """Copy exact model types and built-in containers without invoking copy hooks."""
    if type(snapshot) is not DiagnosticSnapshot:
        raise ValueError("snapshot must be a DiagnosticSnapshot")

    remaining_nodes = _MAX_NODES
    remaining_text = _MAX_TEXT_CHARACTERS

    def copy_value(value, depth):
        nonlocal remaining_nodes, remaining_text
        remaining_nodes -= 1
        if remaining_nodes < 0 or depth > _MAX_DEPTH:
            raise ValueError("snapshot exceeds analysis structure limits")

        kind = type(value)
        if id(kind) in _ATOMIC_TYPE_IDS:
            return value
        if kind is datetime:
            _validate_utc(value)
            return value
        if kind is int:
            if value.bit_length() > 64:
                raise ValueError("snapshot integer exceeds analysis size limit")
            return value
        if kind is str:
            remaining_text -= len(value)
            if remaining_text < 0:
                raise ValueError("snapshot exceeds analysis text limit")
            return value
        if kind is list or kind is tuple:
            if len(value) > remaining_nodes:
                raise ValueError("snapshot exceeds analysis structure limits")
            items = []
            for item in value:
                items.append(copy_value(item, depth + 1))
            if kind is tuple:
                return tuple(items)
            return items
        if kind is dict:
            if len(value) > remaining_nodes // 2:
                raise ValueError("snapshot exceeds analysis structure limits")
            result = {}
            for key, item in value.items():
                if type(key) is not str:
                    raise ValueError("snapshot mapping keys must be strings")
                result[copy_value(key, depth + 1)] = copy_value(item, depth + 1)
            return result
        names = _MODEL_FIELDS.get(id(kind))
        if names is None:
            raise ValueError("snapshot contains an unsupported field type")

        state = vars(value)
        if len(state) != len(names):
            raise ValueError("snapshot model has unexpected or missing fields")
        result = object.__new__(kind)
        for name, item in state.items():
            if type(name) is not str or name not in names:
                raise ValueError("snapshot model has unexpected fields")
            if kind is CollectionResult and name == "target" and item is not None and type(item) is not str:
                raise ValueError("collection target must be text or None")
            object.__setattr__(result, name, copy_value(item, depth + 1))
        if kind is LatencyAnalysis:
            if type(result.latency_ms) not in (int, float) or not math.isfinite(result.latency_ms) or result.latency_ms < 0:
                raise ValueError("legacy latency must be a finite non-negative number")
            if type(result.status) is not str:
                raise ValueError("legacy latency status must be text")
        return result

    try:
        return copy_value(snapshot, 0)
    except RuntimeError as error:
        raise ValueError("snapshot structure changed during capture") from error
