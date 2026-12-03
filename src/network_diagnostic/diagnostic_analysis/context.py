"""Owned observations and availability helpers for analysis."""

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

from network_diagnostic.diagnostic_analysis.models import EvaluationReasonCode
from network_diagnostic.snapshot.models import CollectionResult, DiagnosticSnapshot, _copy_snapshot_for_analysis
from network_diagnostic.snapshot.status import (
    COLLECTION_ISSUE_MESSAGES, CollectionStatus, SKIPPED_ISSUE_CODES, TIMEOUT_ISSUE_CODES,
)


class Availability(Enum):
    """Whether an observation can be used, and if not, why not.

    It refines CollectionStatus with the issue codes: NOT_COLLECTED does not
    tell a measurement that was not requested from one skipped by the time
    budget, and FAILED does not tell a denied permission from other failures.
    Only OBSERVED and PARTIAL hold usable data; every other member is a reason
    for missing data and never a negative network observation.
    """

    OBSERVED = "observed"
    PARTIAL = "partial"
    # The snapshot has no such operation: a section built by older code, or a
    # ping or address lookup target that was not part of the request.
    NOT_PRESENT = "not_present"
    NOT_REQUESTED = "not_requested"
    TIME_BUDGET_EXHAUSTED = "time_budget_exhausted"
    UNSUPPORTED = "unsupported"
    TIMEOUT = "timeout"
    # The command or file the observation needs is missing or not trusted.
    SOURCE_UNAVAILABLE = "source_unavailable"
    PERMISSION_DENIED = "permission_denied"
    DEPENDENCY_UNAVAILABLE = "dependency_unavailable"
    FAILED = "failed"


SOURCE_UNAVAILABLE_CODES = ("command_unavailable", "command_not_found", "command_untrusted", "file_missing")
PERMISSION_DENIED_CODES = ("command_permission_denied", "file_permission_denied")
UNSUPPORTED_CODES = ("unsupported_platform", "unsupported_operation")
AVAILABILITY_REASON_CODES = {
    Availability.NOT_PRESENT: EvaluationReasonCode.NOT_PRESENT,
    Availability.NOT_REQUESTED: EvaluationReasonCode.NOT_REQUESTED,
    Availability.UNSUPPORTED: EvaluationReasonCode.UNSUPPORTED,
    Availability.TIME_BUDGET_EXHAUSTED: EvaluationReasonCode.TIME_BUDGET_EXHAUSTED,
    Availability.TIMEOUT: EvaluationReasonCode.TIMEOUT,
    Availability.SOURCE_UNAVAILABLE: EvaluationReasonCode.SOURCE_UNAVAILABLE,
    Availability.PERMISSION_DENIED: EvaluationReasonCode.PERMISSION_DENIED,
    Availability.DEPENDENCY_UNAVAILABLE: EvaluationReasonCode.DEPENDENCY_UNAVAILABLE,
    Availability.FAILED: EvaluationReasonCode.COLLECTION_FAILED,
}
USABLE_STATUSES = (CollectionStatus.COMPLETED, CollectionStatus.PARTIAL)


@dataclass(frozen=True, init=False)
class AnalysisContext:
    """Own a validated observation graph and expose detached snapshots."""

    _snapshot: DiagnosticSnapshot
    _working: bool = field(init=False, repr=False, compare=False)

    def __init__(self, snapshot: DiagnosticSnapshot) -> None:
        owned = _copy_snapshot_for_analysis(snapshot)
        owned.validate()
        object.__setattr__(self, "_snapshot", owned)
        object.__setattr__(self, "_working", False)

    @classmethod
    def _for_rule(cls, snapshot: DiagnosticSnapshot) -> "AnalysisContext":
        """Expose a disposable working copy of the validated observations."""
        context = object.__new__(cls)
        object.__setattr__(context, "_snapshot", _copy_snapshot_for_analysis(snapshot))
        object.__setattr__(context, "_working", True)
        return context

    @property
    def snapshot(self) -> DiagnosticSnapshot:
        """Return the rule's working snapshot or a detached public view."""
        if self._working:
            return self._snapshot
        return _copy_snapshot_for_analysis(self._snapshot)


def _owned_context(context: AnalysisContext) -> AnalysisContext:
    """Pin the input of an analysis entry point, including a nested invocation."""
    if type(context) is not AnalysisContext:
        raise ValueError("context must be an AnalysisContext")
    if context._working:
        return AnalysisContext(context.snapshot)
    return context


def build_analysis_context(snapshot: DiagnosticSnapshot) -> AnalysisContext:
    """Validate the snapshot and return a context; invalid input raises ValueError."""
    return AnalysisContext(snapshot=snapshot)


def availability_of_code(code: str) -> Availability:
    """Map one controlled issue code to its availability; unknown codes raise ValueError."""
    if code == "not_requested":
        return Availability.NOT_REQUESTED
    if code in SKIPPED_ISSUE_CODES:
        return Availability.TIME_BUDGET_EXHAUSTED
    if code in UNSUPPORTED_CODES:
        return Availability.UNSUPPORTED
    if code in TIMEOUT_ISSUE_CODES:
        return Availability.TIMEOUT
    if code in SOURCE_UNAVAILABLE_CODES:
        return Availability.SOURCE_UNAVAILABLE
    if code in PERMISSION_DENIED_CODES:
        return Availability.PERMISSION_DENIED
    if code == "dependency_unavailable":
        return Availability.DEPENDENCY_UNAVAILABLE
    if code in COLLECTION_ISSUE_MESSAGES:
        return Availability.FAILED
    raise ValueError("unknown collection issue code")


def availability_reason_code(availability: Availability) -> EvaluationReasonCode:
    """The reason code of an unusable availability; OBSERVED and PARTIAL raise ValueError."""
    if availability not in AVAILABILITY_REASON_CODES:
        raise ValueError("an observed or partial availability has no reason code")
    return AVAILABILITY_REASON_CODES[availability]


def _attempted_codes(result: CollectionResult) -> list:
    """Issue codes of the parts that were attempted (not skipped by the budget)."""
    codes = []
    for issue in result.issues:
        if issue.code not in SKIPPED_ISSUE_CODES:
            codes.append(issue.code)
    return codes


def result_availability(result: Optional[CollectionResult]) -> Availability:
    """Availability of a whole operation; None means it is not in the snapshot.

    For UNAVAILABLE and FAILED results the attempted parts decide: when every
    attempted part has the same specific cause it is returned, mixed causes
    stay SOURCE_UNAVAILABLE or FAILED. The individual causes remain available
    through field_availability() and the issues.
    """
    if result is None:
        return Availability.NOT_PRESENT
    status = result.status
    if status is CollectionStatus.COMPLETED:
        return Availability.OBSERVED
    if status is CollectionStatus.PARTIAL:
        return Availability.PARTIAL
    if status is CollectionStatus.UNSUPPORTED:
        return Availability.UNSUPPORTED
    if status is CollectionStatus.TIMEOUT:
        return Availability.TIMEOUT
    if status is CollectionStatus.NOT_COLLECTED:
        for issue in result.issues:
            if issue.code == "not_requested":
                return Availability.NOT_REQUESTED
        return Availability.TIME_BUDGET_EXHAUSTED

    codes = _attempted_codes(result)
    if not codes:
        # Every part was skipped by the shared time budget, so no cause was
        # observed; do not default to a permission or dependency cause.
        return Availability.TIME_BUDGET_EXHAUSTED
    if status is CollectionStatus.UNAVAILABLE:
        for code in codes:
            if code != "dependency_unavailable":
                return Availability.SOURCE_UNAVAILABLE
        return Availability.DEPENDENCY_UNAVAILABLE
    for code in codes:
        if code not in PERMISSION_DENIED_CODES:
            return Availability.FAILED
    return Availability.PERMISSION_DENIED


def field_availability(result: Optional[CollectionResult], field: str) -> Availability:
    """Availability of one part of an operation.

    field is an issue field name of the operation (for example "gateway" or
    "routes" for routing, "ipv4" or "ipv6" for an address lookup). A part
    with its own issue gets the availability of that issue's code. A part
    without an issue is OBSERVED in a COMPLETED or PARTIAL result and shares
    the availability of the whole result otherwise.
    """
    if result is None:
        return Availability.NOT_PRESENT
    for issue in result.issues:
        if issue.field == field:
            return availability_of_code(issue.code)
    if result.status in USABLE_STATUSES:
        return Availability.OBSERVED
    return result_availability(result)


def is_usable(result: Optional[CollectionResult]) -> bool:
    """True when the result holds a validated value (COMPLETED or PARTIAL)."""
    return result is not None and result.status in USABLE_STATUSES


def is_field_usable(result: Optional[CollectionResult], field: str) -> bool:
    """True when the part was collected successfully and its value can be used."""
    return field_availability(result, field) is Availability.OBSERVED


def issue_codes(result: Optional[CollectionResult]) -> tuple:
    """The controlled issue codes of a result in their recorded order."""
    if result is None:
        return ()
    codes = []
    for issue in result.issues:
        codes.append(issue.code)
    return tuple(codes)


def ping_result(context: AnalysisContext, target: str) -> Optional[CollectionResult]:
    """The ping result of one predefined target, or None when it was not requested."""
    for result in context.snapshot.pings:
        if result.target == target:
            return result
    return None


def address_lookup_result(context: AnalysisContext, hostname: str) -> Optional[CollectionResult]:
    """The address lookup of one hostname, or None when it was not requested.

    Each hostname is a separate measurement; results are never combined.
    """
    for result in context.snapshot.dns_addresses:
        if result.target == hostname:
            return result
    return None


def operation_results(context: AnalysisContext) -> tuple:
    """Every CollectionResult of the snapshot in collection order.

    Optional sections that the snapshot does not have (None, built by older
    code) are left out; result_availability(None) reports them as NOT_PRESENT.
    """
    snapshot = context.snapshot
    results = [snapshot.routing, snapshot.interfaces, snapshot.listening_sockets]
    for optional in (snapshot.local_addresses, snapshot.dns_configuration, snapshot.interface_statistics):
        if optional is not None:
            results.append(optional)
    for result in snapshot.pings:
        results.append(result)
    results.append(snapshot.dns_query)
    results.append(snapshot.dns_latency)
    for result in snapshot.dns_addresses:
        results.append(result)
    return tuple(results)


def has_default_route(routing: CollectionResult) -> Optional[bool]:
    """Whether the IPv4 main routing table has a usable default route.

    True when a default route with an interface was selected, False when the
    routing table was read and has none (an empty table included), and None
    when this is unknown: the table or the interface could not be read. The
    collection reads only `ip -4 route` (main table): IPv6, policy routing and
    VRF routes are not covered, and False says nothing about them.
    """
    if not is_field_usable(routing, "routes") or not is_field_usable(routing, "interface"):
        return None
    if routing.value.routes is None:
        return None
    return routing.value.interface is not None
