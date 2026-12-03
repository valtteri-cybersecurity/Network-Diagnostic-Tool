"""Structured-model to plain-text presentation helpers."""

from datetime import datetime

from network_diagnostic.diagnostic_service import diagnostic_display_text
from network_diagnostic.snapshot.status import CollectionStatus

NOT_AVAILABLE = "Not available"
NOT_RUN = "No diagnostics run yet"


def safe_text(value) -> str:
    """Sanitize every diagnostic-originated value for an isolated plain-text widget."""
    if value is None:
        return "—"
    if type(value) is bool:
        if value:
            return "Yes"
        return "No"
    return diagnostic_display_text(str(value))


def safe_join(values, separator=", ") -> str:
    if values is None:
        return "—"
    parts = []
    for value in values:
        parts.append(safe_text(value))
    if not parts:
        return "None observed"
    return separator.join(parts)


def enum_text(value) -> str:
    if value is None:
        return "—"
    raw = getattr(value, "value", value)
    return safe_text(str(raw).replace("_", " ").title())


def timestamp_text(value: datetime | None) -> str:
    if value is None:
        return NOT_RUN
    return value.astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")


def duration_text(value) -> str:
    if value is None:
        return "—"
    seconds = float(value)
    if seconds < 60:
        return f"{seconds:.2f} s"
    minutes = int(seconds // 60)
    remainder = seconds - minutes * 60
    return f"{minutes} min {remainder:.1f} s"


def issue_codes(result) -> list[str]:
    """Return controlled issue codes as a new display list."""
    codes = []
    for issue in result.issues:
        codes.append(issue.code)
    return codes


def fallback(value, default="—"):
    if value is None:
        return default
    return value


def collection_results(snapshot):
    """Yield actual structured sections without parsing display strings."""
    if snapshot is None:
        return
    for result in (
        snapshot.routing, snapshot.interfaces, snapshot.listening_sockets,
        snapshot.local_addresses, snapshot.dns_configuration, snapshot.interface_statistics,
        snapshot.dns_query, snapshot.dns_latency,
    ):
        if result is not None:
            yield result
    for result in snapshot.pings:
        yield result
    for result in snapshot.dns_addresses:
        yield result


def has_partial_collection(snapshot) -> bool:
    if snapshot is None:
        return False
    for result in collection_results(snapshot):
        if result.status not in (CollectionStatus.COMPLETED, CollectionStatus.NOT_COLLECTED):
            return True
    return False


def evaluation_for_finding(report, finding):
    for evaluation in report.evaluations:
        if evaluation.rule_id == finding.rule_id and evaluation.target == finding.target:
            return evaluation
    return None


def collection_summary(snapshot) -> str:
    if snapshot is None:
        return NOT_RUN
    completed = 0
    partial = 0
    unavailable = 0
    total = 0
    for result in collection_results(snapshot):
        total += 1
        if result.status is CollectionStatus.COMPLETED:
            completed += 1
        elif result.status is CollectionStatus.NOT_COLLECTED:
            total -= 1
        elif result.status is CollectionStatus.PARTIAL:
            partial += 1
        else:
            unavailable += 1
    return f"{completed}/{total} completed · {partial} partial · {unavailable} unavailable/failed"
