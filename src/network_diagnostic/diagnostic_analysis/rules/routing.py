"""Observations of the captured IPv4 main table and its route summary."""

from network_diagnostic.diagnostic_analysis.context import (
    AnalysisContext, Availability, availability_reason_code, field_availability, is_field_usable,
    result_availability,
)
from network_diagnostic.diagnostic_analysis.evidence import (
    ROUTING_TARGET, collection_evidence, default_route_counts_evidence, default_route_evidence,
    local_interface_inventory_evidence, local_interface_presence_evidence, routing_evidence,
)
from network_diagnostic.diagnostic_analysis.models import (
    DiagnosticFinding, EvaluationReasonCode, EvaluationStatus, NOT_APPLICABLE_REASON_CODES, RuleEvaluation,
    RuleResult, Severity,
)
from network_diagnostic.diagnostic_analysis.route_observations import ipv4_default_routes

INAPPLICABLE = (Availability.NOT_PRESENT, Availability.NOT_REQUESTED, Availability.UNSUPPORTED)
UNCLASSIFIED = "Some IPv4 main-table lines could not be classified for this observation."
SUMMARY_UNAVAILABLE = "The routing summary has no usable interface and gateway pair."


def _result(rule_id, status, reason, reason_code=None):
    """One evaluation; reason_code is required for INSUFFICIENT_DATA and NOT_APPLICABLE."""
    return RuleResult(evaluations=(RuleEvaluation(rule_id, status, ROUTING_TARGET, reason, reason_code),))


def _matched(rule_id, title, description, evidence, severity=Severity.INFO):
    finding = DiagnosticFinding(
        finding_id=rule_id + "." + ROUTING_TARGET, rule_id=rule_id, category="routing",
        severity=severity, title=title, description=description, evidence=evidence, target=ROUTING_TARGET,
    )
    return RuleResult(
        evaluations=(RuleEvaluation(rule_id, EvaluationStatus.MATCHED, ROUTING_TARGET),), findings=(finding,),
    )


def _missing_routes_code(result):
    """Why no routes were captured: the availability of the routes part, or INCOMPLETE_DATA."""
    availability = field_availability(result, "routes")
    if availability is Availability.OBSERVED or availability is Availability.PARTIAL:
        # The part was collected but holds no rows.
        return EvaluationReasonCode.INCOMPLETE_DATA
    code = availability_reason_code(availability)
    if code in NOT_APPLICABLE_REASON_CODES:
        # A part that is not requested or supported inside a collected result.
        return EvaluationReasonCode.INCOMPLETE_DATA
    return code


def _missing_routes(rule_id, result):
    availability = result_availability(result)
    if availability in INAPPLICABLE:
        return _result(
            rule_id, EvaluationStatus.NOT_APPLICABLE, "IPv4 route collection was not applicable.",
            availability_reason_code(availability),
        )
    return _result(
        rule_id, EvaluationStatus.INSUFFICIENT_DATA, "No usable IPv4 main-table rows were captured.",
        _missing_routes_code(result),
    )


def _row_evidence(result, routes, rows):
    items = list(collection_evidence(result) + default_route_counts_evidence(routes))
    for row in rows:
        items.extend(default_route_evidence(row))
    return tuple(items)


def evaluate_ipv4_default_present(context: AnalysisContext) -> RuleResult:
    rule_id = "ROUTE_001"
    result = context.snapshot.routing
    routes = ipv4_default_routes(result)
    if routes is None:
        return _missing_routes(rule_id, result)
    if routes.unicast:
        return _matched(
            rule_id, "IPv4 unicast default route observed",
            "The captured IPv4 main table lists a unicast default route. The evidence describes one listed route.",
            _row_evidence(result, routes, routes.unicast[:1]),
        )
    if not routes.complete:
        return _result(rule_id, EvaluationStatus.INSUFFICIENT_DATA, UNCLASSIFIED, EvaluationReasonCode.INCOMPLETE_DATA)
    return _result(rule_id, EvaluationStatus.NOT_MATCHED, "The captured IPv4 main table lists no unicast default route.")


def evaluate_ipv4_default_absent(context: AnalysisContext) -> RuleResult:
    rule_id = "ROUTE_002"
    result = context.snapshot.routing
    routes = ipv4_default_routes(result)
    if routes is None:
        return _missing_routes(rule_id, result)
    if routes.unicast:
        return _result(rule_id, EvaluationStatus.NOT_MATCHED, "A unicast default route was observed.")
    if not routes.complete:
        return _result(rule_id, EvaluationStatus.INSUFFICIENT_DATA, UNCLASSIFIED, EvaluationReasonCode.INCOMPLETE_DATA)
    return _matched(
        rule_id, "No IPv4 unicast default route observed",
        "The captured IPv4 main table lists no unicast default route. This can be an intentional configuration.",
        _row_evidence(result, routes, ()),
    )


def evaluate_multiple_ipv4_defaults(context: AnalysisContext) -> RuleResult:
    rule_id = "ROUTE_003"
    result = context.snapshot.routing
    routes = ipv4_default_routes(result)
    if routes is None:
        return _missing_routes(rule_id, result)
    if len(routes.unicast) > 1:
        return _matched(
            rule_id, "Multiple IPv4 unicast default routes observed",
            "The captured IPv4 main table lists multiple unicast default routes. Route selection depends on "
            "the routing policy and traffic being considered.",
            _row_evidence(result, routes, routes.unicast),
        )
    if not routes.complete:
        return _result(rule_id, EvaluationStatus.INSUFFICIENT_DATA, UNCLASSIFIED, EvaluationReasonCode.INCOMPLETE_DATA)
    return _result(rule_id, EvaluationStatus.NOT_MATCHED, "Fewer than two unicast default routes were observed.")


def _has_summary_fields(result):
    return is_field_usable(result, "interface") and is_field_usable(result, "gateway")


def _matching_route(result, routes):
    for route in routes.unicast:
        if route.interface == result.value.interface and route.gateway == result.value.gateway:
            return route
    return None


def evaluate_ipv4_route_summary(context: AnalysisContext) -> RuleResult:
    rule_id = "ROUTE_004"
    result = context.snapshot.routing
    routes = ipv4_default_routes(result)
    if routes is None:
        return _missing_routes(rule_id, result)
    if not _has_summary_fields(result):
        return _result(rule_id, EvaluationStatus.INSUFFICIENT_DATA, SUMMARY_UNAVAILABLE, EvaluationReasonCode.INCOMPLETE_DATA)
    if _matching_route(result, routes) is not None:
        return _result(rule_id, EvaluationStatus.NOT_MATCHED, "A listed default route agrees with the routing summary.")
    if not routes.complete:
        return _result(rule_id, EvaluationStatus.INSUFFICIENT_DATA, UNCLASSIFIED, EvaluationReasonCode.INCOMPLETE_DATA)
    if result.value.interface is None and result.value.gateway is None:
        if not routes.unicast:
            return _result(
                rule_id, EvaluationStatus.NOT_APPLICABLE, "No unicast default route or summary was reported.",
                EvaluationReasonCode.NO_SUBJECT,
            )
        return _result(rule_id, EvaluationStatus.INSUFFICIENT_DATA, SUMMARY_UNAVAILABLE, EvaluationReasonCode.INCOMPLETE_DATA)
    items = list(_row_evidence(result, routes, routes.unicast))
    for item in routing_evidence(result):
        if item.field in ("interface", "gateway"):
            items.append(item)
    return _matched(
        rule_id, "IPv4 route summary differs from captured default routes",
        "The routing summary's interface and gateway pair has no counterpart among the captured IPv4 "
        "unicast default routes in the main table. These values were collected separately and may reflect "
        "different network states; this difference does not establish a routing failure.",
        tuple(items),
    )


def evaluate_ipv4_route_interface(context: AnalysisContext) -> RuleResult:
    rule_id = "ROUTE_005"
    addresses = context.snapshot.local_addresses
    addresses_availability = result_availability(addresses)
    if addresses_availability in INAPPLICABLE:
        return _result(
            rule_id, EvaluationStatus.NOT_APPLICABLE, "Local address collection was not applicable.",
            availability_reason_code(addresses_availability),
        )
    result = context.snapshot.routing
    routes = ipv4_default_routes(result)
    if routes is None:
        return _missing_routes(rule_id, result)
    if routes.complete and not routes.unicast:
        return _result(
            rule_id, EvaluationStatus.NOT_APPLICABLE, "No unicast default route was observed.",
            EvaluationReasonCode.NO_SUBJECT,
        )
    if not _has_summary_fields(result):
        return _result(rule_id, EvaluationStatus.INSUFFICIENT_DATA, SUMMARY_UNAVAILABLE, EvaluationReasonCode.INCOMPLETE_DATA)
    route = _matching_route(result, routes)
    if route is None:
        return _result(
            rule_id, EvaluationStatus.INSUFFICIENT_DATA, "No listed route confirms the summary interface.",
            EvaluationReasonCode.INCONSISTENT_DATA,
        )
    presence = local_interface_presence_evidence(addresses, route.interface)
    if presence is None:
        return _result(
            rule_id, EvaluationStatus.INSUFFICIENT_DATA, "No complete local interface inventory was captured.",
            EvaluationReasonCode.INCOMPLETE_DATA,
        )
    if presence.value:
        return _result(rule_id, EvaluationStatus.NOT_MATCHED, "The local address inventory lists the route interface.")
    items = _row_evidence(result, routes, (route,))
    items += collection_evidence(addresses) + local_interface_inventory_evidence(addresses) + (presence,)
    return _matched(
        rule_id, "IPv4 route interface absent from local address inventory",
        "The interface named by the captured route is absent from the local address inventory. "
        "The sections were collected independently and may describe different network states.",
        items,
    )


def evaluate_ipv4_special_defaults(context: AnalysisContext) -> RuleResult:
    rule_id = "ROUTE_006"
    result = context.snapshot.routing
    routes = ipv4_default_routes(result)
    if routes is None:
        return _missing_routes(rule_id, result)
    if routes.special:
        return _matched(
            rule_id, "Special IPv4 default route type observed",
            "The captured IPv4 main table lists a blackhole, unreachable, prohibit or throw default route. "
            "The evidence records the listed types and does not establish which traffic uses them.",
            _row_evidence(result, routes, routes.special),
        )
    if not routes.complete:
        return _result(rule_id, EvaluationStatus.INSUFFICIENT_DATA, UNCLASSIFIED, EvaluationReasonCode.INCOMPLETE_DATA)
    return _result(rule_id, EvaluationStatus.NOT_MATCHED, "No supported special default route type was observed.")
