"""Interface state and local address observations from two independent snapshot sections.

Each rule reads one section and evaluates interfaces in snapshot order. A kept
entry can establish a match even when other entries were rejected. A rejected
address can prevent ruling out a match on its interface. Findings cite the
matching link entry or the first matching address on each interface.
"""

from ipaddress import IPv4Network, IPv6Network, ip_address

from network_diagnostic.diagnostic_analysis.context import (
    AnalysisContext, Availability, availability_reason_code, is_usable, result_availability,
)
from network_diagnostic.diagnostic_analysis.evidence import interface_state_evidence, local_address_evidence
from network_diagnostic.diagnostic_analysis.models import (
    DiagnosticFinding, EvaluationReasonCode, EvaluationStatus, RuleEvaluation, RuleResult, Severity,
)

LINK_SECTION = "interface_statistics"
ADDRESS_SECTION = "local_addresses"
INAPPLICABLE_SECTIONS = {
    Availability.NOT_PRESENT: "This section is absent from the snapshot.",
    Availability.NOT_REQUESTED: "This section was not requested.",
    Availability.UNSUPPORTED: "This section is unsupported on the collection platform.",
}
STATE_REASONS = {
    "UP": "The kernel reported operational state UP.",
    "DOWN": "The kernel reported operational state DOWN.",
    "LOWERLAYERDOWN": "The kernel reported operational state LOWERLAYERDOWN.",
    "UNKNOWN": "The kernel reported operational state UNKNOWN.",
    "DORMANT": "The kernel reported operational state DORMANT.",
    "TESTING": "The kernel reported operational state TESTING.",
    "NOTPRESENT": "The kernel reported operational state NOTPRESENT.",
}
IPV4_LINK_LOCAL = IPv4Network("169.254.0.0/16")
IPV6_LINK_LOCAL = IPv6Network("fe80::/10")
IPV4_LOOPBACK = IPv4Network("127.0.0.0/8")
IPV6_LOOPBACK = IPv6Network("::1/128")
IPV6_STATE_FLAGS = ("tentative", "dadfailed", "deprecated")


def _one_result(rule_id, status, target, reason, reason_code=None):
    """One evaluation; reason_code is required for INSUFFICIENT_DATA and NOT_APPLICABLE."""
    return RuleResult(evaluations=(RuleEvaluation(rule_id, status, target, reason, reason_code),))


def _section_gap(rule_id, result, target):
    """Return a section-level outcome if no interface can be safely identified."""
    availability = result_availability(result)
    reason = INAPPLICABLE_SECTIONS.get(availability)
    if reason is not None:
        return _one_result(
            rule_id, EvaluationStatus.NOT_APPLICABLE, target, reason, availability_reason_code(availability),
        )
    if not is_usable(result):
        return _one_result(
            rule_id, EvaluationStatus.INSUFFICIENT_DATA, target, "This section has no usable collection result.",
            availability_reason_code(availability),
        )
    names = set()
    for interface in result.value.interfaces:
        if interface.interface_name in names:
            return _one_result(
                rule_id, EvaluationStatus.INSUFFICIENT_DATA, target, "This section contains duplicate interface names.",
                EvaluationReasonCode.INCONSISTENT_DATA,
            )
        names.add(interface.interface_name)
    return None


def _no_interfaces(rule_id, target):
    return _one_result(
        rule_id, EvaluationStatus.NOT_APPLICABLE, target, "This section reports no interfaces.",
        EvaluationReasonCode.NO_SUBJECT,
    )


def _finding(rule_id, interface, category, title, description, evidence):
    return DiagnosticFinding(
        finding_id=rule_id + "." + str(interface.interface_index), rule_id=rule_id, category=category,
        severity=Severity.INFO, title=title, description=description, evidence=evidence, target=interface.interface_name,
    )


def _link_state(interface, match):
    """Evaluate the available flags and a recognised kernel operstate together.

    Returns (status, reason, reason_code); reason_code is set only for INSUFFICIENT_DATA.
    """
    if interface.administrative_up is None:
        return (
            EvaluationStatus.INSUFFICIENT_DATA, "The kernel administrative flag was missing or invalid.",
            EvaluationReasonCode.INCOMPLETE_DATA,
        )
    state_reason = STATE_REASONS.get(interface.operational_state)
    if state_reason is None:
        if interface.operational_state is None:
            state_code = EvaluationReasonCode.INCOMPLETE_DATA
        else:
            state_code = EvaluationReasonCode.UNRECOGNIZED_VALUE
        return EvaluationStatus.INSUFFICIENT_DATA, "The operational state was missing or unrecognised.", state_code
    if match(interface):
        return EvaluationStatus.MATCHED, None, None
    if interface.administrative_up is False:
        return EvaluationStatus.NOT_MATCHED, "The interface is administratively disabled. " + state_reason, None
    return EvaluationStatus.NOT_MATCHED, "The interface is administratively enabled. " + state_reason, None


def _evaluate_links(context, rule_id, match, title, description):
    result = context.snapshot.interface_statistics
    gap = _section_gap(rule_id, result, LINK_SECTION)
    if gap is not None:
        return gap
    if not result.value.interfaces:
        return _no_interfaces(rule_id, LINK_SECTION)
    evaluations = []
    findings = []
    for interface in result.value.interfaces:
        status, reason, reason_code = _link_state(interface, match)
        evaluations.append(RuleEvaluation(rule_id, status, interface.interface_name, reason, reason_code))
        if status is EvaluationStatus.MATCHED:
            findings.append(_finding(
                rule_id, interface, "interfaces", title, description, interface_state_evidence(interface),
            ))
    return RuleResult(evaluations=tuple(evaluations), findings=tuple(findings))


def _enabled_without_lower_link(interface):
    return (
        interface.administrative_up is True
        and interface.lower_up is False
        and interface.operational_state in ("DOWN", "LOWERLAYERDOWN")
    )


def evaluate_link_without_lower_up(context: AnalysisContext) -> RuleResult:
    """IFACE_001: an enabled interface is down and its lower-layer flag is clear."""
    return _evaluate_links(
        context, "IFACE_001", _enabled_without_lower_link, "Enabled interface reports no active lower link",
        "The kernel reports an enabled interface without LOWER_UP and with state DOWN or LOWERLAYERDOWN. "
        "The lower-layer signal can come from a physical or virtual link.",
    )


def _disabled_operationally_up(interface):
    return interface.administrative_up is False and interface.operational_state == "UP"


def evaluate_inconsistent_interface_state(context: AnalysisContext) -> RuleResult:
    """IFACE_002: the same link entry is administratively disabled and operationally UP."""
    return _evaluate_links(
        context, "IFACE_002", _disabled_operationally_up, "Administrative and operational link states differ",
        "The same kernel link entry reports the interface as administratively disabled and operationally UP. "
        "The fields can reflect a state transition.",
    )


def evaluate_named_loopback_state(context: AnalysisContext) -> RuleResult:
    """IFACE_003: report the administrative state of the conventional interface name lo."""
    rule_id = "IFACE_003"
    result = context.snapshot.interface_statistics
    gap = _section_gap(rule_id, result, LINK_SECTION)
    if gap is not None:
        return gap
    for interface in result.value.interfaces:
        if interface.interface_name != "lo":
            continue
        if interface.administrative_up is None:
            return _one_result(
                rule_id, EvaluationStatus.INSUFFICIENT_DATA, "lo",
                "The interface named lo was reported without a usable administrative flag.",
                EvaluationReasonCode.INCOMPLETE_DATA,
            )
        if interface.administrative_up:
            return _one_result(
                rule_id, EvaluationStatus.NOT_MATCHED, "lo", "The interface named lo is administratively enabled.",
            )
        finding = _finding(
            rule_id, interface, "interfaces", "Interface named lo is administratively disabled",
            "The kernel reports the conventional loopback name lo with the administrative UP flag clear.",
            interface_state_evidence(interface),
        )
        return RuleResult(
            evaluations=(RuleEvaluation(rule_id, EvaluationStatus.MATCHED, "lo"),), findings=(finding,),
        )
    if result.value.rejected_interface_count > 0:
        return _one_result(
            rule_id, EvaluationStatus.INSUFFICIENT_DATA, "lo", "Rejected interface entries may include the name lo.",
            EvaluationReasonCode.INCOMPLETE_DATA,
        )
    return _one_result(
        rule_id, EvaluationStatus.NOT_APPLICABLE, "lo", "No interface named lo was reported.",
        EvaluationReasonCode.NO_SUBJECT,
    )


def _is_link_local(parsed):
    return parsed in IPV4_LINK_LOCAL or parsed in IPV6_LINK_LOCAL


def _is_loopback(parsed):
    return parsed in IPV4_LOOPBACK or parsed in IPV6_LOOPBACK


def _evaluate_interface_addresses(interface, family, match):
    """Return a status, reason, reason code (INSUFFICIENT_DATA only) and the first matching address, if any."""
    witness = None
    has_address = False
    has_loopback = False
    missing_scope = False
    for address in interface.addresses:
        if family is not None and address.family != family:
            continue
        has_address = True
        parsed = ip_address(address.address)
        if _is_loopback(parsed):
            has_loopback = True
        selected = match(address, parsed)
        if selected is None:
            missing_scope = True
        if selected and witness is None:
            witness = address

    loopback_reason = None
    if has_loopback:
        loopback_reason = "At least one loopback address was reported among the evaluated addresses."
    if witness is not None:
        return EvaluationStatus.MATCHED, loopback_reason, None, witness
    if interface.rejected_address_count > 0:
        return (
            EvaluationStatus.INSUFFICIENT_DATA, "Some address entries on this interface were rejected.",
            EvaluationReasonCode.INCOMPLETE_DATA, None,
        )
    if missing_scope:
        return (
            EvaluationStatus.INSUFFICIENT_DATA, "A link-local or loopback address has no reported scope.",
            EvaluationReasonCode.INCOMPLETE_DATA, None,
        )
    if not has_address:
        family_name = "IPv4 or IPv6"
        if family is not None:
            family_name = "IPv" + str(family)
        return EvaluationStatus.NOT_MATCHED, "The interface reports no " + family_name + " addresses.", None, None
    if has_loopback:
        return EvaluationStatus.NOT_MATCHED, loopback_reason, None, None
    return EvaluationStatus.NOT_MATCHED, "Addresses were reported in the evaluated family or families.", None, None


def _evaluate_addresses(context, rule_id, family, match, title, description):
    result = context.snapshot.local_addresses
    gap = _section_gap(rule_id, result, ADDRESS_SECTION)
    if gap is not None:
        return gap
    if not result.value.interfaces:
        return _no_interfaces(rule_id, ADDRESS_SECTION)
    evaluations = []
    findings = []
    for interface in result.value.interfaces:
        status, reason, reason_code, witness = _evaluate_interface_addresses(interface, family, match)
        name = interface.interface_name
        evaluations.append(RuleEvaluation(rule_id, status, name, reason, reason_code))
        if witness is not None:
            findings.append(_finding(
                rule_id, interface, "local_ip", title, description, local_address_evidence(name, witness),
            ))
    return RuleResult(evaluations=tuple(evaluations), findings=tuple(findings))


def _link_local_address(_address, parsed):
    return _is_link_local(parsed)


def evaluate_ipv4_link_local(context: AnalysisContext) -> RuleResult:
    """IP_001: IPv4 address presence and link-local classification."""
    return _evaluate_addresses(
        context, "IP_001", 4, _link_local_address, "IPv4 link-local address observed",
        "The interface reports an IPv4 link-local address. DHCP behavior requires separate evidence.",
    )


def evaluate_ipv6_link_local(context: AnalysisContext) -> RuleResult:
    """IP_002: IPv6 address presence and link-local classification."""
    return _evaluate_addresses(
        context, "IP_002", 6, _link_local_address, "IPv6 link-local address observed",
        "The interface reports an IPv6 link-local address. This is normal on many links.",
    )


def _ipv6_state_flag(address, _parsed):
    for flag in address.flags:
        if flag in IPV6_STATE_FLAGS:
            return True
    return False


def evaluate_ipv6_address_state(context: AnalysisContext) -> RuleResult:
    """IP_003: the collector reported tentative, dadfailed or deprecated on an IPv6 address."""
    return _evaluate_addresses(
        context, "IP_003", 6, _ipv6_state_flag, "IPv6 address state flag observed",
        "An IPv6 address is reported with a tentative, dadfailed or deprecated flag. "
        "The evidence identifies the address and its reported flags.",
    )


def _global_scope_for_special_address(address, parsed):
    if not (_is_link_local(parsed) or _is_loopback(parsed)):
        return False
    if address.scope is None:
        return None
    return address.scope == "global"


def evaluate_special_address_scope(context: AnalysisContext) -> RuleResult:
    """IP_004: a link-local or loopback address is reported with scope global."""
    return _evaluate_addresses(
        context, "IP_004", None, _global_scope_for_special_address, "Special-use address reported with global scope",
        "A link-local or loopback address was reported with scope global. "
        "The observation describes the address range and the reported scope label.",
    )
