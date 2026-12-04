"""Production analysis rules, listed explicitly in their execution order.

RULESET_VERSION identifies the analysis and correlation rules in an AnalysisReport. It is not the
package release version, the snapshot schema version or an export version.
Change it whenever a rule is added, removed, reordered or changes its
evaluations, findings or texts, and update RULESET_LIMITATIONS with it.
"""

from network_diagnostic.diagnostic_analysis.engine import RuleDefinition
from network_diagnostic.diagnostic_analysis.rules.dns import (
    evaluate_address_family_lookup_failure, evaluate_dns_response_not_received, evaluate_name_lookup_no_address,
    evaluate_nxdomain_response, evaluate_refused_response, evaluate_resolver_configuration_limitation,
    evaluate_servfail_response,
)
from network_diagnostic.diagnostic_analysis.rules.icmp import (
    evaluate_external_icmp_no_response, evaluate_gateway_icmp_no_response, evaluate_icmp_errors_observed,
    evaluate_loopback_icmp_no_response, evaluate_partial_packet_loss,
)
from network_diagnostic.diagnostic_analysis.rules.interface_ip import (
    evaluate_inconsistent_interface_state, evaluate_ipv4_link_local, evaluate_ipv6_address_state,
    evaluate_ipv6_link_local, evaluate_link_without_lower_up, evaluate_named_loopback_state,
    evaluate_special_address_scope,
)
from network_diagnostic.diagnostic_analysis.rules.routing import (
    evaluate_ipv4_default_absent, evaluate_ipv4_default_present, evaluate_ipv4_route_interface,
    evaluate_ipv4_route_summary, evaluate_ipv4_special_defaults, evaluate_multiple_ipv4_defaults,
)
from network_diagnostic.diagnostic_analysis.rules.sockets import (
    evaluate_ipv4_wildcard_socket, evaluate_ipv6_wildcard_socket, evaluate_non_loopback_socket,
)
from network_diagnostic.diagnostic_analysis.rules.statistics import (
    evaluate_rx_drops_observed, evaluate_rx_errors_observed, evaluate_tx_drops_observed, evaluate_tx_errors_observed,
)
from network_diagnostic.diagnostic_analysis.rules.system import (
    evaluate_collection_permission_denied, evaluate_partial_collection, evaluate_technical_collection_failure,
    evaluate_time_budget_exhausted, evaluate_unavailable_diagnostic_tool, evaluate_untrusted_diagnostic_tool,
)

RULESET_VERSION = "0.9.1"

ANALYSIS_RULES = (
    RuleDefinition("SYS_001", evaluate_technical_collection_failure),
    RuleDefinition("SYS_002", evaluate_untrusted_diagnostic_tool),
    RuleDefinition("SYS_003", evaluate_collection_permission_denied),
    RuleDefinition("SYS_004", evaluate_unavailable_diagnostic_tool),
    RuleDefinition("SYS_005", evaluate_time_budget_exhausted),
    RuleDefinition("SYS_006", evaluate_partial_collection),
    RuleDefinition("NET_004", evaluate_gateway_icmp_no_response),
    # Phase 16.4: ICMP & Performance.
    RuleDefinition("NET_001", evaluate_loopback_icmp_no_response),
    RuleDefinition("NET_005", evaluate_external_icmp_no_response),
    RuleDefinition("NET_006", evaluate_partial_packet_loss),
    RuleDefinition("NET_009", evaluate_icmp_errors_observed),
    # Phase 16.5: DNS.
    RuleDefinition("DNS_001", evaluate_name_lookup_no_address),
    RuleDefinition("DNS_002", evaluate_dns_response_not_received),
    RuleDefinition("DNS_004", evaluate_resolver_configuration_limitation),
    RuleDefinition("DNS_005", evaluate_nxdomain_response),
    RuleDefinition("DNS_006", evaluate_servfail_response),
    RuleDefinition("DNS_007", evaluate_refused_response),
    RuleDefinition("DNS_008", evaluate_address_family_lookup_failure),
    # Phase 16.6: Interface Statistics.
    RuleDefinition("LINK_001", evaluate_rx_errors_observed),
    RuleDefinition("LINK_002", evaluate_tx_errors_observed),
    RuleDefinition("LINK_003", evaluate_rx_drops_observed),
    RuleDefinition("LINK_004", evaluate_tx_drops_observed),
    # Phase 16.7: Sockets.
    RuleDefinition("SEC_001", evaluate_ipv4_wildcard_socket),
    RuleDefinition("SEC_002", evaluate_ipv6_wildcard_socket),
    RuleDefinition("SEC_003", evaluate_non_loopback_socket),
    # Phase 16.2: Interface & IP Analysis.
    RuleDefinition("IFACE_001", evaluate_link_without_lower_up),
    RuleDefinition("IFACE_002", evaluate_inconsistent_interface_state),
    RuleDefinition("IFACE_003", evaluate_named_loopback_state),
    RuleDefinition("IP_001", evaluate_ipv4_link_local),
    RuleDefinition("IP_002", evaluate_ipv6_link_local),
    RuleDefinition("IP_003", evaluate_ipv6_address_state),
    RuleDefinition("IP_004", evaluate_special_address_scope),
    # Phase 16.3: Routing.
    RuleDefinition("ROUTE_001", evaluate_ipv4_default_present),
    RuleDefinition("ROUTE_002", evaluate_ipv4_default_absent),
    RuleDefinition("ROUTE_003", evaluate_multiple_ipv4_defaults),
    RuleDefinition("ROUTE_004", evaluate_ipv4_route_summary),
    RuleDefinition("ROUTE_005", evaluate_ipv4_route_interface),
    RuleDefinition("ROUTE_006", evaluate_ipv4_special_defaults),
)

# What this ruleset does not cover; reported in every AnalysisReport it produces.
RULESET_LIMITATIONS = (
    "An empty address-family lookup or a resolv.conf file without nameserver entries does not establish "
    "a network failure. Rejected nameserver entries prevent claims about an absent or complete configuration.",
    "IPv4 loopback correlation requires a recorded IPv4 ping destination. "
    "Ping error events and counts of lost Echo Replies are separate observations.",
    "The rules cover the snapshot collection (SYS), ICMP responses, packet loss and ICMP errors (NET), DNS "
    "lookups and responses (DNS), cumulative interface error and drop counters (LINK), socket bindings "
    "(SEC), kernel interface state (IFACE), local addresses (IP) and IPv4 main-table default routes (ROUTE). "
    "Individual rules report their own observations. CORR rules link compatible findings with traceable evidence.",
    "Round-trip times, RTT ranges and DNS response times are not judged: no accepted comparison basis "
    "exists for them, so NET_007, NET_008 and DNS_003 are not part of this ruleset.",
    "The collection rules cannot identify which network management tools, security policies such as "
    "SELinux or AppArmor, or container restrictions are in use; the snapshot does not record them.",
    "Kernel interface state and local addresses use separate optional sections. The data does not identify "
    "physical links, confirm the loopback type from the name lo, diagnose DHCP, or show Internet reachability.",
    "Address flags and scope labels reflect what was collected. The intended address families and scopes "
    "and the reason for an address state are unknown.",
    "Routing observations cover recognized IPv4 main-table default routes. IPv6 routes, other tables, policy "
    "routing, multipath and nexthop objects are outside the routing scope. Route metrics describe individual "
    "rows. Unclassified rows limit claims about what is absent from the capture.",
    "Routing and local addresses are collected separately. Point-to-point peers, VPNs and container routing "
    "are not identified. Routes and socket bindings do not establish reachability.",
    "Correlation covers corroborated IPv4 default-route interfaces, the IPv4 loopback probe, same-name NSS and "
    "DNS outcomes, and loss and errors within one ICMP measurement. It does not infer a shared ICMP route, "
    "a shared resolver path, changes in cumulative interface counters or socket exposure.",
)
