"""Production analysis rules, listed explicitly in their execution order.

RULESET_VERSION identifies this rule tuple in an AnalysisReport. It is not the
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

RULESET_VERSION = "0.3.0"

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
)

# What this ruleset does not cover; reported in every AnalysisReport it produces.
RULESET_LIMITATIONS = (
    "The rules cover the snapshot collection (SYS), ICMP responses, packet loss and ICMP errors (NET), DNS "
    "lookups and responses (DNS), cumulative interface error and drop counters (LINK) and socket bindings "
    "(SEC). Each rule reports its own observation; no root cause is correlated across rules.",
    "Round-trip times, RTT ranges and DNS response times are not judged: no accepted comparison basis "
    "exists for them, so NET_007, NET_008 and DNS_003 are not part of this ruleset.",
    "The collection rules cannot identify which network management tools, security policies such as "
    "SELinux or AppArmor, or container restrictions are in use; the snapshot does not record them.",
    "Interface state, local IP addresses, routing and listening socket reachability are not analysed yet; "
    "a socket binding does not show reachability through a firewall.",
)
