"""Collection statuses, issue codes and section field names of a snapshot."""

from enum import Enum

class CollectionStatus(Enum):
    """Collection availability, independent of the observed network condition."""

    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"
    TIMEOUT = "timeout"
    UNAVAILABLE = "unavailable"
    UNSUPPORTED = "unsupported"
    NOT_COLLECTED = "not_collected"


COLLECTION_ISSUE_MESSAGES = {
    "not_requested": "Diagnostic operation was not requested.",
    "unsupported_platform": "Diagnostic operation is supported only on Linux.",
    "command_unavailable": "Required diagnostic command is unavailable.",
    "command_timeout": "Diagnostic command timed out.",
    "command_failed": "Diagnostic command failed.",
    "parsing_failed": "Diagnostic output could not be parsed.",
    "measurement_failed": "Diagnostic measurement did not complete.",
    "dependency_unavailable": "A required observation is unavailable.",
    "invalid_result": "Diagnostic operation returned invalid data.",
    # Structured codes (phase 14C.2). Schema 1 exports map them to the codes above.
    "command_not_found": "Required diagnostic command was not found.",
    "command_untrusted": "Diagnostic command is not in a trusted location.",
    "command_permission_denied": "Permission to run the diagnostic command was denied.",
    "command_start_failed": "Diagnostic command could not be started.",
    "command_incomplete_output": "Diagnostic command output was incomplete.",
    "command_output_limit_exceeded": "Diagnostic command output exceeded the size limit.",
    "command_execution_failed": "Diagnostic command failed.",
    "dns_no_response": "No DNS server replied.",
    "unsupported_operation": "Diagnostic operation is not supported.",
    # Local file codes (phase 14C.5).
    "file_missing": "Required configuration file is missing.",
    "file_permission_denied": "Permission to read the configuration file was denied.",
    "file_unsafe": "Configuration file is not a regular file in an accepted location.",
    "file_too_large": "Configuration file exceeded the size limit.",
    "file_invalid_encoding": "Configuration file is not valid UTF-8.",
    "file_read_failed": "Configuration file could not be read.",
    # Time budget codes (phase 14C.3).
    "time_budget_exhausted": "Diagnostic operation was not started because the time budget ran out.",
    "time_budget_interrupted": "Diagnostic command was stopped because the time budget ran out.",
}


# These labels identify data sources, never executable commands or callbacks.
COLLECTION_SOURCES = {
    "routing": "linux_routing",
    "interfaces": "network_manager",
    "listening_sockets": "socket_table",
    "ping": "icmp_echo",
    "dns.query": "system_resolver",
    "dns.latency": "dns_response",
    "dns.addresses": "system_resolver",
    "local_addresses": "ip_address_table",
    "dns_configuration": "resolver_configuration",
    "interface_statistics": "ip_link_statistics",
}
PING_TARGETS = ("localhost", "gateway", "internet", "google.com")
ROUTING_FIELDS = ("hostname", "interface", "ip_address", "gateway", "routes")
# Issue fields of the dns.addresses operation: the IP version that failed.
ADDRESS_FAMILY_FIELDS = ("ipv4", "ipv6")
# Issue fields of the local_addresses operation: which kind of entry was rejected.
LOCAL_ADDRESS_FIELDS = ("interfaces", "addresses")
# Issue fields of the dns_configuration operation.
DNS_CONFIGURATION_FIELDS = ("nameservers", "search_domains", "resolver_servers")
# Issue fields of the interface_statistics operation: rejected interfaces, or
# invalid fields inside kept interfaces.
INTERFACE_STATISTICS_FIELDS = ("interfaces", "fields")


# Issue codes grouped by the status that a failure with only that code has.
TIMEOUT_ISSUE_CODES = ("command_timeout", "time_budget_interrupted")
# Not started because the time budget ran out: NOT_COLLECTED on its own, or
# the cause of a part that was not started next to parts that were attempted.
SKIPPED_ISSUE_CODES = ("time_budget_exhausted",)
UNAVAILABLE_ISSUE_CODES = (
    "command_unavailable", "command_not_found", "command_untrusted", "dependency_unavailable",
    "file_missing",
)
FAILURE_ISSUE_CODES = (
    "command_failed", "parsing_failed", "measurement_failed", "invalid_result",
    "command_permission_denied", "command_start_failed", "command_incomplete_output",
    "command_output_limit_exceeded", "command_execution_failed", "dns_no_response",
    "file_permission_denied", "file_unsafe", "file_too_large", "file_invalid_encoding", "file_read_failed",
)
# A PARTIAL or FAILED result may combine causes of different kinds, for
# example one address family that timed out and one that failed.
ANY_FAILURE_CODES = FAILURE_ISSUE_CODES + TIMEOUT_ISSUE_CODES + UNAVAILABLE_ISSUE_CODES + SKIPPED_ISSUE_CODES
STATUS_ISSUE_CODES = {
    CollectionStatus.COMPLETED: (),
    CollectionStatus.PARTIAL: ANY_FAILURE_CODES,
    CollectionStatus.FAILED: ANY_FAILURE_CODES,
    CollectionStatus.TIMEOUT: TIMEOUT_ISSUE_CODES + SKIPPED_ISSUE_CODES,
    CollectionStatus.UNAVAILABLE: UNAVAILABLE_ISSUE_CODES + SKIPPED_ISSUE_CODES,
    # unsupported_operation is a legacy ping result code only; the snapshot
    # validates its targets before collection and never records it.
    CollectionStatus.UNSUPPORTED: ("unsupported_platform",),
    # not_requested: the caller did not ask for it; time_budget_exhausted: it
    # was requested, but the time budget ran out before it started.
    CollectionStatus.NOT_COLLECTED: ("not_requested", "time_budget_exhausted"),
}
