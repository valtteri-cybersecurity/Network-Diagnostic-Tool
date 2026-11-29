from network_diagnostic.diagnostics.sockets.models import ListeningSocket, ServiceInfo, SocketCounts


def test_listening_socket_preserves_wildcards_and_ipv6_address_text():
    result = ListeningSocket("tcp", "LISTEN", "[::]", "*", "*", "*")

    assert result.protocol == "tcp"
    assert result.state == "LISTEN"
    assert result.local_address == "[::]"
    assert result.local_port == "*"
    assert result.peer_address == "*"
    assert result.peer_port == "*"
    assert ListeningSocket().local_port is None


def test_socket_counts_and_service_info_keep_zero_and_missing_port_distinct():
    counts = SocketCounts()
    service = ServiceInfo(protocol="TCP", local_address="0.0.0.0", port=22, service_name="SSH")

    assert counts.tcp_count == 0
    assert counts.udp_count == 0
    assert service.protocol == "TCP"
    assert service.local_address == "0.0.0.0"
    assert service.port == 22
    assert service.service_name == "SSH"
    assert ServiceInfo().port is None
