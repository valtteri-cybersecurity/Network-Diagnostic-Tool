from network_diagnostic.diagnostics.interfaces.models import NetworkInterface


def test_network_interface_retains_connection_text_and_optional_fields():
    result = NetworkInterface("wlp2s0", "wifi", "connected", "Office: WiFi")

    assert result.device == "wlp2s0"
    assert result.interface_type == "wifi"
    assert result.state == "connected"
    assert result.connection == "Office: WiFi"
    assert NetworkInterface().connection is None
