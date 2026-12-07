from backend.collectors.firewall_collector import collect_firewall_status


def test_firewall_collector():
    data = collect_firewall_status()

    assert "status" in data
    assert "profiles" in data

    assert data["status"] in ["Enabled", "Disabled", "Unknown"]
    assert isinstance(data["profiles"], list)