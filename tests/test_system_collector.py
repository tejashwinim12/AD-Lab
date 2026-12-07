from backend.collectors.system_collector import collect_system_info


def test_system_collector():

    data = collect_system_info()

    assert "hostname" in data
    assert "operating_system" in data
    assert "platform" in data
    assert "architecture" in data
    assert "ip_address" in data

    assert data["hostname"]
    assert data["operating_system"]
    assert data["platform"]