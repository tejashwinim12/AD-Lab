from backend.collectors.windows_collector import WindowsCollector


def test_windows_collector_returns_all_sections():
    collector = WindowsCollector()

    data = collector.collect()

    assert "system" in data
    assert "firewall" in data
    assert "updates" in data

    assert isinstance(data["system"], dict)
    assert isinstance(data["firewall"], dict)
    assert isinstance(data["updates"], dict)

    assert data["system"]["distribution"] == "Windows"