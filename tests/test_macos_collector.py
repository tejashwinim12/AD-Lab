from backend.collectors.base_collector import BaseCollector
from backend.collectors.macos_collector import MacOSCollector


def test_macos_collector_inherits_base_collector():
    assert issubclass(MacOSCollector, BaseCollector)


def test_macos_system_collector():
    collector = MacOSCollector()
    data = collector.collect_system()

    assert "hostname" in data
    assert "operating_system" in data
    assert "platform" in data
    assert "architecture" in data
    assert "ip_address" in data
    assert "distribution" in data

    assert data["distribution"] == "macOS"


def test_macos_firewall_collector():
    collector = MacOSCollector()
    data = collector.collect_firewall()

    assert "status" in data
    assert "profiles" in data
    assert data["status"] in ["Enabled", "Disabled", "Unknown"]
    assert isinstance(data["profiles"], list)


def test_macos_update_collector():
    collector = MacOSCollector()
    data = collector.collect_updates()

    assert isinstance(data, dict)
    assert "status" in data
    assert "hotfix_id" in data
    assert "installed_on" in data
    assert data["status"] in ["Available", "Unknown"]


def test_macos_collector_returns_all_sections():
    collector = MacOSCollector()
    data = collector.collect()

    assert "system" in data
    assert "firewall" in data
    assert "updates" in data

    assert isinstance(data["system"], dict)
    assert isinstance(data["firewall"], dict)
    assert isinstance(data["updates"], dict)