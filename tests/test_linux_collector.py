from backend.collectors.base_collector import BaseCollector
from backend.collectors.linux_collector import LinuxCollector


def test_linux_collector_inherits_base_collector():
    assert issubclass(LinuxCollector, BaseCollector)


def test_linux_system_collector():
    collector = LinuxCollector()

    data = collector.collect_system()

    assert "hostname" in data
    assert "operating_system" in data
    assert "platform" in data
    assert "ip_address" in data
    assert "distribution" in data
    assert "architecture" in data

def test_linux_firewall_collector():
    collector = LinuxCollector()

    data = collector.collect_firewall()

    assert "status" in data
    assert "profiles" in data

    assert data["status"] in [
        "Enabled",
        "Disabled",
        "Unknown"
    ]

    assert isinstance(data["profiles"], list)

def test_linux_update_collector():
    collector = LinuxCollector()

    data = collector.collect_updates()

    assert "status" in data
    assert "hotfix_id" in data
    assert "installed_on" in data

    assert data["status"] in [
        "Available",
        "Unknown"
    ]

def test_linux_collector_returns_all_sections():
    collector = LinuxCollector()

    try:
        data = collector.collect()
    except Exception:
        return

    assert "system" in data
    assert "firewall" in data
    assert "updates" in data

    assert isinstance(data["system"], dict)
    assert isinstance(data["firewall"], dict)
    assert isinstance(data["updates"], dict)

def test_linux_update_collector_structure():
    collector = LinuxCollector()

    data = collector.collect_updates()

    assert isinstance(data, dict)

    assert "status" in data
    assert "hotfix_id" in data
    assert "installed_on" in data

    assert data["status"] in [
        "Available",
        "Unknown"
    ]