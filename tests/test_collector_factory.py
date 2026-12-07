import pytest
from unittest.mock import patch

from backend.collectors.linux_collector import LinuxCollector

from backend.collectors.collector_factory import get_collector
from backend.collectors.windows_collector import WindowsCollector
from backend.collectors.macos_collector import MacOSCollector


def test_factory_returns_windows_collector():
    with patch(
        "backend.collectors.collector_factory.platform.system",
        return_value="Windows"
    ):
        collector = get_collector()

    assert isinstance(collector, WindowsCollector)


def test_factory_rejects_unknown_platform():
    with patch(
        "backend.collectors.collector_factory.platform.system",
        return_value="Plan9"
    ):
        with pytest.raises(NotImplementedError):
            get_collector()

def test_factory_returns_linux_collector():
    with patch(
        "backend.collectors.collector_factory.platform.system",
        return_value="Linux"
    ):
        collector = get_collector()

    assert isinstance(collector, LinuxCollector)

def test_factory_returns_macos_collector():
    with patch(
        "backend.collectors.collector_factory.platform.system",
        return_value="Darwin"
    ):
        collector = get_collector()

    assert isinstance(collector, MacOSCollector)