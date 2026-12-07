from backend.collectors.base_collector import BaseCollector
from backend.collectors.system_collector import SystemCollector
from backend.collectors.firewall_collector import FirewallCollector
from backend.collectors.update_collector import UpdateCollector


def test_collectors_use_base_collector():
    assert issubclass(SystemCollector, BaseCollector)
    assert issubclass(FirewallCollector, BaseCollector)
    assert issubclass(UpdateCollector, BaseCollector)