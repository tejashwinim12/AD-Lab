from backend.collectors.base_collector import BaseCollector
from backend.collectors.system_collector import SystemCollector
from backend.collectors.firewall_collector import FirewallCollector
from backend.collectors.update_collector import UpdateCollector


class WindowsCollector(BaseCollector):

    def collect(self):
        system_info = SystemCollector().collect()
        system_info["distribution"] = "Windows"
        firewall_info = FirewallCollector().collect()
        update_info = UpdateCollector().collect()

        return {
            "system": system_info,
            "firewall": firewall_info,
            "updates": update_info
        }