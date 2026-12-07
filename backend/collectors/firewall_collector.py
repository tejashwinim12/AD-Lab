import subprocess
import json

from backend.collectors.base_collector import BaseCollector


class FirewallCollector(BaseCollector):

    def collect(self):
        try:
            result = subprocess.run(
                [
                    "powershell",
                    "-Command",
                    "Get-NetFirewallProfile | "
                    "Select-Object Name, Enabled | "
                    "ConvertTo-Json"
                ],
                capture_output=True,
                text=True,
                timeout=10
            )

            if result.returncode != 0:
                return {
                    "status": "Unknown",
                    "profiles": []
                }

            profiles = json.loads(result.stdout)

            if isinstance(profiles, dict):
                profiles = [profiles]

            enabled = all(
                profile.get("Enabled", False)
                for profile in profiles
            )

            return {
                "status": "Enabled" if enabled else "Disabled",
                "profiles": [
                    {
                        "name": profile.get("Name"),
                        "enabled": profile.get("Enabled")
                    }
                    for profile in profiles
                ]
            }

        except Exception:
            return {
                "status": "Unknown",
                "profiles": []
            }


def collect_firewall_status():
    collector = FirewallCollector()
    return collector.collect()