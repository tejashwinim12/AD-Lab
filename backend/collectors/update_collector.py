import subprocess
import json

from backend.collectors.base_collector import BaseCollector


class UpdateCollector(BaseCollector):

    def collect(self):
        try:
            result = subprocess.run(
                [
                    "powershell",
                    "-Command",
                    "Get-HotFix | "
                    "Sort-Object InstalledOn -Descending | "
                    "Select-Object -First 1 HotFixID, InstalledOn | "
                    "ConvertTo-Json"
                ],
                capture_output=True,
                text=True,
                timeout=15
            )

            if result.returncode != 0 or not result.stdout.strip():
                return {
                    "status": "Unknown",
                    "hotfix_id": None,
                    "installed_on": None
                }

            data = json.loads(result.stdout)

            hotfix_id = data.get("HotFixID")
            installed_on = data.get("InstalledOn")

            if isinstance(installed_on, dict):
                installed_on = installed_on.get("DateTime")

            return {
                "status": "Available",
                "hotfix_id": hotfix_id,
                "installed_on": installed_on
            }

        except Exception:
            return {
                "status": "Unknown",
                "hotfix_id": None,
                "installed_on": None
            }


def collect_update_status():
    collector = UpdateCollector()
    return collector.collect()