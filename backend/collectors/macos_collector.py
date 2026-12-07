import platform
import socket
import subprocess
import json

from backend.collectors.base_collector import BaseCollector


class MacOSCollector(BaseCollector):

    def collect(self):
        return {
            "system": self.collect_system(),
            "firewall": self.collect_firewall(),
            "updates": self.collect_updates()
        }

    def collect_system(self):
        hostname = socket.gethostname()
        operating_system = platform.system()
        os_version = platform.release()
        architecture = platform.machine()

        try:
            ip_address = socket.gethostbyname(hostname)
        except socket.gaierror:
            ip_address = None

        return {
            "hostname": hostname,
            "operating_system": f"{operating_system} {os_version}",
            "platform": operating_system,
            "architecture": architecture,
            "ip_address": ip_address,
            "distribution": "macOS"
        }

    def collect_firewall(self):
        try:
            result = subprocess.run(
                [
                    "sh",
                    "-c",
                    "/usr/libexec/ApplicationFirewall/socketfilterfw "
                    "--getglobalstate"
                ],
                capture_output=True,
                text=True,
                timeout=10
            )

            output = result.stdout.strip().lower()

            if "enabled" in output:
                return {
                    "status": "Enabled",
                    "profiles": [
                        {
                            "name": "Application Firewall",
                            "enabled": True
                        }
                    ]
                }

            if "disabled" in output:
                return {
                    "status": "Disabled",
                    "profiles": [
                        {
                            "name": "Application Firewall",
                            "enabled": False
                        }
                    ]
                }

            return {
                "status": "Unknown",
                "profiles": []
            }

        except Exception:
            return {
                "status": "Unknown",
                "profiles": []
            }

    def collect_updates(self):
        try:
            result = subprocess.run(
                [
                    "softwareupdate",
                    "--history",
                    "--format",
                    "json"
                ],
                capture_output=True,
                text=True,
                timeout=20
            )

            if result.returncode != 0 or not result.stdout.strip():
                return {
                    "status": "Unknown",
                    "hotfix_id": None,
                    "installed_on": None
                }

            data = json.loads(result.stdout)

            updates = data.get("History", [])

            if not updates:
                return {
                    "status": "Unknown",
                    "hotfix_id": None,
                    "installed_on": None
                }

            latest_update = updates[0]

            return {
                "status": "Available",
                "hotfix_id": latest_update.get("displayName"),
                "installed_on": latest_update.get("date")
            }

        except Exception:
            return {
                "status": "Unknown",
                "hotfix_id": None,
                "installed_on": None
            }