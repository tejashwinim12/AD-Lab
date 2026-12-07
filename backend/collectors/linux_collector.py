import platform
import socket
import subprocess

from backend.collectors.base_collector import BaseCollector


class LinuxCollector(BaseCollector):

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

        distribution = "Unknown"

        try:
            result = subprocess.run(
                ["bash", "-c", "source /etc/os-release && echo $PRETTY_NAME"],
                capture_output=True,
                text=True,
                timeout=10
            )

            if result.returncode == 0 and result.stdout.strip():
                distribution = result.stdout.strip()

        except Exception:
            pass

        return {
            "hostname": hostname,
            "operating_system": f"{operating_system} {os_version}",
            "platform": operating_system,
            "architecture": architecture,
            "ip_address": ip_address,
            "distribution": distribution
        }

    def collect_firewall(self):
        try:
            # Check UFW
            ufw_result = subprocess.run(
                ["systemctl", "is-active", "ufw"],
                capture_output=True,
                text=True,
                timeout=10
            )

            if ufw_result.stdout.strip() == "active":
                return {
                    "status": "Enabled",
                    "profiles": [
                        {
                            "name": "UFW",
                            "enabled": True
                        }
                    ]
                }

            # Check firewalld
            firewalld_result = subprocess.run(
                ["systemctl", "is-active", "firewalld"],
                capture_output=True,
                text=True,
                timeout=10
            )

            if firewalld_result.stdout.strip() == "active":
                return {
                    "status": "Enabled",
                    "profiles": [
                        {
                            "name": "firewalld",
                            "enabled": True
                        }
                    ]
                }

            return {
                "status": "Disabled",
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
                    "bash",
                    "-c",
                    "command -v apt >/dev/null 2>&1 && "
                    "apt list --upgradable 2>/dev/null | tail -n +2"
                ],
                capture_output=True,
                text=True,
                timeout=15
            )

            if result.returncode != 0:
                return {
                    "status": "Unknown",
                    "hotfix_id": None,
                    "installed_on": None
                }

            updates = result.stdout.strip()

            if updates:
                return {
                    "status": "Available",
                    "hotfix_id": None,
                    "installed_on": None
                }

            return {
                "status": "Unknown",
                "hotfix_id": None,
                "installed_on": None
            }

        except Exception:
            return {
                "status": "Unknown",
                "hotfix_id": None,
                "installed_on": None
            }
