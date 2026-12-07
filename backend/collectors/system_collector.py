import platform
import socket

from backend.collectors.base_collector import BaseCollector


class SystemCollector(BaseCollector):

    def collect(self):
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
            "ip_address": ip_address
        }


def collect_system_info():
    collector = SystemCollector()
    return collector.collect()