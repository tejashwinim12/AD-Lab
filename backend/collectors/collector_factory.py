import platform

from backend.collectors.windows_collector import WindowsCollector
from backend.collectors.linux_collector import LinuxCollector
from backend.collectors.macos_collector import MacOSCollector

def get_collector():
    current_platform = platform.system()

    if current_platform == "Windows":
        return WindowsCollector()

    if current_platform == "Linux":
        return LinuxCollector()

    if current_platform == "Darwin":
        return MacOSCollector()
    
    raise NotImplementedError(
        f"Platform '{current_platform}' is not supported yet."
    )