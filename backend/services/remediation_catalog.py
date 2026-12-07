"""
Remediation playbooks for every finding the analyzers produce.

The commands here are fixed, reviewed text: the AI never writes commands.
The AI explains and prioritises; this catalog supplies the exact steps.

Every playbook has the same shape:
    verify    - read-only command to confirm the finding first
    fix       - the change
    rollback  - how to undo the change
    notes     - caveats an administrator must know before running it
    mitre     - related MITRE ATT&CK techniques (context, not proof of attack)

Active Directory commands need the RSAT ActiveDirectory PowerShell module.
"""

import re

MITRE = {
    "T1078": "Valid Accounts",
    "T1078.002": "Valid Accounts: Domain Accounts",
    "T1098": "Account Manipulation",
    "T1110": "Brute Force",
    "T1210": "Exploitation of Remote Services",
    "T1562.004": "Impair Defenses: Disable or Modify System Firewall",
}

PRIVILEGED_GROUPS = "'Domain Admins','Enterprise Admins','Schema Admins','Administrators'"

GENERIC_NOTE = (
    "Review every command before running it. Run the verify step first and "
    "make the change in a maintenance window."
)


def _safe(value):
    """Quote-safe object name for a single-quoted PowerShell string."""
    return str(value or "").replace("'", "''")


def _group_from(finding):
    match = re.search(r"group '(.+?)'", str(finding.get("description", "")))
    return match.group(1) if match else "<group name>"


def _password_never_expires(o, finding, platform):
    return {
        "shell": "powershell",
        "verify": f"Get-ADUser -Identity '{o}' -Properties PasswordNeverExpires,PasswordLastSet | Select-Object Name,PasswordNeverExpires,PasswordLastSet",
        "fix": f"Set-ADUser -Identity '{o}' -PasswordNeverExpires $false",
        "rollback": f"Set-ADUser -Identity '{o}' -PasswordNeverExpires $true",
        "notes": [
            "If this is a service account, consider a group Managed Service "
            "Account (gMSA) instead, which rotates its password automatically.",
            "After the change the user must change the password when the domain "
            "maximum password age is reached; warn the owner.",
        ],
        "mitre": ["T1078.002", "T1110"],
    }


def _privileged_password_never_expires(o, finding, platform):
    playbook = _password_never_expires(o, finding, platform)
    playbook["notes"] = [
        "This is a privileged account: also rotate the password now with "
        f"Set-ADAccountPassword -Identity '{o}' -Reset.",
        "Consider a fine-grained password policy for admin accounts "
        "(longer passwords, shorter maximum age).",
    ] + playbook["notes"]
    return playbook


def _disabled_privileged(o, finding, platform):
    return {
        "shell": "powershell",
        "verify": f"Get-ADPrincipalGroupMembership -Identity '{o}' | Select-Object Name",
        "fix": (
            f"Get-ADPrincipalGroupMembership -Identity '{o}' | "
            f"Where-Object {{ $_.Name -in @({PRIVILEGED_GROUPS}) }} | "
            f"ForEach-Object {{ Remove-ADGroupMember -Identity $_ -Members '{o}' -Confirm:$false }}"
        ),
        "rollback": f"Add-ADGroupMember -Identity '<group removed above>' -Members '{o}'",
        "notes": [
            "Save the verify output first: it is the list you need for rollback.",
            "A disabled account keeps its group memberships; if it is ever "
            "re-enabled it is instantly privileged again.",
        ],
        "mitre": ["T1078.002", "T1098"],
    }


def _privileged_user(o, finding, platform):
    return {
        "shell": "powershell",
        "verify": f"Get-ADPrincipalGroupMembership -Identity '{o}' | Select-Object Name",
        "fix": f"Add-ADGroupMember -Identity 'Protected Users' -Members '{o}'",
        "rollback": f"Remove-ADGroupMember -Identity 'Protected Users' -Members '{o}' -Confirm:$false",
        "notes": [
            "Confirm the person still needs admin rights; if not, remove the "
            "membership instead.",
            "Protected Users blocks NTLM, DES/RC4 Kerberos and delegation for "
            "the account. Test with one admin account before applying widely.",
            "Best practice: use a separate admin account for administration "
            "and a normal account for email and browsing.",
        ],
        "mitre": ["T1078.002"],
    }


def _inactive_user(o, finding, platform):
    return {
        "shell": "powershell",
        "verify": f"Get-ADUser -Identity '{o}' -Properties LastLogonDate,Enabled | Select-Object Name,Enabled,LastLogonDate",
        "fix": f"Disable-ADAccount -Identity '{o}'",
        "rollback": f"Enable-ADAccount -Identity '{o}'",
        "notes": [
            "LastLogonDate can lag by up to 14 days; confirm with the account "
            "owner or manager before disabling.",
            "Disable first and delete only after your retention period.",
        ],
        "mitre": ["T1078.002"],
    }


def _empty_group(o, finding, platform):
    return {
        "shell": "powershell",
        "verify": f"(Get-ADGroupMember -Identity '{o}' | Measure-Object).Count",
        "fix": (
            f"Set-ADGroup -Identity '{o}' -Description 'Pending removal - reviewed {{date}}'\n"
            f"# after the review period:\nRemove-ADGroup -Identity '{o}'"
        ),
        "rollback": f"Get-ADObject -Filter \"Name -eq '{o}'\" -IncludeDeletedObjects | Restore-ADObject",
        "notes": [
            "An empty group can still be referenced by file shares, GPOs or "
            "application permissions. Check before removing it.",
            "Restore works only if the AD Recycle Bin is enabled.",
        ],
        "mitre": [],
    }


def _stale_computer(o, finding, platform):
    return {
        "shell": "powershell",
        "verify": f"Get-ADComputer -Identity '{o}' -Properties LastLogonDate,Enabled,OperatingSystem,DistinguishedName | Select-Object Name,Enabled,LastLogonDate,OperatingSystem,DistinguishedName",
        "fix": f"Get-ADComputer -Identity '{o}' | Disable-ADAccount",
        "rollback": f"Get-ADComputer -Identity '{o}' | Enable-ADAccount",
        "notes": [
            "Confirm the machine is not just offline (laptop on leave, lab VM).",
        ],
        "mitre": ["T1078"],
    }


def _disabled_computer(o, finding, platform):
    return {
        "shell": "powershell",
        "verify": f"Get-ADComputer -Identity '{o}' -Properties DistinguishedName,Enabled | Select-Object Name,Enabled,DistinguishedName",
        "fix": f"Get-ADComputer -Identity '{o}' | Move-ADObject -TargetPath 'OU=Disabled Computers,{{domain_dn}}'",
        "rollback": f"Get-ADComputer -Identity '{o}' | Move-ADObject -TargetPath '<original OU from verify step>'",
        "notes": [
            "Create the 'Disabled Computers' OU first if it does not exist.",
            "Keep the account for your retention period before deleting it.",
        ],
        "mitre": [],
    }


def _stale_disabled_computer(o, finding, platform):
    return {
        "shell": "powershell",
        "verify": f"Get-ADComputer -Identity '{o}' -Properties LastLogonDate,Enabled,whenChanged | Select-Object Name,Enabled,LastLogonDate,whenChanged",
        "fix": f"Remove-ADComputer -Identity '{o}'",
        "rollback": f"Get-ADObject -Filter \"Name -eq '{o}'\" -IncludeDeletedObjects | Restore-ADObject",
        "notes": [
            "Check that the computer has no BitLocker recovery keys or LAPS "
            "passwords you still need; they are deleted with the object.",
            "Restore works only if the AD Recycle Bin is enabled.",
        ],
        "mitre": [],
    }


def _user_in_privileged_group(o, finding, platform):
    group = _safe(_group_from(finding))
    return {
        "shell": "powershell",
        "verify": f"Get-ADGroupMember -Identity '{group}' | Select-Object Name,SamAccountName",
        "fix": f"Remove-ADGroupMember -Identity '{group}' -Members '{o}' -Confirm:$false",
        "rollback": f"Add-ADGroupMember -Identity '{group}' -Members '{o}'",
        "notes": [
            "Only remove the membership if the user does not need it. If they "
            "do, keep it and apply the Privileged User Account playbook.",
            "Never remove the last working Domain Admin account.",
        ],
        "mitre": ["T1078.002", "T1098"],
    }


def _firewall_disabled(o, finding, platform):
    platform = (platform or "Windows").lower()
    if platform == "linux":
        return {
            "shell": "bash",
            "verify": "sudo ufw status verbose || sudo firewall-cmd --state",
            "fix": "sudo ufw allow OpenSSH && sudo ufw enable",
            "rollback": "sudo ufw disable",
            "notes": ["Allow SSH before enabling UFW on a remote machine or you will lock yourself out."],
            "mitre": ["T1562.004"],
        }
    if platform == "darwin":
        return {
            "shell": "bash",
            "verify": "/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate",
            "fix": "sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on",
            "rollback": "sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate off",
            "notes": [],
            "mitre": ["T1562.004"],
        }
    return {
        "shell": "powershell",
        "verify": "Get-NetFirewallProfile | Select-Object Name,Enabled",
        "fix": "Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True",
        "rollback": "Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled False",
        "notes": [
            "Run from an elevated PowerShell.",
            "In a domain, enforce this with a GPO so it cannot be switched off locally.",
        ],
        "mitre": ["T1562.004"],
    }


def _outdated_updates(o, finding, platform):
    platform = (platform or "Windows").lower()
    if platform == "linux":
        return {
            "shell": "bash",
            "verify": "apt list --upgradable 2>/dev/null",
            "fix": "sudo apt update && sudo apt upgrade",
            "rollback": "sudo apt install <package>=<previous version>",
            "notes": ["Reboot if a kernel update was installed."],
            "mitre": ["T1210"],
        }
    if platform == "darwin":
        return {
            "shell": "bash",
            "verify": "softwareupdate --list",
            "fix": "sudo softwareupdate --install --all",
            "rollback": "macOS updates cannot be rolled back easily; take a Time Machine backup first.",
            "notes": [],
            "mitre": ["T1210"],
        }
    return {
        "shell": "powershell",
        "verify": "Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 5 HotFixID,InstalledOn",
        "fix": "Start-Process 'ms-settings:windowsupdate'  # or approve updates in WSUS/Intune",
        "rollback": "wusa /uninstall /kb:<KB number>",
        "notes": [
            "Take a snapshot first if this is a lab VM.",
            "Domain controllers: patch one at a time and check replication "
            "(repadmin /replsummary) afterwards.",
        ],
        "mitre": ["T1210"],
    }


def _stale_asset(o, finding, platform):
    return {
        "shell": "powershell",
        "verify": f"Test-Connection -ComputerName '{o}' -Count 2",
        "fix": "Run 'Discover & register this system' on the machine, or remove the asset if it was decommissioned.",
        "rollback": "Not applicable.",
        "notes": [],
        "mitre": [],
    }


PLAYBOOKS = {
    "Password Never Expires": _password_never_expires,
    "Privileged Account Password Never Expires": _privileged_password_never_expires,
    "Disabled Privileged Account": _disabled_privileged,
    "Privileged User Account": _privileged_user,
    "Inactive User Account": _inactive_user,
    "Empty Security Group": _empty_group,
    "Stale Computer Account": _stale_computer,
    "Disabled Computer Account": _disabled_computer,
    "Stale Disabled Computer Account": _stale_disabled_computer,
    "User In Privileged Group": _user_in_privileged_group,
    "Firewall Disabled": _firewall_disabled,
    "Outdated System Updates": _outdated_updates,
    "Stale Asset": _stale_asset,
}


def domain_to_dn(domain_name):
    parts = [part for part in str(domain_name or "").split(".") if part]
    return ",".join(f"DC={part}" for part in parts) or "DC=example,DC=local"


def get_playbook(finding, platform=None, domain_name=None):
    """Return the remediation playbook for one finding dict (or None)."""
    builder = PLAYBOOKS.get(finding.get("title"))
    if builder is None:
        return None

    obj = _safe(finding.get("affected_object"))
    playbook = builder(obj, finding, platform)

    replacements = {"{domain_dn}": domain_to_dn(domain_name), "{date}": "YYYY-MM-DD"}
    for key in ("verify", "fix", "rollback"):
        for token, value in replacements.items():
            playbook[key] = playbook[key].replace(token, value)

    playbook["notes"] = playbook["notes"] + [GENERIC_NOTE]
    playbook["mitre"] = [
        {"id": technique, "name": MITRE[technique]} for technique in playbook["mitre"]
    ]
    playbook["finding_title"] = finding.get("title")
    playbook["affected_object"] = finding.get("affected_object")
    return playbook
