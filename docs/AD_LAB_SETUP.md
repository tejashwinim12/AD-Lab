# Connecting a real Active Directory lab

The app reads users, groups, memberships and computers from a domain
controller over LDAP. It is **read-only**: nothing is ever written to AD.

## 1. Build the lab (once)

Use VirtualBox or VMware on your laptop:

| VM | RAM | Notes |
|---|---|---|
| Windows Server 2022 (evaluation, free 180 days) | 2–4 GB | Becomes the domain controller `DC01`. Prefer 2022 over 2025: 2025 requires LDAP signing by default. |
| Windows 10/11 client (optional) | 2–4 GB | Join it to the domain for a realistic computer object |

On the server (PowerShell as Administrator):

```powershell
Rename-Computer -NewName DC01 -Restart
# after the reboot:
Install-WindowsFeature AD-Domain-Services -IncludeManagementTools
Install-ADDSForest -DomainName lab.local -DomainNetbiosName LAB -InstallDns
```

### Networking
Give the DC VM a **Host-only** network adapter (e.g. VirtualBox 192.168.56.x)
and a static IP such as `192.168.56.10`. From your laptop, check:

```powershell
Test-NetConnection 192.168.56.10 -Port 389
```

`TcpTestSucceeded : True` means the app can reach LDAP.

## 2. Create test data and a read-only account

On the DC:

```powershell
# account the app logs in with: a NORMAL user, no admin rights
New-ADUser svc-reader -AccountPassword (Read-Host -AsSecureString "Password") -Enabled $true -PasswordNeverExpires $true

# a few deliberately risky objects so the analyzer has something to find
New-ADUser admin01 -AccountPassword (Read-Host -AsSecureString) -Enabled $true -PasswordNeverExpires $true
Add-ADGroupMember "Domain Admins" -Members admin01
New-ADUser old.user -AccountPassword (Read-Host -AsSecureString) -Enabled $true
Add-ADGroupMember "Domain Admins" -Members old.user
Disable-ADAccount old.user
New-ADGroup "Empty Security Group" -GroupScope Global
New-ADComputer PC02
```

Note: `svc-reader` itself has a non-expiring password, so the analyzer will
flag it. That is correct; in production use a gMSA or set an expiry.

## 3. Configure the app (.env)

```env
LDAP_SERVER=ldap://192.168.56.10
LDAP_USER=LAB\svc-reader
LDAP_PASSWORD=the password you chose
LDAP_AUTH=NTLM
# optional:
# LDAP_BASE_DN=DC=lab,DC=local
# LDAP_STALE_DAYS=90
```

Then `pip install -r requirements.txt` (adds `ldap3` and `pycryptodome`;
NTLM needs `pycryptodome` on Python 3.13) and restart uvicorn.

NTLM keeps your password off the network in clear text. With `LDAP_AUTH=SIMPLE`,
only use `ldaps://`.

## 4. Sync

Dashboard sidebar: **Sync from Active Directory**. It reads AD, **replaces**
the sample data, re-runs the analysis, and saves a copy of what it read to
`data/ldap_snapshot.json`.

API: `GET /ldap/status`, `POST /ldap/test`, `POST /ldap/sync`.

## How AD attributes map to the app

| App field | AD source |
|---|---|
| enabled | `userAccountControl` flag 0x2 (disabled) |
| password_never_expires | `userAccountControl` flag 0x10000 |
| privileged | `adminCount = 1` (AD sets it for members of protected groups, nested too) or direct member of a privileged group |
| last_logon | `lastLogonTimestamp` (replicated; can lag up to 14 days) |
| computer stale | `lastLogonTimestamp` older than `LDAP_STALE_DAYS`, or never logged on |
| memberships | `member` attribute of each group (direct members) |

Noise rules (tuned on a real Server 2022 domain):
- `krbtgt` is skipped; empty built-in/default groups (e.g. DnsUpdateProxy) are skipped.
- Empty **privileged** groups (Account/Print/Backup/Server Operators, Key Admins, …) are not flagged: empty is their recommended state.
- Primary-group members (`primaryGroupID`) are counted, so Domain Controllers and Domain Users show real member counts.
- "Password Never Expires" is only flagged on enabled accounts (not the disabled Guest).

## Troubleshooting

| Message | Fix |
|---|---|
| Cannot reach … | DC VM off, wrong IP, or no host-only adapter. Test with `Test-NetConnection`. |
| Login rejected | Wrong password, or NTLM user not in `LAB\user` form. |
| The DC requires LDAP signing | Windows Server 2022 doesn't require it by default; Server 2025 does. Use `ldaps://` (install AD Certificate Services so the DC gets a certificate), or, in a lab only, set the GPO *Domain controller: LDAP server signing requirements* to *None*. |
| NTLM needs MD4 | `pip install pycryptodome` |

## Known limits

- Direct group membership only; nested groups are covered for privilege via `adminCount`.
- Groups with more than 1,500 members return a partial `member` list (AD range retrieval is not implemented yet).
- `adminCount` stays at 1 after someone leaves a protected group. The app flags them; verify before acting.
