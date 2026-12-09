# ADRecon Plugin

**Version 1.0.0** | Active Directory reconnaissance for the [Tuoni](https://github.com/shell-dot/tuoni) C2 framework.

Most AD collectors get caught. They drop a binary, spawn a process, and flood the domain controller with LDAP queries that Microsoft Defender for Identity flags before the run finishes. You get the data, you also get detected.

ADRecon takes a different approach. It runs as a .NET DLL loaded inside your existing Tuoni beacon, no new process, no file on disk, nothing for EDR to key on. LDAP queries go out as the beacon's own Windows identity with Kerberos session encryption on the wire by default, paged at a rate that looks like normal domain-joined workstation traffic.

When you just need to know where to go next, quick mode runs 6-8 targeted queries covering AS-REP roastable accounts, Kerberoastable SPNs, unconstrained delegation, weak password policies, and privileged group membership. It takes seconds and leaves almost no footprint. When you need the full picture, full enumeration collects every category and writes structured JSON files, or a BloodHound CE v5 ZIP you can drop straight into the graph — no post-processing, no leaving the C2 session to finish the job.

---

## Requirements

- Tuoni server with plugin SDK 0.15.0
- An implant running on a Windows host with network access to a domain controller
- Docker (for building from source)

---

## Build and install

```sh
make build      # compiles the .NET exec-units and packages the JAR
make install    # builds, copies the JAR to Tuoni, and restarts the server
```

---

## Commands

### `ADRecon` — full domain enumeration

Collects all AD object categories. Output is structured JSON by default; pass `bloodhound: true` to produce a BloodHound CE v5 ZIP instead.

**Parameters**

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `domain` | string | auto | FQDN or IP of a domain controller (auto-discovered via DNS if omitted) |
| `username` | string | | Bind username (uses current process token if omitted) |
| `password` | string | | Bind password |
| `authMode` | string | `negotiate` | Authentication mode: `negotiate` (Kerberos with NTLM fallback) or `kerberos` (pure Kerberos, avoids NTLM relay exposure) |
| `useTls` | bool | false | Connect via LDAPS on port 636 |
| `quick` | bool | false | Run targeted queries only — see [Quick mode](#adrecon-quick-mode) |
| `bloodhound` | bool | false | Produce a BloodHound CE v5 ZIP instead of per-category JSON |
| `acls` | bool | false | Collect DACL ACEs — see [ACL collection](#acl-collection-acls-true) |
| `pagesize` | int | 500 | LDAP page size |
| `delay` | int | 100 | Inter-request delay in milliseconds (opsec pacing) |

**Default output files**

| File | Description |
|------|-------------|
| `ADRecon-Summary.json` | Prioritised findings summary: domain stats, high-value findings, privileged group membership |
| `ADRecon-Users.json` | All user objects with UAC flags, SPNs, delegation, SIDHistory, timestamps |
| `ADRecon-Computers.json` | All computer objects with delegation, RBCD, dormancy flags |
| `ADRecon-Groups.json` | All group objects with fully resolved member lists |
| `ADRecon-Domains.json` | Domain object and trust topology |
| `ADRecon-Trusts.json` | Domain trusts |
| `ADRecon-ServiceAccounts.json` | SPN-bearing service accounts with risk annotations |
| `ADRecon-PasswordPolicies.json` | Default and fine-grained password policies with weakness annotations |
| `ADRecon-GPOs.json` | GPO metadata, owner, DACL, and gPLink associations |
| `ADRecon-HighValueGroups.json` | Privileged group membership with effective (nested) member resolution |

**Start with `ADRecon-Summary.json`** for an immediate overview. It contains domain stats, prioritised findings, and privileged group membership in one file:

```json
{
  "domain": "CORP.LOCAL",
  "timestamp": "2026-12-09T12:00:00.000Z",
  "stats": {
    "users":     { "total": 150, "enabled": 140, "adminCount": 5, "asrepRoastable": 2, "kerberoastable": 8, "unconstrainedDelegation": 1 },
    "computers": { "total": 50,  "enabled": 48,  "unconstrainedDelegation": 3 },
    "groups":    { "total": 30 },
    "trusts":    { "total": 1  }
  },
  "findingCount": 3,
  "findings": [
    { "severity": "critical", "category": "unconstrained-delegation", "title": "...", "detail": "...", "count": 4, "accounts": ["WEB01$", "..."] }
  ],
  "privilegedGroups": [
    { "group": "Domain Admins", "count": 3, "members": ["Administrator", "..."] }
  ]
}
```

---

### `ADRecon` quick mode

```
ADRecon { quick: true }
```

Runs 6–8 targeted LDAP queries instead of a full enumeration. Much faster and quieter — no paging through object classes, no security descriptor reads. Returns a single findings file.

**Output:** `ADRecon-Quick.json`

```json
{
  "domain": "CORP.LOCAL",
  "timestamp": "2026-12-09T12:00:00.000Z",
  "findingCount": 4,
  "findings": [
    {
      "severity": "critical",
      "category": "unconstrained-delegation",
      "title": "Unconstrained delegation principals: 2",
      "detail": "Any Kerberos TGT passing through these principals can be extracted from memory.",
      "count": 2,
      "accounts": ["WEB01$", "OLDSERVER$"]
    }
  ],
  "privilegedGroups": [
    { "group": "Domain Admins", "memberCount": 3, "members": ["Administrator", "svc-mgmt", "jsmith"] }
  ]
}
```

**Checks performed**

| Check | LDAP filter / attribute |
|-------|------------------------|
| AS-REP roastable accounts | `userAccountControl` bit 0x400000 (DONT_REQUIRE_PREAUTH) |
| Kerberoastable accounts | `servicePrincipalName=*` + account enabled |
| Unconstrained delegation (non-DC) | UAC bit 0x80000 excluding 0x2000 (SERVER_TRUST_ACCOUNT) |
| Machine account quota | `ms-DS-MachineAccountQuota` on domain root |
| Weak minimum password length | `minPwdLength` < 14 |
| Account lockout disabled | `lockoutThreshold` = 0 |
| Privileged group membership | DA, EA, Schema Admins, Administrators, Account/Server/Backup/Print Operators, DnsAdmins, GPCO |

---

### Individual sub-commands

Each category can be run in isolation. All accept the same connection parameters as `ADRecon`.

| Command | Output file | Description |
|---------|-------------|-------------|
| `ADRecon-Users` | `ADRecon-Users.json` | User accounts with UAC flags, SPNs, delegation, timestamps |
| `ADRecon-Computers` | `ADRecon-Computers.json` | Computer accounts with delegation, RBCD, dormancy flags |
| `ADRecon-Groups` | `ADRecon-Groups.json` | Groups with fully resolved member lists |
| `ADRecon-Domain` | `ADRecon-Domains.json` | Domain object and trust topology |
| `ADRecon-Trusts` | `ADRecon-Trusts.json` | Domain trusts |
| `ADRecon-ServiceAccounts` | `ADRecon-ServiceAccounts.json` | SPN-bearing service accounts (gMSA/MSA/legacy) with risk annotations |
| `ADRecon-PasswordPolicies` | `ADRecon-PasswordPolicies.json` | Default and fine-grained password policies |
| `ADRecon-GPOs` | `ADRecon-GPOs.json` | GPO metadata, owner, DACL, gPLink associations |
| `ADRecon-Sessions` | `ADRecon-Sessions.json` | Live sessions via WTS API and SMB NetSessionEnum (noisy — see opsec notes) |

---

## BloodHound CE output

Pass `bloodhound: true` to any `ADRecon` run to produce a BloodHound CE v5 ZIP instead of per-category JSON files:

```
ADRecon { bloodhound: true }              # all node properties and memberships, no ACL edges
ADRecon { bloodhound: true, acls: true }  # includes ACL-derived edges (noisy — see below)
```

The ZIP contains six entity files: computers, domains, GPOs, groups, OUs, users — all in CE v5 format (`"version": 5`, `"methods": 0`).

**Importing:** In BloodHound CE use **Administration → File Ingest** or the **Upload Data** button and upload the ZIP directly.

**Without `acls: true`:** All node properties (enabled/disabled, UAC flags, delegation config, SPN list, adminCount, timestamps, OS version), group memberships, domain trust edges, SIDHistory, and constrained/unconstrained delegation are populated. Graph edges derived from DACL data (GenericAll, WriteDacl, etc.) will be absent.

---

## ACL collection (`acls: true`)

**Off by default.** Enabling ACL collection reads the `nTSecurityDescriptor` attribute for every user, computer, and group object — one additional LDAP request per object. This populates the BloodHound ACL edge set (GenericAll, WriteDacl, WriteOwner, DCSync, etc.) with unexpected delegated rights, filtering out well-known administrative SIDs.

**Detection risk:** Microsoft Defender for Identity watches for high-volume `nTSecurityDescriptor` reads. On a domain with thousands of objects this pattern typically triggers an **LDAP Sensitive Attribute Read** or **AD Reconnaissance** alert within minutes. Use `acls: true` only in a lab, on a purple team, or with explicit authorisation.

Without `acls: true` the plugin does not touch `nTSecurityDescriptor` and produces no ACL-related LDAP traffic.

**ACE output format:**

```json
{
  "PrincipalSID": "S-1-5-21-...-1234",
  "PrincipalType": "User",
  "RightName": "WriteDacl",
  "IsInherited": false
}
```

---

## Opsec notes

| Risk level | Behaviour |
|------------|-----------|
| Lowest | `ADRecon { quick: true }` — 6-8 targeted queries, no descriptor reads |
| Low | `ADRecon {}` — full enumeration, paged at 500 objects, no descriptor reads |
| High | `ADRecon { acls: true }` — one `nTSecurityDescriptor` read per object, known Microsoft Defender for Identity signature |
| Noisy | `ADRecon-Sessions` — WTS API and SMB NetSessionEnum appear in Windows event logs |

- **Process token.** By default ADRecon authenticates as the beacon's existing Windows identity with no additional logon event. Explicit credentials are supported but are not the recommended path.
- **Wire encryption.** LDAP sessions use SASL signing and sealing (Kerberos session encryption) by default, so traffic is not readable in a packet capture without the session key. Set `useTls: true` for LDAPS on port 636 if the environment requires it.
- **Pacing.** Use `delay` to add inter-request sleep between LDAP pages. Even 100–200 ms meaningfully reduces the LDAP query rate and lowers the Microsoft Defender for Identity anomaly score.
- **No tool names in output.** Finding descriptions use descriptive language rather than naming specific offensive tools, avoiding forensic artifacts in output files.
- **Kerberos-only mode.** Set `authMode: kerberos` to force a pure Kerberos bind and avoid the NTLM relay exposure that comes with SPNEGO negotiation.

---

## Screenshots

![Quick mode findings](screenshots/Screenshot%202026-12-09%20210356.png)
![Full enumeration output](screenshots/Screenshot%202026-12-09%20211525.png)
![BloodHound CE import](screenshots/Screenshot%202026-12-09%20211637.png)
![BloodHound attack path graph](screenshots/Screenshot%202026-12-09%20211736.png)
