# ADRecon Plugin

Active Directory reconnaissance plugin for the Tuoni C2 framework. Enumerates users, computers, groups, trusts, service accounts, password policies, GPOs, sessions, and privileged group membership, producing BloodHound CE-compatible JSON output.

---

## Commands

### `ADRecon` — full domain enumeration

Collects all AD object categories and writes one BloodHound-compatible JSON file per entity type, plus privileged group membership and password policies.

**Parameters**

| Parameter | Type | Description |
|-----------|------|-------------|
| `domain` | string | FQDN or IP of a domain controller (optional; auto-discovered via DNS if omitted) |
| `username` | string | Bind username (optional; uses current token if omitted) |
| `password` | string | Bind password (optional) |
| `quick` | bool | Run targeted queries only — see [Quick mode](#adrecon---quick-mode) |
| `acls` | bool | Collect DACL ACEs for all objects and embed in BloodHound output — see [ACL collection](#--acls-flag) |
| `pagesize` | int | LDAP page size (default 500) |
| `delay` | int | Inter-request delay in milliseconds (opsec pacing) |

**Output files**

| File | Description |
|------|-------------|
| `ADRecon-Summary.json` | Human-readable summary: domain stats, high-value findings, privileged group membership |
| `BloodHound-Users.json` | BH CE v5 users ingest — all user objects with properties, delegation, SIDHistory, ACEs |
| `BloodHound-Computers.json` | BH CE v5 computers ingest — all computer objects with delegation, RBCD, ACEs |
| `BloodHound-Groups.json` | BH CE v5 groups ingest — all group objects with member lists resolved to SIDs |
| `BloodHound-Domains.json` | BH CE v5 domain ingest — domain object, trusts, ACEs |
| `ADRecon-HighValueGroups.json` | Privileged group membership with effective (nested) member resolution |
| `ADRecon-PasswordPolicies.json` | Default and fine-grained password policies with weakness annotations |

**Start with `ADRecon-Summary.json`** for a quick human-readable overview. It contains domain stats, high-value findings (AS-REP roastable, Kerberoastable, unconstrained delegation, password policy weaknesses), and privileged group membership — all in one file. Example:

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

The four `BloodHound-*.json` files can be imported directly into BloodHound CE using the **Upload Data** button. The format is CE v5 (`"version": 5`, `"methods": 0`).

---

### `ADRecon --quick` — targeted high-value findings

Runs a small set of targeted LDAP queries instead of a full enumeration. Much faster and quieter — typically 6–8 queries total vs. several hundred pages of results. Returns a single findings file.

**Output file:** `ADRecon-Quick.json`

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
      "detail": "Any Kerberos TGT passing through these principals can be extracted from memory. Coerce authentication from a privileged account to capture and reuse the TGT.",
      "count": 2,
      "accounts": ["WEB01$", "OLDSERVER$"]
    }
  ],
  "privilegedGroups": [
    {
      "group": "Domain Admins",
      "memberCount": 3,
      "members": ["Administrator", "svc-mgmt", "jsmith"]
    }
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
| Privileged group membership | Direct members of DA, EA, Schema Admins, Administrators, Account/Server/Backup/Print Operators, DnsAdmins, GPCO |

---

### Individual sub-commands

Each category can be run in isolation using **ADRecon-Users**, **ADRecon-Computers**, **ADRecon-Groups**, etc. These produce the same per-category raw JSON files as the full run:

| Sub-command | Output file | Description |
|-------------|-------------|-------------|
| `ADRecon-Users` | `ADRecon-Users.json` | User accounts with UAC flags, SPNs, delegation, timestamps |
| `ADRecon-Computers` | `ADRecon-Computers.json` | Computer accounts |
| `ADRecon-Groups` | `ADRecon-Groups.json` | Groups with member lists |
| `ADRecon-Trusts` | `ADRecon-Trusts.json` | Domain trusts |
| `ADRecon-ServiceAccounts` | `ADRecon-ServiceAccounts.json` | Service accounts (gSA/MSA/legacy) |
| `ADRecon-PasswordPolicies` | `ADRecon-PasswordPolicies.json` | Default and fine-grained password policies |
| `ADRecon-GPOs` | `ADRecon-GPOs.json` | Group Policy Objects |
| `ADRecon-Sessions` | `ADRecon-Sessions.json` | Live sessions via WTS API and SMB enumeration |

---

## `--acls` flag

**Off by default.** Enable with `acls: true` to include DACL ACE data in the BloodHound output.

### What ACLs are

Every Active Directory object has a **security descriptor** containing a Discretionary Access Control List (DACL). The DACL lists which principals hold which permissions on the object — rights such as `GenericAll`, `WriteDacl`, `WriteOwner`, `AddMember`, `AllExtendedRights`, and DCSync-related replication rights. These permissions are the attack surface for privilege escalation paths: a user with `WriteDacl` on a Domain Admin account can grant themselves full control, and a user with `AllExtendedRights` on the domain root can perform DCSync.

BloodHound uses ACE data to build its edge set (e.g., `GenericAll`, `WriteOwner`, `DCSync` edges). Without `--acls`, the BloodHound files produced by this plugin will be missing those edges.

### Why it is opt-in: detection risk

Collecting ACL data requires a separate LDAP request per object with `nTSecurityDescriptor` and the `SecurityDescriptorFlagControl` LDAP control. For a domain with 10,000 objects, this means 10,000 additional LDAP queries.

**Microsoft Defender for Identity (MDI)** and similar products watch for:
- High-volume LDAP queries requesting security descriptors
- Paging through `nTSecurityDescriptor` on large object sets

This pattern is a known BloodHound signature and will typically generate a **LDAP Sensitive Attribute Read** or **AD Reconnaissance** alert within minutes of starting. Use `--acls` only when:
- You have validated that MDI is not deployed or alerting is acceptable
- You are on a purple team or have explicit authorization for noisy enumeration
- You are running in a lab environment

Without `--acls`, the plugin does not touch `nTSecurityDescriptor` at all and produces no ACL-related LDAP traffic.

### What ACE data is collected

When `--acls` is enabled, the plugin reads the DACL of every user, computer, and group object and includes dangerous non-default ACEs in the BloodHound output under each object's `Aces` array:

```json
{
  "PrincipalSID": "S-1-5-21-...-1234",
  "PrincipalType": "User",
  "RightName": "WriteDacl",
  "IsInherited": false
}
```

Well-known administrative SIDs (Domain Admins, Enterprise Admins, SYSTEM, Administrators, etc.) are filtered out — only unexpected delegated rights appear.

---

## BloodHound CE compatibility

Output files conform to the BloodHound CE **v5 ingest format**:

```json
{
  "data": [ ... ],
  "meta": {
    "type": "users",
    "count": 42,
    "version": 5,
    "methods": 0
  }
}
```

**Importing:** In BloodHound CE, navigate to **Administration → File Ingest** or use the **Upload Data** button on the main graph. Upload all four files (`BloodHound-Users.json`, `BloodHound-Computers.json`, `BloodHound-Groups.json`, `BloodHound-Domains.json`).

**What is populated without `--acls`:** All node properties (enabled/disabled, UAC flags, delegation config, SPN list, adminCount, timestamps, OS version), group memberships, domain trust edges, SIDHistory, constrained/unconstrained delegation. Graph edges that require DACL data (GenericAll, WriteDacl, etc.) will be absent.

---

## Opsec notes

- **No tool names in output.** Finding descriptions and technique detail use descriptive language rather than tool names (e.g., "request a service ticket and crack the hash offline" rather than referencing specific tooling). This avoids creating forensic artifacts naming specific offensive tools.
- **Pacing.** Use the `delay` parameter to add inter-request sleep between LDAP pages. Even 100–200 ms significantly reduces LDAP query rate and lowers the MDI anomaly score.
- **Quick mode for initial access.** `--quick` performs 6–8 targeted queries against known high-value attributes. It does not page through any object class and does not read security descriptors. It is the least detectable mode.
- **ACL flag is high risk.** See [ACL collection](#--acls-flag) above.
- **Sessions.** The `ADRecon-Sessions` command enumerates live sessions via WTS API and SMB `NetSessionEnum`. Both are noisy and will appear in event logs. Use in labs or with explicit authorization.
