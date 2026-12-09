# Community Plugin Submission — ADRecon

---

## Plugin name

```
ADRecon
```

---

## What does it do?

```
Stop dropping collectors on disk. ADRecon runs entirely inside the Tuoni beacon,
no new process, no binary, nothing for EDR to flag. It speaks LDAP using your
beacon's existing token, encrypts the session by default, and brings the data back
through the C2 pipe.

Quick mode returns AS-REP roastable accounts, Kerberoastable SPNs, unconstrained
delegation, privileged group membership, and password policy weaknesses in seconds.
The LDAP traffic looks like a domain-joined host doing its job, quiet enough to
run on a live target without triggering a detection. When you need the full picture, it enumerates users, computers, groups, trusts, service accounts, GPOs, OUs, and live sessions. Add bloodhound: true and the output is a BloodHound CE v5 ZIP ready to drop straight into the graph.
```

---

## Author or team

```
[TODO: your GitHub username, e.g. @shell-dot] | Discord: [TODO: your handle, e.g. username#0000]
```

---

## Public source repository

```
[TODO: https://github.com/<your-username>/<your-repo>]
```

---

## Version submitted for judging

```
[TODO: full git commit SHA, e.g. a1b2c3d4e5f6...]
```

> Tag or release link (optional): `[TODO: https://github.com/<user>/<repo>/releases/tag/v1.0.0]`
>
> **Note:** the built JAR SHA-256 is `4732C28EFBDBC3646EC2A5A20708A306FA96EDE12156FD0633F3E0C277E820F8`
> (101,246 bytes, `command-plugin-adrecon-0.0.1.jar`), verified 2026-11-12.

---

## MIT licence

```
[TODO: https://github.com/<your-username>/<your-repo>/blob/main/LICENSE]
```

> **Action needed:** A `LICENSE` file with the MIT licence text does not yet exist
> in the repository. Create one before submitting — the entry checklist requires it.
> You can generate one at https://choosealicense.com/licenses/mit/

---

## How to build, install and try it

```
Full instructions are in the README:
https://github.com/<your-username>/<your-repo>/blob/main/README.md

Quick start:

Prerequisites
  - Docker (used by the build system)
  - Tuoni server with tuoni-plugin-sdk 0.15.0 installed

Build
  make build          # compiles the .NET exec-units and packages the JAR

Install
  make install        # copies the JAR to Tuoni's plugin directory and restarts the server

Quick mode (minimal LDAP footprint)
  ADRecon --quick: true

Full enumeration (ADRecon JSON output)
  ADRecon {}          # produces ADRecon-Summary.json + per-category JSON files

Full enumeration + BloodHound CE import
  ADRecon --bloodhound: true                 # BloodHound CE v5 ZIP, no ACL edges
  ADRecon --bloodhound: true --acls: true    # includes ACL edges (GenericAll, WriteDacl, etc.)
  # Upload the ZIP via BloodHound CE → Upload Data (note: acls: true is noisy, see limitations)

Tested on:
  - Tuoni plugin-sdk: 0.15.0
  - Target OS: Windows x86 / x64 (DOTNET_DLL and DOTNET_EXE exec-unit formats)
  - Build host: Linux/WSL with Docker
```

---

## Demo

```
[TODO: Add a screenshot, GIF, or short video here showing:
  1. Running  ADRecon { quick: true }  and the resulting ADRecon-Quick.json findings
  2. Running  ADRecon { bloodhound: true }  and importing the resulting ZIP into
     BloodHound CE (a screenshot of the graph with attack paths highlighted works well)

Suggested tools: OBS/ShareX for recording, ezgif.com for GIF conversion.
Drag the file into the GitHub issue text box to upload it.]
```

---

## Dependencies and known limitations

```
Dependencies
  - Tuoni plugin SDK 0.15.0 (compile-only JAR, not bundled)
  - .NET Framework 4.6.2 (exec-unit runtime on the target Windows host)
  - No third-party libraries; LDAP, WTS, and NetSessionEnum are Windows built-ins

Known limitations
  - ACL collection (acls: true) sends one LDAP nTSecurityDescriptor request per
    AD object. On domains with thousands of objects this triggers Microsoft
    Defender for Identity "LDAP Sensitive Attribute Read" alerts within minutes.
    It is opt-in and off by default; use only in labs or with explicit authorisation.
  - ADRecon-Sessions enumerates live sessions via WTS API and SMB NetSessionEnum.
    Both channels are remote and appear in Windows event logs; use with care.
  - GPO collection reads LDAP metadata and gPLink only — it does not crawl SYSVOL
    or parse policy file content.
  - Targeted ACL routes inspect the domain root, AdminSDHolder, DC OU, Policies
    container, and returned high-value groups only; this is not a broad ACL scan.
  - Windows x86/x64 only. Linux exec-unit sources are present but not built or
    advertised.
```

---

## Optional: the build story

```
If you've run SharpHound on a mature corporate network recently, you already know
how this goes. The binary hits disk, EDR flags it in seconds. You try an in-memory
variation — Microsoft Defender for Identity (MDI), Microsoft's cloud-based AD
threat detection product, picks up the nTSecurityDescriptor flood and raises an
LDAP reconnaissance alert before the first run finishes. You get the data, you also get detected, and now the clock is ticking.

ADRecon started from a simple question: what if the collector never existed as a
separate thing at all?

The beacon is already running. It already has a process token, it already has
network access to a DC, and it's already trusted by the host. ADRecon is a .NET
DLL that loads inside that process, does its work, and unloads. No new process, no
file on disk, no process creation event — from the host's perspective, nothing
happened that wasn't already happening.

The wire behaviour is just as deliberate. By default ADRecon uses the beacon's
existing process token — no credentials supplied, no additional logon event, no
password ever on the wire. Authentication is Negotiate, which means Kerberos where
the domain supports it, with NTLM as fallback. If you need to avoid the NTLM-relay
exposure that comes with SPNEGO negotiation, setting authMode to kerberos forces a
pure Kerberos bind. For cross-domain or explicit-credential scenarios, username and
password are accepted but are not the happy path.

Critically, the LDAP session is encrypted by default even without LDAPS. When TLS
is not in use, ADRecon enables SASL signing and sealing — Kerberos session
encryption on the wire — so traffic is not readable in a packet capture without
the session key. No DC certificate required. LDAPS on port 636 is also supported
for environments that mandate it.

LDAP pages at 500 objects, which is unremarkable for a domain-joined host. The
delay parameter lets you pace the query rate further; 100–200 ms between pages is
usually enough to stay below Microsoft Defender for Identity's anomaly threshold
without adding meaningful wall-clock time.

By default ADRecon never reads nTSecurityDescriptor. That single attribute is the
BloodHound signature — it's what Microsoft Defender for Identity is watching for.
Skip it and you lose the ACL edges in BloodHound, but you keep everything else: full user and computer
properties, group memberships, delegation configuration, trust topology, GPOs, OUs.
The acls: true flag is there when the engagement allows for the noise. It's not
the default.

Two collection modes, one decision: how much noise is acceptable right now.

Quick mode runs six focused LDAP queries — AS-REP roastable accounts,
Kerberoastable SPNs, unconstrained delegation, weak password policy, machine
account quota, and privileged group membership. It takes seconds, leaves almost
no LDAP footprint, and returns a single prioritised findings file. That's usually
enough to know what to target next without committing to a full collection.

Full enumeration is there when you need the complete picture: every user, computer,
group, domain, GPO, and OU collected into structured JSON files. Add bloodhound: true
and the same run produces a BloodHound CE v5 ZIP instead — upload it and the attack
path graph is there, no post-processing, no moving data through a third machine, no
stepping outside the C2 session to finish the job. If quick mode points somewhere
specific, the focused sub-commands let you pull a single category on its own rather
than running everything.


```

---

## Anything else?

```
Available commands

  ADRecon                  Full domain enumeration — all categories, summary + per-category JSON
  ADRecon { quick: true }  Quick mode — 6-8 targeted queries, single findings file, minimal footprint

  Focused sub-commands (single category each):
  ADRecon-Users            User accounts with UAC flags, SPNs, delegation, timestamps
  ADRecon-Computers        Computer accounts with delegation, RBCD, dormancy flags
  ADRecon-Groups           Groups with fully resolved member lists
  ADRecon-Domain           Domain object and trust topology
  ADRecon-Trusts           Domain trusts
  ADRecon-ServiceAccounts  SPN-bearing service accounts with risk annotations (gMSA/MSA/legacy)
  ADRecon-PasswordPolicies Default and fine-grained password policies with weakness flags
  ADRecon-GPOs             GPO metadata, owner, DACL, and gPLink associations
  ADRecon-Sessions         Live sessions via WTS API and SMB NetSessionEnum (noisy — see limitations)

  BloodHound CE output:
  ADRecon { bloodhound: true }   Produces a BloodHound CE v5 ZIP (computers, domains, GPOs,
                                  groups, OUs, users) ready to upload via BloodHound CE → Upload
                                  Data. Without acls: true, all node properties and memberships
                                  are populated; ACL-derived edges (GenericAll, WriteDacl, etc.)
                                  require acls: true.

Opsec: finding descriptions deliberately avoid naming specific offensive tools to
reduce forensic artifacts. The delay parameter accepts milliseconds to pace LDAP
requests and lower anomaly scores.
```

---

## Entry checklist

Before submitting, confirm all four items:

- [ ] Complete plugin source is public and MIT-licensed ← **needs LICENSE file**
- [ ] README explains how to build, install and use the plugin
- [ ] Submitted version was tested and the demo can be reproduced
- [ ] Reused code and dependencies are credited

---

## Pre-submission checklist

- [ ] Add a `LICENSE` (MIT) file to the repository root
- [ ] Push a final commit and copy its full SHA into the **Version** field above
- [ ] Add a demo screenshot or GIF to the **Demo** field above
- [ ] Fill in GitHub username, Discord handle, and repository URL
- [ ] Share the entry in the Tuoni Discord after submitting
