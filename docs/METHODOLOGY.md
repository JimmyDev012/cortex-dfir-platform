# CORTEX DFIR — Investigation Methodology Guide

## The PICERL Framework Used in This Platform

Each of the 6 case studies follows the industry-standard PICERL incident response lifecycle.

---

### Phase 1 — Preparation
Before an incident occurs:
- SIEM rules deployed and tuned
- EDR installed on all endpoints
- Log sources connected (Windows Event Log, Sysmon, firewall, proxy)
- Playbooks documented for common incident types
- IR retainer in place

**Platform representation:** The SIEM dashboard shows the pre-existing alert infrastructure.

---

### Phase 2 — Identification
How the incident was detected:
- SIEM correlation rule fired
- EDR alert generated
- User report escalated
- Threat hunt finding
- External notification (FBI, ISAC, insurer)

**Platform representation:** Each case timeline begins with the detection event and includes the specific alert/rule that fired.

---

### Phase 3 — Containment
Stopping the bleeding:

**Short-term containment:**
- Network isolation of affected hosts
- Account suspension
- Firewall blocks on attacker IPs/domains
- OAuth token revocation

**Long-term containment:**
- Credential rotation
- Service account disabling
- Backup verification

**Platform representation:** Each case Analysis tab documents the exact containment actions taken with specificity.

---

### Phase 4 — Eradication
Removing the threat:
- Web shell deletion
- Malware removal
- Backdoor account deletion
- C2 infrastructure blocking
- Persistence mechanism removal

**Platform representation:** Containment and remediation sections distinguish between immediate eradication vs. longer-term hardening.

---

### Phase 5 — Recovery
Restoring normal operations:
- System restoration from clean backups
- Patch deployment
- Security control validation
- Monitoring enhancement

---

### Phase 6 — Lessons Learned
Post-incident improvement:
- Root cause documentation (5 Whys analysis)
- Gap identification
- Control improvement roadmap
- Training requirements
- Detection rule updates

**Platform representation:** Each case includes a dedicated Lessons Learned section with strategic observations beyond just the technical facts.

---

## Evidence Handling Standards

All evidence in real IR investigations should follow these principles:

### Chain of Custody
- Document who collected evidence, when, and how
- Hash all acquired images (MD5 + SHA256)
- Store originals write-protected
- Document all access to evidence

### Log Preservation
Priority order for log collection:
1. Memory (most volatile) — RAM dumps before anything else
2. Running processes and network connections
3. Windows Event Logs (Security, System, Application, PowerShell)
4. Sysmon logs
5. EDR telemetry
6. SIEM exports
7. Network captures (firewall, proxy, DNS)
8. Disk images (least volatile)

### Forensic Imaging
- Use write blockers on physical media
- Acquire with dd, FTK Imager, or similar
- Verify image integrity with hash comparison
- Never work on original evidence

---

## Log Analysis Cheat Sheet

### Windows Event IDs — Must Know

| Event ID | Meaning | Why It Matters |
|----------|---------|----------------|
| 4624 | Successful logon | Lateral movement, authentication tracking |
| 4625 | Failed logon | Brute force detection |
| 4648 | Explicit credential logon | Pass-the-hash indicator |
| 4662 | AD object access | DCSync detection |
| 4663 | Object access | File/folder access tracking |
| 4688 | Process creation | Malware execution, LOL binaries |
| 4720 | User account created | Backdoor account detection |
| 4732 | User added to group | Privilege escalation |
| 4776 | NTLM auth | Pass-the-hash context |
| 7045 | Service installed | Persistence, lateral movement |

### Sysmon Event IDs — Critical

| Event ID | Meaning |
|----------|---------|
| 1 | Process creation (full command line) |
| 3 | Network connection |
| 7 | Image loaded (DLL injection detection) |
| 8 | CreateRemoteThread (process injection) |
| 10 | Process access (LSASS access detection) |
| 11 | File created |
| 13 | Registry value set |
| 22 | DNS query |
| 23 | File delete |

### PowerShell Logging — Event IDs

| Event ID | Log | Content |
|----------|-----|---------|
| 4103 | PowerShell/Operational | Pipeline execution details |
| 4104 | PowerShell/Operational | **Script block content** — most valuable |
| 4105 | PowerShell/Operational | Script start |
| 400/600 | Windows PowerShell | Engine lifecycle |

---

## MITRE ATT&CK Quick Reference

### Mapping Process
1. Identify the attacker action (what happened)
2. Find the corresponding technique in ATT&CK
3. Document the sub-technique if applicable (e.g., T1059.001 = PowerShell)
4. Note the tactic phase (why the attacker did it)
5. Cross-reference with existing detections — do you have a rule for this?

### Key Techniques in This Platform

| Technique | What to Look For |
|-----------|-----------------|
| T1003.001 LSASS | rundll32+comsvcs, procdump, Task Manager on lsass |
| T1003.006 DCSync | 4662 events from non-DC accounts |
| T1055.001 Process Hollow | CreateRemoteThread into legitimate processes |
| T1059.001 PowerShell | 4104 script block logs, encoded commands, IEX |
| T1110.001 Password Spray | Multiple 4625 failures across many accounts |
| T1566.002 Spearphishing Link | User clicks OAuth consent or credential harvesting |
| T1558.003 Kerberoasting | Multiple SPN ticket requests (4769) |

---

## Threat Intelligence Integration

### IOC Types and Handling

| IOC Type | Confidence Decay | Action |
|----------|-----------------|--------|
| IP Address | 24–72 hours | Block at firewall, monitor |
| Domain | 7–30 days | Block at DNS, proxy |
| File Hash (MD5/SHA1) | Stable | Block in AV/EDR |
| File Hash (SHA256) | Stable | Block in AV/EDR, preferred |
| URL | 24–48 hours | Block at proxy |
| Email address | 30 days | Block at mail gateway |
| Registry key | Stable | Hunt for on all hosts |

### TLP Classification

| Label | Sharing | Usage |
|-------|---------|-------|
| TLP:RED | Named recipients only | Most sensitive, insider cases |
| TLP:AMBER | Organisation + partners | Most IR case data |
| TLP:GREEN | Community | Sanitised IOCs for industry sharing |
| TLP:WHITE | Unrestricted | Public reports, general TTPs |

---

*This methodology guide is part of the CORTEX DFIR Platform portfolio project.*
