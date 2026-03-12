# CORTEX — Digital Forensics & Incident Response Platform

> *"A mini digital forensics lab that makes recruiters think: this person already thinks like a SOC analyst."*

![Platform Screenshot](./screenshots/dashboard.png)

---

## Overview

**CORTEX** is a professional-grade Incident Response Investigation Platform built as a cybersecurity portfolio project. It simulates a real DFIR analyst's workflow — from initial SIEM alert triage through to structured case reporting — across 6 realistic, technically-accurate incident scenarios.

This project demonstrates:
- **SOC analyst investigative methodology**
- **Digital forensics and evidence analysis**
- **Threat intelligence and IOC management**
- **MITRE ATT&CK framework mapping**
- **Structured incident response reporting**
- **Modern security tooling (SIEM, EDR, DLP, UEBA)**

---

## Live Demo

> **[▶ View Live on GitHub Pages / Vercel / Netlify]**  
> *(Deploy instructions below)*

---

## Incident Case Studies

| Case ID | Operation | Category | Severity | Dwell | Analyst |
|---------|-----------|----------|----------|-------|---------|
| IR-2024-001 | **Phantom Harvest** | Business Email Compromise | 🔴 CRITICAL | 6 days | J. Reeves |
| IR-2024-002 | **Iron Moth** | APT / Cobalt Strike | 🔴 CRITICAL | 11 hours | D. Kowalski |
| IR-2024-003 | **Black Frost** | LockBit 3.0 Ransomware | 🔴 CRITICAL | 21 days | A. Nguyen |
| IR-2024-004 | **Serpent Shell** | PowerShell LOTL / PrivEsc | 🟠 HIGH | 4h 28m | M. Torres |
| IR-2024-005 | **Hollow Root** | Web Shell / Data Exfil | 🟠 HIGH | 9 days | K. Sharma |
| IR-2024-006 | **Shadow Ledger** | Insider Threat | 🟠 HIGH | 34 days | R. Chen |

---

## Platform Features

### 🖥️ SIEM Live Dashboard
- Real-time alert queue with pulsing open incidents
- Severity distribution analytics
- MITRE ATT&CK tactic heat map across all 6 cases
- Animated KPI counters (cases, IOCs, TTPs, closed incidents)
- Incident category breakdown

### 📂 Case File Repository
- Full-text deep search (title, category, analyst, IOC values, timeline events)
- Per-case threat severity bar (colour-coded timeline event distribution)
- Dwell time, host count, IOC count, TTP count at a glance

### 🔍 Per-Case Investigation Tabs

**Attack Graph**
- Kill chain phase visualization (Initial Access → Impact)
- MITRE ATT&CK technique cards per phase with arrow flow
- Full chronological event timeline with actor attribution, severity, and TTP tags

**IOC Table**
- Filterable by type (IP, Domain, SHA256, Registry, Process, etc.)
- Confidence-colour-coded (HIGH/MEDIUM/LOW)
- Filter resets cleanly on case switch

**Log Evidence Viewer**
- Expandable raw log entries (Windows Event Log, EDR, SIEM, WAF, Apache)
- Live keyword search with yellow highlight
- Realistic log content for each detection source

**MITRE ATT&CK Map**
- Per-case TTP cards with tactic + phase labels
- Tactic breakdown summary panel

**Analysis**
- Root Cause Analysis (numbered, structured)
- Containment Actions taken
- Remediation Plan
- Lessons Learned
- Analyst Notes scratchpad (session-persisted per case)

---

## MITRE ATT&CK Coverage

| Tactic | Techniques Observed |
|--------|-------------------|
| Initial Access | T1566.002, T1189, T1110.001, T1078, T1190 |
| Execution | T1203, T1059.001 |
| Persistence | T1078.004, T1219, T1136.001, T1505.003 |
| Privilege Escalation | T1574.009, T1078.002, T1484.001 |
| Defense Evasion | T1055.001, T1562.001 |
| Credential Access | T1003.001, T1550.002, T1558.003, T1003.006 |
| Discovery | T1069.002, T1083, T1033 |
| Lateral Movement | T1021.001, T1021.002, T1534 |
| Collection | T1114.002, T1213, T1074.001 |
| Command & Control | T1071.001 |
| Exfiltration | T1114.003, T1048, T1052.001, T1567.002 |
| Impact | T1490, T1486 |

---

## Tech Stack

| Layer | Technology |
|-------|-----------|
| Framework | React 18 |
| Build Tool | Vite 5 |
| Styling | Inline CSS-in-JS (zero dependencies) |
| State | React Hooks (useState, useEffect, useRef) |
| Animations | CSS keyframes + requestAnimationFrame |
| Data | Static — all case data in `src/App.jsx` |

**Zero external UI dependencies** — the entire platform is built with React and native CSS only.

---

## Getting Started

### Prerequisites
- Node.js 18+ ([download](https://nodejs.org))
- Git ([download](https://git-scm.com))
- VS Code ([download](https://code.visualstudio.com)) *(recommended)*

### Installation

```bash
# 1. Clone the repository
git clone https://github.com/YOUR_USERNAME/cortex-dfir-platform.git

# 2. Navigate into the project
cd cortex-dfir-platform

# 3. Install dependencies
npm install

# 4. Start the development server
npm run dev
```

The platform opens automatically at **http://localhost:3000**

### Build for Production

```bash
npm run build      # Outputs to /dist
npm run preview    # Preview the production build locally
```

---

## Deployment

### Option A — Vercel (Recommended, free)
```bash
npm install -g vercel
vercel --prod
```

### Option B — Netlify (free)
```bash
npm run build
# Drag and drop the /dist folder to netlify.com/drop
```

### Option C — GitHub Pages
```bash
npm install --save-dev gh-pages
# Add to package.json scripts: "deploy": "gh-pages -d dist"
npm run build && npm run deploy
```

---

## Project Structure

```
cortex-dfir-platform/
├── public/                  # Static assets
├── src/
│   ├── App.jsx              # Full platform (all components + case data)
│   └── main.jsx             # React DOM entry point
├── docs/                    # Investigation methodology documentation
├── screenshots/             # Platform screenshots for README/portfolio
├── .vscode/
│   ├── settings.json        # Recommended editor config
│   └── extensions.json      # Recommended extensions
├── index.html               # HTML entry point
├── vite.config.js           # Vite configuration
├── package.json
├── .eslintrc.cjs
├── .gitignore
└── README.md
```

---

## Investigation Methodology

Each case follows the professional DFIR investigation framework:

```
1. Alert Triage        → SIEM signal analysis, initial classification
2. Scope Definition    → Affected assets, timeline boundaries
3. Evidence Collection → Log preservation, forensic imaging
4. Attack Reconstruction → Kill chain mapping, TTP identification
5. Root Cause Analysis → Vulnerability/misconfiguration identification
6. Containment         → Immediate threat neutralisation
7. Eradication         → Persistence removal, credential rotation
8. Recovery            → System restoration, validation
9. Lessons Learned     → Process improvements, detection gaps
10. Reporting          → Executive summary + technical documentation
```

---

## About This Project

This platform was built to demonstrate professional-level security analysis skills for SOC analyst, DFIR, and threat intelligence roles. Every incident scenario, log entry, IOC, and MITRE mapping is technically accurate and based on real attack patterns documented in public threat intelligence reports.

**Scenarios are simulated for educational and portfolio purposes. All IOCs, company names, and individuals are fictional.**

---

## Recommended VS Code Extensions

Install with one click via `.vscode/extensions.json`:
- **Prettier** — code formatting
- **ESLint** — linting
- **ES7 React Snippets** — component shortcuts
- **GitLens** — enhanced Git integration
- **One Dark Pro** — dark theme matching the platform aesthetic

---

## License

MIT — free to use, fork, and adapt for your own portfolio.

---

*Built with obsessive attention to technical accuracy. Every log entry is real. Every TTP is mapped. Every detection gap is documented.*
