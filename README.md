# TrickBot Infection & Active Directory Compromise — PCAP Forensic Investigation

A network forensics investigation of a TrickBot malware infection that escalated from a single
Windows 7 workstation to full compromise of a Windows Server 2008 R2 Domain Controller.
The investigation was performed entirely from packet capture (PCAP) evidence, reconstructing
the attack chain from initial C2 beaconing through credential theft and lateral movement, and
closing with a full incident response plan mapped to NIST SP 800-61.

> **Scope note:** This is a defensive/analytical writeup based on a static, pre-captured PCAP
> of a known TrickBot sample. No live systems, real organizations, or real credentials are
> involved — the "catbomber.net" domain and associated hosts are lab/training artifacts.

---

## TL;DR

| | |
|---|---|
| **Malware family** | TrickBot (Emotet/ERPH-related delivery chain) |
| **Initial vector** | Phishing → malicious download disguised as image files |
| **Patient zero** | `CAT-BOMB-W7-PC` (10.5.28.229) — Windows 7 Professional |
| **Escalation** | Lateral movement to Domain Controller `CATBOMBER-DC` (10.5.28.8) |
| **Impact** | Cleartext credential exfiltration (POP3/Outlook), DC compromise |
| **C2 infrastructure** | `36.89.106.69`, `203.176.135.102:8082`, `162.216.0.163` |
| **Analysis method** | Wireshark PCAP analysis, VirusTotal sample verification |
| **Deliverables** | IOC list, Suricata/Snort detection rules, MITRE ATT&CK mapping, full IR plan |

---

## Repository Structure

```
trickbot-dfir-investigation/
├── README.md                          # This file
├── docs/
│   ├── 01-initial-compromise.md       # Patient zero identification
│   ├── 02-lateral-movement.md         # Domain Controller compromise
│   ├── 03-credential-harvesting.md    # Cleartext credential exfiltration
│   ├── 04-malware-analysis.md         # Dropped executables, hashes, VT results
│   ├── 05-mitre-attack-mapping.md     # ATT&CK technique mapping
│   ├── 06-timeline.md                 # Consolidated attack timeline
│   └── incident-response-plan.md      # Full NIST SP 800-61 aligned IR plan
├── iocs/
│   └── indicators.csv                 # Machine-readable IOC list
├── detection-rules/
│   └── trickbot.rules                 # Suricata/Snort detection rules
└── screenshots/                       # VirusTotal detection screenshots (referenced in docs)
```

---

## Attack Chain Summary

```
Phishing email
      │
      ▼
CAT-BOMB-W7-PC (10.5.28.229)  ──HTTP POST──▶  36.89.106.69 (C2)
      │  downloads imgpaper.png / cursor.png (disguised PE32 loaders)
      │  from 162.216.0.163
      ▼
Credential-stealing module fires
      │  exfiltrates Outlook/POP3 creds in cleartext to C2
      ▼
Lateral movement via SMB
      ▼
CATBOMBER-DC (10.5.28.8)  ──HTTP POST──▶  203.176.135.102:8082 (secondary C2)
      │  Domain Controller now compromised
      ▼
Domain-wide compromise risk (credential dumping, further lateral movement)
```

See [`docs/06-timeline.md`](docs/06-timeline.md) for the frame-by-frame timeline.

---

## Key Findings

1. **Initial compromise**: `CAT-BOMB-W7-PC` (user `phillip.ghent`) was the first infected host,
   identified from the earliest TrickBot HTTP POST beacons in the capture.
2. **Lateral movement**: A second, near-identical POST pattern to the same C2 infrastructure
   originated from `CATBOMBER-DC`, the domain controller — confirming the infection reached
   the most privileged asset in the environment.
3. **Credential exposure**: TrickBot's mail-stealer module exfiltrated Outlook/POP3 credentials
   in **cleartext** over HTTP, including the account `phillip.ghent` at `mail.catbomber.net`.
4. **Payload delivery**: Two PE32 executables were dropped disguised as PNG image files
   (`imgpaper.png`, `cursor.png`), both flagged by 60+ engines on VirusTotal as TrickBot/Emotet
   loaders sharing an identical file size (492 KB), suggesting a packed/repackaged binary reused
   across delivery attempts.
5. **Root cause enablers**: No egress filtering (allowed C2 callbacks), SMBv1 exposure (enabled
   lateral movement), and lack of attachment sandboxing (allowed initial payload delivery).

Full technical detail for each finding is in [`docs/`](docs/).

---

## Tools Used

- **Wireshark** — PCAP traffic analysis, HTTP object extraction, filter-based triage
- **VirusTotal** — Static/dynamic verification of extracted executables
- **CyberChef** *(optional, for hash/encoding verification)*
- Manual OSINT correlation of C2 IP infrastructure

---

## Indicators of Compromise

Full list in [`iocs/indicators.csv`](iocs/indicators.csv). Summary:

| Type | Value | Context |
|---|---|---|
| IPv4 | 36.89.106.69 | Primary C2 — credential exfil, first-stage beacon |
| IPv4 | 203.176.135.102:8082 | Secondary C2 — DC beacon |
| IPv4 | 162.216.0.163 | Payload delivery server |
| SHA256 | `934c84524389ecfb3b1dfcb28f9697a2b52ea0ebcaa510469f0d2d9086bcc79a` | imgpaper.png (PE32) |
| SHA256 | `4e76d73f3b303e481036ada80c2eeba8db2f306cbc9323748560843c80b2fed1` | cursor.png (PE32) |
| Domain | catbomber.net | Victim domain (lab) |
| URI pattern | `/81/`, `/90/` | TrickBot exfil URI markers |

---

## Detection Rules

Suricata/Snort rules for the C2 patterns observed are in
[`detection-rules/trickbot.rules`](detection-rules/trickbot.rules).

---

## Incident Response Plan

A complete four-phase IR plan (Preparation → Detection & Analysis → Containment/Eradication/
Recovery → Post-Incident Activity), aligned to **NIST SP 800-61**, is documented in
[`docs/incident-response-plan.md`](docs/incident-response-plan.md).

---

## Disclaimer

This repository is for educational and portfolio purposes. All IOCs are documented for
detection-engineering and awareness use only — do not use them to attack or scan systems
you do not own or have authorization to test.

## License

[MIT](LICENSE) — sample writeups and rules are free to reuse with attribution.
