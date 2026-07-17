# 05 — MITRE ATT&CK Mapping

Mapping of observed and inferred TrickBot activity to MITRE ATT&CK (Enterprise) techniques,
based on network evidence in this capture plus TrickBot's documented tradecraft.

| Phase | Technique ID | Technique Name | Evidence in this investigation |
|---|---|---|---|
| Initial Access | T1566 | Phishing | Inferred delivery vector (not directly captured in PCAP, based on TrickBot's standard delivery chain) |
| Execution | T1204.002 | User Execution: Malicious File | Disguised PE32 files (`imgpaper.png`, `cursor.png`) requiring user/process execution |
| Defense Evasion | T1036.008 | Masquerading: Masquerade File Type | Executables served with `.png` extensions and image-like names |
| Defense Evasion | T1497 | Virtualization/Sandbox Evasion | `checks-user-input`, `direct-cpu-clock-access` VT behavior tags |
| Command and Control | T1071.001 | Application Layer Protocol: Web Protocols | HTTP POST beaconing to `36.89.106.69` and `203.176.135.102:8082` |
| Command and Control | T1132 | Data Encoding | Multipart/form-data encoded C2 traffic |
| Credential Access | T1555.003 | Credentials from Password Stores: Credentials from Web Browsers/Mail Clients | Cleartext Outlook/POP3 credential exfiltration (`mailsearcher`/`pwgrab32` module) |
| Discovery | T1016 | System Network Configuration Discovery | `ipconfig /all` output recovered from host activity |
| Lateral Movement | T1021 / T1210 | Remote Services / Exploitation of Remote Services (SMB) | Second infection beacon originating from Domain Controller `10.5.28.8` |
| Exfiltration | T1041 | Exfiltration Over C2 Channel | Credential and system data POSTed directly to C2 infrastructure |
| Persistence | T1547 / T1053 | Boot or Logon Autostart / Scheduled Task | `persistence` VT behavior tag on both extracted samples |

## Notes

- Techniques marked "inferred" are based on TrickBot's well-documented standard behavior and
  are **not directly evidenced** in this specific PCAP — they're included for completeness of
  the attack narrative, and this distinction is preserved intentionally rather than overstating
  what the packet capture alone proves.
- The **Lateral Movement** classification (T1021/T1210) is an assessment based on the
  correlated beacon pattern between the workstation and DC (see [02](02-lateral-movement.md)) —
  the PCAP does not contain visible SMB exploitation packets, so this is the analysis' one
  inferential leap, flagged here explicitly.

**Next:** [06 — Consolidated Timeline](06-timeline.md)
