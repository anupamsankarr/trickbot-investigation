# Incident Response Plan — TrickBot Infection & Domain Controller Compromise

Aligned to the **NIST SP 800-61 Rev. 2** incident response lifecycle.

---

## Phase 1: Preparation

Goal: reduce the likelihood and blast radius of a TrickBot-style infection reaching Active
Directory.

**Email Security**
- Deploy a secure email gateway (e.g., Proofpoint/Mimecast) with attachment sandboxing.
- Block macro-enabled Office files from external senders.
- Enforce SPF, DKIM, and DMARC to prevent phishing/spoofing.
- Run recurring phishing-awareness training and simulated phishing campaigns.

**Endpoint Security**
- Deploy EDR across all endpoints to detect credential dumping and suspicious PowerShell/
  script-host activity.
- Block execution of unsigned binaries via application allowlisting (e.g., WDAC, AppLocker).
- Monitor for abnormal outbound HTTP POST traffic, especially from non-browser processes.

**Network Security**
- Disable SMBv1 domain-wide to remove a primary lateral-movement path.
- Deploy IDS/IPS (Suricata/Snort) with TrickBot signatures — see
  [`detection-rules/trickbot.rules`](../detection-rules/trickbot.rules).
- Apply egress filtering to restrict outbound traffic from workstations to only what's
  business-required; deny-by-default for unknown external IPs.

**Active Directory Security**
- Enforce least-privilege access; no standing Domain Admin sessions on workstations.
- Use Privileged Access Workstations (PAWs) for all administrative tasks.
- Deploy Microsoft LAPS for randomized local admin passwords.
- Monitor privileged group membership changes and privileged account logons.

---

## Phase 2: Detection & Analysis

### How this incident was detected
Reconstructed via PCAP analysis, revealing:
- Repeated HTTP POST requests to external C2 servers (`36.89.106.69`, `203.176.135.102`)
- A correlated beacon pattern between a workstation and the Domain Controller
- Domain Controller generating abnormal outbound internet traffic
- Data exfiltration via consistent URI markers (`/81/`, `/90/`)

### Alert triggers for a live environment
- Unusual HTTP POST traffic to unknown/unclassified external IPs
- SMBv1 usage or exploitation attempts inside the network
- Any outbound internet connection originating from a Domain Controller
- TrickBot-style URI patterns in HTTP requests (see detection rules)
- POP3/IMAP/SMTP credential strings appearing in outbound HTTP bodies (DLP trigger)

### Example detection logic

```
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"TrickBot C2 Exfil Gate /81"; content:"/81"; http_uri; sid:1000001; rev:1;)
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"TrickBot C2 Exfil Gate /90"; content:"/90"; http_uri; sid:1000002; rev:1;)
alert tcp $HOME_NET any -> $EXTERNAL_NET 8082 (msg:"TrickBot Secondary C2 Port"; sid:1000003; rev:1;)
```

Full rule set: [`detection-rules/trickbot.rules`](../detection-rules/trickbot.rules)

### Key IOCs
See [`iocs/indicators.csv`](../iocs/indicators.csv) for the full machine-readable list.

---

## Phase 3: Containment, Eradication & Recovery

### Containment (short-term)
- Isolate infected workstation `10.5.28.229` from the network (EDR network isolation or
  physical disconnection).
- Restrict or disconnect the Domain Controller `10.5.28.8` from external network access
  immediately — this is the highest-priority action given DC-level compromise.
- Block known malicious IPs (`36.89.106.69`, `203.176.135.102`, `162.216.0.163`) at the
  perimeter firewall.
- Disable the compromised user account (`phillip.ghent`) and force a credential reset.
- Force a **domain-wide** credential reset given the DC-level exposure — assume `NTDS.dit`
  may have been accessed and treat all domain credentials as potentially compromised.

### Eradication
- Reimage infected systems from known-good media (preferred over manual cleanup, given
  TrickBot's persistence and modular re-infection capability).
- Remove malware persistence mechanisms (scheduled tasks, registry Run keys, services).
- Run a full EDR/AV scan across the environment to catch any additional infected hosts.
- Patch known vulnerabilities and permanently disable SMBv1 domain-wide.
- Rotate the `krbtgt` account password twice (standard practice after suspected DC
  compromise, to invalidate any forged Kerberos tickets).

### Recovery
- Restore the Domain Controller from a known-good, pre-infection backup.
- Enforce an enterprise-wide password reset, including service accounts.
- Validate system integrity (hash verification, EDR clean bill of health) before
  reconnecting any host to the network.
- Monitor closely for repeat C2 callbacks or abnormal traffic for at least 30 days
  post-recovery.

---

## Phase 4: Post-Incident Activity (Lessons Learned)

A structured post-incident review should involve SOC, IT infrastructure, and management
stakeholders.

### Key findings
- Phishing enabled the initial compromise (assessed initial access vector).
- Absence of SMBv1 restrictions allowed lateral movement to reach the Domain Controller.
- Lack of egress filtering allowed sustained, undetected C2 communication.
- Cleartext credential transmission (POP3, no additional transport protection on the
  exfil channel) made stolen credentials immediately usable by the attacker.

### Recommended improvements
- Fully disable legacy protocols (SMBv1) across the environment.
- Strengthen email filtering and phishing controls; expand security awareness training.
- Implement strict outbound/egress traffic restrictions, with allowlisting for
  business-critical destinations only.
- Improve IDS/IPS coverage for TrickBot and related banking-trojan behaviors.
- Increase network segmentation between workstations and servers, and enforce a
  Tier 0/1/2 administrative model to prevent workstation compromise from ever reaching
  the Domain Controller directly.
- Introduce DLP rules to flag credential-shaped strings (`protocol://host:port|user|pass`)
  in outbound traffic.
