# 06 — Consolidated Attack Timeline

All timestamps are relative capture time (seconds from start of PCAP) as shown in Wireshark's
`Time` column, since the capture does not include absolute wall-clock alignment beyond the
HTTP response `Date` headers.

| Rel. Time (s) | Frame | Source | Destination | Event |
|---|---|---|---|---|
| 443.86 | 1561 | 10.5.28.229 | 36.89.106.69 | First C2 beacon from `CAT-BOMB-W7-PC` (module `/83/`) |
| 479.40 | 1600 | 10.5.28.229 | 36.89.106.69 | C2 check-in (module `/81/`) — credential exfil gate |
| 533.62 | 1665 | 10.5.28.229 | 36.89.106.69 | C2 check-in (module `/81/`) |
| — | — | 10.5.28.229 | 36.89.106.69 | Credential exfil payload observed: `pop3://mail.catbomber.net:995\|phillip.ghent\|gh3ntf@st` |
| 566.64 | 1686 | 10.5.28.229 | 36.89.106.69 | C2 check-in (module `/81/`) |
| — | 4030 | 10.5.28.229 | 162.216.0.163 | `GET /images/imgpaper.png` — disguised PE32 payload download |
| — | 9236 | 10.5.28.229 | 162.216.0.163 | `GET /images/cursor.png` — disguised PE32 payload download |
| 788.61 | 2356 | 10.5.28.229 | 203.176.135.102:8082 | Secondary C2 check-in (module `/90/`) from workstation |
| 1285.56 | 12886 | 10.5.28.8 | 203.176.135.102:8082 | **Domain Controller beacon** — same URI pattern, confirms DC compromise |

## Interpretation

1. Initial beaconing establishes `CAT-BOMB-W7-PC` as patient zero (t≈443s).
2. Credential theft occurs early and repeatedly (t≈479–566s) — the mail-stealer module
   appears to run shortly after initial check-in, before any lateral movement is visible.
3. Payload staging (`imgpaper.png`, `cursor.png`) occurs interleaved with C2 activity,
   consistent with modular download-and-execute behavior.
4. Approximately **8 minutes elapse** between the workstation's secondary C2 check-in
   (t≈788s) and the Domain Controller's first beacon (t≈1285s) — a plausible window for
   SMB-based lateral movement and remote execution on the DC.

**Next:** [Incident Response Plan](incident-response-plan.md)
