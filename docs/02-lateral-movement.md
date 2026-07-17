# 02 — Lateral Movement & Domain Exposure

## Objective
Determine whether TrickBot spread beyond the initial workstation, and identify the scope
of exposure within the domain.

## Method
Searched the capture for additional hosts beaconing to the same C2 infrastructure
(`36.89.106.69` and the secondary C2 `203.176.135.102`) using the same URI naming
convention identified in [01](01-initial-compromise.md). A second, distinct source IP
was found issuing a structurally identical POST request.

## Findings

A second infected host was confirmed as the **Domain Controller**:

| Field | Value |
|---|---|
| Host Name | `CATBOMBER-DC` |
| Full Computer Name (FQDN) | `Catbomber-DC.catbomber.net` |
| IP Address | `10.5.28.8` |
| Operating System | Windows Server 2008 R2 Standard |
| Role | Domain Controller |
| Logged-in User | `Administrator` |

## Supporting Traffic

```
No.     Time          Source      Destination        Protocol  Info
2356    788.611939    10.5.28.229 203.176.135.102     HTTP  POST /yas33/CAT-BOMB-W7-PC_W617601.1071BE9788304FBD0C52B1EE36701166/90/ HTTP/1.1
12886   1285.556233   10.5.28.8   203.176.135.102     HTTP  POST /jim734/CATBOMBER-DC_W617601.6019FD9E35E11D1F54B4CABDE0F3477D/90/ HTTP/1.1
```

`ipconfig /all` output recovered from the session confirms host identity:

```
Host Name . . . . . . . . . . . . : Catbomber-DC
Primary Dns Suffix . . . . . . . . : catbomber.net
IPv4 Address . . . . . . . . . . . : 10.5.28.8 (Preferred)
Default Gateway  . . . . . . . . . : 10.5.28.1
```

## Assessment

The reuse of the `/90/` exfiltration gate — the same URI pattern previously seen on
`CAT-BOMB-W7-PC` — from a *second, structurally distinct host that also happens to be the
Domain Controller* is strong evidence of lateral movement rather than a coincidental
second infection. Given TrickBot's known worming module (`wormDLL`) abuses SMB and
harvested domain credentials to spread, and the DC is logged in as `Administrator`, this
represents **full domain compromise risk**: an attacker with code execution on the DC can
dump `NTDS.dit`, create golden tickets, and pivot to every machine in the domain.

**Next:** [03 — Credential Harvesting](03-credential-harvesting.md)
