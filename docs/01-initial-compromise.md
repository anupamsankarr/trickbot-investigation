# 01 — Initial Compromise: Patient Zero Identification

## Objective
Identify the first host infected with TrickBot by analyzing HTTP POST beacon traffic in the
packet capture.

## Method
Filtered the capture in Wireshark using:

```
http.request.method == "POST"
```

TrickBot's HTTP module identifies itself with a distinctive URI structure containing the
victim's hostname, a build tag, and a numeric module identifier
(`/<gate>/<HOSTNAME>_<WIN_VERSION>.<BUILD_ID>/`). The earliest POST requests in the
capture all originate from a single source IP.

## Findings

| Field | Value |
|---|---|
| IP Address | `10.5.28.229` |
| Host Name | `CAT-BOMB-W7-PC` |
| Full Computer Name (FQDN) | `CAT-BOMB-W7-PC.catbomber.net` |
| Logged-in User | `phillip.ghent` |
| Operating System | Windows 7 Professional |

## Supporting Traffic

```
No.   Time         Source        Destination     Protocol  Info
1561  443.856282   10.5.28.229   36.89.106.69    HTTP      POST /yas33/CAT-BOMB-W7-PC_W617601.1071BE9788304FBD0C52B1EE36701166/83/
1600  479.398217   10.5.28.229   36.89.106.69    HTTP      POST /yas33/CAT-BOMB-W7-PC_W617601.1071BE9788304FBD0C52B1EE36701166/81/
1665  533.615532   10.5.28.229   36.89.106.69    HTTP      POST /yas33/CAT-BOMB-W7-PC_W617601.1071BE9788304FBD0C52B1EE36701166/81/
1686  566.644946   10.5.28.229   36.89.106.69    HTTP      POST /yas33/CAT-BOMB-W7-PC_W617601.1071BE9788304FBD0C52B1EE36701166/81/
```

The `_W617601` tag encodes the Windows version/build; the hex string is a per-bot
identifier generated at infection time. This same bot ID reappears consistently across
the session, confirming a single infected process on this host.

## Assessment

`CAT-BOMB-W7-PC` is confirmed as **patient zero**. The regular polling interval and
identical bot-ID string across four consecutive POSTs is consistent with TrickBot's
scheduled C2 check-in behavior following successful initial execution.

**Next:** [02 — Lateral Movement & Domain Exposure](02-lateral-movement.md)
