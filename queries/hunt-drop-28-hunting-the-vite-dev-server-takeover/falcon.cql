// HUNT DROP #28 - CrowdStrike Falcon CQL (Next-Gen SIEM / Advanced Event Search) - builds on Intel Drop #76
// UNTESTED in a live tenant: test and tune before use. Set the time picker to 14 days (CQL has no ago()).
// Lines marked [UNVERIFIED] use a field or form not confirmed in this run (see CQL double-check table in the markdown).

// ---------- H1: node spawning shells / download tools (Windows + Linux) ----------
// Hunt: vite-devserver-child-process | ATT&CK: T1190, T1059, T1105 (analyst mapping)
// Hypothesis: exposed Vite dev server runs attacker code, so node spawns recon and download tools.
// Expected noise: developer npm scripts. Tune by CommandLine and UserName.
#event_simpleName=ProcessRollup2 ParentBaseFileName=/^node(\.exe)?$/i
| ImageFileName=/(\\|\/)(cmd|powershell|pwsh|curl|certutil|whoami|hostname|sh|bash|wget)(\.exe)?$/i
| table([aid, UserName, ParentBaseFileName, ImageFileName, CommandLine], limit=1000)

// ---------- H2: dllhost.exe with outbound web connections ----------
// Hunt: dllhost-web-egress | ATT&CK: T1055.012 (analyst mapping), T1071.001
// Expected noise: low. ContextBaseFileName on NetworkConnectIP4 and the cidr() form are [UNVERIFIED].
#event_simpleName=NetworkConnectIP4 ContextBaseFileName=dllhost.exe RemotePort=/^(80|443)$/
| !cidr(RemoteAddressIP4, subnet=["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"])
| groupBy([aid, RemoteAddressIP4, RemotePort], limit=max)

// ---------- IOC sweep (optional; infrastructure rotates) ----------
// Real strings so the query works. Network + DNS:
(#event_simpleName=DnsRequest DomainName=/(^|\.)windows-upgrade\.app$/i) or (#event_simpleName=NetworkConnectIP4 RemoteAddressIP4=/^(167\.254\.242\.39|185\.189\.160\.75)$/)
| groupBy([aid, #event_simpleName, DomainName, RemoteAddressIP4], limit=max)

// Loader on disk / executed:
#event_simpleName=ProcessRollup2 (ImageFileName=/\\cellbudget\.exe$/i or SHA256HashData="ed8381e7d14b8df61dc73133c030d1cce3e51c867853f192792cf5f1518516f0")
| table([aid, UserName, ImageFileName, CommandLine, ParentBaseFileName], limit=1000)
