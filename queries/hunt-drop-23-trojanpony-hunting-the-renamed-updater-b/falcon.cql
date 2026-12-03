// HUNT DROP #23 | TrojanPony renamed signed updater / fake AI skills | builds on Intel Drop #56
// UNTESTED in a live tenant: test and tune before any production use.
// Time window: set the Falcon time picker to the last 14 days.
// Lines marked [UNVERIFIED] use syntax or fields not seen in the public pages opened in this run.

// ===== Q1  Executables run from agent skills/plugins folders or with published kit names =====
// ATT&CK: T1574.002, T1036.005 (analyst mapping)
// Hypothesis: a renamed signed Notepad++ updater runs from ~/.claude/skills or ~/.claude/plugins and side-loads libcurl.dll.
// Expected noise: legitimate skills that bundle helper binaries.
#event_simpleName=ProcessRollup2 event_platform=Win
| ImageFileName=/\\\.claude\\(skills|plugins)\\.*\.exe$/i OR ImageFileName=/\\(vibecodecalc|council-worker|RightForm)\.exe$/i
| groupBy([aid, UserName, ImageFileName, ParentBaseFileName], function=[count(as=runs), collect(CommandLine)], limit=max)
| sort(runs, limit=1000)

// ===== Q2  Defender exclusions added from PowerShell =====
// ATT&CK: T1059.001, T1562.001 (analyst mapping)
// Hypothesis: loader runs powershell Add-MpPreference -ExclusionPath on %TEMP% and C:\ProgramData paths.
// Expected noise: admin/Intune baselines; allow-list by ParentBaseFileName and UserName.
#event_simpleName=ProcessRollup2 event_platform=Win
| ImageFileName=/\\(powershell|pwsh)\.exe$/i
| CommandLine=/Add-MpPreference.*ExclusionPath/i
| groupBy([aid, UserName, ParentBaseFileName], function=[count(as=runs), collect(CommandLine)], limit=max)
| sort(runs, limit=1000)

// ===== Q3  Fake RuntimeBroker.exe outside System32 =====
// ATT&CK: T1036.005 (analyst mapping)
// Hypothesis: trojan installs as C:\ProgramData\Windows\Microsoft\RuntimeBroker.exe.
// Expected noise: low.
// [UNVERIFIED] negated regex filter ImageFileName!=/.../i (field!=/regex/ syntax not seen in pages opened)
#event_simpleName=ProcessRollup2 event_platform=Win
| ImageFileName=/\\RuntimeBroker\.exe$/i
| ImageFileName!=/\\System32\\/i
| table([aid, UserName, ImageFileName, ParentBaseFileName, CommandLine], limit=1000)

// ===== Q4  C2 behaviour: TCP 406/408 to public addresses =====
// ATT&CK: T1571 (analyst mapping)
// Hypothesis: trojan uses TCP 406 (WebSocket) and 408 (GET /task/<id>).
// Expected noise: low; rare ports.
#event_simpleName=NetworkConnectIP4 event_platform=Win
| in(RemotePort, values=[406, 408])
| !cidr(RemoteAddressIP4, subnet=["224.0.0.0/4", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "0.0.0.0/32"])
| groupBy([aid, RemoteAddressIP4, RemotePort], limit=max)
| sort(_count, limit=1000)

// ===== Q5a  IOC sweep: published C2 domains (DNS) =====
// ATT&CK: T1071 (analyst mapping). Hosts published July-Nov 2026; infrastructure rotates, so treat misses as non-conclusive.
#event_simpleName=DnsRequest event_platform=Win
| in(DomainName, values=["mopsikimilie.cc", "mopsteam.cc", "moooooooooooops.cv", "promptreel.xo.je"])
| groupBy([aid, DomainName], limit=max)

// ===== Q5b  IOC sweep: published C2 IPs =====
#event_simpleName=NetworkConnectIP4 event_platform=Win
| in(RemoteAddressIP4, values=["145.63.134.94", "192.162.199.167"])
| groupBy([aid, RemoteAddressIP4, RemotePort], limit=max)

// Proactive note (hunting, not detection): once tuned, Q2 and Q3 are candidates for a Falcon correlation rule / custom IOA (threshold: 1 event from a non-admin parent).
