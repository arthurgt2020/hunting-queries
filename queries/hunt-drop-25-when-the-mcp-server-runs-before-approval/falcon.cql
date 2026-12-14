// Hunt Drop #25 | MIOU fake MCP servers | CrowdStrike Falcon CQL (Next-Gen SIEM / Advanced Event Search)
// Set the time picker to 14 days. Untested in a live tenant: validate first.
// Lines marked UNVERIFIED use names/syntax not confirmed in public docs fetched this run.

// HUNT: H1 python -c child under python (MCP server hidden task)
// Hunt Drop #25 (builds on Intel Drop #64)
// ATT&CK: T1204.002, T1059.006 (analyst mapping)
// Hypothesis: Client-launched Python spawns a hidden python child fed code.
// Expected noise: Dev tooling using python -c. Allow-list by parent path.
// UNTESTED in a live tenant. Test and tune before any production use.
#event_simpleName=ProcessRollup2 event_platform=Win
| ImageFileName=/\\pythonw?\.exe$/i
| ParentBaseFileName=/^pythonw?\.exe$/i
| CommandLine=/(\s-c\s|\s-\s*$)/i
| groupBy([aid, ComputerName, UserName, ParentBaseFileName, CommandLine], limit=max)  // UNVERIFIED: ComputerName/UserName are enrichment fields
| sort(_count, order=asc, limit=200)

// HUNT: H2 msedgeview.dll drop, COM hijack, rundll32
// Hunt Drop #25 (builds on Intel Drop #64)
// ATT&CK: T1546.015, T1218.011, T1036.005
// Hypothesis: Disguised EdgeWebView DLL, HKCU CLSID InprocServer32 to AppData\Local, rundll32 loads it.
// Expected noise: Per-user COM servers (signed apps) under AppData\Local.
// UNTESTED in a live tenant. Test and tune before any production use.
// UNVERIFIED: RegGenericValueUpdate (docs only confirm AsepValueUpdate), NewExecutableWritten/TargetFileName, regex on #event_simpleName
#event_simpleName=/^(AsepValueUpdate|RegGenericValueUpdate|NewExecutableWritten)$/ event_platform=Win
| (TargetFileName=/\\Microsoft\\EdgeWebView\\msedgeview\.dll$/i) or (RegObjectName=/InprocServer32/i RegStringValue=/\\AppData\\Local\\/i)
| table([@timestamp, aid, ComputerName, #event_simpleName, TargetFileName, RegObjectName, RegStringValue], limit=1000)

#event_simpleName=ProcessRollup2 event_platform=Win
| ImageFileName=/\\rundll32\.exe$/i
| CommandLine=/msedgeview\.dll/i
| table([@timestamp, aid, ComputerName, ParentBaseFileName, CommandLine], limit=1000)

// HUNT: H3 Browser v20 temp profile + nailproxy DNS sweep
// Hunt Drop #25 (builds on Intel Drop #64)
// ATT&CK: T1555.003 (analyst mapping), T1071 (analyst)
// Hypothesis: Beretta launches a browser with %TEMP%\v20_* profile; earlier delivery domain nailproxy.space.
// Expected noise: Browser automation tools with temp profiles.
// UNTESTED in a live tenant. Test and tune before any production use.
#event_simpleName=ProcessRollup2 event_platform=Win
| ImageFileName=/\\(chrome|msedge|brave|firefox)\.exe$/i
| CommandLine=/\\Temp\\v20_/i
| table([@timestamp, aid, ComputerName, ParentBaseFileName, CommandLine], limit=1000)

// IOC sweep. UNVERIFIED: DnsRequest/DomainName pairing (DomainName field confirmed on community pages)
#event_simpleName=DnsRequest event_platform=Win
| DomainName=/(^|\.)nailproxy\.space$/i
| groupBy([aid, ComputerName, DomainName], limit=max)
