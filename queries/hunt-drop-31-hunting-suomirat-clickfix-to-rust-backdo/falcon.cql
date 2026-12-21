// ===== Hunt Drop #31 | SUOMIRAT (Intel Drop #88) | CrowdStrike Falcon NG-SIEM / Advanced Event Search (CQL) =====
// Source: Elastic Security Labs 18 Dec 2026 (primary). ALL QUERIES UNTESTED in a live tenant: test and tune before use.
// Time window: set the time picker to 14 days. Fields marked [UNVERIFIED] could not be confirmed in public docs in this run.
// cqlsearch.com was not reachable (URL not on this sandbox's allowlist); fallback: library.humio.com + CrowdStrike logscale-community-content.

// ---------- H1: ClickFix bootstrap fetch ----------
// Hunt Drop #31 H1 | ATT&CK T1204.004, T1197, T1105 | Hypothesis: cmd/curl/bitsadmin fetch /ue/c|x|b/<id> or write into Windows\Themes
// Expected noise: installers using bitsadmin/curl; allow-list by parent and signer.
#event_simpleName=ProcessRollup2 event_platform=Win
| ImageFileName=/\\(cmd|curl|bitsadmin|powershell)\.exe$/i
| CommandLine=/(\/ue\/[cxb]\/|(curl|bitsadmin).*Windows\\Themes)/i
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine], limit=1000)

// ---------- H2: renamed loader and side-loaded DLL ----------
// Hunt Drop #31 H2 | ATT&CK T1553.005, T1059; persistence analyst mapping T1547.001 | Hypothesis: vclreg.exe -q vclx370.bpl from the Themes folder
// Expected noise: low; vclreg.exe is also a legitimate Embarcadero runtime tool name on developer hosts.
#event_simpleName=ProcessRollup2 event_platform=Win
| ImageFileName=/\\vclreg\.exe$/i OR CommandLine=/(vclx370|vclimg370)/i
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine], limit=1000)

// H2b: file writes and Run key [UNVERIFIED: TargetFileName on NewExecutableWritten, RegObjectName/RegValueName on AsepValueUpdate]
(#event_simpleName=NewExecutableWritten TargetFileName=/(vclx370|vclimg370)|\\vclreg\.exe$/i)
OR (#event_simpleName=AsepValueUpdate RegValueName=/ThemeCache/i)
| table([@timestamp, aid, ComputerName, #event_simpleName, TargetFileName, RegObjectName, RegValueName], limit=1000)

// ---------- H3: C2 IOC sweep, DGA-shaped DNS, SMB fan-out ----------
// Hunt Drop #31 H3 | ATT&CK T1071.001, T1568.002, T1021.002, T1570 | Hypothesis: published C2 domains; word+4-digit .com/.net lookups; many 445 targets
// Expected noise: DGA-shape regex is broad; the 445 threshold (10) is an analyst value.
#event_simpleName=DnsRequest
| DomainName=/(^|\.)(cdnbox7258|syncjob4080|webupdate6281|authmail8781|syncservice9638|linktrust1611|glegchner)\.(com|net)$/i
| groupBy([aid, DomainName], function=count())

// DGA-shaped names seen on few hosts
#event_simpleName=DnsRequest
| DomainName=/^[a-z]{3,14}\d{4}\.(com|net)$/i
| groupBy([DomainName], function=[count(aid, distinct=true, as=hosts), count(as=lookups)])
| hosts <= 3
| sort(lookups, order=desc, limit=200)

// SMB fan-out per process [UNVERIFIED: ContextProcessId on NetworkConnectIP4]; pivot on ContextProcessId to the ProcessRollup2 TargetProcessId
#event_simpleName=NetworkConnectIP4 event_platform=Win RemotePort=445
| groupBy([aid, ContextProcessId], function=count(RemoteAddressIP4, distinct=true, as=targets))
| targets >= 10
