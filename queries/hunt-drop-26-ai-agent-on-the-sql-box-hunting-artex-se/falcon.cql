// ============================================================
// Hunt Drop #26 - CrowdStrike Falcon (CQL / Next-Gen SIEM Advanced Event Search)
// Builds on Intel Drop #68 (Huntress ARTEX-linked intrusions, 7 Dec 2026)
// UNTESTED in a live tenant: test and tune before use.
// Time window: set the time picker to the last 14 days.
// ============================================================

// ------------------------------------------------------------
// HUNT 1: sqlservr.exe -> cmd / PowerShell, command bursts and markers
// ATT&CK: T1059.001, T1059.003 (Huntress-observed); T1505.001 (analyst mapping)
// Hypothesis: AI agent abusing SQL Server runs many shell commands from sqlservr.exe.
// Expected noise: SQL Agent jobs, backup / monitoring tools. Allow-list by UserName + CommandLine.
// ------------------------------------------------------------
// 1a: marker / encoded-command hits
#event_simpleName=ProcessRollup2 event_platform=Win
| ParentBaseFileName=/^sqlservr\.exe$/i
| ImageFileName=/\\(cmd|powershell|pwsh)\.exe$/i
| CommandLine=/OKQUOTED|OKENC|==EC2==|==WEBCONFIG==|artx_|-(enc|ec|encodedcommand)\s/i
| table([@timestamp, ComputerName, UserName, ImageFileName, CommandLine], limit=200)

// 1b: command burst (run with the time picker on a 10-minute slice, or the last 14 days to rank hosts)
// Huntress saw 82 commands in one 10-minute window; 40+ is a starting threshold. min/max/>= are UNVERIFIED in docs fetched.
#event_simpleName=ProcessRollup2 event_platform=Win
| ParentBaseFileName=/^sqlservr\.exe$/i
| ImageFileName=/\\(cmd|powershell|pwsh)\.exe$/i
| groupBy([ComputerName, UserName], function=[count(as=cmds), min(@timestamp, as=firstSeen), max(@timestamp, as=lastSeen)])
| cmds >= 40
| sort(cmds, order=descending, limit=100)

// ------------------------------------------------------------
// HUNT 2: ARTEX marker strings and staging file names in command lines (any host)
// ATT&CK: T1105, T1059.001
// Hypothesis: artx_* / artx*.ps1 staging and OKQUOTED / OKENC test strings.
// Expected noise: low.
// ------------------------------------------------------------
#event_simpleName=ProcessRollup2
| CommandLine=/OKQUOTED|OKENC|==EC2==|==WEBCONFIG==|artx_|\\Users\\Public\\artx/i
| table([@timestamp, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine], limit=200)

// Optional (UNVERIFIED event name; check it exists in your tenant): script files written
// #event_simpleName=NewScriptWritten FileName=/^artx.*\.ps1$/i
// | table([@timestamp, ComputerName, FileName, FilePath], limit=200)

// ------------------------------------------------------------
// HUNT 3: Linux Java/Tomcat -> shell recon (access_log, /dev/tcp probe, instance role credentials)
// ATT&CK: T1059.004; T1552.005 (analyst mapping); T1552.001 (analyst)
// Hypothesis: Tomcat host shows bash one-liners reading access_log*, probing /dev/tcp, requesting cloud role credentials.
// Expected noise: admin troubleshooting; deploy scripts using the metadata service.
// ------------------------------------------------------------
#event_simpleName=ProcessRollup2 event_platform=Lin
| ParentBaseFileName=/^(java|bash|sh)$/
| ImageFileName=/\/(bash|sh|curl|wget)$/
| CommandLine=/access_log|\/dev\/tcp\/|169\.254\.169\.254|security-credentials/
| table([@timestamp, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine], limit=200)

// Proactive note: Hunt 1 could be promoted to a Falcon correlation rule / custom IOA once tuned
// (sqlservr.exe -> cmd/PowerShell with 40+ in 10 min, or any marker / encoded hit).
