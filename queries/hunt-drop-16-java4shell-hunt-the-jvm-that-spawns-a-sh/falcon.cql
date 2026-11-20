// HUNT DROP #16 - Java4Shell CVE-2026-114938 (builds on Intel Drop #43)
// UNTESTED. Set the time picker to the last 14 days. ATT&CK IDs are ANALYST mappings (sources give none).
// CQL double-check: cqlsearch.com NOT reachable this run (URL_NOT_ON_ALLOWLIST). Fallback: CrowdStrike Log4Shell blog + community mirrors. See notes.
// Falcon has no verified file-write event for hs_err_pid files in this run, so crash files are covered only in the Defender file.

// ===== Hunt 1: Java parent -> shell / scripting host / download tool =====
// Hunt Drop #16 | ATT&CK: T1190, T1059.004, T1059.001, T1105 (analyst)
// Hypothesis: an exploited Java server process runs a shell or download tool.
// Expected noise: HIGH on CI/build servers (Jenkins, Maven); allow-list by ComputerName and CommandLine.
// Time picker: 14 days
#event_simpleName=ProcessRollup2
| ParentBaseFileName=/^javaw?(\.exe)?$/i
| FileName=/^(sh|bash|dash|zsh|ash|busybox|python[0-9.]*|perl|php|nc|ncat|socat|curl|wget|cmd\.exe|powershell\.exe|pwsh\.exe|wscript\.exe|cscript\.exe|mshta\.exe|certutil\.exe|bitsadmin\.exe)$/i
| groupBy([aid, ComputerName, ParentBaseFileName, FileName], function=[count(aid, as=Execs), collect([CommandLine])])
| sort(Execs, order=desc)

// ===== Hunt 2: Java launched without a visible mitigation flag (exposure scoping) =====
// Hunt Drop #16 | ATT&CK: T1190 (analyst) | scoping, not detection
// Caveat: flags set through JAVA_TOOL_OPTIONS or option files are not visible in CommandLine; this lists candidates, not vulnerable hosts.
// Time picker: 14 days
#event_simpleName=ProcessRollup2 FileName=/^javaw?(\.exe)?$/i
| CommandLine!=/-XX:-UseBASE64Intrinsics|-XX:UseAVX=2/
| groupBy([aid, ComputerName], function=[count(aid, as=Launches), collect([ImageFileName])])
| sort(Launches, order=desc)
