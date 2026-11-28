// =====================================================================
// HUNT DROP #21 - AuditTeam / OpsAgent "forced audit" ransomware (builds on Intel Drop #46)
// UNTESTED in a live Falcon tenant. Test and tune before use. Time picker: last 14 days.
// ATT&CK mappings are ANALYST mappings (the Kaspersky release gives none).
// Lines marked UNVERIFIED use a field/event not confirmed in the public docs fetched this run.
// =====================================================================

// ---- H1: signed driver installed to kill security tools (T1543.003, T1562.001) ----
// Noise: legitimate AV/EDR/backup driver installers. Tune by parent/path.
// H1a - kernel-driver service created from the command line
#event_simpleName=ProcessRollup2 event_platform=Win
| ImageFileName=/\\sc\.exe$/i
| CommandLine=/\bcreate\b/i CommandLine=/type=\s*kernel/i
| table([@timestamp, aid, ComputerName, UserName, CommandLine, ParentBaseFileName], limit=200)

// H1b - secondary-source driver name sweep (GridinSoft lead, not primary). PeFileWritten + TargetFileName confirmed in CrowdStrike Query Primer.
#event_simpleName=PeFileWritten event_platform=Win
| TargetFileName=/kvcore\.sys$/i
| table([@timestamp, aid, ComputerName, TargetFileName, ContextBaseFileName], limit=200)
// UNVERIFIED: ContextBaseFileName on PeFileWritten (not seen in fetched docs).

// ---- H2: pre-encryption impact (T1490, T1489) ----
// Noise: backup software maintenance, DBA patch windows. Keep the hits threshold; allow-list by parent/admin account.
#event_simpleName=ProcessRollup2 event_platform=Win
| ImageFileName=/\\(vssadmin|wbadmin|bcdedit|wmic|net1?|sc)\.exe$/i
| CommandLine=/(delete\s+shadows|shadowcopy\s+delete|delete\s+(catalog|backup)|recoveryenabled\s+no|\s+stop\s+\S*(sql|oracle|veeam|backup|postgres|mysql))/i
| groupBy([aid, ComputerName], function=([count(as=hits), collect([CommandLine, ParentBaseFileName])]))
| hits >= 3
| sort(hits, order=desc)

// ---- H3: C2 address lookup via GitHub / CloudFront by a non-browser process (T1102, T1071.001) ----
// Noise: developer tools, updaters, CI agents. Tune by process/path.
#event_simpleName=DnsRequest event_platform=Win
| DomainName=/(^|\.)(raw\.githubusercontent\.com|api\.github\.com)$|\.cloudfront\.net$/i
| ContextBaseFileName!=/^(chrome|msedge|firefox|brave|iexplore|opera)\.exe$/i
| groupBy([aid, ComputerName, ContextBaseFileName], function=([count(as=lookups), collect(DomainName)]))
| sort(lookups, order=desc)
// UNVERIFIED: ContextBaseFileName on DnsRequest (not seen in fetched docs). DnsRequest + DomainName confirmed in the Query Primer.

// Proactive note (hunting, not detection): once tuned, H2 (hits >= 3 outside backup/DBA parents) could become a Falcon correlation rule / custom IOA.
