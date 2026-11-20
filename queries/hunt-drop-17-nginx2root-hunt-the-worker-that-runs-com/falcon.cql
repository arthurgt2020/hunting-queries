// HUNT DROP #17 - nginx2root CVE-2026-123007 / CVE-2026-123633 (builds on Intel Drop #44)
// UNTESTED. Set the time picker to the last 14 days. ATT&CK IDs are ANALYST mappings (sources give none).
// CQL double-check: cqlsearch.com NOT reachable this run (URL_NOT_ON_ALLOWLIST). Fallback: CrowdStrike Log4Shell blog + community mirrors. See notes.
// Worker crash and HTTP/2-flood signals are not Falcon endpoint events: see the non-EDR section in the notes file.

// ===== Hunt 1: nginx parent -> shell / scripting tool / download tool =====
// Hunt Drop #17 | ATT&CK: T1190, T1059.004, T1105 (analyst)
// Hypothesis: a successful exploit runs commands as the nginx worker (Xint).
// Expected noise: very low. Check custom modules or scripts that nginx legitimately launches.
// Time picker: 14 days
#event_simpleName=ProcessRollup2 event_platform=Lin
| ParentBaseFileName=nginx
| FileName=/^(sh|bash|dash|zsh|ash|busybox|python[0-9.]*|perl|php|ruby|nc|ncat|socat|curl|wget)$/i
| groupBy([aid, ComputerName, FileName], function=[count(aid, as=Execs), collect([CommandLine])])
| sort(Execs, order=desc)

// ===== Hunt 2: baseline - ANY child of nginx other than nginx =====
// Hunt Drop #17 | ATT&CK: T1190, T1059.004 (analyst)
// Hypothesis: finds unknown tools; whatever remains after tuning is the allow-list.
// Expected noise: low to medium.
// Time picker: 14 days
#event_simpleName=ProcessRollup2 event_platform=Lin ParentBaseFileName=nginx
| FileName!=/^nginx$/i
| groupBy([FileName], function=[count(aid, as=Execs), count(aid, distinct=true, as=Hosts)])
| sort(Execs, order=desc)
