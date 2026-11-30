// HUNT: Cacti 4HTTP2SHELL - web worker -> shell / network tool   | Hunt Drop #22
// ATT&CK: T1190, T1059.004 (analyst mapping)
// Hypothesis: guest-session exploit ends in PHP popen(); commands run as a child of the web worker.
// Expected noise: Cacti data-input scripts run via sh; allow-list known commands.
// UNTESTED: set the Falcon time picker to the last 14 days; test and tune before use.
#event_simpleName=ProcessRollup2 event_platform=Lin
| ParentBaseFileName=/^(php|php-fpm.*|php-cgi|apache2|httpd|nginx)$/i
| ImageFileName=/\/(sh|bash|dash|curl|wget|nc|ncat)$/i
| CommandLine=/(curl|wget|\/dev\/tcp|ncat|base64|chmod|whoami|uname|\/dev\/shm|config\.php|bash\s+-i)/i
| table([@timestamp, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine, aid])
| sort(@timestamp, order=desc, limit=200)
// UNVERIFIED: UserName on Linux ProcessRollup2 (not shown in docs read this run); drop it if empty.

// HUNT: web worker -> sh -> download/transfer tool (popen chain)   | Hunt Drop #22
// ATT&CK: T1059.004, T1105 (analyst mapping)
// Expected noise: package/update scripts started by the web stack.
// UNTESTED: last 14 days in the time picker.
#event_simpleName=ProcessRollup2 event_platform=Lin
| GrandParentBaseFileName=/^(php|php-fpm.*|php-cgi|apache2|httpd|nginx)$/i
| in(ParentBaseFileName, values=["sh","bash","dash"])
| ImageFileName=/\/(curl|wget|nc|ncat)$/i
| groupBy([ComputerName, ImageFileName], function=[count(), collect([CommandLine])])
| sort(_count, order=desc, limit=100)

// HUNT: shells reading Cacti config or writing scripts into Cacti paths   | Hunt Drop #22
// ATT&CK: T1552.001, T1505.003 (analyst mapping)
// Expected noise: admin maintenance; filter by parent = web worker.
// UNTESTED: last 14 days. Proxy for file-write telemetry: command-line based only.
#event_simpleName=ProcessRollup2 event_platform=Lin
| ParentBaseFileName=/^(sh|bash|dash)$/i
| CommandLine=/(cat|less|strings|base64|cp|curl|wget)\s.*cacti.*include\/config\.php|(>|tee|-o|-O)\s*\S*cacti\S*\.php/i
| table([@timestamp, ComputerName, ParentBaseFileName, ImageFileName, CommandLine, aid])
| sort(@timestamp, order=desc, limit=200)
