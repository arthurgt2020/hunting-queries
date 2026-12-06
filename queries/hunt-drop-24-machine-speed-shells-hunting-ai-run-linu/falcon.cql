// ===== H1a: App runtime -> shell, labelled command batches =====
// Hunt Drop 🧠 24 (builds on Intel Drop 🧠 60) | ATT&CK: T1190, T1059.004, T1505.003
// Hypothesis: An operator on a PHP/Java/Node app runs labelled shell batches through the app process.
// Expected noise: Deploy scripts/admin tooling under Java/Node; allow-list by parent and host group.
// UNTESTED in a live tenant: test and tune before use. Set the Falcon time picker to the last 14 days.
// UNVERIFIED: ComputerName may be empty on ProcessRollup2; aid is reliable.
#event_simpleName=ProcessRollup2 event_platform=Lin
| ParentBaseFileName=/^(php|php-fpm|php-cgi|java|node|httpd|apache2|nginx)[0-9.]*$/i
| ImageFileName=/\/(sh|bash|dash|zsh)$/
| CommandLine=/echo\s+(-[a-zA-Z]+\s+)?.{0,3}(===|###|---)/
| groupBy([aid, ParentBaseFileName], function=[count(as=Batches), collect([ComputerName, CommandLine])])
| Batches >= 5
| sort(Batches, order=desc, limit=200)

// ===== H1b: Burst of commands from an app runtime =====
// Hunt Drop 🧠 24 (builds on Intel Drop 🧠 60) | ATT&CK: T1190, T1059.004
// Hypothesis: AI-assisted tempo: many commands per minute from one app runtime.
// Expected noise: Chatty Java app servers and CI agents; raise the threshold.
// UNTESTED in a live tenant: test and tune before use. Set the Falcon time picker to the last 14 days.
// UNVERIFIED: bucket(field=[...]) parameter not confirmed in the docs opened; if it errors, run the query over a 15-minute time picker and drop the bucket line.
#event_simpleName=ProcessRollup2 event_platform=Lin
| ParentBaseFileName=/^(php|php-fpm|php-cgi|java|node|httpd|apache2|nginx)[0-9.]*$/i
| bucket(span=1min, field=[aid, ParentBaseFileName], function=count(as=Cmds))
| Cmds >= 20
| sort(Cmds, order=desc, limit=200)

// ===== H2: Credential and key file reads from an application context =====
// Hunt Drop 🧠 24 (builds on Intel Drop 🧠 60) | ATT&CK: T1552.001, T1552.004
// Hypothesis: The operator reads app config, DB credential files and SSH keys.
// Expected noise: Backups/admin shells (sh/bash parents); scope to service accounts via UID_decimal.
// UNTESTED in a live tenant: test and tune before use. Set the Falcon time picker to the last 14 days.
// Note: UserName on Linux ProcessRollup2 not confirmed in sources opened; UID_decimal is (CrowdStrike pwnkit hunt).
#event_simpleName=ProcessRollup2 event_platform=Lin
| ParentBaseFileName=/^(php|php-fpm|php-cgi|java|node|httpd|apache2|nginx|sh|bash|dash)[0-9.]*$/i
| ImageFileName=/\/(cat|grep|find|head|tar)$/
| CommandLine=/(\.env|db\.inc|credentials\.php|wp-config\.php|SerializedSystemIni\.dat|mysql\.sql-auth\.json|proftpdpasswd|id_rsa|authorized_keys|\.netrc|DB_PASSWORD|\/etc\/shadow)/i
| table([aid, ComputerName, UID_decimal, ParentBaseFileName, ImageFileName, CommandLine], limit=1000)

// ===== H3a: DNS to ntfy.sh from Linux hosts =====
// Hunt Drop 🧠 24 (builds on Intel Drop 🧠 60) | ATT&CK: T1567.004
// Hypothesis: A compromised server resolves the public notification service used for webhook exfiltration.
// Expected noise: Legitimate ntfy.sh alerting; allow-list known hosts. CQL cannot see curl arguments here, so pivot to the process tree on a hit.
// UNTESTED in a live tenant: test and tune before use. Set the Falcon time picker to the last 14 days.
// UNVERIFIED: DnsRequest coverage on Linux sensors; confirm in your tenant.
#event_simpleName=DnsRequest event_platform=Lin
| DomainName=/(^|\.)ntfy\.sh$/i
| groupBy([aid, DomainName], function=[count(as=Lookups), collect([ComputerName, ContextProcessId])])
| sort(Lookups, order=desc, limit=200)

// ===== H3b: IOC sweep, network (published by Microsoft, 1 Dec 2026) =====
// Hunt Drop 🧠 24 (builds on Intel Drop 🧠 60) | ATT&CK: T1071, T1105 (analyst mapping)
// Hypothesis: Contact with published console/download IPs.
// Expected noise: Low.
// UNTESTED in a live tenant: test and tune before use. Set the Falcon time picker to the last 14 days.
#event_simpleName=NetworkConnectIP4
| in(RemoteAddressIP4, values=["2.26.80.51", "78.47.123.137"])
| table([aid, ComputerName, RemoteAddressIP4, RemotePort, ContextProcessId], limit=1000)

// ===== H3c: IOC sweep, DNS =====
// Hunt Drop 🧠 24 (builds on Intel Drop 🧠 60) | ATT&CK: T1071 (analyst mapping)
// Hypothesis: Resolution of the published console domain.
// Expected noise: Low.
// UNTESTED in a live tenant: test and tune before use. Set the Falcon time picker to the last 14 days.
// UNVERIFIED: DnsRequest / DomainName coverage on your sensor platforms.
#event_simpleName=DnsRequest
| DomainName=/(^|\.)internet-money\.xyz$/i
| table([aid, ComputerName, DomainName, ContextProcessId], limit=1000)
