// =====================================================================
// HUNT DROP #14 | ARTEX agentic intrusions: web shell -> AD -> tunnel
// Builds on Intel Drop #40 (FBI FLASH-20261113-001, TLP:CLEAR, 13 Nov 2026)
// Platform: CrowdStrike Falcon NG-SIEM / Advanced Event Search (CQL)
// STATUS: UNTESTED in a live tenant. Test and tune before use.
// TIME WINDOW: set the time picker to Last 14 days for every query below.
// CQL double-check: cqlsearch.com not reachable from this run (blocked by
//   sandbox allowlist); cross-checked against CrowdStrike/logscale-community-content
//   (GitHub) + library.humio.com. See review notes.
// =====================================================================

// ---------------------------------------------------------------------
// H1a | Web server process spawns shell / recon (web shell execution)
// ATT&CK: T1505.003, T1059, T1059.001 (FLASH); T1190 (FLASH)
// Expected noise: MEDIUM - health checks, deploy scripts. Baseline per host.
// ---------------------------------------------------------------------
#event_simpleName=ProcessRollup2
| in(field="ParentBaseFileName", ignoreCase=true, values=["w3wp.exe","tomcat.exe","tomcat9.exe","java.exe","javaw.exe","php-cgi.exe","php.exe","httpd.exe","nginx.exe","java","php-fpm","httpd","apache2","nginx"])
| in(field="FileName", ignoreCase=true, values=["cmd.exe","powershell.exe","pwsh.exe","whoami.exe","net.exe","net1.exe","nltest.exe","certutil.exe","curl.exe","bitsadmin.exe","systeminfo.exe","sh","bash","dash","whoami","id","uname","curl","wget","nc"])
| groupBy([aid, ComputerName, ParentBaseFileName, UserName], function=[count(as=executions), collect([FileName, CommandLine], limit=20)])
| sort(executions, order=asc, limit=500)

// ---------------------------------------------------------------------
// H1b | New ASPX/JSP/PHP script written (web shell drop)
// ATT&CK: T1505.003, T1105 (FLASH)
// Event names NewScriptWritten / WebScriptFileWritten as used in the CrowdStrike
//   community ToolShell query (logscale-community-content). Linux coverage of
//   these events: [UNVERIFIED] - confirm in your tenant.
// Expected noise: MEDIUM-HIGH during deployments. Allow-list CI/deploy accounts.
// ---------------------------------------------------------------------
#event_simpleName=/^(NewScriptWritten|WebScriptFileWritten)$/
| FileName=/\.(aspx|ashx|asmx|jsp|jspx|php|phtml)$/i
| table([@timestamp, aid, ComputerName, #event_simpleName, TargetFileName, FileName, ContextProcessId])
| sort(@timestamp, order=desc, limit=1000)

// ---------------------------------------------------------------------
// H2 | Kerberoasting / DCSync / DC + LAPS enumeration tooling
// ATT&CK: T1558.003 (FLASH, printed "T11558.003"), T1087.002, T1059.001 (FLASH);
//   T1003.006 [ANALYST MAPPING for "DCSync to steal domain krbtgt key"]
// Strings are ANALYST-SELECTED common tooling, not from the FLASH.
// Expected noise: LOW-MEDIUM - red team, AD admins. Identity-layer DCSync is
//   better hunted in Falcon Identity Protection / Defender for Identity.
// ---------------------------------------------------------------------
#event_simpleName=ProcessRollup2 event_platform=Win
| CommandLine=/(lsadump::dcsync|invoke-kerberoast|getuserspns|secretsdump|kerberoast|asktgs|get-addomaincontroller|nltest\s+\/dclist|ms-mcs-admpwd|get-lapsadpassword)/i
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, FileName, CommandLine])
| sort(@timestamp, order=desc, limit=1000)

// ---------------------------------------------------------------------
// H3a | Non-browser DNS to LLM APIs / webhook.site / reseller (C2, tunnelling)
// ATT&CK: T1071.001, T1090, T1572 (FLASH)
// ContextBaseFileName on DnsRequest as used in community query "Get DNS
//   Resolutions from Browser Processes".
// Expected noise: MEDIUM - sanctioned AI tooling, dev laptops. Focus on servers.
// ---------------------------------------------------------------------
#event_simpleName=DnsRequest
| DomainName=/(^|\.)(api\.anthropic\.com|api\.deepseek\.com|open\.bigmodel\.cn|api\.x\.ai|xcai\.pro|webhook\.site|api\.db-ip\.com)$/i
| !in(field="ContextBaseFileName", ignoreCase=true, values=["chrome.exe","msedge.exe","firefox.exe","brave.exe","opera.exe"])
| groupBy([aid, ComputerName, ContextBaseFileName], function=[count(as=lookups), collect([DomainName], limit=20)])
| sort(lookups, order=desc, limit=500)

// ---------------------------------------------------------------------
// H3b | Chisel / SoftEther execution (tunnelling)
// ATT&CK: T1572, T1090 (FLASH: "Tunneled traffic via Chisel and SoftEther")
// Expected noise: LOW - admins using SoftEther VPN client. Renamed binaries evade this.
// ---------------------------------------------------------------------
#event_simpleName=ProcessRollup2
| (ImageFileName=/(chisel|vpnclient|vpncmd|softether)[^\\\/]*$/i OR CommandLine=/\b(client|server)\s+.*\bR:/i)
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])

// ---------------------------------------------------------------------
// H3c | IOC sweep - FBI FLASH-20261113-001 IP list
// Expected noise: LOW. Infrastructure rotates; a miss is not proof of absence.
// ---------------------------------------------------------------------
#event_simpleName=NetworkConnectIP4
| in(field="RemoteAddressIP4", values=["38.244.50.120","144.172.64.60","144.172.64.99","144.172.64.128","187.15.88.186","187.15.90.217","187.15.89.186","101.53.80.20","205.214.59.31","124.155.252.63","154.201.79.246","23.248.249.90","23.158.220.98","103.248.148.84","203.160.133.172","209.209.85.38","199.19.95.66","199.19.95.67","199.19.95.68","91.92.240.238","85.11.168.45","178.16.54.129","31.77.229.35","85.11.167.52"])
| groupBy([aid, ComputerName, RemoteAddressIP4, RemotePort], function=[count(as=connections), collect([ContextBaseFileName])])  // ContextBaseFileName on NetworkConnectIP4: [UNVERIFIED]
