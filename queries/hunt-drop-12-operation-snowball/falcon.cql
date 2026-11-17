// =====================================================================
// Hunt Drop #12 | Operation Snowball: AI-run relays and shells
// Builds on Intel Drop #35 (Malbear Labs, 8 Nov 2026)
// Platform: CrowdStrike Falcon Next-Gen SIEM / Advanced Event Search (CQL)
// Licensing: Falcon Insight XDR (EDR telemetry) + NG-SIEM / Event Search access
// TIME WINDOW: set the time picker to "Last 14 days" before running each query.
// UNTESTED in a live tenant. Test and tune before any use.
// ATT&CK mappings are ANALYST mappings (the source report lists no ATT&CK IDs).
// CQL double-check: cqlsearch.com was NOT reachable from this run (sandbox allowlist);
// checked against CrowdStrike logscale-community-content + library.humio.com instead.
// Lines marked [UNVERIFIED] use syntax/fields not confirmed in a page fetched this run.
// =====================================================================


// ---------------------------------------------------------------------
// H1a | WMI-spawned hidden / encoded PowerShell (TCP relay spawner)
// ATT&CK (analyst): T1047, T1059.001, T1027
// Expected noise: MEDIUM (SCCM/Intune/RMM via WMI). Allow-list by CommandLine prefix.
// ---------------------------------------------------------------------
#event_simpleName=ProcessRollup2 event_platform=Win
| in(field="FileName", values=["powershell.exe", "pwsh.exe"], ignoreCase=true)
| ParentBaseFileName=/^wmiprvse\.exe$/i
| CommandLine=/\s-(e|en|enc|enco|encod|encode|encoded|encodedcommand)\s|\s-w(in|indow|indowstyle)?\s+hidden/i
| groupBy([aid, ComputerName], function=[count(as=execs), collect([UserName, CommandLine])])
| sort(execs)   // [UNVERIFIED] default sort order (descending) not confirmed this run


// ---------------------------------------------------------------------
// H1b | certutil used as a downloader
// ATT&CK (analyst): T1105
// Expected noise: LOW-MEDIUM.
// ---------------------------------------------------------------------
#event_simpleName=ProcessRollup2 event_platform=Win
| FileName=/^certutil\.exe$/i
| CommandLine=/urlcache|verifyctl/i
| CommandLine=/https?:\/\//i
| table([@timestamp, ComputerName, UserName, ParentBaseFileName, CommandLine])


// ---------------------------------------------------------------------
// H2a | PowerShell / Perl connecting to a PUBLIC host on TCP 21 (relay channel)
// ATT&CK (analyst): T1090, T1572
// Pattern follows the community "Listening Programs with low port numbers" query
// (falconPID normalisation + selfJoinFilter).
// Expected noise: LOW.
// ---------------------------------------------------------------------
(#event_simpleName=NetworkConnectIP4 RemotePort=21) OR (#event_simpleName=ProcessRollup2 FileName=/^(powershell\.exe|pwsh\.exe|perl.*)$/i)
| case {
    #event_simpleName=NetworkConnectIP4 | !cidr(RemoteAddressIP4, subnet=["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8"]);
    * ;
  }
| falconPID := TargetProcessId | falconPID := ContextProcessId
| selfJoinFilter(field=[aid, falconPID], where=[{#event_simpleName=NetworkConnectIP4}, {#event_simpleName=ProcessRollup2}])   // [UNVERIFIED] where= parameter form
| groupBy([aid, ComputerName, falconPID], function=[collect([FileName, CommandLine, RemoteAddressIP4, RemotePort])])
// [UNVERIFIED] RemotePort field name on NetworkConnectIP4 in NG-SIEM (community FDR queries show RemotePort_decimal)


// ---------------------------------------------------------------------
// H2b | IOC sweep (published by Malbear Labs; may already be rotated)
// Sliver domain is Cloudflare-fronted: match DNS, not IP.
// 146.70.53.182 is from the report's later section (lower confidence).
// ---------------------------------------------------------------------
#event_simpleName=/^(DnsRequest|NetworkConnectIP4)$/
| case {
    #event_simpleName=DnsRequest | DomainName=/tablacysexplorer\.com$/i | ioc := "domain";
    #event_simpleName=NetworkConnectIP4 | in(field="RemoteAddressIP4", values=["113.23.212.15", "212.46.38.73", "146.70.53.182"]) | ioc := "ip";
  }
| table([@timestamp, aid, ComputerName, #event_simpleName, DomainName, RemoteAddressIP4, RemotePort, ioc])


// ---------------------------------------------------------------------
// H3a | App-server / web-server process spawning a shell or interpreter
// ATT&CK (analyst): T1505.003, T1059.004, T1059.001
// Expected noise: MEDIUM-HIGH on some app servers; baseline per host.
// ---------------------------------------------------------------------
#event_simpleName=ProcessRollup2
| case {
    event_platform=Lin | ParentBaseFileName=/^java$/ | FileName=/^(sh|bash|dash|curl|wget|perl.*|python.*)$/ | hunt := "java_child";
    event_platform=Win | ParentBaseFileName=/^w3wp\.exe$/i | FileName=/^(cmd|powershell|pwsh|certutil|whoami)\.exe$/i | hunt := "iis_child";
  }
| groupBy([aid, ComputerName, ParentBaseFileName, FileName, hunt], function=[count(as=execs), collect([UserName, CommandLine])])


// ---------------------------------------------------------------------
// H3b | sudo vi shell escape (Linux)
// ATT&CK (analyst): T1548.003
// Expected noise: LOW.
// ---------------------------------------------------------------------
#event_simpleName=ProcessRollup2 event_platform=Lin
| ParentBaseFileName=/^vim?$/
| GrandParentBaseFileName=/^sudo$/   // [UNVERIFIED] field seen in community primer without platform filter
| FileName=/^(sh|bash|dash)$/
| table([@timestamp, ComputerName, UserName, ParentBaseFileName, FileName, CommandLine])

// H3c (systemd unit write) is Defender-only in this pack: the Falcon Linux file-write
// event name was not verified in this run. Pivot manually from H3b hits instead.
