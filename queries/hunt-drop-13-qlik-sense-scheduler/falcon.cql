// =====================================================================
// Hunt Drop #13 | Qlik Sense scheduler.exe -> reverse shell -> OpenSSH persistence
// Builds on Intel Drop #37 (Cynet "ZeroQlik Returns" campaign, as reported 11 Nov 2026)
// Platform: CrowdStrike Falcon Next-Gen SIEM / Advanced Event Search (Falcon Insight data)
// Set the time picker to Last 14 days for every query.
// UNTESTED in a live tenant. CQL double-check could NOT be completed this run:
// cqlsearch.com, github.com (CrowdStrike/logscale-community-content) and library.humio.com
// were all blocked by the sandbox allowlist. Lines marked [UNVERIFIED] use fields whose
// names were not confirmed against a fetched document in this run. Test and tune before use.
// =====================================================================


// ---------------------------------------------------------------------
// H1 | Qlik Sense scheduler.exe spawning a shell or LOLBin
// ATT&CK: T1190, T1059.001 (source)
// Hypothesis: scheduler.exe launched PowerShell/cmd with a one-line TCP reverse shell or
//   a download/persistence script.
// Expected noise: LOW-MEDIUM (Qlik admins may run PowerShell from tasks; baseline first).
// Note: ParentBaseFileName holds no path, so other products' scheduler.exe can match;
//   scope by host group or ComputerName for your Qlik servers.
// ---------------------------------------------------------------------
#event_simpleName=ProcessRollup2 event_platform=Win
| ParentBaseFileName=/^scheduler\.exe$/i
| FileName=/^(powershell|pwsh|cmd|rundll32|certutil|curl|bitsadmin|mshta)\.exe$/i
| case {
    CommandLine=/(TCPClient|GetStream|-enc|EncodedCommand|DownloadString|Invoke-WebRequest|IEX|winc\.ps1|install-sshd|OpenSSH|:4455|:4456|:8012)/i | Suspicious := "yes" ;
    * | Suspicious := "no" ;
  }
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, FileName, CommandLine, Suspicious])


// ---------------------------------------------------------------------
// H2 | OpenSSH-based persistence on Windows servers (process command lines)
// ATT&CK: T1053.005 (source), T1098.004 (Helix summary), T1543.003, T1562.004, T1021.004 (analyst)
// Expected noise: MEDIUM (legit OpenSSH rollouts); WinUpdCheck / winc.ps1 = high priority.
// ---------------------------------------------------------------------
#event_simpleName=ProcessRollup2 event_platform=Win
| CommandLine=/(WinUpdCheck|winc\.ps1|install-sshd\.ps1|OpenSSH-Win64\.zip|administrators_authorized_keys)/i
    or (CommandLine=/sshd/i and CommandLine=/(StartupType\s+Automatic|start=\s*auto)/i)
    or (CommandLine=/(New-NetFirewallRule|netsh)/i and CommandLine=/(Inbound|dir=in)/i and CommandLine=/\b22\b/)
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, FileName, CommandLine])


// H2b | Scheduled task named WinUpdCheck or running winc.ps1
// [UNVERIFIED] event ScheduledTaskRegistered and fields TaskName / TaskExecCommand
#event_simpleName=ScheduledTaskRegistered event_platform=Win
| TaskName=/WinUpdCheck/i or TaskExecCommand=/winc\.ps1/i
| table([@timestamp, aid, ComputerName, TaskName, TaskExecCommand])


// ---------------------------------------------------------------------
// H3 | Egress to reported reverse-shell/staging ports + IOC sweep
// ATT&CK: T1571, T1105, T1071.001 (analyst mapping)
// IOC from public reporting: 45.115.26.23 (defanged in notes: 45.115.26[.]23)
// Expected noise: LOW for the IP; MEDIUM for the ports alone.
// ---------------------------------------------------------------------
#event_simpleName=NetworkConnectIP4 event_platform=Win
| RemoteAddressIP4="45.115.26.23" or RemotePort=/^(4455|4456|8012)$/
| cidr(RemoteAddressIP4, subnet=["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8"], negate=true)
// [UNVERIFIED] ContextBaseFileName may be absent in some tenants; fall back to ContextProcessId + ProcessRollup2 join
| groupBy([aid, ComputerName, RemoteAddressIP4], function=[count(as=Connections), collect([RemotePort, ContextBaseFileName])])
| sort(Connections, order=desc)
