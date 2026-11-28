// =====================================================================
// HUNT DROP #20 - GT13 / Check Point management server campaign (CrowdStrike Falcon CQL)
// Builds on Intel Drop #50. Draft for Arthur Thomas. 25 Nov 2026.
// UNTESTED in a live tenant: test and tune before any use.
// Time window: set the Falcon time picker to 14 days (extend to 30-90 days for the IOC sweep).
// Telemetry: Falcon Insight / Next-Gen SIEM. Check Point Gaia management servers are normally
// NOT covered by the Falcon sensor: use Check Point audit logs there.
// ATT&CK IDs are ANALYST MAPPINGS: GreyNoise published none.
// UNVERIFIED items are marked [UNVERIFIED]; see the CQL double-check table in the markdown.
// =====================================================================


// ---------------------------------------------------------------------
// HUNT 1 - HFS (Rejetto) / Node worker spawning shells or recon
// Hypothesis: forged-admin-session access to HFS (CVE-2026-61500), then command hook recon
//   (uname -a; df -h / | tail -1; whoami) and key plant.
// ATT&CK (analyst): T1190, T1059.004
// Expected noise: Node-based admin tooling. Allow-list by aid / ComputerName / CommandLine.
// [UNVERIFIED] UserName on Linux ProcessRollup2 not confirmed on a public page this run.
// ---------------------------------------------------------------------
#event_simpleName=ProcessRollup2
| in(field=ParentBaseFileName, values=["node", "hfs", "hfs.exe"], ignoreCase=true)
| ImageFileName=/(\/|\\)(sh|bash|dash|curl|wget|python3?|whoami|uname|cmd\.exe|powershell\.exe)$/i
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine], limit=1000)


// ---------------------------------------------------------------------
// HUNT 2 - key plant, Chisel, staging dir, ld.so.preload (command-line view)
// Hypothesis: SSH key appended to authorized_keys; host turned into a relay with Chisel;
//   /root/exfil staging; /etc/ld.so.preload entry for /usr/lib/.libproc.so.
// ATT&CK (analyst): T1098.004, T1572, T1105, T1574.006
// Expected noise: admin key management, legitimate Chisel/nmap use.
// ---------------------------------------------------------------------
#event_simpleName=ProcessRollup2
| CommandLine=/authorized_keys|chisel\s+(client|server)|\/root\/exfil|\.libproc\.so|ld\.so\.preload/i
| groupBy([aid, ComputerName, ParentBaseFileName, ImageFileName], function=collect(CommandLine), limit=max)


// ---------------------------------------------------------------------
// HUNT 3 (IOC sweep, DNS) - GT13 domain (GreyNoise 23 Nov 2026)
// ATT&CK (analyst): T1105, T1071
// ---------------------------------------------------------------------
#event_simpleName=DnsRequest
| DomainName=/(^|\.)newpayapp\.com$/i
| table([@timestamp, aid, ComputerName, DomainName], limit=1000)


// ---------------------------------------------------------------------
// HUNT 4 (IOC sweep, network) - Check Point advisory IPs (22 Jul 2026, background)
// GT13's own 99 IPs are mostly ExpressVPN egress / compromised devices: not swept (shared infrastructure).
// ---------------------------------------------------------------------
#event_simpleName=NetworkConnectIP4
| in(field=RemoteAddressIP4, values=["151.241.99.207", "151.241.99.233", "158.62.198.182", "192.142.10.99", "139.28.37.250", "194.213.18.137"])
| table([@timestamp, aid, ComputerName, ImageFileName, RemoteAddressIP4, RemotePort], limit=1000)
