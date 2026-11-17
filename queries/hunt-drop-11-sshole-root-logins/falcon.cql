// =====================================================================================
// Hunt Drop #11 | SSHole: Hunting Root Logins That Skipped the Password
// Builds on Intel Drop #33 (OpenSSH CVE-2026-123158 "SSHole", fixed in 10.6p2)
// Platform: CrowdStrike Falcon Next-Gen SIEM / Advanced Event Search (CQL), Falcon Insight
// STATUS: UNTESTED in a live tenant. Test and tune in a lab/tenant before any use.
// ATT&CK IDs below are ANALYST MAPPINGS (the sources do not publish ATT&CK IDs).
// TIME PICKER: set to "Last 14 days" for every query below.
// COVERAGE WARNING: Alpine is not on the published Falcon Linux sensor OS list reviewed
// in this run, so vulnerable musl hosts may have no sensor.
// CQL double-check: cqlsearch.com was NOT reachable from this run (blocked by the sandbox
// allowlist). Fallback checks: library.humio.com function pages + CrowdStrike
// logscale-community-content wiki (mirror) + community query collections.
// Lines marked "UNVERIFIED" use a field or behaviour not confirmed in this run's sources.
// =====================================================================================


// -------------------------------------------------------------------------------------
// H1 | sshd -> non-interactive recon burst (id / uname / hostname)
// ATT&CK (analyst): T1021.004, T1033, T1082
// Hypothesis: an illicit SSH login (SSHole or other) produces a short session where sshd
//   (parent or grandparent) runs id, uname and hostname.
// Expected noise: MEDIUM-HIGH (Ansible, monitoring, jump hosts). Allow-list accounts.
// -------------------------------------------------------------------------------------
#event_simpleName=ProcessRollup2 event_platform=Lin
| ParentBaseFileName="sshd" OR GrandParentBaseFileName="sshd"
// Named capture group extracts ReconTool (UNVERIFIED: named-group extraction not re-read in this run)
| CommandLine=/(?:^|[\s;&|\/])(?<ReconTool>id|uname|hostname)(?:[\s;&|]|$)/i
| groupBy([aid, ComputerName],
    function=[count(as=Events),
              count(ReconTool, distinct=true, as=ReconTools),   // distinct=true UNVERIFIED in this run
              collect([ReconTool, CommandLine, ParentBaseFileName, UID]),  // UID: UNVERIFIED field name (pwnkit blog uses UID_decimal in legacy search)
              min(@timestamp, as=FirstSeen),
              max(@timestamp, as=LastSeen)],
    limit=max)
| ReconTools >= 2
| sort(LastSeen, order=desc, limit=1000)
| FirstSeen := formatTime("%Y-%m-%d %H:%M:%S", field=FirstSeen, timezone="UTC")
| LastSeen := formatTime("%Y-%m-%d %H:%M:%S", field=LastSeen, timezone="UTC")


// -------------------------------------------------------------------------------------
// H2a | Inbound/outbound SSH-related network events with public peers + IOC sweep
// ATT&CK (analyst): T1190, T1133
// Expected noise: HIGH on internet-facing hosts (scanning). Use to scope and pivot.
// IOC: 89.116.89[.]18 (Help Net Security / The Hacker News, citing Previdian). Real
// string used below so the query works.
// -------------------------------------------------------------------------------------
#event_simpleName=/^(NetworkReceiveAcceptIP4|NetworkConnectIP4)$/ event_platform=Lin
| RemoteAddressIP4="89.116.89.18" OR LocalPort=22 OR RemotePort=22   // LocalPort: UNVERIFIED field name
| !cidr(RemoteAddressIP4, subnet=["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16"])
| case {
    RemoteAddressIP4="89.116.89.18" | Signal := "IOC_HIT";
    * | Signal := "public_ssh_peer";
  }
| groupBy([aid, ComputerName, #event_simpleName, Signal],
    function=[count(as=Events), count(RemoteAddressIP4, distinct=true, as=DistinctPeers),
              collect([RemoteAddressIP4])],
    limit=max)
| sort(DistinctPeers, order=desc, limit=1000)


// -------------------------------------------------------------------------------------
// H2b | SSH client IP per Linux session from SSH_CONNECTION (non-RFC1918 sources)
// ATT&CK (analyst): T1133, T1021.004
// Based on a community Linux SSH-audit pattern using CriticalEnvironmentVariableChanged
// with EnvironmentVariableName SSH_CONNECTION (third-party source, see notes).
// EnvironmentVariableValue: UNVERIFIED field name.
// -------------------------------------------------------------------------------------
#event_simpleName=CriticalEnvironmentVariableChanged event_platform=Lin
| EnvironmentVariableName="SSH_CONNECTION"
| EnvironmentVariableValue=/^(?<ClientIP>\S+)\s+(?<ClientPort>\d+)\s+(?<ServerIP>\S+)\s+(?<ServerPort>\d+)/
| !cidr(ClientIP, subnet=["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8"])
| groupBy([aid, ComputerName, ClientIP], function=[count(as=Sessions)], limit=max)
| sort(Sessions, order=desc, limit=1000)


// -------------------------------------------------------------------------------------
// H3 | Privilege / persistence follow-on (doas, new users, authorized_keys)
// ATT&CK (analyst): T1548, T1136.001, T1098.004
// Expected noise: MEDIUM (admin work, provisioning). Baseline per host and account.
// BusyBox note: applets run as FileName "busybox" with the applet name in CommandLine.
// -------------------------------------------------------------------------------------
#event_simpleName=ProcessRollup2 event_platform=Lin
| case {
    in(field="FileName", values=["doas", "adduser", "useradd", "usermod", "chpasswd", "passwd"]) | Signal := "account_or_priv_tool";
    FileName="busybox" CommandLine=/^(\S*\/)?(adduser|passwd)\s/i | Signal := "busybox_account_applet";
    CommandLine=/authorized_keys/i | Signal := "ssh_key_change";
  }
| case {
    ParentBaseFileName="sshd" OR GrandParentBaseFileName="sshd" | FromSSH := "yes";
    * | FromSSH := "no";
  }
| groupBy([aid, ComputerName, Signal, FromSSH],
    function=[count(as=Events), collect([FileName, CommandLine, ParentBaseFileName, GrandParentBaseFileName])],
    limit=max)
| sort(FromSSH, order=desc, limit=1000)
