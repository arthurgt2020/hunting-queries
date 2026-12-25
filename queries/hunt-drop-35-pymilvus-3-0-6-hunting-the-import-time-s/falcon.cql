// =====================================================================
// HUNT DROP #35 - PyMilvus 3.0.6 import-time stealer (builds on Intel Drop #94)
// Platform: CrowdStrike Falcon Next-Gen SIEM / Advanced Event Search (CQL)
// STATUS: UNTESTED in a live tenant. Test and tune before use.
// Run each block as its own query. Time picker: last 14 days for every block.
// UNVERIFIED: ContextBaseFileName on Linux network events (H2, H3), and H3 as a whole.
//   If the field is empty, join to ProcessRollup2 on ContextProcessId = TargetProcessId.
// =====================================================================

// ---------------------------------------------------------------------
// H1 - Where did the malicious release land? (exposure scoping)
// ATT&CK: T1195.002 (analyst mapping)
// Hypothesis: a developer host, CI runner or AI server pulled pymilvus 3.0.6 or 3.1.0rc122.
// Expected noise: Low. Only sees the command line, so an unpinned install does not show the version.
//   Check those hosts with "pip show pymilvus". Never import the package to check it.
// ---------------------------------------------------------------------
#event_simpleName=ProcessRollup2
| CommandLine=/(pymilvus|langchain-milvus|milvus-haystack)/i
| CommandLine=/\b(install|add|sync|download)\b/i
| case {
    CommandLine=/pymilvus\W{0,3}(3\.0\.6|3\.1\.0rc122)(\D|$)/i | BadVersion := "yes";
    * | BadVersion := "check";
  }
| groupBy([ComputerName, event_platform, BadVersion], function=[count(as=Runs), min(@timestamp, as=FirstSeen), collect([CommandLine, ParentBaseFileName])])
| sort(FirstSeen, order=asc)

// ---------------------------------------------------------------------
// H2 - Python talking to a rare public IP on an unusual port (behavioural)
// ATT&CK: T1059.006, T1041, T1571 (analyst mapping)
// Hypothesis: a fixed version of this payload would POST from python to a raw IP on 8080.
// Expected noise: Medium. Vector databases, model servers and tools on public IPs.
//   Allow-list by RemoteAddressIP4. Hosts <= 2 keeps only rare destinations. IPv4 only.
// ---------------------------------------------------------------------
#event_simpleName=NetworkConnectIP4
| ContextBaseFileName=/^python/i
| !cidr(RemoteAddressIP4, subnet=["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10", "224.0.0.0/4"])
| RemotePort!=53 RemotePort!=80 RemotePort!=443
| groupBy([RemoteAddressIP4, RemotePort], function=[count(aid, distinct=true, as=Hosts), count(as=Connections), min(@timestamp, as=FirstSeen), collect([ComputerName, ContextBaseFileName])])
| test(Hosts <= 2)
| sort(FirstSeen, order=desc)

// ---------------------------------------------------------------------
// H3 - New package, then python egress in the same clock hour (behavioural)
// ATT&CK: T1195.002, T1059.006, T1041 (analyst mapping)
// Hypothesis: import-time malware runs soon after install on the same host.
// Expected noise: Medium. Test suites and new SDKs contact new hosts for good reasons.
//   Pairs that cross the hour boundary are missed. Narrow with the H2 rare list.
// ---------------------------------------------------------------------
#event_simpleName=/^(ProcessRollup2|NetworkConnectIP4)$/
| case {
    #event_simpleName=ProcessRollup2 CommandLine=/\b(pip3?|uv|poetry|pipenv|conda)\b.{0,80}\b(install|add|sync)\b/i
      | InstallTime := @timestamp | InstallCmd := CommandLine;
    #event_simpleName=NetworkConnectIP4 ContextBaseFileName=/^python/i RemotePort!=53 RemotePort!=80 RemotePort!=443
      | !cidr(RemoteAddressIP4, subnet=["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10", "224.0.0.0/4"])
      | EgressTime := @timestamp | Destination := format("%s:%s", field=[RemoteAddressIP4, RemotePort]);
  }
| Hour := formatTime("%Y-%m-%d %H", field=@timestamp)
| groupBy([aid, Hour], function=[min(InstallTime, as=FirstInstall), max(EgressTime, as=LastEgress), collect([ComputerName, InstallCmd, Destination])])
| FirstInstall=* LastEgress=*
| test(LastEgress > FirstInstall)
| sort(LastEgress, order=desc)

// ---------------------------------------------------------------------
// IOC sweep - the published collection server
// ATT&CK: T1041 (analyst mapping)
// Hypothesis: a working variant of the payload reached its server.
// Expected noise: None expected. As shipped, the payload fails before it sends, so an empty
//   result does NOT clear a host that imported 3.0.6. Any hit is an incident.
// ---------------------------------------------------------------------
#event_simpleName=NetworkConnectIP4 RemoteAddressIP4="131.162.125.176"
| groupBy([ComputerName, ContextBaseFileName, RemoteAddressIP4, RemotePort], function=[count(as=Connections), min(@timestamp, as=FirstSeen)])
| sort(FirstSeen, order=asc)
