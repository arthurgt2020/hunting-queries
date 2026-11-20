// ===== Hunt Drop #18 | CrowdStrike Falcon (CQL / Advanced Event Search) =====
// Builds on Intel Drop #47 (Operation ShadowCloud: GitDoor / GraphDoor). UNTESTED in a live tenant: test and tune before use.
// Time picker: set to last 14 days. Analyst-mapped ATT&CK unless the source states it.
// "UNVERIFIED" marks syntax or fields not confirmed in docs fetched this run (cqlsearch.com was blocked).

// ---- H1 | T1219 (analyst), T1105 | Hypothesis: children of a Mesh agent running from writable folders
// Expected noise: legitimate MeshCentral admin actions. Tune: allow-list your Mesh server's tooling.
#event_simpleName=ProcessRollup2 event_platform=Win
| ParentBaseFileName=/mesh/i
| ImageFileName!=/\\(Program Files|Program Files \(x86\)|Windows)\\/i   // UNVERIFIED: negated regex form
| groupBy([aid, ComputerName, ParentBaseFileName, ImageFileName], function=[count(as=runs), collect([CommandLine])])
| sort(runs, order=desc)

// ---- H2 | T1574.002 (analyst) | Hypothesis: named loader EXEs executing outside standard paths
// Expected noise: real Sandboxie / Python / ZoomIt installs. Tune: allow-list path + signer.
#event_simpleName=ProcessRollup2 event_platform=Win
| ImageFileName=/\\(start|pythonw|zoomit)\.exe$/i
| ImageFileName!=/\\(Program Files|Program Files \(x86\)|Windows)\\/i   // UNVERIFIED: negated regex form
| groupBy([aid, ComputerName, ImageFileName, ParentBaseFileName], function=[count(as=runs), collect([CommandLine])])
| sort(runs, order=desc)

// ---- H3 | T1102 (analyst) | Hypothesis: loader processes resolving GitHub / SharePoint / Ably names
// Expected noise: Python scripts using GitHub. UNVERIFIED: ContextBaseFileName on DnsRequest; "ably" match is an analyst assumption.
#event_simpleName=DnsRequest event_platform=Win
| ContextBaseFileName=/^(start|pythonw|zoomit)\.exe$/i
| DomainName=/(api\.github\.com|githubusercontent\.com|sharepoint\.com|login\.microsoftonline\.com|ably)/i
| groupBy([aid, ComputerName, ContextBaseFileName, DomainName], function=[count(as=lookups)])
| sort(lookups, order=desc)

// ---- H3b | IOC sweep (published by THN): ShadowCloud MeshCentral C2 27.102.66.162
// UNVERIFIED: event name NetworkConnectIP4 not seen on pages read this run (RemoteAddressIP4 field is shown in the LogScale Query Primer).
#event_simpleName=NetworkConnectIP4 event_platform=Win RemoteAddressIP4="27.102.66.162"
| table([@timestamp, aid, ComputerName, ContextBaseFileName, RemoteAddressIP4, RemotePort])

// Promotion note: after tuning, H3b (any hit) and H2 (loader in a non-standard folder, rare parent) could become a Falcon correlation rule / custom IOA.
