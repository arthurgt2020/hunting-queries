// HUNT DROP #15 - Fake Microsoft 365 outage lures (builds on Intel Drop #41)
// Untested queries. Falcon sees the endpoint side only (DNS / network), not mail. Set the time picker to the last 14 days.
// CQL double-check: cqlsearch.com NOT reachable in this run (allowlist); fallback = CrowdStrike community wiki mirror + Cool Query Friday mirror. See notes.
// Lines marked UNVERIFIED were not confirmed against any loaded page.

// ===== Hunt 1: browser / mail-client DNS to outage lookalikes and published lure hosts =====
// Hunt Drop #15 | ATT&CK: T1204.001 (Microsoft)
// Hypothesis: a user who clicked the lure resolves the redirect/destination domains from a browser or Outlook.
// Expected noise: low for the IOC domains; the outage[...].(sbs|top|...) regex is an ANALYST heuristic and may match legitimate status sites.
// Time picker: 14 days
#event_simpleName=DnsRequest event_platform=Win
| ContextBaseFileName=/^(chrome|msedge|firefox|brave|olk|outlook)\.exe$/i
| DomainName=/(outage[a-z0-9-]*\.(sbs|top|xyz|icu|click)|reallifeaccounting\.com|moments-notice\.com|planetmaison\.com|newbooker\.com)$/i
| groupBy([aid, ComputerName, ContextBaseFileName, DomainName], function=[count(aid, as=Lookups), max(@timestamp, as=LastSeen)])   // max(@timestamp, as=...) UNVERIFIED
| sort(Lookups, order=desc)

// ===== Hunt 2: egress to the published tracking-pixel host (IOC sweep) =====
// Hunt Drop #15 | ATT&CK: T1204.001 (Microsoft)
// Hypothesis: rendering/clicking the lure causes a connection to the host Microsoft lists for tracking resources (162.120.17.69:8080).
// Expected noise: very low; single published IP, may rotate.
// Time picker: 14 days
#event_simpleName=NetworkConnectIP4 RemoteAddressIP4=162.120.17.69 RemotePort=8080   // NetworkConnectIP4 and RemotePort UNVERIFIED this run
| groupBy([aid, ComputerName], function=count(aid, as=Conns))

// Not written: Entra ID / Microsoft 365 sign-in and inbox-rule hunts in Falcon Next-Gen SIEM. The connector field names could not be verified in this run.
