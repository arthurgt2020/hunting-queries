// =====================================================================
// HUNT DROP #32 | Storm-3429: abused Ivanti ITSM integration secrets
// Builds on Intel Drop #89 | CrowdStrike Falcon Next-Gen SIEM (CQL)
// UNTESTED in a live tenant. Test and tune before use. Hunting only.
// H1, H3 and the first IOC query need the Microsoft Entra ID data
// connector. Falcon sensor data alone does not contain these events.
// Lines marked UNVERIFIED use a field or event name that could not be
// confirmed in public documentation. Check it in your tenant first.
// =====================================================================

// === H1 | ITSM-linked app signs in from an IP outside its baseline
// ATT&CK: T1078.004, T1199
// Hypothesis: a stolen but valid app secret is used from a new network.
// TIME PICKER: last 30 days. The final filter keeps only app + IP pairs
//   first seen on or after 17 Dec 2026 00:00 UTC (1797465600000).
// Expected noise: vendor egress changes, DR failover, newly added apps
#repo="3pi_microsoft_entra_id"
| event.provider=/SignInLogs/i
| user.email!=*    // app rows carry no user
// servicePrincipalName path below is UNVERIFIED
| App := coalesce([Vendor.properties.servicePrincipalName, Vendor.properties.appDisplayName, Vendor.appDisplayName])
| App=/ivanti|itsm|neurons|\bheat\b|service\s?desk/i
// Vendor.properties.status.errorCode is UNVERIFIED
| Err := coalesce([Vendor.properties.status.errorCode, Vendor.status.errorCode])
| case {
    event.outcome="success" | Result := "success";
    Err=/^7000(215|222)$/ | Result := "bad_secret";
    * | Result := "other"
  }
| groupBy([App, source.ip], function=[count(as=Events), collect([Result, user_agent.original]), min(@timestamp, as=FirstSeen), max(@timestamp, as=LastSeen)])
| FirstSeen >= 1797465600000
| First := formatTime("%Y-%m-%d %H:%M:%S", field=FirstSeen, timezone=Z)
| Last := formatTime("%Y-%m-%d %H:%M:%S", field=LastSeen, timezone=Z)
| table([App, source.ip, Result, Events, First, Last, user_agent.original])

// === H2 | Graph reads by ITSM-linked apps
// No Falcon query is supplied. No public documentation was found for how
// Falcon stores Microsoft Graph activity logs. Use the Defender H2 query.

// === H3 | New credentials, owners or grants on applications
// ATT&CK: T1098.001 (T1098.003 for role and permission grants)
// Hypothesis: the actor adds its own credential or permission.
// TIME PICKER: from 17 Dec 2026, or last 14 days
// Expected noise: secrets being rotated this week, on Ivanti's advice
#Vendor="microsoft" #event.dataset=/entraid\.audit/ #repo!="xdr*"
// Vendor.properties.activityDisplayName is UNVERIFIED
| Activity := coalesce([Vendor.operationName, Vendor.activityDisplayName, Vendor.properties.activityDisplayName])
| Activity=/add service principal credentials|certificates and secrets management|add owner to (application|service principal)|add app role assignment to service principal|add delegated permission grant|consent to application/i
| Actor := coalesce([Vendor.properties.initiatedBy.user.userPrincipalName, Vendor.initiatedBy.user.userPrincipalName, Vendor.initiatedBy.app.displayName])
| Target := coalesce([Vendor.properties.targetResources[0].displayName, Vendor.targetResources[0].displayName])
| table([@timestamp, Activity, Actor, Target, source.ip, user_agent.original], limit=1000)

// === IOC-1 | 23 suspect IPs in Microsoft logs held in Next-Gen SIEM
// TIME PICKER: from 17 Dec 2026, or last 14 days
// An IP match alone does not confirm compromise (Nomios).
#Vendor="microsoft"
| in(field="source.ip", values=["43.129.162.44","43.132.115.221","43.132.131.52","43.132.192.10","43.132.193.105","43.132.198.185","43.135.15.21","43.135.19.148","43.135.41.35","43.135.87.132","43.154.207.124","43.159.193.195","43.162.132.81","43.162.133.89","43.162.217.241","101.32.72.225","101.32.76.2","101.32.202.214","101.32.207.229","119.28.10.96","124.156.107.54","129.226.67.248","150.109.104.46"])
| groupBy([#event.dataset, source.ip], function=[count(as=Events), min(@timestamp, as=FirstSeen), max(@timestamp, as=LastSeen)])

// === IOC-2 | The same IPs in Falcon sensor network events
// Most useful on servers that host on-premises Ivanti ITSM.
// NetworkReceiveAcceptIP4 (inbound) is UNVERIFIED in public docs.
#event_simpleName=/^(NetworkConnectIP4|NetworkReceiveAcceptIP4)$/
| in(field="RemoteAddressIP4", values=["43.129.162.44","43.132.115.221","43.132.131.52","43.132.192.10","43.132.193.105","43.132.198.185","43.135.15.21","43.135.19.148","43.135.41.35","43.135.87.132","43.154.207.124","43.159.193.195","43.162.132.81","43.162.133.89","43.162.217.241","101.32.72.225","101.32.76.2","101.32.202.214","101.32.207.229","119.28.10.96","124.156.107.54","129.226.67.248","150.109.104.46"])
| groupBy([aid, ComputerName, #event_simpleName, RemoteAddressIP4, LocalPort, RemotePort], function=count(as=Events))
