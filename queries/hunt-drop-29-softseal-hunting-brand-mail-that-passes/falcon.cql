// HUNT DROP #29 - CrowdStrike Falcon Next-Gen SIEM (CQL)
// Generated 2026-12-16. UNTESTED. Builds on Intel Drop #78 (SoftSeal).
// Falcon has no native email telemetry: H1 (mail-path hunt) has no verified CQL equivalent and is Defender-only.

// ===== C1 =====
// HUNT DROP #29 | C1 Inbound connector created/changed with OnPremises type or Enhanced Filtering skip-list
// Builds on Intel Drop #78 | ATT&CK: T1562 (analyst mapping, loose)
// Hypothesis: Unplanned New/Set-InboundConnector with OnPremises, EFSkipLastIP or EFSkipIPs in our tenant.
// Expected noise: Planned hybrid or gateway onboarding.
// UNTESTED. Set the Falcon time picker to the last 14 days. Requires Microsoft 365 audit logs ingested into Falcon Next-Gen SIEM.
// Field names after the regex filters (#Vendor, event.action, user.name, source.ip) are UNVERIFIED: the regex filters search the raw event so they work regardless.
/New-InboundConnector|Set-InboundConnector/i
| /EFSkipLastIP|EFSkipIPs|OnPremises/i
| table([@timestamp, #Vendor, event.action, user.name, source.ip, @rawstring], limit=200)

// ===== C2 =====
// HUNT DROP #29 | C2 Transport rule created/changed that touches Received headers
// Builds on Intel Drop #78 | ATT&CK: T1562 (analyst mapping, loose)
// Hypothesis: New/Set-TransportRule that removes or rewrites Received headers (SoftSeal stripped Received headers per The CyberSec Guru).
// Expected noise: Legitimate header-hygiene rules by messaging admins.
// UNTESTED. Set the Falcon time picker to the last 14 days. Requires Microsoft 365 audit logs ingested into Falcon Next-Gen SIEM.
// Field names after the regex filters (#Vendor, event.action, user.name, source.ip) are UNVERIFIED: the regex filters search the raw event so they work regardless.
/New-TransportRule|Set-TransportRule/i
| /RemoveHeader|Received/i
| table([@timestamp, #Vendor, event.action, user.name, source.ip, @rawstring], limit=200)

// ===== C3 =====
// HUNT DROP #29 | C3 Who is changing mail flow (summary)
// Builds on Intel Drop #78 | ATT&CK: T1562 (analyst mapping, loose)
// Hypothesis: A rarely seen or new admin account changing connectors and transport rules.
// Expected noise: Messaging admins; scheduled automation.
// UNTESTED. Set the Falcon time picker to the last 14 days. Requires Microsoft 365 audit logs ingested into Falcon Next-Gen SIEM.
// Field names after the regex filters (#Vendor, event.action, user.name, source.ip) are UNVERIFIED: the regex filters search the raw event so they work regardless.
/New-InboundConnector|Set-InboundConnector|New-TransportRule|Set-TransportRule/i
| groupBy([user.name], function=[count(as=changes), min(@timestamp, as=first), max(@timestamp, as=last)])
| sort(changes, order=desc)
