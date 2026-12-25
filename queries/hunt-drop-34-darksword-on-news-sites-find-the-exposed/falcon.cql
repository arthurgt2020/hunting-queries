// =====================================================================
// HUNT DROP #34 - DarkSword on news sites (builds on Intel Drop #93)
// Platform: CrowdStrike Falcon Next-Gen SIEM / Advanced Event Search (CQL)
// STATUS: UNTESTED in a live tenant. Test and tune before use.
// Run each block as its own query. Set the time picker as stated in each block.
// =====================================================================

// ---------------------------------------------------------------------
// H2a - DNS lookups for exploit kit domains (IOC sweep)
// ATT&CK: T1189, T1071.001 (analyst mapping)
// Hypothesis: hosts on our network loaded a page carrying the injected iframe.
// Expected noise: Low. A desktop hit means the page was opened; the kit targets iPhones only.
// Time picker: last 30 days or longer (the source advises searching from 13 Nov 2026).
// ---------------------------------------------------------------------
#event_simpleName=DnsRequest
| DomainName=/(^|\.)(2tk1o2d6xrebzjo\.icu|4uda1n18wkfeta2\.icu|xfuaxlw4-afs\.icu|ganh63mks3ys\.icu|ebzgddobsbv\.sbs|1hhun6r2-q\.rest|h67329vrzrzsmc\.top|cfiunxbmdm\.monster|hsnxjtw\.click|auuabuub\.top|lzios\.shop|weifile\.rest)$/i
| groupBy([ComputerName, DomainName, ContextBaseFileName], function=[count(as=Lookups), min(@timestamp, as=FirstSeen), max(@timestamp, as=LastSeen)])
| sort(LastSeen, order=desc)

// ---------------------------------------------------------------------
// H2b - Connections to the kit servers (IOC sweep)
// ATT&CK: T1189, T1071.001 (analyst mapping)
// Hypothesis: as H2a, for hosts that resolved the name elsewhere (proxy, DoH).
// Expected noise: Low.
// Time picker: last 30 days.
// ---------------------------------------------------------------------
#event_simpleName=NetworkConnectIP4
| in(RemoteAddressIP4, values=["93.152.209.21", "85.239.144.252"])
| groupBy([ComputerName, ContextBaseFileName, RemoteAddressIP4, RemotePort], function=[count(as=Connections), max(@timestamp, as=LastSeen)])
| sort(LastSeen, order=desc)

// ---------------------------------------------------------------------
// H1 - Accounts signing in from iPhones in the DarkSword iOS ranges
// ATT&CK: T1189 (analyst mapping)
// Hypothesis: staff read work mail on iPhones that still run the iOS builds the kit serves.
// Needs: the Microsoft Entra ID sign-in connector in Next-Gen SIEM.
// UNVERIFIED: that the raw sign-in event carries the user agent and the userPrincipalName key in
//   this form. The query reads @rawstring to avoid guessing parsed field names. Check one event first.
// Expected noise: exposure list, not an alert. Safari may show only 18_7 for 18.7.x builds.
// Time picker: last 14 days.
// ---------------------------------------------------------------------
#Vendor="microsoft" #event.module=/^(entraid|azure)$/
| @rawstring=/iPhone OS (?<IosVersion>18_1_1|18_[45](_\d+)?|18_6(_[0-2])?|18_7(_[0-2])?) like Mac/i
| @rawstring!=/Version\/(2[6-9]|[3-9]\d)\./
| @rawstring=/"userPrincipalName"\s*:\s*"(?<Upn>[^"]+)"/i
| groupBy([Upn, IosVersion], function=[count(as=SignIns), max(@timestamp, as=LastSeen)])
| sort(SignIns, order=desc)

// ---------------------------------------------------------------------
// H3 - iPhone session continued elsewhere (possible cookie replay): NO CQL PROVIDED
// The session ID and parsed sign-in field names for the Entra ID connector could not be verified
// in public documentation in this run, so no query is offered. Use the Defender KQL (H3).
// ---------------------------------------------------------------------
