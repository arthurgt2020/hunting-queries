# Hunt Drop 18 | Hunting ShadowCloud: cloud-C2 backdoors riding MeshCentral

**Hypothesis:** A MeshCentral agent drops a legitimate EXE, a rogue DLL and an encrypted payload, then the loader talks to GitHub, SharePoint or Ably.

**ATT&CK:** T1219, T1105, T1574.002, T1102, T1056.001
**Date:** 2026-11-20
**Queries:** [defender.kql](defender.kql), [falcon.cql](falcon.cql)

Write-up: https://arkknight.si/hunting/hunt-drop-18-hunting-shadowcloud-cloud-c2-backdoors-r/

> Untested queries. Run them as hunts, then test and tune them in your own environment before using them as detections.

## Sources

1. Kaspersky (2026-11-17): <https://kaspersky.com/about/press-releases/kaspersky-operation-shadowcloud-targets-government-networks-across-asia-and-africa>
2. The Hacker News (2026-11-17): <https://thehackernews.com/2026/11/new-gitdoor-and-graphdoor-backdoors.html>
3. Gridinsoft (2026-11-17 (mod. 18 Nov)): <https://blog.gridinsoft.com/shadowcloud-gitdoor-graphdoor-cloud-backdoors/>
4. Security MEA (2026-11-17): <https://securitymea.com/?p=69432>
