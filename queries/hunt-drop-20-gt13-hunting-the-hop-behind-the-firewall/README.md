# Hunt Drop 20 | GT13: Hunting the Hop Behind the Firewall Manager

**Hypothesis:** An exposed file server becomes a tunnel hop: a web-service process runs recon, a key lands in authorized_keys, and Chisel tunnels toward firewall management servers.

**ATT&CK:** T1190, T1059.004, T1098.004, T1572, T1105, T1574.006
**Date:** 2026-11-25
**Queries:** [defender.kql](defender.kql), [falcon.cql](falcon.cql)

Write-up: https://arkknight.si/hunting/hunt-drop-20-gt13-hunting-the-hop-behind-the-firewall/

> Untested queries. Run them as hunts, then test and tune them in your own environment before using them as detections.

## Sources

1. GreyNoise (23 Nov 2026): <https://www.greynoise.io/blog/check-point-security-management-servers-intrusion-campaign>
2. SecurityWeek (24 Nov 2026): <https://www.securityweek.com/check-point-security-management-servers-hacked-in-ai-assisted-campaign/>
