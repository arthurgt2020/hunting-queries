# Hunt Drop 21 | AuditTeam: Hunting the Forced-Audit Ransomware

**Hypothesis:** A signed antivirus driver kills security tools, then backup and database services are stopped and shadow copies deleted.

**ATT&CK:** T1543.003, T1562.001, T1490, T1489, T1102, T1071.001
**Date:** 2026-11-27
**Queries:** [defender.kql](defender.kql), [falcon.cql](falcon.cql)

Write-up: https://arkknight.si/hunting/hunt-drop-21-auditteam-hunting-the-forced-audit-ranso/

> Untested queries. Run them as hunts, then test and tune them in your own environment before using them as detections.

## Sources

1. Kaspersky uncovers AuditTeam ransomware campaign spanning Europe, Asia and Africa <https://www.kaspersky.com/about/press-releases/kaspersky-uncovers-auditteam-ransomware-campaign-spanning-europe-asia-and-africa>
2. AuditTeam Ransomware Calls Its Ransom an Audit Fee <https://blog.gridinsoft.com/auditteam-opsagent-ransomware-audit-fee/>
