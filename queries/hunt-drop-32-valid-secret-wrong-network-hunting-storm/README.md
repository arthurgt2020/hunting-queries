# Hunt Drop 32 | Valid Secret, Wrong Network: Hunting Storm-3429 in Entra ID

**Hypothesis:** If secrets shared with Ivanti's cloud ITSM were used against our tenant, an ITSM-linked app signed in from a network it had never used, then queried Microsoft Graph.

**ATT&CK:** T1078.004, T1199, T1087.004, T1114.002, T1098.001
**Date:** 2026-12-23
**Queries:** [defender.kql](defender.kql), [falcon.cql](falcon.cql)

Write-up: https://arkknight.si/hunting/hunt-drop-32-valid-secret-wrong-network-hunting-storm/

> Untested queries. Run them as hunts, then test and tune them in your own environment before using them as detections.

## Sources

1. Nomios (21 Dec 2026): <https://www.nomios.co.uk/news-blog/ivanti-itsm-incident-nomios-soc-findings-guidance/>
2. The Hacker News (22 Dec 2026): <https://thehackernews.com/2026/12/microsoft-links-ivanti-credential-abuse.html>
3. The Hacker News (21 Dec 2026): <https://thehackernews.com/2026/12/ivanti-takes-cloud-itsm-offline-after.html>
4. CyberScoop (22 Dec 2026): <https://cyberscoop.com/ivanti-itsm-cloud-offline-artex-ai-attack-storm-3429/>
5. Cybersecurity Dive (22 Dec 2026): <https://www.cybersecuritydive.com/news/ivanti-suspends-itsm-cloud-services-ai-attacker-steals-creden/886566/>
6. TechTarget (22 Dec 2026): <https://www.techtarget.com/news/ivanti-cloud-itsm-outage-continues-following-security-incident/886593/>
