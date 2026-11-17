# Hunt Drop 13 | Qlik Sense to Reverse Shell: Hunting the Scheduler Chain

**Hypothesis:** Qlik Sense scheduler.exe ran a PowerShell reverse shell, then OpenSSH was installed for persistence.

**ATT&CK:** T1190, T1059.001, T1053.005, T1543.003, T1562.004, T1098.004, T1571, T1105
**Date:** 2026-11-13
**Queries:** [defender.kql](defender.kql), [falcon.cql](falcon.cql)

Write-up: https://arkknight.si/hunting/hunt-drop-13-qlik-sense-scheduler/

> Untested queries. Run them as hunts, then test and tune them in your own environment before using them as detections.

## Sources

1. The Hacker News: Hackers Target Qlik Sense Servers With Reverse Shells, Stage ActiveMQ and Veeam Exploits (11 Nov 2026) <https://thehackernews.com/2026/11/hackers-target-qlik-sense-servers-with.html>
2. The IT Nerd: Cynet Uncovers Qlik Sense Attack Campaign Targeting Multiple Companies Within Minutes (11 Nov 2026) <https://itnerd.blog/2026/11/11/cynet-uncovers-qlik-sense-attack-campaign-targeting-multiple-companies-within-minutes/>
3. Helix Threat Watch: Qlik Sense: PowerShell reverse shells via scheduler.exe, staged ActiveMQ and Veeam tools (11 Nov 2026) <https://helix.ml/threat-watch/i/cactus-linked-qlik-sense-intrusions-qlik-sense-reverse-shell-attacks-staging-activemq-and-veeam-exploits-cve-2023-41265>
