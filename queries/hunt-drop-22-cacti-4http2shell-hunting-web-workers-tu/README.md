# Hunt Drop 22 | Cacti 4HTTP2SHELL: Hunting Web Workers Turned Shells

**Hypothesis:** If an exposed Cacti server with the guest account enabled was hit by the public exploit, the web worker will spawn shells and network tools it never ran before.

**ATT&CK:** T1190, T1059.004, T1505.003, T1552.001, T1105
**Date:** 2026-11-30
**Queries:** [defender.kql](defender.kql), [falcon.cql](falcon.cql)

Write-up: https://arkknight.si/hunting/hunt-drop-22-cacti-4http2shell-hunting-web-workers-tu/

> Untested queries. Run them as hunts, then test and tune them in your own environment before using them as detections.

## Sources

1. CSA AI Safety Initiative (28 Nov 2026): <https://labs.cloudsecurityalliance.org/research/csa-research-note-cacti-4http2shell-monitoring-plane-zero-da/>
2. The Hacker News (27 Nov 2026): <https://thehackernews.com/2026/11/unpatched-cacti-zero-day-enables-rce-in.html>
3. BleepingComputer (27 Nov 2026): <https://www.bleepingcomputer.com/news/security/unpatched-cacti-zero-day-with-public-poc-gives-remote-code-execution/>
4. Daily CyberSecurity (26 Nov 2026): <https://securityonline.info/cacti-zero-day-rce-4http2root-poc/>
