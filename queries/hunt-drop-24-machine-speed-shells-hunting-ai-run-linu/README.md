# Hunt Drop 24 | Machine-Speed Shells: Hunting AI-Run Linux Intrusions

**Hypothesis:** If an AI-assisted operator reached one of our Linux web apps, the first trace will not be a malware alert. It will be a PHP, Java or Node process spawning shells in fast, labelled command batches.

**ATT&CK:** T1190, T1059.004, T1505.003, T1552.001, T1552.004, T1567.004, T1105
**Date:** 2026-12-04
**Queries:** [defender.kql](defender.kql), [falcon.cql](falcon.cql)

Write-up: https://arkknight.si/hunting/hunt-drop-24-machine-speed-shells-hunting-ai-run-linu/

> Untested queries. Run them as hunts, then test and tune them in your own environment before using them as detections.

## Sources

1. Threat actors use AI-assisted framework to target Linux systems <https://www.microsoft.com/en-us/security/blog/2026/12/01/threat-actors-use-ai-assisted-framework-to-target-linux-systems-cyberstrike/>
2. Microsoft Details AI-Assisted ISP Attack That Compromised Three Peer Servers in 13 Minutes <https://thehackernews.com/2026/12/microsoft-details-ai-assisted-isp.html>
3. GBHackers summary <https://gbhackers.com/ai-assisted-linux-attacks/>
4. Hunting pwnkit on Linux <https://www.crowdstrike.com/blog/hunting-pwnkit-local-privilege-escalation-in-linux/>
