# Hunt Drop 27 | NemesIIS: When w3wp.exe Starts Talking Back

**Hypothesis:** If NemesIIS (CVE-2026-142748) reached our IIS servers, w3wp.exe spawns cmd.exe or recon tools within seconds of a crafted request, and follow-on tooling lands under Windows Temp or ProgramData.

**ATT&CK:** T1190, T1059.003, T1033, T1552.001, T1068, T1562.001, T1505.003, T1496.001
**Date:** 2026-12-11
**Queries:** [defender.kql](defender.kql), [falcon.cql](falcon.cql)

Write-up: https://arkknight.si/hunting/hunt-drop-27-nemesiis-when-w3wp-exe-starts-talking-ba/

> Untested queries. Run them as hunts, then test and tune them in your own environment before using them as detections.

## Sources

1. Huntress (updated 10 Dec 2026): <https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet>
2. Tenable (9 Dec 2026, updated 10 Dec): <https://www.tenable.com/blog/cve-2026-142748-nemesiis-faq-remote-code-execution-in-microsoft-iis-asp-net-framework>
3. Akamai (8 Dec 2026): <https://www.akamai.com/blog/security-research/cve-2026-142748-unauthenticated-rce-nemesiis>
