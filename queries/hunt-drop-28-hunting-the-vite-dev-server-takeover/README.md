# Hunt Drop 28 | Hunting the Vite Dev-Server Takeover

**Hypothesis:** If a Vite dev server exposed with --host (CVE-2026-140097) was hit, a Node process will spawn recon and download tools, then a loader and Havoc implant will call out over port 443.

**ATT&CK:** T1190, T1059, T1105, T1055.012, T1071.001, T1098.004
**Date:** 2026-12-14
**Queries:** [defender.kql](defender.kql), [falcon.cql](falcon.cql)

Write-up: https://arkknight.si/hunting/hunt-drop-28-hunting-the-vite-dev-server-takeover/

> Untested queries. Run them as hunts, then test and tune them in your own environment before using them as detections.

## Sources

1. Hackers exploit critical Vite flaw <https://thehackernews.com/2026/12/hackers-exploit-critical-vite-flaw-to.html>
2. Vite CVE-2026-140097 Havoc <https://www.secnews.gr/en/758332/vite-cve-2026-140097-havoc/>
3. CVE-2026-140097 Vite dev server RCE exploited <https://securityonline.info/cve-2026-140097-vite-dev-server-rce-exploited/>
