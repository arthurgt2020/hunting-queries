# Hunt Drop 16 | Java4Shell: hunt the JVM that spawns a shell

**Hypothesis:** An internet-facing Java process starts a shell or download tool after exploitation of CVE-2026-114938.

**ATT&CK:** T1190, T1059.004, T1059.001, T1105, T1505.003
**Date:** 2026-11-18
**Queries:** [defender.kql](defender.kql), [falcon.cql](falcon.cql)

Write-up: https://arkknight.si/hunting/hunt-drop-16-java4shell-hunt-the-jvm-that-spawns-a-sh/

> Untested queries. Run them as hunts, then test and tune them in your own environment before using them as detections.

## Sources

1. Datadog Security Labs (17 Nov 2026): <https://securitylabs.datadoghq.com/articles/java4shell-remote-code-execution-in-openjdk-cve-2026-114938/>
2. Wiz (17 Nov 2026): <https://www.wiz.io/blog/cve-2026-114938-rce-java4shell-openjdk>
3. Qualys (17 Nov 2026): <https://blog.qualys.com/vulnerabilities-threat-research/2026/11/17/how-to-find-mitigate-and-patch-the-critical-java4shell-flaw-cve-2026-114938-now>
4. SentinelOne (17 Nov 2026): <https://www.sentinelone.com/blog/java4shell-vulnerability-in-openjdk-enables-rce-on-avx-512-cpus/>
5. Symantec (security.com) (18 Nov 2026): <https://www.security.com/blog-post/java4shell-cve2026114938-patch-now>
