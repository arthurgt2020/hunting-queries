# Hunt Drop 26 | AI Agent on the SQL Box: Hunting ARTEX Server Intrusions

**Hypothesis:** If an ARTEX-style AI agent reached our SQL Server or Tomcat hosts, the service process will spawn shells in bursts far faster than a human types, with test strings like OKQUOTED and artx_ staging files.

**ATT&CK:** T1059.001, T1059.003, T1505.001, T1105, T1059.004, T1552.005
**Date:** 2026-12-09
**Queries:** [defender.kql](defender.kql), [falcon.cql](falcon.cql)

Write-up: https://arkknight.si/hunting/hunt-drop-26-ai-agent-on-the-sql-box-hunting-artex-se/

> Untested queries. Run them as hunts, then test and tune them in your own environment before using them as detections.

## Sources

1. Huntress (7 Dec 2026): <https://www.huntress.com/blog/detecting-artex-intrusions>
2. IT Security Guru (7 Dec 2026): <https://www.itsecurityguru.org/2026/12/07/ai-hacking-tool-linked-to-us-government-breaches-leaves-loud-fingerprints-huntress-finds/>
