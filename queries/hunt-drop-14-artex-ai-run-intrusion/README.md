# Hunt Drop 14 | ARTEX: Hunting the AI-Run Intrusion Chain

**Hypothesis:** An ARTEX operator turned an internet-facing app into a web shell, then stole AD credentials and tunnelled out.

**ATT&CK:** T1505.003, T1059.001, T1105, T1558.003, T1003.006, T1572, T1090, T1071.001
**Date:** 2026-11-16
**Queries:** [defender.kql](defender.kql), [falcon.cql](falcon.cql)

Write-up: https://arkknight.si/hunting/hunt-drop-14-artex-ai-run-intrusion/

> Untested queries. Run them as hunts, then test and tune them in your own environment before using them as detections.

## Sources

1. FBI / IC3: Threat Overview of ARTEX Autonomous Penetration Testing Framework, FLASH-20261113-001 (13 Nov 2026) <https://www.ic3.gov/CSA/2026/261113.pdf>
2. OODA Loop: FBI FLASH on ARTEX: Agentic AI Hacking Frameworks Move From Pen Testing Tool to Mainstream Threat (14 Nov 2026) <https://oodaloop.com/analysis/ooda-original/fbi-flash-on-artex-agentic-ai-hacking-frameworks-move-from-pen-testing-tool-to-mainstream-threat/>
3. SafeBreach: ARTEX AI Attack Framework, coverage for FBI FLASH-20261113-001 (14 Nov 2026) <https://www.safebreach.com/blog/artex-ai-attack-framework-fbi-flash-alert-20261113-001-safebreach-coverage/>
4. GBHackers On Security: FBI Warns Hackers Are Weaponizing ARTEX AI Framework (14 Nov 2026) <https://gbhackers.com/fbi-warns-artex-ai-framework/>
