# Hunt Drop 19 | Hunting the Python startup hook after an AI-agent zero-day

**Hypothesis:** A MONAI Label upload path traversal drops a sitecustomize.py startup hook, then a Python process becomes a root reverse shell.

**ATT&CK:** T1546.018, T1059.004, T1071, T1190
**Date:** 2026-11-23
**Queries:** [defender.kql](defender.kql), [falcon.cql](falcon.cql)

Write-up: https://arkknight.si/hunting/hunt-drop-19-hunting-the-python-startup-hook-after-an/

> Untested queries. Run them as hunts, then test and tune them in your own environment before using them as detections.

## Sources

1. SecurityWeek (21 Nov 2026): <https://www.securityweek.com/amazon-china-linked-hackers-ai-agents-exploited-medical-software-zero-day/>
2. Cloud Security Alliance AI Safety Initiative (21 Nov 2026): <https://labs.cloudsecurityalliance.org/research/csa-research-note-monai-label-agent-discovered-zero-day-2026/>
