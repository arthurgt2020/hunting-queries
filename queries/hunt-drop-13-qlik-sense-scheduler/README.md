# Hunt Drop 13 | Qlik Sense to Reverse Shell: Hunting the Scheduler Chain

**Hypothesis:** Qlik Sense scheduler.exe ran a PowerShell reverse shell, then OpenSSH was installed for persistence.

**ATT&CK:** T1190, T1059.001, T1053.005, T1543.003, T1562.004, T1098.004, T1571, T1105
**Date:** 2026-11-13
**Queries:** see the write-up

Write-up: https://arkknight.si/hunting/hunt-drop-13-qlik-sense-scheduler/

> Untested queries. Run them as hunts, then test and tune them in your own environment before using them as detections.
