# Hunt Drop 23 | TrojanPony: Hunting the Renamed Updater Behind Fake AI Skills

**Hypothesis:** If a developer installed a trojanised coding-agent skill, a validly signed Notepad++ updater, renamed and running from an agent skills folder, side-loads a rogue libcurl.dll and then quietly weakens Defender.

**ATT&CK:** T1574.002, T1036.005, T1059.001, T1562.001, T1053.005, T1571
**Date:** 2026-12-02
**Queries:** [defender.kql](defender.kql), [falcon.cql](falcon.cql)

Write-up: https://arkknight.si/hunting/hunt-drop-23-trojanpony-hunting-the-renamed-updater-b/

> Untested queries. Run them as hunts, then test and tune them in your own environment before using them as detections.

## Sources

1. TrojanPony: A Live Skills Malware Campaign... <https://www.air.security/blog-posts/trojanpony>
2. TrojanPony Campaign Spreads MopsStealer... <https://hackread.com/trojanpony-mopsstealer-fake-ai-coding-skills-github/>
