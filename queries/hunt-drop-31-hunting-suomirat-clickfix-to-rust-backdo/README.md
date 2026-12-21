# Hunt Drop 31 | Hunting SUOMIRAT: ClickFix to Rust Backdoor

**Hypothesis:** If a user pasted a KongTuke ClickFix command, we expect cmd.exe to pull a bootstrap with curl or bitsadmin, then a renamed signed vclreg.exe to load a vclx370 DLL from a user Themes folder and beacon out over HTTPS.

**ATT&CK:** T1204.004, T1197, T1105, T1553.005, T1059, T1568.002, T1071.001, T1021.002, T1570
**Date:** 2026-12-21
**Queries:** [defender.kql](defender.kql), [falcon.cql](falcon.cql)

Write-up: https://arkknight.si/hunting/hunt-drop-31-hunting-suomirat-clickfix-to-rust-backdo/

> Untested queries. Run them as hunts, then test and tune them in your own environment before using them as detections.

## Sources

1. SUOMIRAT: Meet the Rust backdoor distributed via KongTuke with worm capabilities <https://elastic.co/security-labs/threat-command/suomirat-rust-backdoor-clickfix-kongtuke>
2. New Rust-based SUOMIRAT backdoor with worm capabilities <https://thehackernews.com/2026/12/new-rust-based-suomirat-backdoor-with.html>
