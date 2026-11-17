# Hunt Drop 11 | SSHole: Hunting Root Logins That Skipped the Password

**Hypothesis:** A password-less SSH login on a musl build without PAM was used to get root.

**ATT&CK:** T1021.004, T1033, T1082, T1190, T1133, T1548, T1136.001, T1098.004
**Date:** 2026-11-09
**Queries:** [defender.kql](defender.kql), [falcon.cql](falcon.cql)

Write-up: https://arkknight.si/hunting/hunt-drop-11-sshole-root-logins/

> Untested queries. Run them as hunts, then test and tune them in your own environment before using them as detections.

## Sources

1. Ethiack: CVE-2026-123158 (sshole): OpenSSH Password Bypass on Alpine Linux (5 Nov 2026) <https://ethiack.com/info-hub/research/sshole-cve-2026-123158>
2. Help Net Security: OpenSSH flaw exploited in the wild just hours after disclosure (6 Nov 2026) <https://www.helpnetsecurity.com/2026/11/06/openssh-sshole-cve-2026-123158-exploitation/>
3. The Hacker News: Hackers Target OpenSSH SSHole Flaw Within Hours of Disclosure, Gain Root on Honeypot (6 Nov 2026) <https://thehackernews.com/2026/11/hackers-exploited-openssh-sshole-flaw.html>
4. Red Hat: CVE-2026-123158 security advisory <https://access.redhat.com/security/cve/cve-2026-123158>
