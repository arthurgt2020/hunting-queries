# Hunt Drop 29 | SoftSeal: Hunting Brand Mail That Passes SPF, DMARC and ARC

**Hypothesis:** If SoftSeal-style mail reached our users, we expect messages claiming a trusted brand domain that pass authentication yet arrive from Microsoft's shared outbound ranges, a path that brand rarely uses.

**ATT&CK:** T1672, T1656, T1566, T1562
**Date:** 2026-12-16
**Queries:** [defender.kql](defender.kql), [falcon.cql](falcon.cql)

Write-up: https://arkknight.si/hunting/hunt-drop-29-softseal-hunting-brand-mail-that-passes/

> Untested queries. Run them as hunts, then test and tune them in your own environment before using them as detections.

## Sources

1. Dark Reading (2026-12-15): <https://www.darkreading.com/perimeter/softseal-flaw-hackers-spoof-100-brands-microsoft-365>
2. The CyberSec Guru (2026-12-14): <https://thecybersecguru.com/news/softseal-microsoft-365-email-spoofing-spf-dmarc-arc/>
3. SMTPedia (2026-12-10 (advisory), updated 12-15): <https://smtpedia.com/microsoft-adv260002-exchange-online-inbound-connector-spoofing-spf-dmarc/>
