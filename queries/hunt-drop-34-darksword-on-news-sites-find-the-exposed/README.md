# Hunt Drop 34 | DarkSword on News Sites: Find the Exposed iPhones

**Hypothesis:** If staff read the hacked news sites on outdated iPhones, we expect old iOS builds in our sign-in logs, and some sessions may continue off the phone.

**ATT&CK:** T1189, T1071.001, T1539, T1550.004
**Date:** 2026-12-25
**Queries:** [defender.kql](defender.kql), [falcon.cql](falcon.cql)

Write-up: https://arkknight.si/hunting/hunt-drop-34-darksword-on-news-sites-find-the-exposed/

> Untested queries. Run them as hunts, then test and tune them in your own environment before using them as detections.

## Sources

1. iVerify (11 Dec 2026): <https://www.iverify.com/blog/ios-exploit-kits-global-news-sites>
2. The Hacker News (23 Dec 2026): <https://thehackernews.com/2026/12/hackers-deploy-darksword-on-news-sites.html>
3. Kaspersky (21 Dec 2026): <https://kaspersky.com/about/press-releases/kaspersky-uncovers-iphone-attacks-using-coruna-and-darksword-to-steal-cryptocurrency-and-hijack-instagram-and-telegram-accounts>
4. Google Threat Intelligence Group (18 Mar 2026, background): <https://cloud.google.com/blog/topics/threat-intelligence/darksword-ios-exploit-chain>
5. Apple (12 Dec 2025, background): <https://support.apple.com/en-us/125885>
