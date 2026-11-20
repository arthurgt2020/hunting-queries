# Hunt Drop 15 | Fake Microsoft 365 outage lures: hunt the click, not the domain

**Hypothesis:** The M365 outage lure reached users: look-alike Service Health mail, then clicks through a tracking redirect to a non-Microsoft page.

**ATT&CK:** T1566.002, T1036, T1204.001, T1078.004, T1114.003
**Date:** 2026-11-18
**Queries:** [defender.kql](defender.kql), [falcon.cql](falcon.cql)

Write-up: https://arkknight.si/hunting/hunt-drop-15-fake-microsoft-365-outage-lures-hunt-the/

> Untested queries. Run them as hunts, then test and tune them in your own environment before using them as detections.

## Sources

1. Microsoft Threat Intelligence (16 Nov 2026): <https://www.microsoft.com/en-us/security/blog/2026/11/16/high-volume-phishing-campaign-uses-microsoft-365-outage-lures-target-multiple-industry-sectors-2/>
2. SecurityWeek (16 Nov 2026): <https://www.securityweek.com/microsoft-rules-out-cyberattack-in-outage-warns-of-phishing-campaign/>
3. Microsoft (docs.azure.cn) (undated): <https://docs.azure.cn/en-us/azure-monitor/reference/tables/emailevents>
4. Microsoft (docs.azure.cn) (undated): <https://docs.azure.cn/en-us/azure-monitor/reference/tables/EmailUrlInfo>
5. Microsoft (docs.azure.cn) (undated): <https://docs.azure.cn/en-us/azure-monitor/reference/tables/urlclickevents>
6. CrowdStrike engineer post, via mirror (27 Sep 2024): <https://nyc1.lr.ggtyler.dev/r/crowdstrike/comments/1fqokic/20240927_cool_query_friday_hunting_newly_seen_dns>
