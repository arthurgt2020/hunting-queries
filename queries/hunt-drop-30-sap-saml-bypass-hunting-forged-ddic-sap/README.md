# Hunt Drop 30 | SAP SAML Bypass: Hunting Forged DDIC / SAP* Logons

**Hypothesis:** If SAP NetWeaver CVE-2026-120017 is being used against our estate, SAML metadata and Fiori requests will be followed by bursts of forged, unsigned SAML responses naming DDIC or SAP*, with no matching IdP sign-in.

**ATT&CK:** T1190, T1606.002, T1078, T1059
**Date:** 2026-12-18
**Queries:** [defender.kql](defender.kql), [falcon.cql](falcon.cql)

Write-up: https://arkknight.si/hunting/hunt-drop-30-sap-saml-bypass-hunting-forged-ddic-sap/

> Untested queries. Run them as hunts, then test and tune them in your own environment before using them as detections.

## Sources

1. SecurityWeek (16 Dec 2026): <https://www.securityweek.com/max-severity-sap-netweaver-vulnerability-exploited-in-attacks/>
2. Cloud Security Alliance Labs (Dec 2026): <https://labs.cloudsecurityalliance.org/research/csa-research-note-sap-netweaver-cve-2026-120017-saml-bypass/>
3. GBHackers (Dec 2026): <https://gbhackers.com/critical-sap-netweaver-authentication-bypass-vulnerability>
4. Field Effect (11 Nov 2026 (background)): <https://fieldeffect.com/blog/sap-icm2shell-proxygate-saml2>
