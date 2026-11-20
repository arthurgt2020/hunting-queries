# Hunt Drop 17 | nginx2root: hunt the worker that runs commands

**Hypothesis:** An nginx worker process starts a shell or download tool after exploitation of the HTTP/2 flaws.

**ATT&CK:** T1190, T1059.004, T1105, T1068
**Date:** 2026-11-18
**Queries:** [defender.kql](defender.kql), [falcon.cql](falcon.cql)

Write-up: https://arkknight.si/hunting/hunt-drop-17-nginx2root-hunt-the-worker-that-runs-com/

> Untested queries. Run them as hunts, then test and tune them in your own environment before using them as detections.

## Sources

1. Xint (discoverer) (18 Nov 2026): <https://xint.io/blog/nginx2root-remote-code-execution>
2. Wiz (co-discoverer) (18 Nov 2026): <https://www.wiz.io/blog/nginx-http2-rce-vulnerabilities>
3. CIRCL (Luxembourg CERT) (18 Nov 2026): <https://www.circl.lu/pub/tr-105/>
4. Equixly (18 Nov 2026): <https://equixly.com/blog/2026/11/18/nginx2root-disabling-http-2-stops-two-of-five-nginx-rce-flaws/>
5. Cycode via Security Boulevard (18 Nov 2026): <https://securityboulevard.com/2026/11/nginx2root-cve-2026-123007-and-four-more-unauthenticated-remote-code-execution-in-nginx/>
