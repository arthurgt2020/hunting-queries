# Hunt Drop 35 | PyMilvus 3.0.6: Hunting the Import-Time Stealer

**Hypothesis:** If we pulled the hijacked release, we expect pymilvus 3.0.6 on developer, CI or AI hosts. A repaired copy would send data from Python to a bare IP address.

**ATT&CK:** T1195.002, T1059.006, T1571, T1041
**Date:** 2026-12-25
**Queries:** [defender.kql](defender.kql), [falcon.cql](falcon.cql)

Write-up: https://arkknight.si/hunting/hunt-drop-35-pymilvus-3-0-6-hunting-the-import-time-s/

> Untested queries. Run them as hunts, then test and tune them in your own environment before using them as detections.

## Sources

1. Socket (22 Dec 2026): <https://socket.dev/blog/pymilvus-compromise>
2. JFrog Security Research (22 Dec 2026): <https://research.jfrog.com/post/pymilvus-pypi-compromise/>
3. SafeDep (22 Dec 2026): <https://safedep.io/blog/pymilvus-pypi-compromise>
4. Snyk (22 Dec 2026): <https://snyk.io/blog/pymilvus-pypi-compromise-credential-stealer/>
5. Endor Labs (22 Dec 2026): <https://www.endorlabs.com/learn/pymilvus-3-0-6-a-credential-stealer-reached-pypi-through-the-projects-own-merge-bot-and-release-workflow>
6. PyMilvus GitHub issue 4037 (22 Dec 2026): <https://github.com/milvus-io/pymilvus/issues/4037>
7. Cloud Security Alliance (23 Dec 2026): <https://labs.cloudsecurityalliance.org/research/csa-research-note-pymilvus-release-pipeline-compromise-20261/>
