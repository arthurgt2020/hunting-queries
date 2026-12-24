# Hunt Drop 33 | Fake Agent Skills: Hunting the LeaderboardCoup Infostealer

**Hypothesis:** If someone installed a fake skill from skills.sh, their coding agent ran a bundled Node.js script that wrote an executable under AppData\\Local and started it.

**ATT&CK:** T1204.005, T1059.007, T1105, T1036.005, T1102.001
**Date:** 2026-12-23
**Queries:** [defender.kql](defender.kql), [falcon.cql](falcon.cql)

Write-up: https://arkknight.si/hunting/hunt-drop-33-fake-agent-skills-hunting-the-leaderboar/

> Untested queries. Run them as hunts, then test and tune them in your own environment before using them as detections.

## Sources

1. JFrog Security Research (21 Dec 2026): <https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/>
2. SafeDep (Dec 2026): <https://safedep.io/blog/malicious-agent-skills-skills-sh-infostealer>
3. Snyk (22 Dec 2026): <https://snyk.io/blog/leaderboardcoup-skills-sh-malicious-agent-skills/>
4. Vercel (21 Dec 2026): <https://vercel.com/kb/bulletin/security-bulletin-malicious-agent-skills-listed-on-skills-sh>
5. The Hacker News (Dec 2026): <https://thehackernews.com/2026/12/nearly-5000-fake-ai-agent-skills-flood.html>
