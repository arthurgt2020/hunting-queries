# Hunt Drop 25 | When the MCP Server Runs Before Approval

**Hypothesis:** If a developer cloned a fake crypto-exchange MCP server and pointed Claude, Cursor or Cline at it, the stealer started before any tool-approval prompt: hidden Python children, a disguised EdgeWebView DLL and a per-user COM hijack.

**ATT&CK:** T1204.002, T1059.006, T1546.015, T1218.011, T1036.005, T1555.003
**Date:** 2026-12-07
**Queries:** [defender.kql](defender.kql), [falcon.cql](falcon.cql)

Write-up: https://arkknight.si/hunting/hunt-drop-25-when-the-mcp-server-runs-before-approval/

> Untested queries. Run them as hunts, then test and tune them in your own environment before using them as detections.

## Sources

1. The Hacker News (3 Dec 2026): <https://thehackernews.com/2026/12/fake-mcp-servers-on-github-target.html>
2. i10x.ai (Dec 2026): <https://i10x.ai/news/fake-mcp-servers-github-claude-cursor-cline-beretta-stealer-miou>
3. Threadlinqs (Dec 2026): <https://intel.threadlinqs.com/threat/TL-2026-7422>
4. AGORÀ Intelligence (4 Dec 2026): <https://agora-intelligence.com/en/blog/malicious-mcp-servers-github-beretta-stealer-before-approval/>
5. skill-sprinters.de (4 Dec 2026): <https://skill-sprinters.de/blog/news/miou-gefaelschte-mcp-server-github-windows-datendieb-2026/>
