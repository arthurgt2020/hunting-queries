# Hunting queries

Hypothesis-driven hunts from the Hunt Drop series (Monday, Wednesday and Friday), with Microsoft Defender KQL and CrowdStrike Falcon CQL. Full write-ups: https://arkknight.si/hunting/

These queries are untested in your environment. Treat them as hunts and tune them before any use as detections. Everything here is shared at TLP:CLEAR and is built from public sources.

| Drop | Title | ATT&CK | KQL | CQL |
|---|---|---|---|---|
| 31 | [Hunting SUOMIRAT: ClickFix to Rust Backdoor](queries/hunt-drop-31-hunting-suomirat-clickfix-to-rust-backdo/) | T1204.004, T1197, T1105, T1553.005, T1059, T1568.002, T1071.001, T1021.002, T1570 | yes | yes |
| 30 | [SAP SAML Bypass: Hunting Forged DDIC / SAP* Logons](queries/hunt-drop-30-sap-saml-bypass-hunting-forged-ddic-sap/) | T1190, T1606.002, T1078, T1059 | yes | yes |
| 29 | [SoftSeal: Hunting Brand Mail That Passes SPF, DMARC and ARC](queries/hunt-drop-29-softseal-hunting-brand-mail-that-passes/) | T1672, T1656, T1566, T1562 | yes | yes |
| 28 | [Hunting the Vite Dev-Server Takeover](queries/hunt-drop-28-hunting-the-vite-dev-server-takeover/) | T1190, T1059, T1105, T1055.012, T1071.001, T1098.004 | yes | yes |
| 27 | [NemesIIS: When w3wp.exe Starts Talking Back](queries/hunt-drop-27-nemesiis-when-w3wp-exe-starts-talking-ba/) | T1190, T1059.003, T1033, T1552.001, T1068, T1562.001, T1505.003, T1496.001 | yes | yes |
| 26 | [AI Agent on the SQL Box: Hunting ARTEX Server Intrusions](queries/hunt-drop-26-ai-agent-on-the-sql-box-hunting-artex-se/) | T1059.001, T1059.003, T1505.001, T1105, T1059.004, T1552.005 | yes | yes |
| 25 | [When the MCP Server Runs Before Approval](queries/hunt-drop-25-when-the-mcp-server-runs-before-approval/) | T1204.002, T1059.006, T1546.015, T1218.011, T1036.005, T1555.003 | yes | yes |
| 24 | [Machine-Speed Shells: Hunting AI-Run Linux Intrusions](queries/hunt-drop-24-machine-speed-shells-hunting-ai-run-linu/) | T1190, T1059.004, T1505.003, T1552.001, T1552.004, T1567.004, T1105 | yes | yes |
| 23 | [TrojanPony: Hunting the Renamed Updater Behind Fake AI Skills](queries/hunt-drop-23-trojanpony-hunting-the-renamed-updater-b/) | T1574.002, T1036.005, T1059.001, T1562.001, T1053.005, T1571 | yes | yes |
| 22 | [Cacti 4HTTP2SHELL: Hunting Web Workers Turned Shells](queries/hunt-drop-22-cacti-4http2shell-hunting-web-workers-tu/) | T1190, T1059.004, T1505.003, T1552.001, T1105 | yes | yes |
| 21 | [AuditTeam: Hunting the Forced-Audit Ransomware](queries/hunt-drop-21-auditteam-hunting-the-forced-audit-ranso/) | T1543.003, T1562.001, T1490, T1489, T1102, T1071.001 | yes | yes |
| 20 | [GT13: Hunting the Hop Behind the Firewall Manager](queries/hunt-drop-20-gt13-hunting-the-hop-behind-the-firewall/) | T1190, T1059.004, T1098.004, T1572, T1105, T1574.006 | yes | yes |
| 19 | [Hunting the Python startup hook after an AI-agent zero-day](queries/hunt-drop-19-hunting-the-python-startup-hook-after-an/) | T1546.018, T1059.004, T1071, T1190 | yes | yes |
| 18 | [Hunting ShadowCloud: cloud-C2 backdoors riding MeshCentral](queries/hunt-drop-18-hunting-shadowcloud-cloud-c2-backdoors-r/) | T1219, T1105, T1574.002, T1102, T1056.001 | yes | yes |
| 17 | [nginx2root: hunt the worker that runs commands](queries/hunt-drop-17-nginx2root-hunt-the-worker-that-runs-com/) | T1190, T1059.004, T1105, T1068 | yes | yes |
| 16 | [Java4Shell: hunt the JVM that spawns a shell](queries/hunt-drop-16-java4shell-hunt-the-jvm-that-spawns-a-sh/) | T1190, T1059.004, T1059.001, T1105, T1505.003 | yes | yes |
| 15 | [Fake Microsoft 365 outage lures: hunt the click, not the domain](queries/hunt-drop-15-fake-microsoft-365-outage-lures-hunt-the/) | T1566.002, T1036, T1204.001, T1078.004, T1114.003 | yes | yes |
| 14 | [ARTEX: Hunting the AI-Run Intrusion Chain](queries/hunt-drop-14-artex-ai-run-intrusion/) | T1505.003, T1059.001, T1105, T1558.003, T1003.006, T1572, T1090, T1071.001 | yes | yes |
| 13 | [Qlik Sense to Reverse Shell: Hunting the Scheduler Chain](queries/hunt-drop-13-qlik-sense-scheduler/) | T1190, T1059.001, T1053.005, T1543.003, T1562.004, T1098.004, T1571, T1105 | yes | yes |
| 12 | [Hunting Operation Snowball: AI-run relays and shells](queries/hunt-drop-12-operation-snowball/) | T1047, T1059.001, T1105, T1090, T1505.003, T1548.003, T1543.002 | yes | yes |
| 11 | [SSHole: Hunting Root Logins That Skipped the Password](queries/hunt-drop-11-sshole-root-logins/) | T1021.004, T1033, T1082, T1190, T1133, T1548, T1136.001, T1098.004 | yes | yes |
| 10 | [Edge-to-Domain: Hunting the k0t Post-VPN Playbook](queries/hunt-drop-10-edge-to-domain-k0t/) | T1569.002, T1053.005, T1059.001, T1219, T1567.002 | yes | yes |
| 9 | [LLMJacking: find the hijacked AI before the bill does](queries/hunt-drop-09-llmjacking/) | T1078.004, T1580, T1562.008, T1496.004, T1136.003, T1098.001, T1098.003 | yes | yes |
| 8 | [Trojanised Claude Code extension: hunt the reverse SSH backdoor](queries/hunt-drop-08-claude-code-extension/) | T1572, T1098.004, T1053.005, T1543.001, T1547.001, T1053.003, T1071.001 | yes | yes |
| 7 | [Oracle EBS: hunting the TCF servlet RCE](queries/hunt-drop-07-oracle-ebs-tcf-rce/) | T1190, T1059.004, T1082, T1016, T1049, T1071.001, T1571 | yes | yes |
| 6 | [Fake "IT Support" in Teams](queries/hunt-drop-06-teams-fake-it-support/) | T1566.003, T1656, T1667, T1219, T1059.001, T1204.002, T1105, T1087.002, T1018 | yes | yes |
| 5 | [Hunting the LiteLLM 1.107.0 startup-hook stealer](queries/hunt-drop-05-litellm-startup-hook/) | T1546.018, T1195.001, T1027.013, T1552.001, T1082, T1016, T1102.001, T1552.005 | yes | yes |
| 4 | [Hiding in plain System32](queries/hunt-drop-04-lazarus-flashhole/) | T1055, T1543.003, T1036.005, T1574.001, T1087.002, T1102.002 | yes | yes |
| 3 | [When your MSP's app becomes the attacker](queries/hunt-drop-03-storm-0940-app-abuse/) | T1199, T1195, T1078.004, T1528, T1098.001, T1098.003, T1087.004, T1580, T1555.006 | yes | yes |
| 2 | [PHP2Shell: hunt PHP workers gone rogue](queries/hunt-drop-02-php2shell/) | T1059.004, T1059, T1033, T1505.003, T1071, T1053.003 | yes | yes |
| 1 | [ROMULUS ClickFix: hunt the paste-to-loader chain](queries/hunt-drop-01-romulus-clickfix/) | T1204.004, T1059.001, T1218.007, T1574.002, T1027.013, T1027.001 | yes | yes |

## By ATT&CK technique

- **T1003.006**: [ARTEX: Hunting the AI-Run Intrusion Chain](queries/hunt-drop-14-artex-ai-run-intrusion/)
- **T1016**: [Hunting the LiteLLM 1.107.0 startup-hook stealer](queries/hunt-drop-05-litellm-startup-hook/), [Oracle EBS: hunting the TCF servlet RCE](queries/hunt-drop-07-oracle-ebs-tcf-rce/)
- **T1018**: [Fake "IT Support" in Teams](queries/hunt-drop-06-teams-fake-it-support/)
- **T1021.002**: [Hunting SUOMIRAT: ClickFix to Rust Backdoor](queries/hunt-drop-31-hunting-suomirat-clickfix-to-rust-backdo/)
- **T1021.004**: [SSHole: Hunting Root Logins That Skipped the Password](queries/hunt-drop-11-sshole-root-logins/)
- **T1027.001**: [ROMULUS ClickFix: hunt the paste-to-loader chain](queries/hunt-drop-01-romulus-clickfix/)
- **T1027.013**: [ROMULUS ClickFix: hunt the paste-to-loader chain](queries/hunt-drop-01-romulus-clickfix/), [Hunting the LiteLLM 1.107.0 startup-hook stealer](queries/hunt-drop-05-litellm-startup-hook/)
- **T1033**: [PHP2Shell: hunt PHP workers gone rogue](queries/hunt-drop-02-php2shell/), [SSHole: Hunting Root Logins That Skipped the Password](queries/hunt-drop-11-sshole-root-logins/), [NemesIIS: When w3wp.exe Starts Talking Back](queries/hunt-drop-27-nemesiis-when-w3wp-exe-starts-talking-ba/)
- **T1036**: [Fake Microsoft 365 outage lures: hunt the click, not the domain](queries/hunt-drop-15-fake-microsoft-365-outage-lures-hunt-the/)
- **T1036.005**: [Hiding in plain System32](queries/hunt-drop-04-lazarus-flashhole/), [TrojanPony: Hunting the Renamed Updater Behind Fake AI Skills](queries/hunt-drop-23-trojanpony-hunting-the-renamed-updater-b/), [When the MCP Server Runs Before Approval](queries/hunt-drop-25-when-the-mcp-server-runs-before-approval/)
- **T1047**: [Hunting Operation Snowball: AI-run relays and shells](queries/hunt-drop-12-operation-snowball/)
- **T1049**: [Oracle EBS: hunting the TCF servlet RCE](queries/hunt-drop-07-oracle-ebs-tcf-rce/)
- **T1053.003**: [PHP2Shell: hunt PHP workers gone rogue](queries/hunt-drop-02-php2shell/), [Trojanised Claude Code extension: hunt the reverse SSH backdoor](queries/hunt-drop-08-claude-code-extension/)
- **T1053.005**: [Trojanised Claude Code extension: hunt the reverse SSH backdoor](queries/hunt-drop-08-claude-code-extension/), [Edge-to-Domain: Hunting the k0t Post-VPN Playbook](queries/hunt-drop-10-edge-to-domain-k0t/), [Qlik Sense to Reverse Shell: Hunting the Scheduler Chain](queries/hunt-drop-13-qlik-sense-scheduler/), [TrojanPony: Hunting the Renamed Updater Behind Fake AI Skills](queries/hunt-drop-23-trojanpony-hunting-the-renamed-updater-b/)
- **T1055**: [Hiding in plain System32](queries/hunt-drop-04-lazarus-flashhole/)
- **T1055.012**: [Hunting the Vite Dev-Server Takeover](queries/hunt-drop-28-hunting-the-vite-dev-server-takeover/)
- **T1056.001**: [Hunting ShadowCloud: cloud-C2 backdoors riding MeshCentral](queries/hunt-drop-18-hunting-shadowcloud-cloud-c2-backdoors-r/)
- **T1059**: [PHP2Shell: hunt PHP workers gone rogue](queries/hunt-drop-02-php2shell/), [Hunting the Vite Dev-Server Takeover](queries/hunt-drop-28-hunting-the-vite-dev-server-takeover/), [SAP SAML Bypass: Hunting Forged DDIC / SAP* Logons](queries/hunt-drop-30-sap-saml-bypass-hunting-forged-ddic-sap/), [Hunting SUOMIRAT: ClickFix to Rust Backdoor](queries/hunt-drop-31-hunting-suomirat-clickfix-to-rust-backdo/)
- **T1059.001**: [ROMULUS ClickFix: hunt the paste-to-loader chain](queries/hunt-drop-01-romulus-clickfix/), [Fake "IT Support" in Teams](queries/hunt-drop-06-teams-fake-it-support/), [Edge-to-Domain: Hunting the k0t Post-VPN Playbook](queries/hunt-drop-10-edge-to-domain-k0t/), [Hunting Operation Snowball: AI-run relays and shells](queries/hunt-drop-12-operation-snowball/), [Qlik Sense to Reverse Shell: Hunting the Scheduler Chain](queries/hunt-drop-13-qlik-sense-scheduler/), [ARTEX: Hunting the AI-Run Intrusion Chain](queries/hunt-drop-14-artex-ai-run-intrusion/), [Java4Shell: hunt the JVM that spawns a shell](queries/hunt-drop-16-java4shell-hunt-the-jvm-that-spawns-a-sh/), [TrojanPony: Hunting the Renamed Updater Behind Fake AI Skills](queries/hunt-drop-23-trojanpony-hunting-the-renamed-updater-b/), [AI Agent on the SQL Box: Hunting ARTEX Server Intrusions](queries/hunt-drop-26-ai-agent-on-the-sql-box-hunting-artex-se/)
- **T1059.003**: [AI Agent on the SQL Box: Hunting ARTEX Server Intrusions](queries/hunt-drop-26-ai-agent-on-the-sql-box-hunting-artex-se/), [NemesIIS: When w3wp.exe Starts Talking Back](queries/hunt-drop-27-nemesiis-when-w3wp-exe-starts-talking-ba/)
- **T1059.004**: [PHP2Shell: hunt PHP workers gone rogue](queries/hunt-drop-02-php2shell/), [Oracle EBS: hunting the TCF servlet RCE](queries/hunt-drop-07-oracle-ebs-tcf-rce/), [Java4Shell: hunt the JVM that spawns a shell](queries/hunt-drop-16-java4shell-hunt-the-jvm-that-spawns-a-sh/), [nginx2root: hunt the worker that runs commands](queries/hunt-drop-17-nginx2root-hunt-the-worker-that-runs-com/), [Hunting the Python startup hook after an AI-agent zero-day](queries/hunt-drop-19-hunting-the-python-startup-hook-after-an/), [GT13: Hunting the Hop Behind the Firewall Manager](queries/hunt-drop-20-gt13-hunting-the-hop-behind-the-firewall/), [Cacti 4HTTP2SHELL: Hunting Web Workers Turned Shells](queries/hunt-drop-22-cacti-4http2shell-hunting-web-workers-tu/), [Machine-Speed Shells: Hunting AI-Run Linux Intrusions](queries/hunt-drop-24-machine-speed-shells-hunting-ai-run-linu/), [AI Agent on the SQL Box: Hunting ARTEX Server Intrusions](queries/hunt-drop-26-ai-agent-on-the-sql-box-hunting-artex-se/)
- **T1059.006**: [When the MCP Server Runs Before Approval](queries/hunt-drop-25-when-the-mcp-server-runs-before-approval/)
- **T1068**: [nginx2root: hunt the worker that runs commands](queries/hunt-drop-17-nginx2root-hunt-the-worker-that-runs-com/), [NemesIIS: When w3wp.exe Starts Talking Back](queries/hunt-drop-27-nemesiis-when-w3wp-exe-starts-talking-ba/)
- **T1071**: [PHP2Shell: hunt PHP workers gone rogue](queries/hunt-drop-02-php2shell/), [Hunting the Python startup hook after an AI-agent zero-day](queries/hunt-drop-19-hunting-the-python-startup-hook-after-an/)
- **T1071.001**: [Oracle EBS: hunting the TCF servlet RCE](queries/hunt-drop-07-oracle-ebs-tcf-rce/), [Trojanised Claude Code extension: hunt the reverse SSH backdoor](queries/hunt-drop-08-claude-code-extension/), [ARTEX: Hunting the AI-Run Intrusion Chain](queries/hunt-drop-14-artex-ai-run-intrusion/), [AuditTeam: Hunting the Forced-Audit Ransomware](queries/hunt-drop-21-auditteam-hunting-the-forced-audit-ranso/), [Hunting the Vite Dev-Server Takeover](queries/hunt-drop-28-hunting-the-vite-dev-server-takeover/), [Hunting SUOMIRAT: ClickFix to Rust Backdoor](queries/hunt-drop-31-hunting-suomirat-clickfix-to-rust-backdo/)
- **T1078**: [SAP SAML Bypass: Hunting Forged DDIC / SAP* Logons](queries/hunt-drop-30-sap-saml-bypass-hunting-forged-ddic-sap/)
- **T1078.004**: [When your MSP's app becomes the attacker](queries/hunt-drop-03-storm-0940-app-abuse/), [LLMJacking: find the hijacked AI before the bill does](queries/hunt-drop-09-llmjacking/), [Fake Microsoft 365 outage lures: hunt the click, not the domain](queries/hunt-drop-15-fake-microsoft-365-outage-lures-hunt-the/)
- **T1082**: [Hunting the LiteLLM 1.107.0 startup-hook stealer](queries/hunt-drop-05-litellm-startup-hook/), [Oracle EBS: hunting the TCF servlet RCE](queries/hunt-drop-07-oracle-ebs-tcf-rce/), [SSHole: Hunting Root Logins That Skipped the Password](queries/hunt-drop-11-sshole-root-logins/)
- **T1087.002**: [Hiding in plain System32](queries/hunt-drop-04-lazarus-flashhole/), [Fake "IT Support" in Teams](queries/hunt-drop-06-teams-fake-it-support/)
- **T1087.004**: [When your MSP's app becomes the attacker](queries/hunt-drop-03-storm-0940-app-abuse/)
- **T1090**: [Hunting Operation Snowball: AI-run relays and shells](queries/hunt-drop-12-operation-snowball/), [ARTEX: Hunting the AI-Run Intrusion Chain](queries/hunt-drop-14-artex-ai-run-intrusion/)
- **T1098.001**: [When your MSP's app becomes the attacker](queries/hunt-drop-03-storm-0940-app-abuse/), [LLMJacking: find the hijacked AI before the bill does](queries/hunt-drop-09-llmjacking/)
- **T1098.003**: [When your MSP's app becomes the attacker](queries/hunt-drop-03-storm-0940-app-abuse/), [LLMJacking: find the hijacked AI before the bill does](queries/hunt-drop-09-llmjacking/)
- **T1098.004**: [Trojanised Claude Code extension: hunt the reverse SSH backdoor](queries/hunt-drop-08-claude-code-extension/), [SSHole: Hunting Root Logins That Skipped the Password](queries/hunt-drop-11-sshole-root-logins/), [Qlik Sense to Reverse Shell: Hunting the Scheduler Chain](queries/hunt-drop-13-qlik-sense-scheduler/), [GT13: Hunting the Hop Behind the Firewall Manager](queries/hunt-drop-20-gt13-hunting-the-hop-behind-the-firewall/), [Hunting the Vite Dev-Server Takeover](queries/hunt-drop-28-hunting-the-vite-dev-server-takeover/)
- **T1102**: [Hunting ShadowCloud: cloud-C2 backdoors riding MeshCentral](queries/hunt-drop-18-hunting-shadowcloud-cloud-c2-backdoors-r/), [AuditTeam: Hunting the Forced-Audit Ransomware](queries/hunt-drop-21-auditteam-hunting-the-forced-audit-ranso/)
- **T1102.001**: [Hunting the LiteLLM 1.107.0 startup-hook stealer](queries/hunt-drop-05-litellm-startup-hook/)
- **T1102.002**: [Hiding in plain System32](queries/hunt-drop-04-lazarus-flashhole/)
- **T1105**: [Fake "IT Support" in Teams](queries/hunt-drop-06-teams-fake-it-support/), [Hunting Operation Snowball: AI-run relays and shells](queries/hunt-drop-12-operation-snowball/), [Qlik Sense to Reverse Shell: Hunting the Scheduler Chain](queries/hunt-drop-13-qlik-sense-scheduler/), [ARTEX: Hunting the AI-Run Intrusion Chain](queries/hunt-drop-14-artex-ai-run-intrusion/), [Java4Shell: hunt the JVM that spawns a shell](queries/hunt-drop-16-java4shell-hunt-the-jvm-that-spawns-a-sh/), [nginx2root: hunt the worker that runs commands](queries/hunt-drop-17-nginx2root-hunt-the-worker-that-runs-com/), [Hunting ShadowCloud: cloud-C2 backdoors riding MeshCentral](queries/hunt-drop-18-hunting-shadowcloud-cloud-c2-backdoors-r/), [GT13: Hunting the Hop Behind the Firewall Manager](queries/hunt-drop-20-gt13-hunting-the-hop-behind-the-firewall/), [Cacti 4HTTP2SHELL: Hunting Web Workers Turned Shells](queries/hunt-drop-22-cacti-4http2shell-hunting-web-workers-tu/), [Machine-Speed Shells: Hunting AI-Run Linux Intrusions](queries/hunt-drop-24-machine-speed-shells-hunting-ai-run-linu/), [AI Agent on the SQL Box: Hunting ARTEX Server Intrusions](queries/hunt-drop-26-ai-agent-on-the-sql-box-hunting-artex-se/), [Hunting the Vite Dev-Server Takeover](queries/hunt-drop-28-hunting-the-vite-dev-server-takeover/), [Hunting SUOMIRAT: ClickFix to Rust Backdoor](queries/hunt-drop-31-hunting-suomirat-clickfix-to-rust-backdo/)
- **T1114.003**: [Fake Microsoft 365 outage lures: hunt the click, not the domain](queries/hunt-drop-15-fake-microsoft-365-outage-lures-hunt-the/)
- **T1133**: [SSHole: Hunting Root Logins That Skipped the Password](queries/hunt-drop-11-sshole-root-logins/)
- **T1136.001**: [SSHole: Hunting Root Logins That Skipped the Password](queries/hunt-drop-11-sshole-root-logins/)
- **T1136.003**: [LLMJacking: find the hijacked AI before the bill does](queries/hunt-drop-09-llmjacking/)
- **T1190**: [Oracle EBS: hunting the TCF servlet RCE](queries/hunt-drop-07-oracle-ebs-tcf-rce/), [SSHole: Hunting Root Logins That Skipped the Password](queries/hunt-drop-11-sshole-root-logins/), [Qlik Sense to Reverse Shell: Hunting the Scheduler Chain](queries/hunt-drop-13-qlik-sense-scheduler/), [Java4Shell: hunt the JVM that spawns a shell](queries/hunt-drop-16-java4shell-hunt-the-jvm-that-spawns-a-sh/), [nginx2root: hunt the worker that runs commands](queries/hunt-drop-17-nginx2root-hunt-the-worker-that-runs-com/), [Hunting the Python startup hook after an AI-agent zero-day](queries/hunt-drop-19-hunting-the-python-startup-hook-after-an/), [GT13: Hunting the Hop Behind the Firewall Manager](queries/hunt-drop-20-gt13-hunting-the-hop-behind-the-firewall/), [Cacti 4HTTP2SHELL: Hunting Web Workers Turned Shells](queries/hunt-drop-22-cacti-4http2shell-hunting-web-workers-tu/), [Machine-Speed Shells: Hunting AI-Run Linux Intrusions](queries/hunt-drop-24-machine-speed-shells-hunting-ai-run-linu/), [NemesIIS: When w3wp.exe Starts Talking Back](queries/hunt-drop-27-nemesiis-when-w3wp-exe-starts-talking-ba/), [Hunting the Vite Dev-Server Takeover](queries/hunt-drop-28-hunting-the-vite-dev-server-takeover/), [SAP SAML Bypass: Hunting Forged DDIC / SAP* Logons](queries/hunt-drop-30-sap-saml-bypass-hunting-forged-ddic-sap/)
- **T1195**: [When your MSP's app becomes the attacker](queries/hunt-drop-03-storm-0940-app-abuse/)
- **T1195.001**: [Hunting the LiteLLM 1.107.0 startup-hook stealer](queries/hunt-drop-05-litellm-startup-hook/)
- **T1197**: [Hunting SUOMIRAT: ClickFix to Rust Backdoor](queries/hunt-drop-31-hunting-suomirat-clickfix-to-rust-backdo/)
- **T1199**: [When your MSP's app becomes the attacker](queries/hunt-drop-03-storm-0940-app-abuse/)
- **T1204.001**: [Fake Microsoft 365 outage lures: hunt the click, not the domain](queries/hunt-drop-15-fake-microsoft-365-outage-lures-hunt-the/)
- **T1204.002**: [Fake "IT Support" in Teams](queries/hunt-drop-06-teams-fake-it-support/), [When the MCP Server Runs Before Approval](queries/hunt-drop-25-when-the-mcp-server-runs-before-approval/)
- **T1204.004**: [ROMULUS ClickFix: hunt the paste-to-loader chain](queries/hunt-drop-01-romulus-clickfix/), [Hunting SUOMIRAT: ClickFix to Rust Backdoor](queries/hunt-drop-31-hunting-suomirat-clickfix-to-rust-backdo/)
- **T1218.007**: [ROMULUS ClickFix: hunt the paste-to-loader chain](queries/hunt-drop-01-romulus-clickfix/)
- **T1218.011**: [When the MCP Server Runs Before Approval](queries/hunt-drop-25-when-the-mcp-server-runs-before-approval/)
- **T1219**: [Fake "IT Support" in Teams](queries/hunt-drop-06-teams-fake-it-support/), [Edge-to-Domain: Hunting the k0t Post-VPN Playbook](queries/hunt-drop-10-edge-to-domain-k0t/), [Hunting ShadowCloud: cloud-C2 backdoors riding MeshCentral](queries/hunt-drop-18-hunting-shadowcloud-cloud-c2-backdoors-r/)
- **T1489**: [AuditTeam: Hunting the Forced-Audit Ransomware](queries/hunt-drop-21-auditteam-hunting-the-forced-audit-ranso/)
- **T1490**: [AuditTeam: Hunting the Forced-Audit Ransomware](queries/hunt-drop-21-auditteam-hunting-the-forced-audit-ranso/)
- **T1496.001**: [NemesIIS: When w3wp.exe Starts Talking Back](queries/hunt-drop-27-nemesiis-when-w3wp-exe-starts-talking-ba/)
- **T1496.004**: [LLMJacking: find the hijacked AI before the bill does](queries/hunt-drop-09-llmjacking/)
- **T1505.001**: [AI Agent on the SQL Box: Hunting ARTEX Server Intrusions](queries/hunt-drop-26-ai-agent-on-the-sql-box-hunting-artex-se/)
- **T1505.003**: [PHP2Shell: hunt PHP workers gone rogue](queries/hunt-drop-02-php2shell/), [Hunting Operation Snowball: AI-run relays and shells](queries/hunt-drop-12-operation-snowball/), [ARTEX: Hunting the AI-Run Intrusion Chain](queries/hunt-drop-14-artex-ai-run-intrusion/), [Java4Shell: hunt the JVM that spawns a shell](queries/hunt-drop-16-java4shell-hunt-the-jvm-that-spawns-a-sh/), [Cacti 4HTTP2SHELL: Hunting Web Workers Turned Shells](queries/hunt-drop-22-cacti-4http2shell-hunting-web-workers-tu/), [Machine-Speed Shells: Hunting AI-Run Linux Intrusions](queries/hunt-drop-24-machine-speed-shells-hunting-ai-run-linu/), [NemesIIS: When w3wp.exe Starts Talking Back](queries/hunt-drop-27-nemesiis-when-w3wp-exe-starts-talking-ba/)
- **T1528**: [When your MSP's app becomes the attacker](queries/hunt-drop-03-storm-0940-app-abuse/)
- **T1543.001**: [Trojanised Claude Code extension: hunt the reverse SSH backdoor](queries/hunt-drop-08-claude-code-extension/)
- **T1543.002**: [Hunting Operation Snowball: AI-run relays and shells](queries/hunt-drop-12-operation-snowball/)
- **T1543.003**: [Hiding in plain System32](queries/hunt-drop-04-lazarus-flashhole/), [Qlik Sense to Reverse Shell: Hunting the Scheduler Chain](queries/hunt-drop-13-qlik-sense-scheduler/), [AuditTeam: Hunting the Forced-Audit Ransomware](queries/hunt-drop-21-auditteam-hunting-the-forced-audit-ranso/)
- **T1546.015**: [When the MCP Server Runs Before Approval](queries/hunt-drop-25-when-the-mcp-server-runs-before-approval/)
- **T1546.018**: [Hunting the LiteLLM 1.107.0 startup-hook stealer](queries/hunt-drop-05-litellm-startup-hook/), [Hunting the Python startup hook after an AI-agent zero-day](queries/hunt-drop-19-hunting-the-python-startup-hook-after-an/)
- **T1547.001**: [Trojanised Claude Code extension: hunt the reverse SSH backdoor](queries/hunt-drop-08-claude-code-extension/)
- **T1548**: [SSHole: Hunting Root Logins That Skipped the Password](queries/hunt-drop-11-sshole-root-logins/)
- **T1548.003**: [Hunting Operation Snowball: AI-run relays and shells](queries/hunt-drop-12-operation-snowball/)
- **T1552.001**: [Hunting the LiteLLM 1.107.0 startup-hook stealer](queries/hunt-drop-05-litellm-startup-hook/), [Cacti 4HTTP2SHELL: Hunting Web Workers Turned Shells](queries/hunt-drop-22-cacti-4http2shell-hunting-web-workers-tu/), [Machine-Speed Shells: Hunting AI-Run Linux Intrusions](queries/hunt-drop-24-machine-speed-shells-hunting-ai-run-linu/), [NemesIIS: When w3wp.exe Starts Talking Back](queries/hunt-drop-27-nemesiis-when-w3wp-exe-starts-talking-ba/)
- **T1552.004**: [Machine-Speed Shells: Hunting AI-Run Linux Intrusions](queries/hunt-drop-24-machine-speed-shells-hunting-ai-run-linu/)
- **T1552.005**: [Hunting the LiteLLM 1.107.0 startup-hook stealer](queries/hunt-drop-05-litellm-startup-hook/), [AI Agent on the SQL Box: Hunting ARTEX Server Intrusions](queries/hunt-drop-26-ai-agent-on-the-sql-box-hunting-artex-se/)
- **T1553.005**: [Hunting SUOMIRAT: ClickFix to Rust Backdoor](queries/hunt-drop-31-hunting-suomirat-clickfix-to-rust-backdo/)
- **T1555.003**: [When the MCP Server Runs Before Approval](queries/hunt-drop-25-when-the-mcp-server-runs-before-approval/)
- **T1555.006**: [When your MSP's app becomes the attacker](queries/hunt-drop-03-storm-0940-app-abuse/)
- **T1558.003**: [ARTEX: Hunting the AI-Run Intrusion Chain](queries/hunt-drop-14-artex-ai-run-intrusion/)
- **T1562**: [SoftSeal: Hunting Brand Mail That Passes SPF, DMARC and ARC](queries/hunt-drop-29-softseal-hunting-brand-mail-that-passes/)
- **T1562.001**: [AuditTeam: Hunting the Forced-Audit Ransomware](queries/hunt-drop-21-auditteam-hunting-the-forced-audit-ranso/), [TrojanPony: Hunting the Renamed Updater Behind Fake AI Skills](queries/hunt-drop-23-trojanpony-hunting-the-renamed-updater-b/), [NemesIIS: When w3wp.exe Starts Talking Back](queries/hunt-drop-27-nemesiis-when-w3wp-exe-starts-talking-ba/)
- **T1562.004**: [Qlik Sense to Reverse Shell: Hunting the Scheduler Chain](queries/hunt-drop-13-qlik-sense-scheduler/)
- **T1562.008**: [LLMJacking: find the hijacked AI before the bill does](queries/hunt-drop-09-llmjacking/)
- **T1566**: [SoftSeal: Hunting Brand Mail That Passes SPF, DMARC and ARC](queries/hunt-drop-29-softseal-hunting-brand-mail-that-passes/)
- **T1566.002**: [Fake Microsoft 365 outage lures: hunt the click, not the domain](queries/hunt-drop-15-fake-microsoft-365-outage-lures-hunt-the/)
- **T1566.003**: [Fake "IT Support" in Teams](queries/hunt-drop-06-teams-fake-it-support/)
- **T1567.002**: [Edge-to-Domain: Hunting the k0t Post-VPN Playbook](queries/hunt-drop-10-edge-to-domain-k0t/)
- **T1567.004**: [Machine-Speed Shells: Hunting AI-Run Linux Intrusions](queries/hunt-drop-24-machine-speed-shells-hunting-ai-run-linu/)
- **T1568.002**: [Hunting SUOMIRAT: ClickFix to Rust Backdoor](queries/hunt-drop-31-hunting-suomirat-clickfix-to-rust-backdo/)
- **T1569.002**: [Edge-to-Domain: Hunting the k0t Post-VPN Playbook](queries/hunt-drop-10-edge-to-domain-k0t/)
- **T1570**: [Hunting SUOMIRAT: ClickFix to Rust Backdoor](queries/hunt-drop-31-hunting-suomirat-clickfix-to-rust-backdo/)
- **T1571**: [Oracle EBS: hunting the TCF servlet RCE](queries/hunt-drop-07-oracle-ebs-tcf-rce/), [Qlik Sense to Reverse Shell: Hunting the Scheduler Chain](queries/hunt-drop-13-qlik-sense-scheduler/), [TrojanPony: Hunting the Renamed Updater Behind Fake AI Skills](queries/hunt-drop-23-trojanpony-hunting-the-renamed-updater-b/)
- **T1572**: [Trojanised Claude Code extension: hunt the reverse SSH backdoor](queries/hunt-drop-08-claude-code-extension/), [ARTEX: Hunting the AI-Run Intrusion Chain](queries/hunt-drop-14-artex-ai-run-intrusion/), [GT13: Hunting the Hop Behind the Firewall Manager](queries/hunt-drop-20-gt13-hunting-the-hop-behind-the-firewall/)
- **T1574.001**: [Hiding in plain System32](queries/hunt-drop-04-lazarus-flashhole/)
- **T1574.002**: [ROMULUS ClickFix: hunt the paste-to-loader chain](queries/hunt-drop-01-romulus-clickfix/), [Hunting ShadowCloud: cloud-C2 backdoors riding MeshCentral](queries/hunt-drop-18-hunting-shadowcloud-cloud-c2-backdoors-r/), [TrojanPony: Hunting the Renamed Updater Behind Fake AI Skills](queries/hunt-drop-23-trojanpony-hunting-the-renamed-updater-b/)
- **T1574.006**: [GT13: Hunting the Hop Behind the Firewall Manager](queries/hunt-drop-20-gt13-hunting-the-hop-behind-the-firewall/)
- **T1580**: [When your MSP's app becomes the attacker](queries/hunt-drop-03-storm-0940-app-abuse/), [LLMJacking: find the hijacked AI before the bill does](queries/hunt-drop-09-llmjacking/)
- **T1606.002**: [SAP SAML Bypass: Hunting Forged DDIC / SAP* Logons](queries/hunt-drop-30-sap-saml-bypass-hunting-forged-ddic-sap/)
- **T1656**: [Fake "IT Support" in Teams](queries/hunt-drop-06-teams-fake-it-support/), [SoftSeal: Hunting Brand Mail That Passes SPF, DMARC and ARC](queries/hunt-drop-29-softseal-hunting-brand-mail-that-passes/)
- **T1667**: [Fake "IT Support" in Teams](queries/hunt-drop-06-teams-fake-it-support/)
- **T1672**: [SoftSeal: Hunting Brand Mail That Passes SPF, DMARC and ARC](queries/hunt-drop-29-softseal-hunting-brand-mail-that-passes/)

## Licence

MIT. Use, adapt and share, with no warranty.
