// ===== Hunt Drop #19 | MONAI Label / Cairn AI-agent zero-day (builds on Intel Drop #49) =====
// UNTESTED in a live tenant. Test and tune before any use.
// Time picker: set Falcon search to the last 14 days (7-14d default). Telemetry: Falcon Insight / NG-SIEM, Linux sensor.
// Linux file-write telemetry is not assumed here; the startup-hook file hunt is covered in Defender KQL.
// Unverified: UserName / ComputerName on Linux events (not confirmed in fetched docs) -> not used; resolve aid to hostname manually.
// Unverified: NetworkConnectIP4 exact name confirmed only via the NetworkConnect* wildcard in community content.

// ---- H2 C1: Python parent spawning a shell with reverse-shell idioms ---------------------
// Hunt: python-to-shell | Hunt Drop #19 | ATT&CK: T1059.004 (analyst mapping)
// Hypothesis: training API call spawns a Python process that becomes a reverse shell.
// Expected noise: admin scripts using subprocess shells, Jupyter terminals.
#event_simpleName=ProcessRollup2 event_platform=Lin
| ParentBaseFileName=/^python[0-9.]*$/i
| FileName=/^(sh|bash|dash|zsh)$/i
| CommandLine=/(\s-i(\s|$)|\/dev\/tcp|ncat|socat|pty\.spawn)/i
| table([@timestamp, aid, ParentBaseFileName, FileName, CommandLine], limit=1000)

// ---- H2 C2: Python one-liner reverse-shell idioms in the command line ----------------------
// Hunt: python reverse-shell one-liners | Hunt Drop #19 | ATT&CK: T1059.006 (analyst mapping)
// Hypothesis: agent-delivered payloads often use socket + dup2/pty. Idioms are analyst heuristics, not from the source.
// Expected noise: dev/test scripts, remote-debugging helpers.
#event_simpleName=ProcessRollup2 event_platform=Lin
| FileName=/^python[0-9.]*$/i
| CommandLine=/(socket.*connect|pty\.spawn|os\.dup2)/i
| table([@timestamp, aid, ParentBaseFileName, FileName, CommandLine], limit=1000)

// ---- C3: rare Python parents of shells, aggregated (stack count) -------------------------
// Hunt: python shell-spawn frequency | Hunt Drop #19 | ATT&CK: T1059.004 (analyst mapping)
// Expected noise: high on dev hosts; use to find rare hosts (low count) rather than alerting.
#event_simpleName=ProcessRollup2 event_platform=Lin
| ParentBaseFileName=/^python[0-9.]*$/i
| FileName=/^(sh|bash|dash|zsh)$/i
| groupBy([aid], function=[count(as=shell_spawns), collect([CommandLine])], limit=max)
| sort(shell_spawns, order=asc, limit=200)

// ---- IOC sweep: source IPs published for 8-10 Sep 2026 (CSA note relaying Amazon) -----------
// Hunt: Cairn source-IP sweep | Hunt Drop #19 | ATT&CK: T1190
// Expected noise: low; indicators are 2+ months old. Extend the time picker to your retention limit.
#event_simpleName=NetworkConnectIP4
| in(field="RemoteAddressIP4", values=["142.4.98.145", "142.4.107.34"])
| groupBy([aid], function=[count(as=conns), collect([RemoteAddressIP4, RemotePort])], limit=max)
