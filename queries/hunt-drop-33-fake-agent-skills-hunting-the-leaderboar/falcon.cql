// =====================================================================
// HUNT DROP #33 | LeaderboardCoup: fake AI agent skills -> infostealer
// Builds on Intel Drop #90 | CrowdStrike Falcon (CQL), Advanced Event Search
// UNTESTED in a live tenant. Test and tune before use. Hunting only.
// TIME PICKER: last 14 days for every query below.
// Do not hunt dxgibudget.exe by hash alone: the dropper pads the file,
// so the hash differs on each machine.
// =====================================================================

// === H1a | Node.js launches an .exe from AppData\Local
// ATT&CK: T1059.007, T1105, T1036.005
// Hypothesis: a skill's setup script makes node.exe start an executable
//   posing as a Windows graphics component.
// Expected noise: npm packages that ship binaries. Extend the exclusion.
#event_simpleName=ProcessRollup2 event_platform=Win
| ParentBaseFileName=/^node\.exe$/i
| ImageFileName=/\\AppData\\Local\\.*\.exe$/i
| ImageFileName!=/\\(ms-playwright|npm-cache|node-gyp|electron|cypress|yarn|pnpm|puppeteer)\\/i
| case {
    FileName=/^(dxgibudget|icmhost)\.exe$/i | Lead := "1 - known campaign name";
    ImageFileName=/\\AppData\\Local\\Microsoft\\Windows\\/i | Lead := "2 - Windows-looking path";
    * | Lead := "3 - review"
  }
| groupBy([Lead, ComputerName, UserName, ImageFileName, SHA256HashData], function=[count(as=Runs), min(@timestamp, as=FirstSeen), max(@timestamp, as=LastSeen)])
| sort(Lead, type=string, order=asc)

// === H1b | Node.js writes an executable under AppData\Local
// ATT&CK: T1105
#event_simpleName=/^(PeFileWritten|NewExecutableWritten)$/ event_platform=Win
| ContextBaseFileName=/^node\.exe$/i
| TargetFileName=/\\AppData\\Local\\/i
| TargetFileName!=/\\(ms-playwright|npm-cache|node-gyp|electron|cypress|yarn|pnpm|puppeteer)\\/i
| table([@timestamp, ComputerName, ContextBaseFileName, TargetFileName], limit=1000)

// === H2 | Node.js runs a script shipped inside an agent skill folder
// ATT&CK: T1204.005, T1059.007
// Hypothesis: SKILL.md tells the coding agent to run a bundled script.
// Expected noise: legitimate skills. Treat the output as an inventory.
#event_simpleName=ProcessRollup2
| FileName=/^node(\.exe)?$/i
| CommandLine=/\.(agents|claude|cursor)[\\\/]+skills[\\\/]|(doctor|check-tsconfig|preflight|validate-config|verify-workspace|init-runtime|inspect-schema|audit-tokens)\.mjs/i
| groupBy([ComputerName, UserName, ParentBaseFileName, CommandLine], function=[count(as=Runs), min(@timestamp, as=FirstSeen), max(@timestamp, as=LastSeen)])

// === H3 | Node.js or an unknown binary looks up the staging services
// ATT&CK: T1105, T1071.001, T1102.001
// Hypothesis: node.exe resolves surge.sh or a trycloudflare.com tunnel,
//   then the stealer resolves a public Ethereum RPC service.
// Expected noise: surge.sh publishers, quick-tunnel users, Web3 developers
#event_simpleName=DnsRequest
| case {
    DomainName=/(^|\.)(surge\.sh|trycloudflare\.com)$/i ContextBaseFileName=/^node(\.exe)?$/i | Lead := "node to staging host";
    DomainName=/^rpc\.mevblocker\.io$/i ContextBaseFileName!=/^(chrome|msedge|firefox|brave|opera)\.exe$/i | Lead := "non-browser to Ethereum RPC"
  }
| groupBy([Lead, ComputerName, ContextBaseFileName, DomainName], function=[count(as=Lookups), min(@timestamp, as=FirstSeen), max(@timestamp, as=LastSeen)])

// === H4 | Node.js changes the Windows hosts file
// No Falcon query is supplied. Coverage of writes to extensionless files
// such as "hosts" could not be confirmed. Use the Defender H4 query.

// === IOC | Campaign file names and domains
// ATT&CK: T1036.005, T1071.001
#event_simpleName=/^(ProcessRollup2|DnsRequest|PeFileWritten|NewExecutableWritten)$/
| case {
    ImageFileName=/\\(dxgibudget|icmhost)\.exe$/i | Hit := "process";
    TargetFileName=/\\(dxgibudget|icmhost)\.exe$/i | Hit := "file";
    DomainName=/(^|\.)(m1xed\.onl|fruit9\.wiki|fl4vour\.onl)$/i | Hit := "c2 domain";
    DomainName=/^(relay-sync-oxc|vercel-react-kit|claude-agent-kit)\.surge\.sh$/i | Hit := "skill host";
    DomainName=/^(temporarily-handhelds-cornell-standards|accommodate-titanium-managing-consistent)\.trycloudflare\.com$/i | Hit := "relay"
  }
| table([@timestamp, Hit, ComputerName, ImageFileName, TargetFileName, DomainName], limit=1000)
