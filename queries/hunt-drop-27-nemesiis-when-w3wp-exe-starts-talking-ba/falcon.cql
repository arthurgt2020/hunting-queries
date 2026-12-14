# UNTESTED in a live tenant. Test and tune before any production use. Hunting, not detection.
# Set the Falcon time picker to the last 14 days (7-14 day window) before running each query.
# ===== Hunt Drop #27 | H1: IIS worker process spawns shell / recon tools =====
# ATT&CK (analyst mapping): T1190, T1059.003, T1059.001, T1033, T1082, T1016, T1049, T1057, T1105
# Hypothesis: NemesIIS runs attacker commands as the app pool identity: w3wp.exe -> cmd / whoami / hostname / PowerShell.
# Expected noise: apps that legitimately shell out. Allow-list by ComputerName and CommandLine.
#event_simpleName=ProcessRollup2 event_platform=Win ParentBaseFileName=/^w3wp\.exe$/i
| FileName=/^(cmd|powershell|pwsh|whoami|hostname|net|net1|ipconfig|tasklist|netstat|route|certutil|findstr|curl|bitsadmin|wscript|cscript|mshta)\.exe$/i
| groupBy([aid, ComputerName], function=[count(as=Events), count(FileName, distinct=true, as=DistinctTools), collect([FileName]), min(@timestamp, as=First), max(@timestamp, as=Last)], limit=max)
| sort(DistinctTools, order=desc)

# ===== H2: command-line markers (o_ output staging, secret search, GodPotato, Defender exclusion) =====
# ATT&CK (analyst): T1059.003, T1552.001, T1068, T1105, T1562.001
# Expected noise: admins running findstr for connectionString; legitimate Add-MpPreference.
#event_simpleName=ProcessRollup2 event_platform=Win
| CommandLine=/(>\s*\S*\\o_[A-Za-z0-9]{6}\.txt|NEMESIIS-RCE|set \/a 12345678-1|findstr\s.*(machineKey|connectionString|AWS_ACCESS_KEY_ID)|GodPotato|certutil.*(urlcache|split|-f)\s.*\.exe|Add-MpPreference.*Exclusion)/i
| table([@timestamp, ComputerName, ParentBaseFileName, ImageFileName, CommandLine], limit=200)

# ===== H3: dropped payloads that execute (miner / relay / GodPotato paths) =====
# ATT&CK (analyst): T1496.001, T1068, T1105
# Note: .aspx web shells and .cmd Startup files are not process events, so use the Defender file hunt or Falcon file-write events (field names UNVERIFIED here, not used).
#event_simpleName=ProcessRollup2 event_platform=Win
| ImageFileName=/\\(ProgramData\\netsvc\\netsvc|Windows\\Temp\\(svchost|gp)|nm-helper|FinalNimAgent)\.exe$/i
| table([@timestamp, ComputerName, ParentBaseFileName, ImageFileName, CommandLine], limit=200)

# ===== H4 (optional IOC sweep): published network indicators (Huntress, 10 Dec update) =====
# ATT&CK (analyst): T1071, T1105. Real strings used so the query works; infrastructure rotates.
#event_simpleName=NetworkConnectIP4
| in(field=RemoteAddressIP4, values=["129.226.91.205","38.102.85.181","45.39.198.18","149.56.17.168","134.255.225.217","38.242.137.130","180.71.194.241","59.96.60.100","149.104.111.71","132.243.175.158","104.243.43.115"])
| table([@timestamp, aid, ComputerName, RemoteAddressIP4, RemotePort, ContextProcessId], limit=200)

#event_simpleName=DnsRequest
| in(field=DomainName, values=["td-pool-01.f1push-eino.workers.dev","c05.45-39-198-18.sslip.io","kaquanhao.oss-cn-hongkong.aliyuncs.com"])
| table([@timestamp, aid, ComputerName, DomainName, ContextProcessId], limit=200)
