// Hunt Drop #30 - SAP NetWeaver CVE-2026-120017 SAML bypass (builds on Intel Drop #83)
// UNTESTED in a live tenant. Test and tune before use. Set the Falcon time picker to 14 days.
// Licensing: Falcon Insight / NG-SIEM. Falcon has no IdP telemetry: no CQL for H3 (use SAP audit log + IdP logs).

// ===== H1: public inbound bursts to SAP ICM ports (T1190, analyst mapping). Fidelity LOW =====
// UNVERIFIED: event NetworkReceiveAcceptIP4 and its LocalPort / RemoteAddressIP4 fields not confirmed in a fetched public page.
// cidr() negation form is confirmed in the CrowdStrike community repo (NetworkConnect* example).
#event_simpleName=NetworkReceiveAcceptIP4
| ComputerName=/^sap/i
| LocalPort=/^(443|8000|44300|50000)$/
| !cidr(RemoteAddressIP4, subnet=["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16"])
| groupBy([ComputerName, RemoteAddressIP4, LocalPort], function=count(as=Conns), limit=max)
| Conns > 20
| sort(Conns, order=desc, limit=100)

// ===== H2: SAP process spawning shells/downloaders (T1059, analyst follow-on; NOT observed in sources) =====
// Expected noise: HIGH (sapstartsrv/disp+work run scripts). Allow-list known command lines.
// UNVERIFIED: UserName on Linux ProcessRollup2.
#event_simpleName=ProcessRollup2
| ParentBaseFileName=/^(disp\+work|sapstartsrv|jstart|icman|sapwebdisp|gwrd)$/i
| ImageFileName=/(\/|\\)(sh|bash|dash|zsh|curl|wget|nc|ncat|python3?|perl|cmd\.exe|powershell\.exe|pwsh\.exe)$/i
| table([ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine], limit=1000)

// Promotion note: H2 could become a Falcon correlation rule / custom IOA only after allow-listing, threshold >= 1 per SAP host.
