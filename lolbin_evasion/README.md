# LOLBin Evasion Hunt Pack

The 10 LOLBin category hunts, hardened for **evasion**. Each one also matches on the
PE **`ProcessVersionInfoOriginalFileName`**, so a *renamed* LOLBin (e.g. `rundll32.exe`
copied to `svc.exe`) is still caught via its original name, and a FileName vs
OriginalFileName **mismatch scores as masquerade (+50)**. Use alongside [`../lolbin/`](../lolbin/)
(the base curated pack) and the full-LOLBAS coverage sweep.

**Bar:** HUNT — broad, analyst-triaged.

## Hunts

| File | Family | MITRE |
|---|---|---|
| `LOLBin_Evasion_DotNet_Build_Compile_Exec_Hunt.kql` | .NET build/compile + PCWRun | T1127.001 |
| `LOLBin_Evasion_Script_Proxy_Exec_Hunt.kql` | mshta/regsvr32/rundll32/wscript | T1218.005/.010/.011 |
| `LOLBin_Evasion_INF_CMSTP_Exec_Hunt.kql` | CMSTP / InfDefaultInstall | T1218.003 |
| `LOLBin_Evasion_Ingress_Tool_Transfer_Hunt.kql` | download cradles | T1105 |
| `LOLBin_Evasion_SchedTask_Service_Persistence_Hunt.kql` | schtasks/sc/reg | T1053.005 / T1543.003 |
| `LOLBin_Evasion_Ransomware_Defense_Evasion_Hunt.kql` | vssadmin/wevtutil/bcdedit | T1490 / T1562 |
| `LOLBin_Evasion_AD_Domain_Recon_Hunt.kql` | dsquery/nltest/net | T1087 / T1482 |
| `LOLBin_Evasion_Local_Secret_Recon_Hunt.kql` | findstr/find sweeps | T1552.001 / T1083 |
| `LOLBin_Evasion_Remote_Exec_WMIC_XSL_Hunt.kql` | wmic/winrs + WMIC XSL | T1047 / T1220 |
| `LOLBin_Evasion_Debugger_Injection_Exec_Hunt.kql` | cdb/windbg/procdump/mavinject | T1055 / T1003.001 |

**Evasion coverage:**
- renamed-binary / masquerade — OriginalFileName mismatch (+50)
- command-line obfuscation — caret `^`, env-var substring tricks (`%VAR:~..%`), delayed
  expansion (`!var!`), quote-splitting, whitespace padding (+35, reinforcement — converges,
  never fires solo, since legit scripts use these too)

Corrections vs POC: renamed to descriptive MITRE-tagged filenames; removed the
`bcedit.exe` typo. Schema was otherwise clean (correct `Timestamp`, correct
`ProcessVersionInfoOriginalFileName`).
