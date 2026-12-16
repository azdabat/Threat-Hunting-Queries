# LOLBin Hunt Pack

Curated LOLBin abuse hunts (high-signal, by technique family) plus one exhaustive
full-LOLBAS coverage sweep. All **hunt-grade**: broad by design, analyst-triaged.

## Architecture: curated depth + exhaustive breadth

- The **10 category hunts** are *curated* — the high-value binaries per technique
  family, scored on abuse tokens + suspicious parent/path/export. Run these routinely.
- **`LOLBin_Full_LOLBAS_Coverage_Hunt.kql`** is the *exhaustive* layer — every LOLBAS
  executable (snapshot from the LOLBAS project, 200 binaries), behaviourally gated so
  it is not a firehose. Run over short windows (CPU-aware). Regenerate when LOLBAS updates.

Together: curated precision + total LOLBAS coverage, without turning the ten into noise.

## Category hunts

| File | Family | MITRE |
|---|---|---|
| `LOLBin_DotNet_Build_Compile_Exec_Hunt.kql` | .NET build/compile exec + PCWRun | T1127.001 |
| `LOLBin_Script_Proxy_Exec_Hunt.kql` | mshta/regsvr32/rundll32/wscript/odbcconf | T1218.005/.010/.011 |
| `LOLBin_INF_CMSTP_Exec_Hunt.kql` | CMSTP / InfDefaultInstall | T1218.003 |
| `LOLBin_Ingress_Tool_Transfer_Hunt.kql` | certutil/bitsadmin/curl download cradles | T1105 |
| `LOLBin_SchedTask_Service_Persistence_Hunt.kql` | schtasks/sc/reg persistence | T1053.005 / T1543.003 |
| `LOLBin_Ransomware_Defense_Evasion_Hunt.kql` | vssadmin/wevtutil/bcdedit/wbadmin | T1490 / T1070 / T1562 |
| `LOLBin_AD_Domain_Recon_Hunt.kql` | dsquery/nltest/net recon | T1087 / T1482 |
| `LOLBin_Local_Secret_Recon_Hunt.kql` | findstr/find secret sweeps | T1552.001 / T1083 |
| `LOLBin_Remote_Exec_WMIC_XSL_Hunt.kql` | wmic/winrs + WMIC XSL proxy | T1047 / T1220 |
| `LOLBin_Debugger_Injection_Exec_Hunt.kql` | cdb/windbg/procdump/mavinject | T1055 / T1003.001 |

Platform: MDE Advanced Hunting (Defender XDR / Sentinel MDE connector). Scoring is
hunt-grade (broad); tune tokens, thresholds and allowlists per tenant before use.

Corrections in this pack vs the original POC: fixed `TimeGenerated`→`Timestamp`
(sched-task hunt + coverage sweep), removed the `bcedit.exe` typo, added MITRE tags,
and replaced the unsupported `externaldata`-from-URL feed with a baked-in datatable.
