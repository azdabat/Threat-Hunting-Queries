# Threat-Hunting-Queries

Hypothesis-driven hunts and queries that are **deliberately broader than production detections** — rules that are either too noisy to alert on autonomously, or are direct hunts meant to be run and triaged by an analyst.

## The bar here is different

These are **hunts**, not detections:

- **Broad by design** — they surface candidates; a human decides.
- **FP-tolerant** — noise is acceptable because an analyst triages the output.
- **Not alert-tuned** — unlike the rules in [MTDF-Detection-Tests](https://github.com/azdabat/MTDF-Detection-Tests), which fire on a minimum-truth anchor and are tested in CI against recorded attacks.

Judge these by hunt standards (coverage, pivot value), not detection standards (precision, low FP).

For the tested, alert-grade detections and the framework itself:
- [MTDF-Detection-Tests](https://github.com/azdabat/MTDF-Detection-Tests) — detection-as-code, CI-tested
- [Minimum Truth Detection Framework](https://github.com/azdabat/Minimum-Truth-Detection-Framework-ADX-Validated-Composite-Rules) — the doctrine

## Queries

| File | What it hunts | MITRE |
|---|---|---|
| `C2_HTTPS_Beacon_Jitter_Cadence_MTDF.kql` | HTTPS beacon shape / jitter cadence from non-browser processes | T1071.001, T1573 |
| `secrets_recon_hunt.kql` | Targeted filesystem searches for credentials / secret files | T1552, T1083 |
| `rogue_unmanaged_device_exposure.kql` | Telemetry-visible hosts unknown or not onboarded to Defender (control-plane) | TA0005, T1562 |
| `internet_facing_exploitable_vulns.kql` | Internet-facing devices carrying exploitable CVEs | TA0001 |
| `tvm_highest_exploitable_risk.kql` | Devices ranked by exploitable-CVE count | TA0001, TA0003 |

Platform: Microsoft Defender XDR Advanced Hunting (or Sentinel MDE connector). Tune `lookback`, naming patterns and allowlists per tenant before use.

## LOLBin hunt pack

See [`lolbin/`](lolbin/) — 10 curated LOLBin category hunts plus a self-contained
full-LOLBAS coverage sweep (200 binaries). Curated depth + exhaustive breadth. See its
[README](lolbin/README.md) for the layout and the corrections applied.

## LOLBin evasion hunt pack

See [`lolbin_evasion/`](lolbin_evasion/) — the 10 LOLBin category hunts hardened to
catch renamed/masqueraded LOLBins via the PE OriginalFileName. Pair with `lolbin/`.
