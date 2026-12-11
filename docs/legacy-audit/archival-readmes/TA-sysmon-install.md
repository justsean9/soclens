# TA-sysmon-install (ARCHIVED)

> [!WARNING]
> **DEPRECATED & ARCHIVED:** This repository has been superseded by **[SOCLens v4.0](https://github.com/justsean9/soclens)** (`crates/soclens-sigma`) for Sysmon detection engineering and by modern endpoint management tooling for Sysmon binary/config deployment. This repository is **read-only / unmaintained**.

---

## What Moved to SOCLens v4.0

- **Sysmon EventCode & Field Taxonomy:** Sysmon Event IDs (`1, 3, 5, 6, 7, 8, 10, 11, 12-14, 15, 17-18, 19-21, 22, 23/26, 25`) and field mappings (`TargetObject`, `Details`, `SourceImage`, `TargetImage`, `ImageLoaded`, `PipeName`, `QueryResults`, `Hashes`) have been integrated into [`crates/soclens-sigma/src/pipelines.rs`](https://github.com/justsean9/soclens/blob/dev/crates/soclens-sigma/src/pipelines.rs), [`splunk_backend.rs`](https://github.com/justsean9/soclens/blob/dev/crates/soclens-sigma/src/splunk_backend.rs), and [`cim_backend.rs`](https://github.com/justsean9/soclens/blob/dev/crates/soclens-sigma/src/cim_backend.rs).
- **High-Signal Behavioral Detections:** Core behavioral rules extracted from `bin/sysmonconfig-export.xml` (Defender/Firewall registry tamper `T1562.001`, IFEO/AppCompat persistence `T1546.012`/`T1546.011`, LOLBin outbound network connections `T1105`/`T1218`, and Sysinternals `EulaAccepted`) have been modernized to current MITRE ATT&CK subtechniques and added as Sigma starter rules in [`crates/soclens-sigma/src/library.rs`](https://github.com/justsean9/soclens/blob/dev/crates/soclens-sigma/src/library.rs).

## What Was Retired

- **Splunk TA Packaging (`default/app.conf`, `default/inputs.conf`):** Retired due to mismatched `id = TA-sysmon-deploy`, hardcoded internal index (`1000_winmachinedata`), corrupted file tail, and missing `WinEventLog://Microsoft-Windows-Sysmon/Operational` input stanza.
- **PowerShell Deployment Script (`bin/sysmonupdate.ps1`):** Retired due to missing `Sysmon.exe` binary, unsafe writable `C:\temp` log path, 32-bit-only `C:\Windows\Sysmon.exe` assumption, and blind-window uninstall-before-reinstall behavior.
- **Legacy 2020 Sysmon XML (`bin/sysmonconfig-export.xml`):** Retired `schemaversion="4.22"`, weak `md5` hashing, EOL software exclusions (Internet Explorer, EMET 5.5, `at.exe`), and legacy v1 ATT&CK IDs.

## Remaining Manual Runbook Steps

1. **Remove from Splunk Deployment Server:** Decommission `TA-sysmon-install` / `TA-sysmon-deploy` from all Splunk Deployment Server server classes before archiving.
2. **Endpoint Sysmon Deployment (Out of Scope for SOCLens):** Deploy modern `Sysmon64.exe` (v15+) with an actively maintained baseline config (such as Olaf Hartong's `sysmon-modular` or updated SwiftOnSecurity with `sha256,IMPHASH`) via **Group Policy (GPO)**, **Microsoft Intune / MDM**, or your endpoint configuration tool.
3. **Splunk Ingestion Verification:** Ensure your Windows Splunk Universal Forwarder TA explicitly collects `[WinEventLog://Microsoft-Windows-Sysmon/Operational]` (with `renderXml = true` if targeting `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational`) into your standard Windows/Sysmon index.
