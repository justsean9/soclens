# Legacy Audit: `Detection-Rules` and `TA-sysmon-install` -> SOCLens v4.0

**Audit Date:** 2026-12-10  
**Scope:** `justsean9/Detection-Rules` (`main` @ `dc340f5`, plus unmerged in-flight branch `ci/sigma-validate-convert` @ `6938aa9`) and `justsean9/TA-sysmon-install` (`master` @ `f0a3cea`)  
**Target Platform:** SOCLens v4.0 (Pure Rust + Tauri v2 + React/TypeScript)

---

## 1. Executive Summary

| Repository | Default Branch / HEAD | Current State | Overall Disposition | Rationale |
| :--- | :--- | :--- | :--- | :--- |
| **`Detection-Rules`** | `main` @ `dc340f5` (2 commits) | Empty directory scaffold (`sigma/`, `yara/`, `other-rules/`, `tools/`, `tests/` hold only `.gitkeep` files; 0-byte `LICENSE`; stub docs). An unmerged branch `ci/sigma-validate-convert` (`6938aa9`) adds CI + 3 Sigma rules. | **Migrate useful Sigma rules & conventions; Archive empty scaffolds** *(optional: Keep standalone strictly as a Sigma YAML pack if CI branch merges)* | SOCLens v4.0 already embeds a pure-Rust Sigma compiler (`crates/soclens-sigma`) targeting Splunk SPL, CIM `tstats`, `savedsearches.conf`, and SentinelOne S1QL. Empty YARA/Snort/Suricata directories and legacy Python conversion concepts should be retired; high-value Sigma starter rules and multi-category pipeline routing belong in `crates/soclens-sigma`. |
| **`TA-sysmon-install`** | `master` @ `f0a3cea` (5 commits) | Legacy 2020 Splunk Universal Forwarder TA containing SwiftOnSecurity `sysmon-config` v71 (`schemaversion="4.22"`), a PowerShell updater (`sysmonupdate.ps1`), and broken `inputs.conf` / `app.conf`. | **Migrate telemetry schemas & behavioral detections; Archive repository** | Endpoint agent deployment (`Sysmon.exe` install/upgrade) is outside SOCLens's analyst workbench scope and the TA has critical operational defects. However, its Sysmon EventCode/field taxonomy and high-signal Windows behavioral rules should be modernized (ATT&CK subtechniques) and folded into `crates/soclens-sigma`. |

---

## 2. Repository Inventory & Dispositions

### 2.1 `justsean9/Detection-Rules`

- **Git Metadata:** Branch `main` (`dc340f5d`, 2025-01-27; `84dec133` Initial commit), 0 tags, 0 GitHub issues, 0 pull requests.
- **In-flight Branch Note:** Sibling Detection-as-Code work (`ci/sigma-validate-convert` @ `6938aa92`) added `.github/workflows/sigma-validate-convert.yml`, `tools/sigma/*`, `tools/sigma_ci.py`, `tools/sigma_converter.py`, `tests/test_sigma_rules.py`, `docs/SIGMA_CI.md`, updated `docs/RULE_GUIDELINES.md`, and 3 baseline Sigma rules.

| Component / Path | State Inspected | Disposition | Rationale & Notes |
| :--- | :--- | :--- | :--- |
| `sigma/{windows,linux,cloud,network,misc}/` (`main`) | Only 0-byte `.gitkeep` placeholders on `main`. | **Archive** (empty placeholders) | No detection content exists on `main`. |
| `sigma/windows/proc_creation_win_powershell_encoded_command.yml` (`ci/sigma-validate-convert`) | Valid Sigma rule (`T1059.001`, `T1027`, `OriginalFileName`, `-enc`/`-ec`/`/enc`). | **Migrate** | Merge additional flags (`-ec`, `/enc`, `/encodedcommand`) and `OriginalFileName` matching into SOCLens's existing `starter://powershell_encoded.yml` in `crates/soclens-sigma/src/library.rs`. |
| `sigma/linux/lnx_auditd_cron_modification.yml` (`ci/sigma-validate-convert`) | Valid Sigma rule (`T1053.003`, `linux:auditd`, `/etc/crontab`, `/etc/cron.*`, `/var/spool/cron/`). | **Migrate** | Add as a Linux starter rule in `crates/soclens-sigma/src/library.rs` and ensure `auditd` logsource mapping in `crates/soclens-sigma/src/pipelines.rs`. |
| `sigma/cloud/aws_cloudtrail_stop_logging.yml` (`ci/sigma-validate-convert`) | Valid Sigma rule (`cloudtrail.amazonaws.com` `StopLogging` / `DeleteTrail`, tagged `attack.t1685.002`). | **Migrate** | Fold into `crates/soclens-sigma/src/library.rs` after normalizing ATT&CK tag to `attack.t1562.008` (Impair Defenses: Disable or Modify Cloud Logs) alongside `aws:cloudtrail` logsource mapping. |
| `tools/sigma/targets.yml` (`ci/sigma-validate-convert`) | Declarative logsource-to-pipeline routing (`splunk`, `splunk_spl2`, `lucene`, `esql`; `kusto` deferred). | **Migrate (Design Pattern)** | Use as reference for expanding `SigmaConversionProfile` and `pipelines.rs` logsource routing (e.g., `ecs_windows` / `splunk_spl2` if needed; Splunk SPL, CIM `tstats`, `savedsearches.conf`, and S1QL are already native in Rust). |
| `tools/sigma_converter.py`, `tools/sigma/*`, `tools/yara_validator.sh`, `tools/deploy_rules.py` | Absent on `main`; `pySigma 2.2.0` CLI scripts on `ci/sigma-validate-convert`; `yara_validator.sh` & `deploy_rules.py` only mentioned in `README.md`. | **Archive** (for SOCLens) | Superseded by native Rust `crates/soclens-sigma`, `soclens sigma convert|export`, and `SigmaStudioPanel.tsx`. SOCLens must remain zero-Python/zero-webserver. |
| `yara/{behaviors,files,malware}/` | Only 0-byte `.gitkeep` files. | **Archive** | Zero rules; endpoint YARA scanning is out of scope for SOCLens. |
| `other-rules/{custom,snort,suricata}/` | Only 0-byte `.gitkeep` files. | **Archive** | Zero rules; NIDS signature rules are out of scope for SOCLens. |
| `docs/CONTRIBUTING.md`, `docs/RULE_GUIDELINES.md`, `LICENSE`, `README.md` (`main`) | Stubs (`# blank` / `# Blank`), 0-byte `LICENSE`, aspirational `README.md` with placeholder `your-org` URL. | **Archive** | Replace with SOCLens Sigma documentation or clean archival notice; if `Detection-Rules` is retained standalone as a rule pack, merge `ci/sigma-validate-convert` and add a real license file. |

---

### 2.2 `justsean9/TA-sysmon-install`

- **Git Metadata:** Branch `master` (`f0a3ceae`, 2023-11-02; initial commits 2020-06-18), 0 tags, 0 GitHub issues, 0 pull requests.
- **File Inventory (5 files, 116,699 bytes):** `README.md`, `default/app.conf`, `default/inputs.conf`, `bin/sysmonupdate.ps1`, `bin/sysmonconfig-export.xml`.

| Component / Path | State Inspected | Disposition | Rationale & Notes |
| :--- | :--- | :--- | :--- |
| `default/app.conf` | Splunk TA metadata (`version = 1.0`, `id = TA-sysmon-deploy`). | **Archive** | Splunk TA packaging belongs in endpoint/deployment server management; `id` mismatches repository name `TA-sysmon-install`. |
| `default/inputs.conf` | Schedules `sysmonupdate.ps1` (`0 1 * * *`), monitors `C:\temp\sysmondeploy.log` to `index=1000_winmachinedata`, ends with stray `aaa`. | **Archive** | Broken config, hardcoded internal index, and lacks `WinEventLog://Microsoft-Windows-Sysmon/Operational` stanza. |
| `bin/sysmonupdate.ps1` | 59-line PowerShell script to install/upgrade `Sysmon.exe` and update `sysmonconfig-export.xml`. | **Archive** | Brittle endpoint deployment script (missing `Sysmon.exe` binary, 32-bit-only paths, unsafe `C:\temp` logging, blind-window uninstall). |
| `bin/sysmonconfig-export.xml` — **Meta & Exclusions** | SwiftOnSecurity v71 (2020-01-16), `schemaversion="4.22"`; 134 `ProcessCreate` exclusions, 8 `FileCreateTime` exclusions, 7 `NetworkConnect` exclusions, 3 `DriverLoad` exclusions, 9 `CreateRemoteThread` exclusions, 11 `FileCreate` exclusions, 52 `RegistryEvent` exclusions, 180 `DnsQuery` exclusions. | **Archive** | Endpoint noise-filtering config for 2020-era Windows 10/IE/EMET; belongs in modern endpoint Sysmon baseline repos (e.g., updated SwiftOnSecurity/Olaf Hartong `sysmon-modular` deployed via GPO/MDM), not inside SOCLens. |
| `bin/sysmonconfig-export.xml` — **EventID / Field Taxonomy** | Covers Event IDs 1, 2, 3, 4, 5, 6, 7 (empty include), 8, 9 (empty), 10 (empty), 11, 12/13/14, 15, 16, 17/18 (empty), 19/20/21, 22, 255 and Sysmon data schemas (`ProcessGuid`, `Image`, `CommandLine`, `ParentImage`, `ParentCommandLine`, `Hashes`, `RuleName`, `TargetFilename`, `TargetObject`, `QueryName`, `PipeName`). | **Migrate** | Expand `crates/soclens-sigma/src/pipelines.rs` and `splunk_backend.rs` (`splunk_windows_sysmon` and `splunk_cim`) so all active Sysmon Event IDs map cleanly to Splunk `EventCode` clauses, sourcetypes, and CIM/S1QL fields. |
| `bin/sysmonconfig-export.xml` — **High-Signal Behavioral Rules** | `NetworkConnect` include (70 rules: LOLBins + suspicious paths + C2/Tor/RDP/VNC ports), `FileCreateTime` include (3 rules), `FileCreate` include (48 rules), `RegistryEvent` include (107 rules: Run keys, Services, IFEO, AppCompat, COM `InprocServer32`, Defender/Firewall/UAC tamper, RDP tamper, Sysinternals `EulaAccepted`), `FileCreateStreamHash` include (16 rules), `WmiEvent` full capture. | **Migrate (Selective)** | Port the highest-signal behavioral patterns as modernized Sigma rules (with current ATT&CK subtechnique IDs) into `crates/soclens-sigma/src/library.rs` starter library. |

---

## 3. Security Hygiene & Technical Debt Findings

Gitleaks scans across full git history (`Detection-Rules`: 2 commits; `TA-sysmon-install`: 5 commits) returned **0 leaked API keys or credentials**. However, the following security, reliability, and schema hygiene issues must **not** be carried forward:

### 3.1 `Detection-Rules` Findings
1. **Unlicensed Repository (`LICENSE`):** `LICENSE` on `main` is 0 bytes (empty), creating legal/reuse ambiguity until populated.
2. **Placeholder Documentation & Broken Tool References (`README.md`, `docs/`):** `README.md` references non-existent scripts (`tools/sigma_converter.py`, `tools/yara_validator.sh`, `tools/deploy_rules.py`, `tests/test_sigma_rules.py`) and a generic `your-org/detection-rules` URL; `docs/CONTRIBUTING.md` and `docs/RULE_GUIDELINES.md` contain only `# blank` / `# Blank`.
3. **ATT&CK Tag Verification (`ci/sigma-validate-convert`):** `sigma/cloud/aws_cloudtrail_stop_logging.yml` uses `attack.t1685.002`; verify alignment against `T1562.008` (*Impair Defenses: Disable or Modify Cloud Logs*) before bundling into SOCLens `/mitre` workflows.

### 3.2 `TA-sysmon-install` Findings
1. **Corrupted Stanza & Hardcoded Internal Index (`default/inputs.conf`):**
   - Line 9 hardcodes environment-specific Splunk index `index=1000_winmachinedata`.
   - Line 13 contains a stray literal `aaa` introduced in commit `f0a3cea`, corrupting the file tail.
   - Missing `[WinEventLog://Microsoft-Windows-Sysmon/Operational]` input stanza (the TA installs Sysmon and monitors its install log, but does not actually ingest Sysmon telemetry).
2. **Package ID Mismatch & Personal Metadata (`default/app.conf`, git history):**
   - `default/app.conf` declares `id = TA-sysmon-deploy`, mismatching the app directory `TA-sysmon-install` referenced in `inputs.conf` and `sysmonupdate.ps1`.
   - Personal author attribution appears in `app.conf` and commit metadata (`38d5b8c`).
3. **Insecure & Brittle PowerShell Updater (`bin/sysmonupdate.ps1`):**
   - **Missing binary:** References `...\bin\Sysmon.exe`, which is not committed to the repository.
   - **Insecure transcript path:** Logs to `c:\temp\sysmondeploy.log`; `C:\temp` is typically user-writable on Windows, creating log-tampering / symlink risks when executed under `SYSTEM` by Splunk Universal Forwarder.
   - **32-bit-only assumption & unguarded version check:** Hardcodes `C:\Windows\Sysmon.exe` (ignoring `Sysmon64.exe` on 64-bit systems) and calls `CheckSysmonVersion($sysmoninstalllocation)` before verifying `Test-Path`, causing errors on clean hosts.
   - **Relative executable invocation & unquoted args:** Calls `..\bin\Sysmon.exe` assuming Splunk's working directory, and passes `$SplunkSysmonConfig` rather than `$SystemSysmonConfig` on `-c` updates (lines 49, 55).
   - **Telemetry blind window:** Runs `Sysmon.exe -u` (uninstall) before reinstalling on version mismatch rather than upgrading in place.
4. **Deprecated Sysmon Schema & Weak Hashing (`bin/sysmonconfig-export.xml`):**
   - Pins `schemaversion="4.22"` (Jan 2020), omitting modern Sysmon v11–v15 events (`23` FileDelete, `24` ClipboardChange, `25` ProcessTampering, `26` FileDeleteDetected, `27` FileBlockExecutable, `28` FileBlockShredding, `29` FileExecutableDetected).
   - `<HashAlgorithms>md5,sha256,IMPHASH</HashAlgorithms>` enables cryptographically weak `md5` hashing alongside `sha256,IMPHASH`.
5. **Obsolete Software Rules & Legacy MITRE ATT&CK v1 IDs (`bin/sysmonconfig-export.xml`):**
   - Exclusions reference EOL/removed software (`at.exe`, `EMET 5.5`, Internet Explorer BHO/Toolbars/Zones, legacy per-user `Teams.exe`, `Office16`, `Edge Dev`, and stale 2019–2020 ad-network domain lists).
   - Loopback/link-local exclusions (`127.0.0.1`, `fe80:0:0:0`) are benign; `10.0.4.1` appears only in a Sysmon minimum-version comment (line 12).
   - Embedded `name="Txxxx"` rule tags use 31 legacy pre-subtechnique ATT&CK IDs (e.g., `T1099` -> `T1070.006`, `T1060` -> `T1547.001`, `T1023` -> `T1547.009`, `T1031`/`T1050` -> `T1543.003`, `T1042` -> `T1546.001`, `T1122` -> `T1546.015`, `T1158` -> `T1564.001`, `T1101` -> `T1547.005`, `T1103` -> `T1546.010`, `T1088` -> `T1548.002`, `T1089` -> `T1562.001`, `T1138` -> `T1546.011`, `T1183` -> `T1546.012`).

---

## 4. Concrete Integration Targets in SOCLens v4.0

All items marked **Migrate** map directly onto SOCLens v4.0's Rust crates (zero webserver, zero Python runtime):

### Target 1: Expand Sysmon Logsource, EventCode, and Field Pipelines
- **Files:** `crates/soclens-sigma/src/splunk_backend.rs`, `crates/soclens-sigma/src/pipelines.rs`, `crates/soclens-sigma/src/cim_backend.rs`
- **Current Gap:** `splunk_backend.rs` (lines 22–32) only injects `(EventCode=4688 OR EventCode=1)` for `category: process_creation`, and `pipelines.rs` only maps `EventID -> EventCode` under `splunk_windows` / `splunk_windows_sysmon`.
- **Proposed Migration:**
  1. In `splunk_backend.rs::render_spl()`, add `splunk_windows_sysmon` EventCode injection per Sigma `logsource.category`:
     - `network_connection` -> `EventCode=3`
     - `process_termination` -> `EventCode=5`
     - `driver_load` -> `EventCode=6`
     - `image_load` -> `EventCode=7`
     - `create_remote_thread` -> `EventCode=8`
     - `process_access` -> `EventCode=10`
     - `file_event` -> `EventCode=11`
     - `registry_event` / `registry_add` / `registry_delete` / `registry_set` / `registry_rename` -> `(EventCode=12 OR EventCode=13 OR EventCode=14)`
     - `create_stream_hash` -> `EventCode=15`
     - `pipe_created` -> `(EventCode=17 OR EventCode=18)`
     - `wmi_event` -> `(EventCode=19 OR EventCode=20 OR EventCode=21)`
     - `dns_query` -> `EventCode=22`
     - `file_delete` -> `(EventCode=23 OR EventCode=26)`
     - `process_tampering` -> `EventCode=25`
  2. In `pipelines.rs::map_field_for_pipeline()`, add Sysmon/CIM/S1QL mappings for `TargetObject` (CIM `Registry.registry_path`), `Details` (CIM `Registry.registry_value_data`), `SourceImage`, `TargetImage`, `ImageLoaded`, `PipeName`, `QueryResults`, and `Hashes` (`tgt.file.sha256` / `Hashes`).
  3. Add default `sourcetype_map` entries in `SigmaConversionProfile::default()` (opt-in or configurable) for `windows:sysmon` (`XmlWinEventLog:Microsoft-Windows-Sysmon/Operational`).
  4. Add multi-product index defaults for `linux:auditd` (`auditd` / `linux`) and `aws:cloudtrail` (`aws` / `cloudtrail`).

### Target 2: Fold High-Value Sigma Starter Rules into Built-in Library
- **Files:** `crates/soclens-sigma/src/library.rs` (`list_starter_rules()`), `crates/soclens-sigma/tests/sigma_tests.rs`, `ui/src/views/admin/SigmaStudioPanel.tsx`
- **Proposed Migration:** Expand `list_starter_rules()` (currently 3 rules) with modernized, ATT&CK v15+ subtechnique-tagged Sigma YAML rules derived from `Detection-Rules` and `TA-sysmon-install` high-signal detections:
  1. **Enhanced PowerShell Encoded Command** (`T1059.001`, `T1027`) — merge `OriginalFileName` and `-ec`/`/enc` variants from `Detection-Rules`.
  2. **Linux Auditd Cron Persistence** (`T1053.003`) — port from `Detection-Rules` (`lnx_auditd_cron_modification.yml`).
  3. **AWS CloudTrail StopLogging / DeleteTrail** (`T1562.008`) — port from `Detection-Rules` (`aws_cloudtrail_stop_logging.yml`) with normalized ATT&CK tag.
  4. **Windows Defender & Firewall Registry Tampering** (`T1562.001`, Sysmon Event ID 13 / `registry_set`: `DisableRealtimeMonitoring`, `DisableAntiSpyware`, `EnableFirewall=0`) — derived from `TA-sysmon-install` lines 632–666.
  5. **IFEO Debugger & AppCompat Shim Persistence** (`T1546.012`, `T1546.011`, Sysmon Event ID 12/13/11) — derived from `TA-sysmon-install` lines 506, 674–678.
  6. **Suspicious LOLBin Outbound Network Connection** (`T1105`, `T1218`, Sysmon Event ID 3 / `network_connection`: `certutil.exe`, `mshta.exe`, `msbuild.exe`, `regsvr32.exe`, `cmstp.exe`, `hh.exe`) — derived from `TA-sysmon-install` lines 278–313.
  7. **Sysinternals Tool EULA Registry Acceptance** (`T1059` / `Context`, `TargetObject|endswith: '\EulaAccepted'`) — derived from `TA-sysmon-install` line 660.

### Target 3: Validate & Harden New Rules via Existing SOCLens Gates
- **Files:** `crates/soclens-arch-tests/tests/fuzz/sigma.rs`, `crates/soclens-cli/src/lib.rs`
- **Action:** Verify every migrated starter rule compiles cleanly across all 4 backends (`splunk`, `cim_tstats`, `savedsearches`, `s1ql`), passes `validate_field_identifier()`, passes `soclens leak-check`, and passes `cargo test -p soclens-sigma` and `cargo test -p soclens-arch-tests`.

---

## 5. Recommended Next Steps (For Downstream Execution)

1. **`coder-rust` (`t_63a028ea`):** Implement Target 1 (`pipelines.rs`, `splunk_backend.rs`, `cim_backend.rs`) and Target 2 (`library.rs` starter rules + unit tests) in SOCLens v4.0.
2. **`coder-fast` (`t_9694392c`):** Include `TA-sysmon-install` as **Archive** (after `t_63a028ea` merges) and `Detection-Rules` as **Archive** (or **Keep standalone** as a pure Sigma YAML pack if `ci/sigma-validate-convert` is merged and maintained separately for `SigmaStudioPanel` folder scans).
