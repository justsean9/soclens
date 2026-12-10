# Detection-Rules (ARCHIVED)

> [!WARNING]
> **DEPRECATED & ARCHIVED:** This repository has been superseded by **[SOCLens v4.0](https://github.com/justsean9/soclens)** (`crates/soclens-sigma`) and is now **read-only / unmaintained**. Do not open issues or pull requests here.
>
> *(Maintainer Note: Retain standalone only if the team explicitly elects to keep this repository as an external pure-Sigma YAML rule pack with `ci/sigma-validate-convert` merged and a valid `LICENSE` added; otherwise, archive after confirming rule migration.)*

---

## What Moved to SOCLens v4.0

- **High-Value Sigma Rules:** Baseline Sigma rules from `ci/sigma-validate-convert` (`proc_creation_win_powershell_encoded_command.yml`, `lnx_auditd_cron_modification.yml`, and `aws_cloudtrail_stop_logging.yml` normalized to ATT&CK `T1562.008`) have been consolidated into SOCLens's built-in Sigma starter library ([`crates/soclens-sigma/src/library.rs`](https://github.com/justsean9/soclens/blob/dev/crates/soclens-sigma/src/library.rs)).
- **Multi-SIEM Pipeline & Logsource Routing:** Declarative logsource-to-pipeline routing conventions (`splunk`, `cim_tstats`, `savedsearches.conf`, `s1ql`, plus `linux:auditd` and `aws:cloudtrail` index mappings) live natively in Rust inside [`crates/soclens-sigma/src/pipelines.rs`](https://github.com/justsean9/soclens/blob/dev/crates/soclens-sigma/src/pipelines.rs) and [`crates/soclens-sigma/src/splunk_backend.rs`](https://github.com/justsean9/soclens/blob/dev/crates/soclens-sigma/src/splunk_backend.rs).
- **Validation, Conversion & MITRE ATT&CK Studio:** Replaced by native Rust tooling in [`crates/soclens-cli/`](https://github.com/justsean9/soclens/tree/dev/crates/soclens-cli) (`soclens sigma convert|export`) and the desktop **Sigma Studio** UI ([`SigmaStudioPanel.tsx`](https://github.com/justsean9/soclens/blob/dev/ui/src/views/admin/SigmaStudioPanel.tsx)).

## What Was Retired

- Empty `.gitkeep` placeholder directories on `main` (`sigma/`, `yara/`, `other-rules/snort`, `other-rules/suricata`, `tools/`, `tests/`).
- Unimplemented legacy Python/shell script stubs referenced in historical docs (`tools/sigma_converter.py`, `tools/yara_validator.sh`, `tools/deploy_rules.py`).
- Placeholder `LICENSE` (0 bytes) and `# blank` contributor stubs.

## Remaining Manual Runbook Steps

1. **Custom External Rule Packs:** If your team maintains custom local Sigma YAML files outside SOCLens's built-in library, point SOCLens **Sigma Studio** (`ui/src/views/admin/SigmaStudioPanel.tsx`) or `soclens sigma` CLI directly at your managed detection pack directory.
2. **YARA / NIDS (Snort/Suricata) Rules:** Endpoint YARA scanning and NIDS signature management are out of scope for SOCLens; manage those in your dedicated EDR or NIDS/NSM sensor management tooling.
3. **Pre-Archival Check:** Confirm any desired commits on unmerged `ci/*` branches (`ci/sigma-validate-convert`, `ci/secret-ioc-scan`, `ci/attack-coverage-matrix`) have been exported or merged before setting this repository to read-only.
