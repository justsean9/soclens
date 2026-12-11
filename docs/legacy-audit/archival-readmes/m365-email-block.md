# m365-email-block (ARCHIVED)

> [!WARNING]
> **DEPRECATED & ARCHIVED:** This prototype repository has been retired in favor of **[SOCLens v4.0](https://github.com/justsean9/soclens)** (`crates/soclens-connectors/src/ms_defender_xdr/mod.rs`, `email_threats.rs`, `containment_guard.rs`, and `src-tauri/src/commands/closeout_containment.rs`) and is now **read-only / unmaintained**.

---

## What Moved to SOCLens v4.0

- **Microsoft Entra OAuth2 & Defender XDR Foundation:** Hardened Entra ID `client_credentials` token acquisition (`Zeroizing<String>`, `rustls-tls`, `scrub_secret_err`) and Microsoft 365 Defender API integration live in [`crates/soclens-connectors/src/ms_defender_xdr/mod.rs`](https://github.com/justsean9/soclens/blob/dev/crates/soclens-connectors/src/ms_defender_xdr/mod.rs).
- **Multi-Tenant Secrets & Forensic Auditing:** Ephemeral `Fernet` keys and silent Splunk HEC logging are replaced by [`crates/soclens-secrets/`](https://github.com/justsean9/soclens/tree/dev/crates/soclens-secrets) and [`crates/soclens-storage/`](https://github.com/justsean9/soclens/tree/dev/crates/soclens-storage) (`ForensicAuditLog`).
- **M365 TABL Email Sender/Domain Blocking (`block_email_sender` / `unblock_email_sender`):** Implemented in SOCLens v4.0 (`t_63a028ea`) via Microsoft Graph Beta `/beta/security/threatSubmission/emailThreats` (`submit_email_threat_block` and `delete_email_threat_block` in [`crates/soclens-connectors/src/ms_defender_xdr/email_threats.rs`](https://github.com/justsean9/soclens/blob/dev/crates/soclens-connectors/src/ms_defender_xdr/email_threats.rs)), guarded by [`containment_guard.rs`](https://github.com/justsean9/soclens/blob/dev/crates/soclens-connectors/src/containment_guard.rs) (`protected_email_domains` allowlist and bounded expiration TTLs), executed through [`src-tauri/src/commands/closeout_containment.rs`](https://github.com/justsean9/soclens/blob/dev/src-tauri/src/commands/closeout_containment.rs) with explicit confirmation gates, and persisted in `containment_blocks` ([`crates/soclens-storage/src/containment_blocks_repo.rs`](https://github.com/justsean9/soclens/blob/dev/crates/soclens-storage/src/containment_blocks_repo.rs)).

## What Was Retired

- **FastAPI + React/MUI Mock Mode Prototype (`backend/`, `frontend/`):** Retired entirely (`blocks.py` operated in `Mock Mode` and never called M365; `m365_client.py` targeted a non-existent `/v1.0/security/threatIntelligence/blockedSenders` Graph endpoint; `main.py` allowed wildcard CORS `*` with `allow_credentials=True` and zero authentication).

## Remaining Manual Runbook Steps

1. **No Live Production Cutover Impact:** Because this repository only ran in `Mock Mode` against a non-existent Graph v1.0 endpoint, no live M365 blocking automation depends on it.
2. **Configure `protected_email_domains` & Graph Permissions (Defender Portal Fallback):** Populate your organization's protected internal/partner domains in SOCLens Admin Settings (`protected_email_domains`) and grant `ThreatSubmission.ReadWrite.All` on the Entra app registration before using `block_email_sender` / `unblock_email_sender` in SOCLens. In environments without Graph Beta `ThreatSubmission.ReadWrite.All` configured, block malicious senders or domains directly in the **Microsoft Defender Portal** (`Policies & rules -> Threat policies -> Tenant Allow/Block Lists -> Domains & addresses`) with an explicit expiration date.
3. **App Registration Hygiene:** Confirm any Entra ID test app registrations (`client_secret`) or Splunk HEC tokens created for this prototype are disabled or rotated.
