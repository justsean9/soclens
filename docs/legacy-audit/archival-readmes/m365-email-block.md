# m365-email-block (ARCHIVED)

> [!WARNING]
> **DEPRECATED & ARCHIVED:** This prototype repository has been retired in favor of **[SOCLens v4.0](https://github.com/justsean9/soclens)** (`crates/soclens-connectors/src/ms_defender_xdr.rs`) and is now **read-only / unmaintained**.

---

## What Moved to SOCLens v4.0

- **Microsoft Entra OAuth2 & Defender XDR Foundation:** Hardened Entra ID `client_credentials` token acquisition (`Zeroizing<String>`, `rustls-tls`, `scrub_secret_err`) and Microsoft 365 Defender API integration live in [`crates/soclens-connectors/src/ms_defender_xdr.rs`](https://github.com/justsean9/soclens/blob/dev/crates/soclens-connectors/src/ms_defender_xdr.rs).
- **Multi-Tenant Secrets & Forensic Auditing:** Ephemeral `Fernet` keys and silent Splunk HEC logging are replaced by [`crates/soclens-secrets/`](https://github.com/justsean9/soclens/tree/dev/crates/soclens-secrets) and [`crates/soclens-storage/`](https://github.com/justsean9/soclens/tree/dev/crates/soclens-storage) (`ForensicAuditLog`).
- **Verified M365 TABL Design Specification:** Audit findings documented the valid Microsoft API path for future SOCLens sender-blocking support—Microsoft Graph Beta `/beta/security/threatSubmission/emailThreats` (`ThreatSubmission.ReadWrite.All`) or Exchange Online PowerShell v3+ (`New-TenantAllowBlockListItems` with `-ExpirationDate`) via App-Only Certificate-Based Auth, protected by `protected_email_domains` allowlists and explicit confirmation gates.

## What Was Retired

- **FastAPI + React/MUI Mock Mode Prototype (`backend/`, `frontend/`):** Retired entirely (`blocks.py` operated in `Mock Mode` and never called M365; `m365_client.py` targeted a non-existent `/v1.0/security/threatIntelligence/blockedSenders` Graph endpoint; `main.py` allowed wildcard CORS `*` with `allow_credentials=True` and zero authentication).

## Remaining Manual Runbook Steps

1. **No Live Production Cutover Impact:** Because this repository only ran in `Mock Mode` against a non-existent Graph v1.0 endpoint, no live M365 blocking automation depends on it.
2. **Manual Email Sender / Domain Blocking (Until SOCLens TABL Action Ships):** Block malicious senders or domains directly in the **Microsoft Defender Portal** (`Policies & rules -> Threat policies -> Tenant Allow/Block Lists -> Domains & addresses`) with an explicit expiration date and verification against your organization's protected domains.
3. **App Registration Hygiene:** Confirm any Entra ID test app registrations (`client_secret`) or Splunk HEC tokens created for this prototype are disabled or rotated.
