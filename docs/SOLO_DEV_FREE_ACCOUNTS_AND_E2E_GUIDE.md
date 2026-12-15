# SOCLens v4.0 — Solo-Developer Free Accounts, Trials & Live E2E Guide

> **Audience:** Solo developers, contributors, and security engineers building or validating SOCLens v4.0 connectors without an enterprise security budget.
>
> **Scope:** Complete, verified (2025–2026) setup, licensing reality, rate limits, Docker lab commands, and live E2E smoke-test instructions covering **all 25 SOC Platforms**, **all 16 Passive OSINT Feeds**, and **all 5 PAM / Secret Manager Backends** (46 integrations total).
>
> **SOCLens v4.0 Security & Transport Invariants:** Zero inbound HTTP servers and zero listening ports. All real outbound HTTP calls route through a single hardened `reqwest` (`rustls-tls`) transport (`TLS >= 1.2`, `verify_ssl = true` by default, `redirect::Policy::none()`, bounded response reads, URL-encoded path segments, secret redaction). All deterministic offline tests use Pure-Rust in-memory trait mocks (`HttpJsonTransport` / `MockJsonTransport`) with zero sockets.

---

## Table of Contents

1. [Quick Master Matrix (All 25 SOC Platforms + 16 OSINT + 5 PAMs)](#quick-master-matrix-all-25-soc-platforms--16-osint--5-pams)
2. [Part 1 — Full-Featured Company Stack Setup (Step-by-Step Free Cloud Accounts)](#part-1--full-featured-company-stack-setup-step-by-step-free-cloud-accounts)
   - [1.1 ServiceNow Personal Developer Instance (PDI)](#11-servicenow-personal-developer-instance-pdi)
   - [1.2 Everbridge xMatters Free Tier](#12-everbridge-xmatters-free-tier)
   - [1.3 Slack Free Workspace & Internal App (Outbound Web API Only)](#13-slack-free-workspace--internal-app-outbound-web-api-only)
3. [Part 2 — Free Cloud Cybersecurity & PAM Accounts for Solo Devs](#part-2--free-cloud-cybersecurity--pam-accounts-for-solo-devs)
   - [2.1 Jira Cloud Free](#21-jira-cloud-free)
   - [2.2 Okta Integrator Free Plan](#22-okta-integrator-free-plan)
   - [2.3 Cloudflare Free Tier](#23-cloudflare-free-tier)
   - [2.4 GitHub Security API (Public Sandbox Repo)](#24-github-security-api-public-sandbox-repo)
   - [2.5 Akeyless Free Tier (PAM)](#25-akeyless-free-tier-pam)
   - [2.6 Bitwarden Secrets Manager Free Tier & `bw serve` (PAM)](#26-bitwarden-secrets-manager-free-tier--bw-serve-pam)
4. [Part 3 — All 16 Passive OSINT Feeds (Zero-Key + Free-Key Setup & Limits)](#part-3--all-16-passive-osint-feeds-zero-key--free-key-setup--limits)
5. [Part 4 — Free Self-Hosted Local Docker E2E Labs (Zero SaaS Accounts Needed)](#part-4--free-self-hosted-local-docker-e2e-labs-zero-saas-accounts-needed)
6. [Part 5 — Time-Limited Free Trials & Commercial-Only Platforms (Honest Solo-Dev Reality)](#part-5--time-limited-free-trials--commercial-only-platforms-honest-solo-dev-reality)
7. [Part 6 — Security Hygiene & Anti-Leak Checklist](#part-6--security-hygiene--anti-leak-checklist)

---

## Quick Master Matrix (All 25 SOC Platforms + 16 OSINT + 5 PAMs)

**Solo-Dev Tally (46 Total Integrations):**
- **32 permanently free to test live ($0, no credit card):** 6 self-hosted Docker SOC platforms + 7 free-cloud SOC platforms + 16 passive OSINT feeds + 3 PAM backends *(plus local Splunk Core via 60-day trial / renewable 6-month 10 GB/day Developer License and local Mailpit utility)*.
- **6 via time-limited trials:** 4 SOC platforms + 2 PAM backends (most require a business/custom-domain email; Sentinel requires an Azure payment method).
- **8 paid / enterprise-only:** No permanent free solo-dev sandbox — validated deterministically in SOCLens via Pure-Rust in-memory contract mocks (`MockJsonTransport`) plus opt-in Bring-Your-Own-License (BYOL) `--ignored` smoke tests.

### All 25 SOC Platforms

| # | Tool | Category | Tier | Solo-Dev Cost | Live E2E Possible Without Paying? | Key Gotchas / Limits (2025–2026) |
| :-: | :--- | :--- | :--- | :--- | :---: | :--- |
| 1 | **ServiceNow** *(ITSM / CSM / RITM + SecOps SIR)* | ITSM / CSM / SOAR / CMDB | `Free Cloud/API` *(ITSM/CSM/RITM)* / `Paid/Enterprise Only` *(SIR)* | **$0** (PDI) | **Yes** *(ITSM/CSM/RITM)* / **No** *(SIR)* | Free PDI reclaimed & wiped after **10 days** without interactive portal/UI login (API polling does NOT reset clock). `incident`, `sc_req_item`, `cmdb_ci`, `sys_user`, `attachment` are free (`sn_customerservice_case` requires activating the free PDI CSM plugin); SIR `sn_si_incident` is a paid Store app. PDI Basic Auth uses the local PDI `admin` password from **Manage Instance Password**, not `signon.servicenow.com` SSO. |
| 2 | **Everbridge xMatters** | On-Call / Alerting / Incident Mgmt | `Free Cloud/API` | **$0** | **Yes** | Free tier capped at **5 users**; **email + mobile push only** (no SMS/voice). On-call path is singular `GET /api/xm/1/on-call`. API key Basic auth username must be `x-api-key-<key>`. |
| 3 | **Slack** *(Outbound Web API)* | ChatOps / Incident War Rooms | `Free Cloud/API` | **$0** | **Yes** | Free workspace has **90-day history** & **10-app cap**. Keep app **internal/single-workspace** to preserve Tier 3 rate limits (May 2025 policy throttles public non-Marketplace apps to 1 req/min). |
| 4 | **Wazuh (4.x)** | SIEM / XDR / FIM / Vuln | `Free Self-Hosted Docker` | **$0** | **Yes** | Manager API (`:55000`, JWT 900s TTL) + Indexer (`:9200`). `GET /vulnerability/{agent_id}` **removed in 4.8+** — query Indexer `wazuh-states-vulnerabilities-*`. Needs `vm.max_map_count=262144` & 4–6 GB RAM. |
| 5 | **Elastic Security (8.x / 9.x)** | SIEM / Detection Engine / EQL | `Free Self-Hosted Docker` | **$0** (Basic Free) | **Yes** | Basic Free includes Detection Engine + EQL + `.alerts-security.alerts-*`. Kibana API requires `kbn-xsrf: true`. Visit **Security -> Alerts** once on first boot to initialize alert index alias. External Kibana Actions connectors require Platinum+. |
| 6 | **OpenSearch Security Analytics (2.x / 3.x)** | SIEM / Sigma Detection Engine | `Free Self-Hosted Docker` | **$0** (Apache 2.0) | **Yes** | Security Analytics plugin bundled in official image. `GET /alerts` requires `detector_id` OR `detectorType`. Ack path is `POST /_plugins/_security_analytics/detectors/{id}/_acknowledge/alerts`. Needs `vm.max_map_count=262144`. |
| 7 | **MISP (2.4 / 2.5)** | CTI / Threat Sharing | `Free Self-Hosted Docker` | **$0** (AGPL-3.0) | **Yes** | Raw `Authorization: <API_KEY>` (**NO** `Bearer` prefix!). Sighting `type` enum: `0` (sighting), `1` (false positive), `2` (expiration). |
| 8 | **OpenCTI (6.x)** | CTI / STIX2 Platform | `Free Self-Hosted Docker` | **$0** (Apache 2.0) | **Yes** | GraphQL `POST /graphql` only (`GET` -> `405`). Mandatory `FilterGroup` syntax. `APP__ADMIN__TOKEN` **must** be a valid UUIDv4. Heavy stack (~8 GB RAM, `vm.max_map_count=1048575`). |
| 9 | **DFIR-IRIS (v2.4+ / v3.x)** | DFIR / Case Management | `Free Self-Hosted Docker` | **$0** (LGPL-3.0) | **Yes** | Modern endpoints live under `/api/v2/...` (older `/manage/...` blocked externally in v3.0+). Escalation uses `POST /alerts/escalate/{alert_id}` (`iocs_import_list`). |
| 10 | **Jira Cloud** | ITSM / SecOps Ticketing | `Free Cloud/API` | **$0** | **Yes** | Free forever for **<= 10 users**, 2 GB storage, no CC. Deprecated `/rest/api/3/search` **removed** — must use `/rest/api/3/search/jql` (bounded JQL, explicit `fields`, `nextPageToken`). ADF JSON required; transitions return `204`. |
| 11 | **Okta (OIE)** | IAM / Identity Security | `Free Cloud/API` | **$0** | **Yes** *(w/ business email)* | **Integrator Free Plan** requires **business/custom-domain email**, max **10 active users**, mandatory **Okta Verify MFA**, auto-deactivates after **90 days of inactivity**. SSWS tokens expire after 30 days of non-use. |
| 12 | **Cloudflare** | WAF / Edge Security | `Free Cloud/API` | **$0** *(+$10/yr domain for zone tests)* | **Yes** | Token verify & account IP rules need no domain; zone GraphQL `firewallEventsAdaptive` (31-day retention, sampled) needs any owned domain on Free plan. IP rule `mode` uses `whitelist` (not `allow`); country block is Enterprise-only. |
| 13 | **GitHub Security API** | AppSec / Supply Chain | `Free Cloud/API` | **$0** | **Yes** | Dependabot, Code Scanning (CodeQL), and Secret Scanning are **100% free on public repos**. Cursor pagination only on Dependabot (`page` removed). Distinct `PATCH` enums across all 3 APIs. |
| 14 | **Splunk Core / Splunk Enterprise Security (ES)** | SIEM / SOAR | `Time-Limited Trial` *(Core Docker)* / `Paid/Enterprise Only` *(ES)* | **$0** *(Core)* / Commercial *(ES)* | **Yes** *(Core SPL)* / **No** *(ES)* | **Splunk Core:** 60-day trial on Docker + renewable **6-month 10 GB/day Developer License** (`dev.splunk.com`). **Splunk ES:** Paid commercial add-on NOT in Free or Dev License (30d/90d sales PoC only). |
| 15 | **CrowdStrike Falcon** | EDR / XDR | `Time-Limited Trial` | **$0** *(15 days)* | **Trial Only** *(15d)* | 15-day free trial, **no CC**, API keys included, but **strictly requires business email** (webmail blocked) and direct orgs only (no MSSPs). `PATCH /alerts/entities/alerts/v3` uses `composite_ids` + `action_parameters`. |
| 16 | **Tenable Vulnerability Management (Tenable.io)** | Vulnerability Mgmt | `Time-Limited Trial` | **$0** *(15–30 days)* | **Trial Only** *(15–30d)* | 15–30 day trial with `X-ApiKeys` support; **requires business email**. Paid starts ~$3,700/yr (100 assets). Local Nessus Essentials (16 IPs) lacks Tenable.io cloud APIs. `GET /session` deprecated (use `/server/status`). |
| 17 | **Microsoft Sentinel** | Cloud SIEM | `Time-Limited Trial` / `Paid/Enterprise Only` | **Azure CC required** *(31d <=10 GB/d free)* | **Conditional** *(CC -> PAYG)* | 31-day / 10 GB/day trial requires active **Azure subscription + credit card**; auto-bills PAYG after day 31 or >10 GB/day. ARM `api-version=2025-09-01`; KQL uses `api.loganalytics.azure.com/v1`. |
| 18 | **Check Point Harmony Email (Avanan)** | Email Security | `Time-Limited Trial` / `Paid/Enterprise Only` | **Business trial** *(14–30d)* | **Conditional** *(M365/Workspace req.)* | 14–30 day business trial requires connecting an active **Microsoft 365 or Google Workspace tenant** via cloud API installation. Commercial license is per-seat/year. |
| 19 | **Microsoft Defender XDR** | EDR / XDR | `Paid/Enterprise Only` | Paid subscription | **No** *(gated sandbox)* | M365 E5 Dev Sandbox is **no longer free for unaffiliated solo devs** — requires paid Visual Studio Pro/Ent, ISV Success, MAICPP, or Unified Support + billing account. Two distinct OAuth2 scopes (Graph vs `WindowsDefenderATP`). |
| 20 | **SentinelOne** | EDR / XDR | `Paid/Enterprise Only` | Commercial (~$70–$230+/ep/yr) | **No** *(sales PoC only)* | No permanent free tier or self-serve sandbox. 14–30 day evaluations provisioned only via SentinelOne sales or channel/MSSP partners. |
| 21 | **Recorded Future** | CTI / Threat Intel | `Paid/Enterprise Only` | Commercial (~$50k+/yr) | **No** *(enterprise only)* | No public free API tier or solo-dev sandbox for core threat intelligence. Validated via Pure-Rust contract mocks or BYOL token. |
| 22 | **KnowBe4 PhishER / KMSAT** | Email SOAR / Awareness | `Paid/Enterprise Only` | Commercial add-on | **No** *(sales PoC only)* | Paid SOAR add-on requiring baseline KMSAT subscription (broader APIs require Platinum/Diamond). No self-serve API sandbox. |
| 23 | **Palo Alto Cortex XDR** | EDR / XDR | `Paid/Enterprise Only` | Commercial PoC only | **No** *(sales PoC only)* | No public self-serve trial; sales/partner 30–60d PoC only. Full response/isolation/XQL APIs require **Pro** SKU. All endpoints are `POST` (`request_data`/`reply`); 10 req/s tenant cap. |
| 24 | **Wiz** | CNAPP / Cloud Security | `Paid/Enterprise Only` | Commercial (~$30k–$50k+/yr) | **No** *(enterprise PoV only)* | Zero self-serve or solo-dev tier. GraphQL `issuesV2`; `RESOLVED` is scan-managed (cannot be set manually); `REJECTED` requires `patch.note`. |
| 25 | **Proofpoint TAP** | Email Threat Forensics | `Paid/Enterprise Only` | Commercial / Partner | **No** *(enterprise only)* | No public solo-dev trial. `format=json` mandatory (default is `syslog`). Max **1 hr** window/call, **7-day** retention, **1,800 req/24h** SIEM cap. |

### All 16 Passive OSINT Feeds

| # | Feed (`osint.rs`) | Category | Tier | Solo-Dev Cost | Live E2E Possible Without Paying? | Key Gotchas / Limits (2025–2026) |
| :-: | :--- | :--- | :--- | :--- | :---: | :--- |
| 1 | **`shodan_internetdb`** | Passive IP Ports & CVEs | `Free Cloud/API` *(Zero-Key)* | **$0** | **Yes** | No key required; non-commercial fair use; weekly refresh; `404` means clean/unindexed (not an error). |
| 2 | **`nvd_epss`** | CVE EPSS + NVD CVSS | `Free Cloud/API` *(Zero-Key)* | **$0** | **Yes** | FIRST EPSS (~1,000 req/min) + NIST NVD 2.0 (**5 req/30s** zero-key; **50 req/30s** with optional free `apiKey` header). |
| 3 | **`cisa_kev`** | Exploited CVE Catalog | `Free Cloud/API` *(Zero-Key)* | **$0** | **Yes** | Public federal JSON feed (~1–2 MB); **cache locally** (6–24h TTL) rather than fetching per IOC. |
| 4 | **`crt_sh`** | Certificate Transparency | `Free Cloud/API` *(Zero-Key)* | **$0** | **Yes** | Free community PostgreSQL service with **no SLA**; expect occasional `429`/`502`/`503` or slow queries on broad domains. |
| 5 | **`rdap_bgp`** | ASN / BGP / RDAP | `Free Cloud/API` *(Zero-Key)* | **$0** | **Yes** | RIPEstat (max **8 concurrent req/IP**, pass `sourceapp=soclens`) + cached IANA RFC 9224 RDAP bootstrap (avoids `rdap.org` `302` redirects blocked by `redirect::Policy::none()`). |
| 6 | **`osv_dev`** | Open-Source Vulns *(replaces defunct `threatminer`)* | `Free Cloud/API` *(Zero-Key)* | **$0** | **Yes** | Zero key; replaces permanently defunct `threatminer`; HTTP/1.1 response cap 32 MiB; CVE/GHSA/PURL/commit queries. |
| 7 | **`virustotal`** | Multi-Engine IOC Intel | `Free Cloud/API` *(Free Key)* | **$0** | **Yes** | `x-apikey` header; **4 req/min**, **500 req/day**; strictly **non-commercial** on free key. |
| 8 | **`abuseipdb`** | IP Abuse Reputation | `Free Cloud/API` *(Free Key)* | **$0** | **Yes** | `Key` + `Accept: application/json` headers; **1,000 checks/day** (rolling 24h). |
| 9 | **`greynoise`** | Internet Scanner / RIOT | `Free Cloud/API` *(Free Key)* | **$0** | **Yes** *(w/ business email)* | Community v3 `key` header; **50 lookups/week** (shared with Visualizer UI). **Business/custom-domain email required** (Gmail/Outlook/Proton blocked). |
| 10 | **`urlscan`** | Passive URL / Domain Intel | `Free Cloud/API` *(Free Key)* | **$0** | **Yes** | `API-Key` header; search **30/min, 100/hr, 500/day**; result **20/min, 250/hr, 500/day** (UTC fixed windows). Use passive search/result only! |
| 11 | **`alienvault_otx`** | Community Threat Pulses | `Free Cloud/API` *(Free Key)* | **$0** | **Yes** | `X-OTX-API-KEY` header; **10,000 req/hour** authenticated (1,000 unauth); non-commercial free tier. |
| 12 | **`pulsedive`** | IOC Risk & Threat Feeds | `Free Cloud/API` *(Free Key)* | **$0** | **Yes** | Uses `?key=` **query parameter** on `indicator.php` (SOCLens redacts from logs!). **1 req/sec**, **50/day**, **500/month**. |
| 13 | **`threatfox`** | Malware C2 / IOC Feed | `Free Cloud/API` *(Free `abuse.ch` Key)* | **$0** | **Yes** | **Mandatory `Auth-Key`** header from `auth.abuse.ch` (2025+ enforcement; unauth returns `401`). Community fair use. |
| 14 | **`malwarebazaar`** | Malware Hash Intel | `Free Cloud/API` *(Free `abuse.ch` Key)* | **$0** | **Yes** | Uses the **same** `auth.abuse.ch` `Auth-Key` header; form-encoded `POST` (`query=get_info&hash=...`). |
| 15 | **`urlhaus`** | Malicious URL / Host Feed | `Free Cloud/API` *(Free `abuse.ch` Key)* | **$0** | **Yes** | Uses the **same** `auth.abuse.ch` `Auth-Key` header; form-encoded `POST`; dumps refresh every 5 min. |
| 16 | **`feodo_tracker`** | Botnet C2 IP Blocklist | `Free Cloud/API` *(Free `abuse.ch` Key)* | **$0** | **Yes** | Uses the **same** `auth.abuse.ch` `Auth-Key` header; cache JSON blocklist (`>= 5 min` TTL); may return `[]` after botnet takedowns. |

### All 5 PAM / Secret Manager Backends

| # | PAM Backend (`secret_provider`) | Category | Tier | Solo-Dev Cost | Live E2E Possible Without Paying? | Key Gotchas / Limits (2025–2026) |
| :-: | :--- | :--- | :--- | :--- | :---: | :--- |
| 1 | **HashiCorp Vault / OpenBao** (`hashicorp_vault`) | Self-Hosted Secret Vault | `Free Self-Hosted Docker` | **$0** | **Yes** | **OpenBao (MPL-2.0)** is an OSI-approved drop-in Vault-compatible fork (`openbao` Docker profile, port `8200`). Vault Community uses BSL 1.1. |
| 2 | **Bitwarden / Vaultwarden** (`bitwarden`) | Cloud / Local Secret Vault | `Free Cloud/API` / `Free Self-Hosted Docker` | **$0** | **Yes** | **Bitwarden Secrets Manager Free:** 2 users, 3 projects, 3 machine accounts, unlimited secrets. SOCLens `bitwarden` PAM calls local `bw serve` REST API (`GET /object/item/{id}`). Vaultwarden emulates Password Manager vaults (not Secrets Manager). |
| 3 | **Akeyless** (`akeyless`) | Cloud SaaS / Gateway PAM | `Free Cloud/API` | **$0** | **Yes** | Permanent **Akeyless Free Tier:** **500 static secrets**, **5 active clients/month**, 5 dynamic secrets, 5 rotated secrets, 5 RBAC roles, ~1,000 KMS tx/day. |
| 4 | **1Password Connect** (`onepassword_connect`) | Enterprise Secret Proxy | `Time-Limited Trial` | **$0** *(14 days)* | **Trial Only** *(14d)* | Connect Server requires **1Password Business** or **Enterprise** (not on Individual/Family). Evaluatable via 14-day Business trial. |
| 5 | **Delinea Secret Server** (`secret_server`) | Enterprise PAM | `Time-Limited Trial` | **$0** *(30 days)* | **Trial Only** *(30d)* | No permanent free tier. **30-day free trial** (Cloud or On-Prem, up to 10 users) includes full REST API; requires business registration. |

---

## Part 1 — Full-Featured Company Stack Setup (Step-by-Step Free Cloud Accounts)

These three platforms form the core enterprise SOC collaboration, escalation, and incident ticketing trio — and **all three offer $0 developer/free workspaces** you can wire directly into SOCLens v4.0 today.

---

### 1.1 ServiceNow Personal Developer Instance (PDI)

- **Official Developer Portal:** <https://developer.servicenow.com>
- **REST API Reference:** <https://developer.servicenow.com/dev.do#!/reference/api>
- **Solo-Dev Cost:** **$0** (no credit card required).

#### Step 1: Request Your Free PDI
1. Register a free ServiceNow ID at <https://developer.servicenow.com> and sign in.
2. Click **Request Instance** and select a current release family (e.g., **Xanadu**, **Yokohama**, or **Zurich**).
3. Wait 2–5 minutes for provisioning. Record your instance URL (`https://<instance>.service-now.com`), initial `admin` username, and local instance password from **`developer.servicenow.com` -> Manage Instance Password**.

#### Step 2: Choose Authentication (OAuth 2.0 Recommended vs. Scoped Basic Auth)

**Option A — OAuth 2.0 `client_credentials` (Recommended for SOCLens):**
1. Open your PDI (`https://<instance>.service-now.com`) as `admin`.
2. In the top filter navigator, type `sys_properties.list` and press Enter.
3. Search for (or create) boolean system property:
   - **Name:** `glide.oauth.inbound.client.credential.grant_type.enabled`
   - **Type:** `true | false`
   - **Value:** `true`
4. Create a dedicated least-privilege service user (`User Administration -> Users -> New`, e.g., `svc.soclens`), mark **Active = true** and **Web service access only = true**, and assign roles `itil` and `rest_api_explorer` (plus `cmdb_read` if restricting CMDB reads, and `sn_customerservice_agent` if using CSM Cases).
5. Navigate to **System OAuth -> Application Registry -> New -> Create an OAuth API endpoint for external clients**.
6. Set a name (e.g., `SOCLens Connector`), bind **OAuth Application User** to `svc.soclens`, save, and copy the **Client ID** and **Client Secret**.

**Option B — Scoped Service User with HTTP Basic Auth (Fastest Lab Setup):**
1. Create `svc.soclens` as in Option A step 4, set a strong generated password, and assign `itil` + `rest_api_explorer` (or use `admin` only inside your disposable PDI).
2. **CRITICAL PDI PASSWORD GOTCHA:** PDI REST Basic Auth (`admin` or any local PDI user) uses the **local PDI instance password** from **`developer.servicenow.com` -> Manage Instance Password** — **NOT** your `signon.servicenow.com` Developer Portal SSO password (which returns `401 Unauthorized` on `/api/now/table/*`).

#### Step 3: Critical PDI Lifecycle & Licensing Rules
> **WARNING — 10-Day Inactivity Reclamation Rule:**
> - **Short-Term Hibernation:** After a few hours of idle time, your PDI sleeps to conserve compute. All data is preserved; wake it via **developer.servicenow.com -> Manage -> Instance -> Wake Instance**.
> - **Permanent Reclamation (10 Days):** After **10 consecutive days** without valid interactive developer activity, ServiceNow **permanently wipes and reclaims your PDI**.
> - **CRITICAL TRAP:** Automated REST API polling or scheduled jobs **do NOT reliably reset the 10-day clock**. Log into <https://developer.servicenow.com> interactively at least once a week, and export any custom configurations via Update Sets or Source Control.

> **IMPORTANT — Supported Tables (ITSM `incident`, CSM `sn_customerservice_case`, Catalog `sc_req_item`, Paid SIR `sn_si_incident`):**
> - **ITSM Incident (`incident`) & Service Catalog RITM (`sc_req_item`):** Included out of the box on free PDIs alongside `cmdb_ci`, `sys_user`, `sys_user_group`, `sys_choice`, `sys_journal_field`, `sc_cat_item`, `item_option_new`, and `/api/now/attachment`.
> - **Customer Service Management Case (`sn_customerservice_case`):** Full CSM Case creation, listing, updates, and notes are supported in SOCLens (`customer_account`, `customer_contact`, `cmdb_model` product links). On a PDI, activate the **Customer Service Management** plugin via **System Definition -> Plugins** if `sn_customerservice_case` is not yet installed.
> - **Security Incident Response (`sn_si_incident`)** (NIST/SANS states `"10"` Draft, `"16"` Analysis, `"18"` Contain, `"19"` Eradicate, `"20"` Recover, `"100"` Review, `"3"` Closed, `"7"` Cancelled) is a **commercial ServiceNow Store application** and is **NOT entitled for free on PDIs**. Set `servicenow_table` to `incident`, `sn_customerservice_case`, or `sc_req_item` against your PDI; SOCLens validates `sn_si_incident` via Pure-Rust contract mocks (or against a licensed enterprise/partner sub-prod instance).
> - **Journal Field Trap:** `work_notes` and `comments` always return `""` on `GET /api/now/table/incident` — SOCLens reads historical notes from `GET /api/now/table/sys_journal_field?sysparm_query=element_id={sys_id}^elementINwork_notes,comments^ORDERBYsys_created_on`.

#### Live Hydration & One-Click Escalate to SNOW & Close Workflow
- **Live SNOW Hydration:** The Queue escalation modal dynamically hydrates live reference data from your instance over the Table & Service Catalog APIs: **Accounts** (`customer_account` / `core_company`), **Contacts** (`customer_contact` / `sys_user`), **Products** (`cmdb_model`), **Assignment Groups** (`sys_user_group`), **Assignees** (`sys_user`), **Configuration Items** (`cmdb_ci`), **Service Catalog Items & Catalog Variables** (`sc_cat_item` / `item_option_new`), and table-scoped **`sys_choice` categories & subcategories** (including dependent subcategory choices).
- **One-Click Escalate to SNOW & Close:** From any Queue alert, analysts can create a ServiceNow **Incident** (`incident`), **CSM Case** (`sn_customerservice_case`), or **Service Catalog RITM** (`sc_req_item`) and optionally close/dispose the source alert in one workflow. When source closeout is enabled, SOCLens formats the source closeout comment as `{AI Description}. Escalated via {NUMBER}` (enforcing explicit confirmation before ticket creation for high-impact dispositions such as MISP `false_positive`, Wiz `rejected`, or Check Point `false_positive`).

#### Step 4: Verify Live Connectivity
```bash
# Option A: Test OAuth 2.0 client_credentials token exchange
curl -sS -X POST "${SOCLENS_E2E_SERVICENOW_URL}/oauth_token.do" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -H "Accept: application/json" \
  --data-urlencode "grant_type=client_credentials" \
  --data-urlencode "client_id=${SOCLENS_E2E_SERVICENOW_CLIENT_ID}" \
  --data-urlencode "client_secret=${SOCLENS_E2E_SERVICENOW_CLIENT_SECRET}"

# Option B: Test Basic Auth against ITSM incident table (pass credentials via env vars, never shell history)
curl -sS --user "${SOCLENS_E2E_SERVICENOW_USERNAME}:${SOCLENS_E2E_SERVICENOW_PASSWORD}" \
  -H "Accept: application/json" \
  "${SOCLENS_E2E_SERVICENOW_URL}/api/now/table/incident?sysparm_limit=5&sysparm_exclude_reference_link=true"
```

#### Step 5: Exact SOCLens Setting Keys & E2E Environment Variables

| SOCLens Setting Key (`category: "servicenow"`) | Secret? | Example / Default | Live E2E Env Var (Opt-In) |
| :--- | :---: | :--- | :--- |
| `servicenow_instance_url` | No | `https://<instance>.service-now.com` | `SOCLENS_E2E_SERVICENOW_URL` |
| `servicenow_auth_mode` | No | `oauth2_client_credentials` \| `basic` \| `oauth2_password` | `SOCLENS_E2E_SERVICENOW_AUTH_MODE` |
| `servicenow_username` | No | `svc.soclens` | `SOCLENS_E2E_SERVICENOW_USERNAME` |
| `servicenow_password` | **Yes** | *(OS Keyring / Local Vault; for PDI Basic Auth use Manage Instance Password)* | `SOCLENS_E2E_SERVICENOW_PASSWORD` |
| `servicenow_client_id` | No | `<oauth-client-id>` | `SOCLENS_E2E_SERVICENOW_CLIENT_ID` |
| `servicenow_client_secret` | **Yes** | *(OS Keyring / Local Vault)* | `SOCLENS_E2E_SERVICENOW_CLIENT_SECRET` |
| `servicenow_table` | No | `incident` \| `sn_customerservice_case` \| `sc_req_item` \| `sn_si_incident` | `SOCLENS_E2E_SERVICENOW_TABLE` |
| `servicenow_default_assignment_group` | No | *(Optional default assignment group `sys_id` or name)* | — |
| `servicenow_default_category` | No | *(Optional default category value for new cases/incidents)* | — |
| `servicenow_verify_ssl` | No | `true` | `SOCLENS_E2E_SERVICENOW_VERIFY_SSL` |
| `servicenow_enabled` | No | `true` *(default `false`)* | — |
| `auto_servicenow_learning_enabled` | No | `false` *(opt-in background knowledge)* | — |

---

### 1.2 Everbridge xMatters Free Tier

- **Official Signup URL:** <https://www.xmatters.com/pricing> (select the **Free** plan)
- **REST API Reference (`xmAPI`):** <https://help.xmatters.com/xmAPI/> (plus live tenant spec at `https://{company}.xmatters.com/api/xm/1/support`)
- **Solo-Dev Cost:** **$0** permanent Free tier (no credit card required).

#### Step 1: Provision Free Tenant & Understand 2025–2026 Limits
1. Sign up at <https://www.xmatters.com/pricing> -> **Free** to receive `https://{company}.xmatters.com` *(regional hosts: `na1.xmatters.com`, `eu1.xmatters.com`, `au1.xmatters.com`)*.
2. **Current Free Plan Limits:**
   - Maximum **5 users** *(reduced from the historical 10-user cap)*.
   - Notification channels: **Email and xMatters mobile app push notifications only** *(SMS and voice phone calls require a paid plan)*.
   - Includes full REST API (`xmAPI`), on-call scheduling, groups/shifts, and Flow Designer HTTP triggers.
3. Create at least one on-call group (e.g., `SOC-OnCall`) under **Groups** with a 24x7 shift containing your test user so `/on-call` returns live shift data.

#### Step 2: Create an API Key (Recommended) or OAuth 2.0 Client

**Option A — API Key via HTTP Basic Auth (Recommended):**
1. Sign into `https://{company}.xmatters.com`.
2. Click your profile icon -> **User Profile** -> **API Keys** -> **Generate API Key**.
3. Copy both the **API Key** and **API Secret** immediately (secret is shown once).
4. Ensure your user holds the **REST Web Service User** role (plus group/incident roles; missing roles return `403 Forbidden`).
5. **CRITICAL AUTH FORMAT:** HTTP Basic Auth username **MUST** be prefixed with `x-api-key-`:
   - Username: `x-api-key-<API_KEY>`
   - Password: `<API_SECRET>`

**Option B — OAuth 2.0 Bearer Token (`/api/xm/1/oauth2/token`):**
1. Navigate to **Workflows -> OAuth** in xMatters to retrieve your tenant `CLIENT_ID`.
2. Obtain a token via `POST https://{company}.xmatters.com/api/xm/1/oauth2/token` (`application/x-www-form-urlencoded`, `grant_type=password&client_id=...&username=...&password=...`, `expires_in: 899`s, supports `grant_type=refresh_token`).

#### Step 3: Create a Flow Designer HTTP Trigger URL (For Alert Triggering)
> **CRITICAL API DISTINCTION:** `POST /api/xm/1/events` **only modifies the status** (`ACTIVE`, `SUSPENDED`, `TERMINATED`) of an **existing** event — it does **NOT** trigger a brand-new alert! To trigger a new alert from SOCLens, configure a Flow Designer HTTP Trigger:

1. Go to **Workflows -> Create -> Custom Workflow** -> open **Flow Designer**.
2. Drag an **HTTP Trigger** onto the canvas, configure authentication as **Basic / API Key** or **OAuth** (avoid unauthenticated URLs or `?apiKey=` query strings so credentials never leak into URLs/logs!), and connect it to a **Create Alert** or **Initiate Incident** step.
3. Copy the generated trigger URL:
   `https://{company}.xmatters.com/api/integration/1/functions/{trigger-uuid}/triggers`
4. Treat this URL as a **secret** (SOCLens marks `xmatters_flow_trigger_url` as `secret: true`).

#### Step 4: Verify Live Connectivity (Note Singular `/on-call`!)
```bash
# CRITICAL: Endpoint is SINGULAR /api/xm/1/on-call (NOT /on-calls!)
curl -sS --user "x-api-key-${SOCLENS_E2E_XMATTERS_API_KEY}:${SOCLENS_E2E_XMATTERS_API_SECRET}" \
  -H "Accept: application/json" \
  "${SOCLENS_E2E_XMATTERS_BASE_URL}/on-call?groups=SOC-OnCall&embed=shift,members.owner&membersPerShift=3"

# Verify people + email devices (emailAddress lives inside embedded devices, not root Person!)
curl -sS --user "x-api-key-${SOCLENS_E2E_XMATTERS_API_KEY}:${SOCLENS_E2E_XMATTERS_API_SECRET}" \
  -H "Accept: application/json" \
  "${SOCLENS_E2E_XMATTERS_BASE_URL}/people?embed=devices,roles&limit=10"
```

#### Step 5: Exact SOCLens Setting Keys & E2E Environment Variables

| SOCLens Setting Key (`category: "xmatters"`) | Secret? | Example / Default | Live E2E Env Var (Opt-In) |
| :--- | :---: | :--- | :--- |
| `xmatters_base_url` | No | `https://<company>.xmatters.com/api/xm/1` | `SOCLENS_E2E_XMATTERS_BASE_URL` |
| `xmatters_auth_mode` | No | `api_key` \| `basic` \| `oauth2` | `SOCLENS_E2E_XMATTERS_AUTH_MODE` |
| `xmatters_api_key` | **Yes** | `<raw-api-key>` *(SOCLens adds `x-api-key-` prefix)* | `SOCLENS_E2E_XMATTERS_API_KEY` |
| `xmatters_api_secret` | **Yes** | `<api-secret>` | `SOCLENS_E2E_XMATTERS_API_SECRET` |
| `xmatters_username` | No | *(Basic or OAuth2 mode only)* | `SOCLENS_E2E_XMATTERS_USERNAME` |
| `xmatters_password` | **Yes** | *(Basic or OAuth2 mode only)* | `SOCLENS_E2E_XMATTERS_PASSWORD` |
| `xmatters_client_id` | No | *(OAuth2 mode only, from Workflows -> OAuth)* | `SOCLENS_E2E_XMATTERS_CLIENT_ID` |
| `xmatters_flow_trigger_url` | **Yes** | `https://<company>.xmatters.com/api/integration/1/functions/<uuid>/triggers` | `SOCLENS_E2E_XMATTERS_FLOW_TRIGGER_URL` |
| `xmatters_default_group` | No | `SOC-OnCall` | `SOCLENS_E2E_XMATTERS_DEFAULT_GROUP` |
| `xmatters_verify_ssl` | No | `true` | `SOCLENS_E2E_XMATTERS_VERIFY_SSL` |
| `xmatters_enabled` | No | `true` *(default `false`)* | — |
| `auto_xmatters_learning_enabled` | No | `false` | — |

---

### 1.3 Slack Free Workspace & Internal App (Outbound Web API Only)

- **Create Free Workspace:** <https://slack.com/create>
- **App Management Portal:** <https://api.slack.com/apps>
- **Web API Methods Reference:** <https://docs.slack.dev/reference/methods>
- **Solo-Dev Cost:** **$0** permanent Free workspace (no credit card required).

> **SOCLens Zero-Webserver Architecture:** SOCLens uses Slack's **outbound Web API (`https://slack.com/api/*`) strictly over HTTPS** with a **Bot User OAuth Token (`xoxb-...`) only** — no `xoxp-` user OAuth token, no `xapp-` Socket Mode / app-level token, no Slack Events API callback server, and no open listening ports.

#### Step 1: Create a Free Slack Workspace
1. Open <https://slack.com/create> with any email address and create a dedicated dev workspace (e.g., `SOCLens Dev Lab`).
2. Create a test channel (e.g., `#soc-alerts-dev`) and copy its **Channel ID** (right-click channel -> **View channel details** -> scroll to bottom, e.g., `C0123456789`).
3. **Free Plan Constraints:** Only the **most recent 90 days** of messages/files are visible (purged after 1 year), and workspaces are capped at **10 installed apps/custom integrations**.

#### Step 2: Create an Internal App & Configure Exact Bot Token Scopes
1. Navigate to <https://api.slack.com/apps> -> **Create New App** -> **From scratch**.
2. Name the app (e.g., `SOCLens Dev`) and select your Free workspace.
3. Open **OAuth & Permissions** -> **Scopes -> Bot Token Scopes** and add these **exact 10 required scopes**:
   - `channels:read` — list public channels (`conversations.list`)
   - `groups:read` — list private channels (`conversations.list`)
   - `channels:history` — read public channel messages & threads (`conversations.history`, `conversations.replies`)
   - `groups:history` — read private channel messages & threads (`conversations.history`, `conversations.replies`)
   - `chat:write` — post Block Kit triage alerts & thread replies (`chat.postMessage`)
   - `channels:manage` — create public incident war rooms, invite responders, set topic (`conversations.create`, `conversations.invite`, `conversations.setTopic`)
   - `groups:write` — create private incident war rooms, invite responders, set topic
   - `users:read` — resolve analyst profile info (`users.info`)
   - `users:read.email` — look up responders by email (`users.lookupByEmail`)
   - `reactions:write` — acknowledge triaged alerts with emoji reactions (`reactions.add`)
   - *(Optional additions: `chat:write.public` to post to unjoined public channels; `im:read`, `im:history`, `mpim:read`, `mpim:history` for DM inspection.)*
4. Click **Install to Workspace** -> **Allow** -> copy the **Bot User OAuth Token** (`xoxb-<your-bot-token>`).
   - *Reminder:* Any time you add or change scopes later, click **Reinstall to Workspace** before new scopes take effect.
5. In Slack, invite the bot into your test channel(s): `/invite @SOCLens Dev` (required for `conversations.history`, `conversations.invite`, and `conversations.setTopic`).

#### Step 3: *(Optional)* Incoming Webhook Fallback
1. In your Slack App settings, open **Incoming Webhooks** -> toggle **Activate Incoming Webhooks** On -> **Add New Webhook to Workspace**.
2. Select a channel and copy the webhook URL (`https://hooks.slack.com/services/<WORKSPACE_ID>/<BOT_ID>/<SECRET>`).
3. Treat this URL as a secret credential. Note that webhooks are **write-only** to a single pre-bound channel and return plain-text `ok` (not JSON).

#### Step 4: CRITICAL May 2025 Slack Rate-Limit Policy
> **IMPORTANT — Keep Your App Internal / Single-Workspace!**
> Effective **May 29, 2025**, Slack throttled commercially distributed **non-Marketplace** apps down to **Tier 1 (1 request/minute, max 15 messages per call)** on `conversations.history` and `conversations.replies`.
> **Internal single-workspace apps** (do **NOT** enable **Manage Distribution -> Public Distribution**) retain full **Tier 3 (50+ requests/minute)** limits! Also remember Slack returns HTTP `200 OK` with `{"ok": false, "error": "..."}` for application-level errors and HTTP `429` with `Retry-After` on rate limits.

#### Step 5: Verify Live Connectivity
```bash
# Verify bot token identity (auth.test)
curl -sS -X POST "https://slack.com/api/auth.test" \
  -H "Authorization: Bearer ${SOCLENS_E2E_SLACK_BOT_TOKEN}"

# List channels visible to the bot
curl -sS "https://slack.com/api/conversations.list?types=public_channel,private_channel&exclude_archived=true&limit=20" \
  -H "Authorization: Bearer ${SOCLENS_E2E_SLACK_BOT_TOKEN}"
```

#### Step 6: Exact SOCLens Setting Keys & E2E Environment Variables

| SOCLens Setting Key (`category: "slack"`) | Secret? | Example / Default | Live E2E Env Var (Opt-In) |
| :--- | :---: | :--- | :--- |
| `slack_bot_token` | **Yes** | `xoxb-<your-bot-token>` | `SOCLENS_E2E_SLACK_BOT_TOKEN` |
| `slack_webhook_url` | **Yes** | *(Optional Incoming Webhook fallback)* | `SOCLENS_E2E_SLACK_WEBHOOK_URL` |
| `slack_alert_channel_id` | No | `C0123456789` | `SOCLENS_E2E_SLACK_ALERT_CHANNEL_ID` |
| `slack_default_escalation_channel_id` | No | `C0123456789` | `SOCLENS_E2E_SLACK_ESCALATION_CHANNEL_ID` |
| `slack_war_room_prefix` | No | `inc-` *(lowercase, `<= 80` chars total)* | — |
| `slack_api_base_url` | No | `https://slack.com/api` | — |
| `slack_verify_ssl` | No | `true` | `SOCLENS_E2E_SLACK_VERIFY_SSL` |
| `slack_enabled` | No | `true` *(default `false`)* | — |
| `auto_slack_learning_enabled` | No | `false` | — |

---

## Part 2 — Free Cloud Cybersecurity & PAM Accounts for Solo Devs

All services below provide permanent **$0** developer/free tiers usable directly for live SOCLens integration testing.

---

### 2.1 Jira Cloud Free

- **Signup URL:** <https://www.atlassian.com/software/jira/free>
- **API Token Management:** <https://id.atlassian.com/manage-profile/security/api-tokens>
- **REST API v3 Docs:** <https://developer.atlassian.com/cloud/jira/platform/rest/v3/intro/>
- **Limits:** Permanent free tier for **up to 10 users**, 2 GB storage, no credit card required.

#### Step-by-Step Setup
1. Sign up at <https://www.atlassian.com/software/jira/free> to provision `https://<site>.atlassian.net`.
2. Create a team-managed project (e.g., project key `SEC`, issue type `Task`).
3. Visit <https://id.atlassian.com/manage-profile/security/api-tokens> -> **Create API token** -> copy the token immediately.
4. Authenticate via HTTP Basic Auth (`<your-atlassian-email>:<api-token>`).

#### Critical 2025–2026 Breaking Changes (`CHANGE-2046`)
- **Removed `/rest/api/3/search`:** SOCLens uses **`POST /rest/api/3/search/jql`** (and `GET /rest/api/3/search/jql`).
- **Bounded JQL Required:** `/rest/api/3/search/jql` rejects unbounded queries (empty JQL or bare `ORDER BY updated DESC` without a scope/project/date predicate) with `400 Bad Request`. SOCLens defaults `jira_jql_filter` to **`updated >= -30d ORDER BY updated DESC`** (or scope further, e.g. `project = SEC AND updated >= -30d ORDER BY updated DESC`).
- **Explicit `fields` & Cursor Pagination:** `/search/jql` returns only IDs/keys unless `fields` is specified (`maxResults <= 100`), and paginates exclusively via `nextPageToken` + `isLast` (no `startAt` or `total`).
- **ADF & Transitions:** Descriptions and comments require Atlassian Document Format (ADF) JSON; `POST /rest/api/3/issue/{key}/transitions` returns **`204 No Content`** (empty body).

#### Verification & SOCLens Setting Keys
```bash
curl -sS --user "${SOCLENS_E2E_JIRA_EMAIL}:${SOCLENS_E2E_JIRA_API_TOKEN}" \
  -H "Accept: application/json" \
  "${SOCLENS_E2E_JIRA_BASE_URL}/rest/api/3/myself"
```
- **SOCLens Settings (`category: "jira_cloud"`):** `jira_base_url` (`https://<site>.atlassian.net`), `jira_email`, `jira_api_token` *(secret)*, `jira_project_key` (`SEC`), `jira_issue_type` (`Task`), `jira_jql_filter` (`updated >= -30d ORDER BY updated DESC`), `jira_verify_ssl` (`true`), `jira_enabled`.

---

### 2.2 Okta Integrator Free Plan

- **Signup URL:** <https://developer.okta.com/signup/> *(select Workforce Identity / Integrator Free Plan)*
- **Management API Reference:** <https://developer.okta.com/docs/api/>
- **Limits:** Permanent free tier (replaced the prior Okta Developer Edition) with **up to 10 active users** and full Okta Identity Engine (OIE) features (SSO, Universal Directory, Adaptive MFA, Lifecycle Management, System Log).

#### Critical Eligibility & Lifecycle Requirements
1. **Business / Custom-Domain Email Required:** Consumer webmail providers (`gmail.com`, `yahoo.com`, etc.) are blocked — use a custom domain email.
2. **Mandatory Okta Verify MFA on First Admin Login:** On your very first login to the Okta Admin Console, Okta forces immediate **Okta Verify** mobile MFA enrollment before letting you view settings. Have the **Okta Verify** app ready on your phone, and create a **second backup Super Administrator** right after login so you are never locked out (if locked out of a free org, Okta recommends creating a fresh org with email sub-addressing such as `dev+okta2@yourdomain.example`).
3. **90-Day Inactivity Auto-Deactivation Rule:** Free orgs are **automatically deactivated after 90 consecutive days of inactivity** *(shortened from 180 days)* unless an app is submitted to the Okta Integration Network (OIN) or active user logins occur within every 90-day window.

#### Creating an SSWS API Token (Quick Lab Setup)
1. Sign into your Okta Admin Console (`https://<your-org>-admin.okta.com`).
2. Go to **Security -> API -> Tokens -> Create Token**.
3. Name it (e.g., `SOCLens Dev Token`), click **Create Token**, and copy it immediately (shown once).
4. **Lifespan & Production Note:** SSWS tokens inherit the creating admin's privileges and **expire permanently after 30 days of non-use** (auto-renewing on every successful API call). For enterprise production, Okta recommends scoped OAuth 2.0 `private_key_jwt` tokens (`okta.logs.read`, `okta.users.read`, `okta.users.manage`).

#### Verification & SOCLens Setting Keys
```bash
# Query Okta System Log (cursor pagination via HTTP Link rel="next" header)
curl -sS "${SOCLENS_E2E_OKTA_DOMAIN_URL}/api/v1/logs?limit=5" \
  -H "Authorization: SSWS ${SOCLENS_E2E_OKTA_API_TOKEN}" \
  -H "Accept: application/json"
```
- **SOCLens Settings (`category: "okta"`):** `okta_domain_url` (`https://<your-org>.okta.com`), `okta_api_token` *(secret)*, `okta_verify_ssl` (`true`), `okta_enabled`.
- *Safety Note:* Test `DELETE /api/v1/users/{id}/sessions?oauthTokens=true` (`204`) and `POST /api/v1/users/{id}/lifecycle/suspend` **only** on a dedicated throwaway non-admin test user — never your sole Super Admin!

---

### 2.3 Cloudflare Free Tier

- **Signup URL:** <https://dash.cloudflare.com/sign-up>
- **API v4 & GraphQL Docs:** <https://developers.cloudflare.com/api/> & <https://developers.cloudflare.com/analytics/graphql-api/>
- **Limits:** **$0** Free plan (no credit card required).

#### Step-by-Step Setup
1. Create a free account at <https://dash.cloudflare.com/sign-up>.
2. **Zone Setup:**
   - To test **zone-level GraphQL security events** (`firewallEventsAdaptive`) and **zone IP Access Rules**, onboard any owned domain onto the **Free plan** and copy its **Zone ID** and **Account ID** from the zone **Overview** right sidebar.
   - Even without a domain, `GET /client/v4/user/tokens/verify` and account-level IP Access Rules (`/accounts/{account_id}/firewall/access_rules/rules`) work immediately.
3. **Create a Least-Privilege Custom API Token:**
   - Open **My Profile -> API Tokens -> Create Token -> Create Custom Token**.
   - Grant exact permissions:
     - **`Zone` -> `Analytics` -> `Read`** *(required for GraphQL `firewallEventsAdaptive`; omitting causes a GraphQL `authz` error)*
     - **`Zone` -> `Firewall Services` -> `Edit`** *(or `Read` for read-only testing of IP Access Rules)*
     - *(Optional for account-level rules: **`Account` -> `Account Firewall Access Rules` -> `Edit`**)*
   - Scope **Zone Resources** strictly to your single test zone, create the token, and copy it.

#### Key Cloudflare Free API Notes
- **GraphQL `firewallEventsAdaptive`:** Available on **all plans (including Free)** with up to **31 days** of retention (Free-plan events are sampled with tighter query windows). Endpoint: `POST https://api.cloudflare.com/client/v4/graphql`.
- **IP Access Rules Enum Gotchas:** Valid `mode` values are `block`, `whitelist` *(NOT `allow`!)*, `challenge`, `js_challenge`, `managed_challenge`. Blocking by `country` via IP Access Rules is **Enterprise-only** (use Cloudflare's 5 free WAF Custom Rules for country filtering on Free).

#### Verification & SOCLens Setting Keys
```bash
curl -sS "https://api.cloudflare.com/client/v4/user/tokens/verify" \
  -H "Authorization: Bearer ${SOCLENS_E2E_CLOUDFLARE_API_TOKEN}"
```
- **SOCLens Settings (`category: "cloudflare"`):** `cloudflare_api_token` *(secret)*, `cloudflare_zone_id`, `cloudflare_account_id`, `cloudflare_api_base_url` (`https://api.cloudflare.com/client/v4`), `cloudflare_verify_ssl` (`true`), `cloudflare_enabled`.

---

### 2.4 GitHub Security API (Public Sandbox Repo)

- **Signup / Console:** <https://github.com>
- **REST API Docs:** <https://docs.github.com/en/rest/dependabot/alerts>, <https://docs.github.com/en/rest/code-scanning/code-scanning>, <https://docs.github.com/en/rest/secret-scanning/secret-scanning>
- **Limits:** **$0** — Dependabot Alerts, Code Scanning (CodeQL), and Secret Scanning are **100% free on public repositories** (no GitHub Advanced Security license needed!).

#### Step-by-Step Setup
1. Create a dedicated **public** throwaway sandbox repository (e.g., `github.com/<your-handle>/soclens-security-sandbox`).
2. Open the repo's **Settings -> Code security** and enable:
   - **Dependency graph** + **Dependabot alerts**
   - **Code scanning** (click **Set up -> Default** to enable CodeQL)
   - **Secret scanning** *(NEVER commit real secrets! Use only synthetic unprivileged test fixtures if exercising secret alerts)*
3. Create a **Fine-Grained Personal Access Token (PAT):**
   - Go to **GitHub Settings -> Developer settings -> Personal access tokens -> Fine-grained tokens -> Generate new token**.
   - Under **Repository access**, select **Only select repositories** -> pick your sandbox repo.
   - Under **Repository permissions**, set:
     - **Dependabot alerts:** `Read and write` *(or `Read-only` for read-only smoke tests)*
     - **Code scanning alerts:** `Read and write` *(or `Read-only`)*
     - **Secret scanning alerts:** `Read and write` *(or `Read-only`)*

#### Key API Gotchas (2025–2026)
- Always send `Accept: application/vnd.github+json` and `X-GitHub-Api-Version: 2022-11-28`.
- **Cursor Pagination:** GitHub **removed** offset `page`/`first`/`last` on Dependabot alerts; paginate via `per_page` (max 100), `after`/`before`, and HTTP `Link` (`rel="next"`).
- **Distinct `PATCH` State/Reason Enums:**
  - Dependabot: `state: "dismissed"`, `dismissed_reason` in `fix_started | inaccurate | no_bandwidth | not_used | tolerable_risk`.
  - Code Scanning: `state: "dismissed"`, `dismissed_reason` in `"false positive" | "won't fix" | "used in tests"` *(spaces & apostrophe — NOT snake_case!)*.
  - Secret Scanning: `state: "resolved"` *(NOT `"dismissed"`!)*, `resolution` in `false_positive | wont_fix | revoked | used_in_tests`.

#### Verification & SOCLens Setting Keys
```bash
curl -sS \
  -H "Accept: application/vnd.github+json" \
  -H "Authorization: Bearer ${SOCLENS_E2E_GITHUB_TOKEN}" \
  -H "X-GitHub-Api-Version: 2022-11-28" \
  "https://api.github.com/repos/${SOCLENS_E2E_GITHUB_OWNER}/${SOCLENS_E2E_GITHUB_REPO}/dependabot/alerts?per_page=10"
```
- **SOCLens Settings (`category: "github_security"`):** `github_api_base_url` (`https://api.github.com`), `github_token` *(secret)*, `github_owner`, `github_repo`, `github_verify_ssl` (`true`), `github_enabled`.

---

### 2.5 Akeyless Free Tier (PAM)

- **Signup / Console URL:** <https://console.akeyless.io>
- **SaaS API Base URL:** `https://api.akeyless.io`
- **Free Tier Limits (Permanent):** **500 static secrets**, **5 active clients/month**, **5 dynamic secrets**, **5 rotated secrets**, **5 RBAC access roles**, 1 SSH + 1 TLS certificate issuer, ~**1,000 KMS transactions/day**.

#### Step-by-Step Setup
1. Sign up at <https://console.akeyless.io> (corporate/custom-domain email recommended) and verify your inbox.
2. Create a test static secret (e.g., `/soclens-dev/demo-secret`).
3. Navigate to **Users & Auth Methods -> New -> API Key** -> create an API Key auth method and copy its **Access ID** (`p-...`) and **Access Key** (`s-...`).
4. Bind that Auth Method to an **Access Role** granting `Read` permission on `/soclens-dev/*`.
5. Exchange your Access ID & Access Key for an API token via `POST https://api.akeyless.io/auth`:
   ```bash
   curl -sS -X POST "https://api.akeyless.io/auth" \
     -H "Content-Type: application/json" \
     -d "{\"access-id\":\"${AKEYLESS_ACCESS_ID}\",\"access-key\":\"${AKEYLESS_ACCESS_KEY}\",\"access-type\":\"access_key\"}"
   ```
   *(Or deploy a local self-hosted Akeyless Gateway and point `akeyless_url` at your Gateway URL.)*
6. **SOCLens Settings (`category: "secret_manager"`):** `secret_provider = "akeyless"`, `akeyless_url = "https://api.akeyless.io"`, `akeyless_token = "<token>"` *(secret)*, `vault_secret_map`. SOCLens fetches secrets via `POST {akeyless_url}/get-secret-value`.

---

### 2.6 Bitwarden Secrets Manager Free Tier & `bw serve` (PAM)

- **Bitwarden Secrets Manager Free Signup:** <https://bitwarden.com/products/secrets-manager/>
- **Free Limits:** Up to **2 users**, **3 projects**, **3 machine accounts**, and **unlimited secrets** — $0 forever.
- **How SOCLens Connects (`secret_provider = "bitwarden"`):** SOCLens's `bitwarden` PAM adapter calls the local **Bitwarden CLI REST server** (`bw serve --hostname 127.0.0.1 --port 8087`) via `GET {bitwarden_url}/object/item/{item_id}` with `Authorization: Bearer <token>` (keeping your master decryption local to `127.0.0.1`).
- **Self-Hosted Alternative:** **Vaultwarden** (GPL-3.0, lightweight Rust server) can be self-hosted free in Docker for Password Manager vaults paired with `bw serve` *(note: Vaultwarden emulates Bitwarden Password Manager vaults, not Bitwarden Secrets Manager machine-account APIs)*.
- **SOCLens Settings (`category: "secret_manager"`):** `secret_provider = "bitwarden"`, `bitwarden_url = "http://127.0.0.1:8087"`, `bitwarden_token` *(secret)*, `vault_secret_map`.

---

## Part 3 — All 16 Passive OSINT Feeds (Zero-Key + Free-Key Setup & Limits)

SOCLens v4.0 enriches public IOCs (IPv4/IPv6, Domain, URL, File Hash, CVE) across **16 passive OSINT feeds**. Before any external request leaves your machine, `validate_external_ioc_target` **blocks** RFC 1918 private IPs (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), loopback (`127.0.0.0/8`, `::1`), link-local (`169.254.0.0/16`), CGNAT (`100.64.0.0/10`), and RFC 5737 documentation IPs (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) so internal addresses are never leaked externally.

### 3.1 Zero-Key Feeds (6 Feeds — Work Immediately Out of the Box)

| Feed | IOC Types | Verified Endpoint(s) | Rate Limit / Caching & Notes |
| :--- | :--- | :--- | :--- |
| **`shodan_internetdb`** | Public IPv4 | `GET https://internetdb.shodan.io/{ip}` | Generous fair-use (non-commercial); weekly refresh; `404` = clean/unindexed (not an error). Docs: <https://internetdb.shodan.io/> |
| **`nvd_epss`** | CVE | `GET https://api.first.org/data/v1/epss?cve={cve}`<br>`GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve}` | FIRST EPSS: ~1,000 req/min. NVD 2.0: **5 req / rolling 30s** zero-key (sleep >= 6s), or **50 req / rolling 30s** with an optional free `apiKey` header from <https://nvd.nist.gov/developers/request-an-api-key> (activate email link within 7 days). |
| **`cisa_kev`** | CVE | `GET https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | Public US federal CDN JSON (~1–2 MB); **cache locally (6–24h TTL)** instead of downloading on every CVE lookup. Docs: <https://www.cisa.gov/known-exploited-vulnerabilities-catalog> |
| **`crt_sh`** | Domain | `GET https://crt.sh/?q={domain}&output=json` | Community PostgreSQL CT search with **no SLA**; heavy/wildcard queries can return `429`, `502`/`503`, or slow timeouts — always enforce timeouts and response byte limits. Docs: <https://crt.sh/> |
| **`rdap_bgp`** | IP, Domain, ASN | `GET https://stat.ripe.net/data/network-info/data.json?resource={ip}&sourceapp=soclens`<br>`.../prefix-overview/data.json`, `.../as-overview/data.json`<br>IANA Bootstrap: `https://data.iana.org/rdap/{ipv4\|ipv6\|asn\|dns}.json` | RIPEstat: max **8 concurrent req/IP**, pass `sourceapp=soclens`. **Redirect Note:** `rdap.org` returns `302 Found`, which SOCLens blocks under `redirect::Policy::none()`; use RIPEstat + cached IANA RFC 9224 bootstrap JSON directly. Docs: <https://stat.ripe.net/docs/02.data-api/> |
| **`osv_dev`** | CVE, GHSA, Package PURL, Commit | `GET https://api.osv.dev/v1/vulns/{id}`<br>`POST https://api.osv.dev/v1/query` & `/v1/querybatch` | **Replaces permanently defunct `threatminer`!** Zero key; no strict fixed quota (DoS protection only; HTTP/1.1 response cap 32 MiB). Docs: <https://google.github.io/osv.dev/api/> |

### 3.2 Free-Key Individual Feeds (6 Feeds)

| Feed | Free Signup URL | Auth Header / Param | Exact Free Rate Limits & Licensing Rules | SOCLens Setting Key (`category: "osint"`) |
| :--- | :--- | :--- | :--- | :--- |
| **`virustotal`** | <https://www.virustotal.com/gui/join-us> *(Profile -> API Key)* | `x-apikey: <KEY>` | **4 req/min**, **500 req/day**. Strictly **non-commercial** use on public free key. Passive reads only (`ip_addresses`, `domains`, `files`, `urls/{unpadded-b64url}`). | `virustotal_api_key` |
| **`abuseipdb`** | <https://www.abuseipdb.com/register> *(Account -> API -> Create Key)* | `Key: <KEY>` + `Accept: application/json` | **1,000 checks/day** (rolling 24h) on `GET /api/v2/check`. | `abuseipdb_api_key` |
| **`greynoise`** | <https://viz.greynoise.io/signup> | `key: <KEY>` | **50 lookups/week** (shared between Community API `/v3/community/{ip}` and Visualizer UI). **CRITICAL: Business / custom-domain email required** — `gmail.com`, `outlook.com`, `proton.me`, `icloud.com` are blocked! | `greynoise_api_key` |
| **`urlscan`** | <https://urlscan.io/user/signup> *(Settings -> API Keys)* | `API-Key: <KEY>` | Fixed UTC windows: `search` **30/min, 100/hr, 500/day** (max 1,000 results/query); `result` **20/min, 250/hr, 500/day**. Check live usage via `GET /api/v1/user/quotas`. Passive reads only by default! | `urlscan_api_key` |
| **`alienvault_otx`** | <https://otx.alienvault.com/> *(Profile -> Settings -> OTX Key)* | `X-OTX-API-KEY: <KEY>` | **10,000 req/hour** authenticated (1,000 req/hr unauth); free for non-commercial use. Endpoint: `/api/v1/indicators/{type}/{ioc}/general`. | `alienvault_otx_api_key` |
| **`pulsedive`** | <https://pulsedive.com/> *(Account -> API Key)* | Query param `?key=<KEY>` on `indicator.php` | **1 req/sec**, **50 req/day**, **500 req/month** (unauth: 10/day, 100/month). **Security Note:** Because Pulsedive requires `?key=` in the URL, SOCLens automatically redacts `?key=` from all logs, errors, and audit records. | `pulsedive_api_key` |

### 3.3 The `abuse.ch` Suite — One Free `Auth-Key` Powers All 4 Feeds

> **CRITICAL 2025–2026 CHANGE:** Anonymous API requests to ThreatFox, MalwareBazaar, URLhaus, and Feodo Tracker now fail with **`401 Unauthorized`**. Every request requires a free personal **`Auth-Key`** sent via HTTP header `Auth-Key: <YOUR_AUTH_KEY>`.

#### 2-Minute Setup (Unlocks All 4 Feeds at Once)
1. Go to <https://auth.abuse.ch/> and sign in with a supported identity provider (GitHub, Google, etc.).
2. Open **Profile -> Optional -> Generate Auth-Key** and save your profile.
3. Save that single key into SOCLens setting **`abusech_auth_key`** (`category: "osint"`, `secret: true`).

| Feed | Applicable IOCs | Verified Endpoint & Body Format | Rate Limit / Caching Rule |
| :--- | :--- | :--- | :--- |
| **`threatfox`** | IP, Domain, URL, MD5/SHA-256 | `POST https://threatfox-api.abuse.ch/api/v1/` (JSON: `search_ioc` / `search_hash`) | Community fair use (commercial use requires Spamhaus/abuse.ch commercial tier). |
| **`malwarebazaar`** | MD5, SHA-1, SHA-256 | `POST https://mb-api.abuse.ch/api/v1/` (form: `query=get_info&hash=...`) | Community fair use; avoid tight polling loops. |
| **`urlhaus`** | URL, Host/IP/Domain, MD5/SHA-256 | `POST https://urlhaus-api.abuse.ch/v1/{url\|host\|payload}/` (form-encoded) | Community fair use; bulk dumps refresh every 5 minutes. |
| **`feodo_tracker`** | Public IPv4 | `GET https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json` | Refreshes every **5 minutes** — cache locally (`>= 5 min` TTL). May legitimately return `[]` following botnet takedowns. |

---

## Part 4 — Free Self-Hosted Local Docker E2E Labs (Zero SaaS Accounts Needed)

SOCLens ships a profile-based Docker Compose lab at **`labs/e2e-free-soc/docker-compose.yml`** that runs **7 self-hosted SOC platforms + OpenBao PAM + Mailpit email sandbox** strictly bound to `127.0.0.1` — zero cloud accounts, zero credit cards, zero exposed ports.

### 4.1 Host Prerequisites & Memory Budget

```bash
# Required on Linux before starting OpenSearch, Elastic Security, or Wazuh:
sudo sysctl -w vm.max_map_count=262144

# Required ONLY when running the heavier OpenCTI 6.x profile:
sudo sysctl -w vm.max_map_count=1048575
```

> **Sequential Run Rule (Avoid OOM on 16–32 GB Workstations):** Do **NOT** launch all 9 profiles simultaneously! Run **one heavy SIEM/CTI profile at a time**, execute its live E2E smoke test, and tear it down cleanly (`down -v`) before starting the next profile.

| Compose Profile | Live-Verified Services & Localhost Ports (`127.0.0.1` Only) | Approx. RAM Needed | Kernel `vm.max_map_count` | Key First-Run / API Gotchas |
| :--- | :--- | :---: | :---: | :--- |
| **`openbao`** | `ghcr.io/openbao/openbao:2.2.2` (KV v2 dev mode on `127.0.0.1:18200`) | ~128 MB | Default | MPL-2.0 drop-in HashiCorp Vault replacement; works with `secret_provider = "hashicorp_vault"`. |
| **`mailpit`** | `axllent/mailpit:latest` (SMTP `127.0.0.1:11025`, UI/API `127.0.0.1:18025`) + `rspamd/rspamd:latest` (`127.0.0.1:11333`) | ~128 MB | Default | Captures local test emails/alert notifications and scores phishing payloads locally. |
| **`opensearch`** | `opensearchproject/opensearch:2.19.8` (`127.0.0.1:19200`) w/ Security Analytics plugin | ~2 GB | `262144` | Security plugin configurable via `OPENSEARCH_DISABLE_SECURITY_PLUGIN` (`true` for zero-TLS lab HTTP or `false` w/ `OPENSEARCH_INITIAL_ADMIN_PASSWORD`). Query `/_plugins/_security_analytics/alerts?detectorType=windows`. |
| **`elastic`** | `elasticsearch:8.17.0` (`127.0.0.1:19201`) + `elastic-init` + `kibana:8.17.0` (`127.0.0.1:15601`) Basic Free | ~3–4 GB | `262144` | `elastic-init` sets `kibana_system` password automatically. Set `SOCLENS_E2E_ELASTIC_WRITEBACK=1` to also verify Kibana `POST /api/detection_engine/signals/status` writeback (`kbn-xsrf: true`). |
| **`wazuh`** | `wazuh-certs-generator:0.0.2` + `wazuh-indexer:4.11.2` (`127.0.0.1:19202`) + `wazuh-indexer-init` + `wazuh-manager:4.11.2` (`127.0.0.1:55000`) | ~3–4 GB | `262144` | `wazuh-indexer-init` applies `${WAZUH_INDEXER_PASSWORD}` over mTLS automatically; certs stay ephemeral in `wazuh_certs` volume; Manager JWT TTL is 900s; query vulns on Indexer `wazuh-states-vulnerabilities-*`. |
| **`dfir-iris`** | `ghcr.io/dfir-iris/iriswebapp_{app,db,nginx}:v2.4.25` (`127.0.0.1:${IRIS_HOST_PORT:-18443}` HTTPS) + `iris-certs-gen` + RabbitMQ | ~2 GB | Default | `iris-certs-gen` mints ephemeral `0600` TLS key in `iris_certs` volume; retrieve Bearer key from **My Settings -> API Key**. Connector supports `/api/v2/*` with automatic v2.4 route fallback. |
| **`misp`** | `ghcr.io/misp/misp-docker/{misp-core,misp-nginx}:latest` (MISP 2.5.53, `127.0.0.1:${MISP_HOST_PORT:-18444}` HTTPS) + `misp-certs-gen` + MariaDB 10.11 + Valkey 7.2 | ~2–3 GB | Default | `misp-nginx` fronts `misp-core` FastCGI `:9002` with `0600` TLS key in `misp_certs`. Send **raw** `Authorization: <MISP_ADMIN_KEY>` (**NO** `Bearer` prefix!) + `Accept: application/json`. |
| **`opencti`** | `ghcr.io/opencti-platform/opencti/{platform,worker}:6.5.10` (`127.0.0.1:${OPENCTI_HOST_PORT:-18080}/graphql`) + ES 8.17 + Redis + MinIO + RabbitMQ | ~6–8 GB | `1048575` | **`OPENCTI_ADMIN_TOKEN` MUST be a valid UUIDv4** (`uuidgen`) or startup crashes! `POST /graphql` only (`GET` -> `405`). Uses GHCR / GCR / Chainguard mirrors to avoid Docker Hub anonymous pull caps. |
| **`splunk-core`** | `splunk/splunk:10.6.2` (Web `127.0.0.1:18000`, Management REST `127.0.0.1:18089`) | ~2–4 GB | Default | Includes mandatory `SPLUNK_GENERAL_TERMS="--accept-sgt-current-at-splunk-com"` + `SPLUNK_START_ARGS="--accept-license"`. First boot takes 1–3 min (`Ansible playbook complete`). Core SPL only — no ES! |

> **Port Override & Updater Hygiene:** Optional host port overrides `IRIS_HOST_PORT` (default `18443`), `MISP_HOST_PORT` (default `18444`), and `OPENCTI_HOST_PORT` (default `18080`) remain strictly bound to `127.0.0.1`. All containers carry updater opt-out labels (`wud.watch: "false"`, `com.centurylinklabs.watchtower.enable: "false"`).

### 4.2 Exact Commands — Prepare `.env`, Run Sequentially, and Tear Down Cleanly

```bash
# 1. Create a local, gitignored .env from the template (NEVER commit labs/e2e-free-soc/.env!)
cp labs/e2e-free-soc/.env.example labs/e2e-free-soc/.env
chmod 0600 labs/e2e-free-soc/.env
# Edit labs/e2e-free-soc/.env and replace every placeholder password/token (use `uuidgen` for OPENCTI_ADMIN_TOKEN!)

# 2. Load local lab env vars into your shell
set -a && source labs/e2e-free-soc/.env && set +a

# 3. Start lightweight PAM + Mail sandbox (safe to leave running) and verify
docker compose -f labs/e2e-free-soc/docker-compose.yml --profile openbao --profile mailpit up -d
cargo test -p soclens-secrets --test live_e2e_pam -- --ignored --nocapture
cargo test -p soclens-connectors --test live_e2e_phase0 live_e2e_mailpit -- --ignored --nocapture

# 4. Sequential workflow for each heavy SIEM / CTI / IR profile:
#    Choose ONE of: opensearch | elastic | wazuh | dfir-iris | misp | opencti | splunk-core
PROFILE=opensearch
docker compose -f labs/e2e-free-soc/docker-compose.yml --profile "$PROFILE" up -d
docker compose -f labs/e2e-free-soc/docker-compose.yml --profile "$PROFILE" ps

# 5. Run the matching opt-in live E2E smoke test:
#    opensearch:  cargo test -p soclens-connectors --test live_e2e_docker_soc live_e2e_opensearch -- --ignored --nocapture
#    elastic:     SOCLENS_E2E_ELASTIC_WRITEBACK=1 cargo test -p soclens-connectors --test live_e2e_docker_soc live_e2e_elastic -- --ignored --nocapture
#    wazuh:       cargo test -p soclens-connectors --test live_e2e_docker_soc live_e2e_wazuh -- --ignored --nocapture
#    dfir-iris:   cargo test -p soclens-connectors --test live_e2e_docker_soc live_e2e_dfir_iris -- --ignored --nocapture
#    misp:        cargo test -p soclens-connectors --test live_e2e_docker_soc live_e2e_misp -- --ignored --nocapture
#    opencti:     cargo test -p soclens-connectors --test live_e2e_docker_soc live_e2e_opencti -- --ignored --nocapture
#    splunk-core: cargo test -p soclens-connectors --test live_e2e_phase0 live_e2e_splunk -- --ignored --nocapture
cargo test -p soclens-connectors --test live_e2e_docker_soc live_e2e_opensearch -- --ignored --nocapture

# 6. Clean teardown (removes containers AND ephemeral lab volumes so disk/RAM stay clean!)
docker compose -f labs/e2e-free-soc/docker-compose.yml --profile "$PROFILE" down -v --remove-orphans
```

#### Quick Per-Profile One-Liners

```bash
# OpenBao PAM (127.0.0.1:18200)
docker compose -f labs/e2e-free-soc/docker-compose.yml --profile openbao up -d
# Mailpit Email Sandbox + Rspamd (SMTP :11025 / UI :18025 / Rspamd :11333)
docker compose -f labs/e2e-free-soc/docker-compose.yml --profile mailpit up -d
# OpenSearch Security Analytics (127.0.0.1:19200)
docker compose -f labs/e2e-free-soc/docker-compose.yml --profile opensearch up -d
# Elastic Security Basic Free (ES :19201 / Kibana :15601)
docker compose -f labs/e2e-free-soc/docker-compose.yml --profile elastic up -d
# Wazuh 4.11.2 Manager (:55000) + Indexer (:19202)
docker compose -f labs/e2e-free-soc/docker-compose.yml --profile wazuh up -d
# DFIR-IRIS v2.4.25 (HTTPS :18443, override via IRIS_HOST_PORT)
docker compose -f labs/e2e-free-soc/docker-compose.yml --profile dfir-iris up -d
# MISP 2.5.53 Core + Nginx (HTTPS :18444, override via MISP_HOST_PORT)
docker compose -f labs/e2e-free-soc/docker-compose.yml --profile misp up -d
# OpenCTI 6.5.10 (:18080/graphql, override via OPENCTI_HOST_PORT — set vm.max_map_count=1048575 & >=6-8 GB RAM first!)
docker compose -f labs/e2e-free-soc/docker-compose.yml --profile opencti up -d
# Splunk Enterprise Core 10.6.2 (Web :18000 / REST :18089)
docker compose -f labs/e2e-free-soc/docker-compose.yml --profile splunk-core up -d

# Full nuclear cleanup across ALL 9 profiles (containers + networks + volumes):
docker compose -f labs/e2e-free-soc/docker-compose.yml --profile '*' down -v --remove-orphans
```

#### Confirmed Live E2E Verification Baseline (10/10 Live PASS + 14/14 Cloud/BYOL)
All 10 free live wire-protocol tests (**Zero-Key Public OSINT [6 zero-key feeds + 16-feed private-IP block]**, **`openbao` 2.2.2**, **`mailpit` + `rspamd`**, **`opensearch` 2.19.8**, **`elastic` 8.17.0 w/ `SOCLENS_E2E_ELASTIC_WRITEBACK=1`**, **`wazuh` 4.11.2**, **`dfir-iris` v2.4.25**, **`misp` 2.5.53**, **`opencti` 6.5.10**, and **`splunk-core` 10.6.2**) pass end-to-end against real containers/services, and all **14/14** `live_e2e_cloud_byol` tests cleanly skip when credentials are unset. See [labs/e2e-free-soc/README.md](../labs/e2e-free-soc/README.md) for the per-test evidence table.

### 4.3 Exact SOCLens Setting Keys for Self-Hosted Docker Profiles

| Platform | SOCLens Setting Keys (`*_verify_ssl` defaults `true`; pin local CA via `ca_bundle` when possible!) |
| :--- | :--- |
| **Wazuh** | `wazuh_manager_url`, `wazuh_manager_user`, `wazuh_manager_password` *(secret)*, `wazuh_indexer_url`, `wazuh_indexer_user`, `wazuh_indexer_password` *(secret)*, `wazuh_verify_ssl`, `wazuh_enabled` |
| **Elastic Security** | `elastic_es_url`, `elastic_kibana_url`, `elastic_api_key` *(secret)*, `elastic_username`, `elastic_password` *(secret)*, `elastic_space_id`, `elastic_verify_ssl`, `elastic_enabled` |
| **OpenSearch SIEM** | `opensearch_url`, `opensearch_username`, `opensearch_password` *(secret)*, `opensearch_api_token` *(secret)*, `opensearch_verify_ssl`, `opensearch_enabled` |
| **MISP** | `misp_base_url`, `misp_api_key` *(secret)*, `misp_verify_ssl`, `misp_enabled` |
| **OpenCTI** | `opencti_base_url`, `opencti_api_token` *(secret)*, `opencti_verify_ssl`, `opencti_enabled` |
| **DFIR-IRIS** | `dfir_iris_base_url`, `dfir_iris_api_key` *(secret)*, `dfir_iris_verify_ssl`, `dfir_iris_enabled` |
| **Splunk Core** | `splunk_host`, `splunk_token` *(secret)*, `splunk_username`, `splunk_password` *(secret)*, `splunk_app`, `splunk_verify_ssl` |
| **OpenBao (Vault)** | `secret_provider = "hashicorp_vault"`, `vault_url`, `vault_token` *(secret)*, `vault_secret_map` |

> **TLS Hygiene for Local Containers:** Whenever a container generates a local root CA (e.g., Wazuh `root-ca.pem`, Elastic `http_ca.crt`), prefer configuring SOCLens's `ca_bundle` setting rather than toggling `*_verify_ssl = false`. Reserve `*_verify_ssl = false` strictly for ephemeral localhost-only lab tests.

---

## Part 5 — Time-Limited Free Trials & Commercial-Only Platforms (Honest Solo-Dev Reality)

Not every enterprise cybersecurity leader gives away a permanent free sandbox. Here is the exact, verified 2025–2026 reality so you never waste hours hunting for non-existent free tiers.

### 5.1 Time-Limited Free Trials Solo Devs CAN Trigger

| Platform | Verified Trial URL & Duration | Eligibility Gates & Exact Notes | SOCLens Setting Keys |
| :--- | :--- | :--- | :--- |
| **CrowdStrike Falcon** | <https://www.crowdstrike.com/en-us/free-trial/><br>**15-day free trial (no CC)** | Provisioned within ~24h; supports creating **API Clients and Keys** (`Alerts: Read/Write`, `Hosts: Read/Write`). **Gates:** Strictly requires a **corporate/business email domain** (Gmail/Outlook/Yahoo blocked) and direct organizational end-users only (no MSSPs). Regional hosts: `api.crowdstrike.com`, `api.us-2.crowdstrike.com`, `api.eu-1.crowdstrike.com`. | `crowdstrike_base_url`, `crowdstrike_client_id`, `crowdstrike_client_secret` *(secret)*, `crowdstrike_verify_ssl`, `crowdstrike_enabled` |
| **Splunk Enterprise Core** | <https://dev.splunk.com/><br>**60-day trial** + renewable **6-month 10 GB/day Developer License** | Standard Docker image starts in a 60-day trial; apply for a free 6-month 10 GB/day Dev License via the Splunk Developer Program (2–3 business days approval, renewable ~10 days before expiry). Unlocks full Core Enterprise REST API (`:8089`) & Bearer tokens. **Does NOT include Splunk ES!** | `splunk_host`, `splunk_token` *(secret)*, `splunk_username`, `splunk_password` *(secret)*, `splunk_app`, `splunk_verify_ssl` |
| **Tenable Vulnerability Management (Tenable.io)** | <https://www.tenable.com/products/tenable-io><br>**15–30 day free trial** | Includes `X-ApiKeys` generation (`Settings -> My Account -> API Keys`) for Workbenches and Async Export APIs. **Gate:** Business email required (webmail blocked). Commercial entry starts ~$3,700/yr (100 assets). *Note: Nessus Essentials (16 IPs free) is local-only and has no Tenable.io cloud API.* | `tenable_base_url` (`https://cloud.tenable.com`), `tenable_access_key` *(secret)*, `tenable_secret_key` *(secret)*, `tenable_verify_ssl`, `tenable_enabled` |
| **1Password Connect** *(PAM)* | <https://1password.com/teams> & <https://developer.1password.com/docs/connect/><br>**14-day Business trial** | Connect Server is gated behind **1Password Business / Enterprise** (not included on Individual/Family plans). Spin up the Connect containers locally during the 14-day Business trial to test `/v1/...` token auth. | `secret_provider = "onepassword_connect"`, `onepassword_url`, `onepassword_token` *(secret)*, `vault_secret_map` |
| **Delinea Secret Server** *(PAM)* | <https://delinea.com/lp/secret-server><br>**30-day free trial (<= 10 users)** | Cloud or On-Premises trial with full Secret Server REST API (`/api/v1/secrets/{id}`). Requires business registration; no permanent free tier. | `secret_provider = "secret_server"`, `tss_url`, `tss_access_token` *(secret)*, `vault_secret_map` |

### 5.2 Conditional / Paid-Only Enterprise Platforms (No Perpetual Free Solo-Dev Tenant)

| Platform | Why Solo Devs Cannot Get a Permanent Free Tenant (2025–2026) | SOCLens Setting Keys (For Enterprise / BYOL Users) |
| :--- | :--- | :--- |
| **Microsoft Defender XDR** | Public solo-dev sign-up for the 25-user **M365 E5 Developer Sandbox** now fails with *"You don't currently qualify"*. Qualifying paths require a paid **Visual Studio Professional/Enterprise** subscription, **ISV Success**, eligible **MAICPP** partner tier, or **Premier/Unified Support**, plus a billing account for identity verification. | `ms_defender_tenant_id`, `ms_defender_client_id`, `ms_defender_client_secret` *(secret)*, `ms_defender_graph_base_url`, `ms_defender_mde_base_url`, `ms_defender_mde_scope`, `ms_defender_verify_ssl`, `ms_defender_enabled` |
| **Microsoft Sentinel** | Offers a **31-day free trial (<= 10 GB/day)** on a new Log Analytics workspace, **but requires an active Azure subscription with a credit card on file** and automatically rolls into Pay-As-You-Go ingestion billing after day 31 or above 10 GB/day. *(Azure Portal Sentinel UI supported through March 31, 2027; unified Defender portal uses Graph Security Incidents.)* | `ms_sentinel_tenant_id`, `ms_sentinel_client_id`, `ms_sentinel_client_secret` *(secret)*, `ms_sentinel_subscription_id`, `ms_sentinel_resource_group`, `ms_sentinel_workspace_name`, `ms_sentinel_workspace_id`, `ms_sentinel_arm_base_url`, `ms_sentinel_logs_base_url`, `ms_sentinel_verify_ssl`, `ms_sentinel_enabled` |
| **Splunk Enterprise Security (ES)** | Proprietary paid add-on **excluded** from Splunk Free and the Splunk Developer License. Trials are sales/partner-issued only (30-day ES Essentials / 90-day ES Premier PoC). | `splunk_host`, `splunk_token` *(secret)*, `splunk_app = "SplunkEnterpriseSecuritySuite"`, `splunk_es_tenant_field`, `splunk_es_tenant_aliases` |
| **SentinelOne** | Commercial per-endpoint SaaS (~$70–$230+/endpoint/yr). No free tier; 14–30 day evaluations only via SentinelOne sales or MSSP/channel partners. | `s1_console_url`, `s1_api_token` *(secret)*, `s1_verify_ssl` |
| **Recorded Future** | Enterprise commercial threat intel (~$50k–$500k+/yr). Zero public free core API sandbox. | `rf_api_token` *(secret)*, `rf_base_url`, `rf_verify_ssl`, `rf_sandbox_token` *(secret)* |
| **Check Point Harmony Email (Avanan)** | Offers a 14–30 day business trial, **but requires binding an active Microsoft 365 or Google Workspace tenant** via cloud API installation. Commercial per-seat licensing thereafter. | `checkpoint_email_api_url`, `checkpoint_email_client_id`, `checkpoint_email_client_secret` *(secret)*, `checkpoint_email_region`, `checkpoint_email_enabled` |
| **KnowBe4 PhishER** | Paid SOAR add-on requiring an active KnowBe4 KMSAT subscription (broader APIs require Platinum/Diamond tier). Sales PoC only. | `knowbe4_phisher_api_url`, `knowbe4_phisher_api_token` *(secret)*, `knowbe4_kmsat_api_url`, `knowbe4_kmsat_api_token` *(secret)*, `knowbe4_enabled` |
| **Palo Alto Cortex XDR** | **No public self-serve free trial**; requires a sales/partner-led 30–60 day PoC. Full investigation, isolation, and XQL APIs require the **Pro** SKU (not `Prevent`). | `cortex_xdr_base_url`, `cortex_xdr_api_key_id`, `cortex_xdr_api_key` *(secret)*, `cortex_xdr_auth_mode` (`advanced` \| `standard`), `cortex_xdr_verify_ssl`, `cortex_xdr_enabled` |
| **Wiz** | **Zero self-serve or solo-dev tier** — sales-assisted enterprise Proofs of Value (PoVs) only (~$30k–$50k+/yr annual floor). | `wiz_auth_url`, `wiz_api_url`, `wiz_client_id`, `wiz_client_secret` *(secret)*, `wiz_verify_ssl`, `wiz_enabled` |
| **Proofpoint TAP** | **No public solo-dev trial** — requires an active commercial Email Protection + TAP enterprise subscription or authorized partner/PoC tenant with Service Principal credentials. | `proofpoint_tap_base_url`, `proofpoint_tap_principal`, `proofpoint_tap_secret` *(secret)*, `proofpoint_tap_verify_ssl`, `proofpoint_tap_enabled` |

### 5.3 How SOCLens Validates ALL 25 Platforms Without Paying a Dollar

SOCLens v4.0 uses a **3-Layer Verification Architecture** so solo devs achieve 100% deterministic CI coverage across all 46 integrations while still supporting live wire validation whenever you hold free, trial, or enterprise (BYOL) credentials:

1. **Layer 1 — Pure-Rust In-Memory Contract Mocks (`HttpJsonTransport` + `MockJsonTransport`, Default CI):**
   - Zero HTTP servers, zero listening ports, zero external network dependency.
   - Every single one of the 25 SOC connectors, 16 OSINT feeds, and 5 PAM backends is exercised against verified 2025–2026 request/response schemas, cursor/offset pagination contracts, auth-header formats (e.g., Cortex XDR `SHA256(key + nonce64 + ms)`, xMatters `x-api-key-`, MISP raw key, Elastic `kbn-xsrf: true`, GitHub `X-GitHub-Api-Version`), secret-redaction checks, fault injection (`401`, `403`, `429`, `503`, malformed JSON), and negative security tests (SSRF, path traversal, remote `http://` rejection).
   - Run offline anytime:
     ```bash
     cargo test --workspace
     cargo test -p soclens-arch-tests
     ```
2. **Layer 2 — Free Local Docker E2E Labs (`labs/e2e-free-soc/docker-compose.yml`):**
   - Full live TLS/HTTP wire validation against local Wazuh, Elastic Security, OpenSearch Security Analytics, MISP, OpenCTI, DFIR-IRIS, Splunk Core, OpenBao, and Mailpit containers.
3. **Layer 3 — Opt-In Live Cloud & BYOL `--ignored` Smoke Tests:**
   - Live tests are split across 4 dedicated integration targets (`live_e2e_phase0`, `live_e2e_pam`, `live_e2e_docker_soc`, `live_e2e_cloud_byol`) and marked `#[ignore]` so `cargo test --workspace` stays 100% offline and deterministic.
   - Export only the env vars for the free account, trial, or BYOL enterprise tenant you want to test (unset `live_e2e_cloud_byol` tests cleanly skip — 14/14 verified) and invoke Cargo with `--ignored`:
     ```bash
     # Zero-key public OSINT (no Docker or keys required)
     cargo test -p soclens-connectors --test live_e2e_phase0 live_e2e_osint -- --ignored --nocapture

     # Cloud Free & BYOL (14 tests across ServiceNow, xMatters, Slack, Jira, Okta, Cloudflare, GitHub, and 7 commercial platforms)
     cargo test -p soclens-connectors --test live_e2e_cloud_byol -- --ignored --nocapture

     # Run a targeted single cloud connector (example: ServiceNow PDI or Slack Free)
     cargo test -p soclens-connectors --test live_e2e_cloud_byol servicenow -- --ignored --nocapture
     cargo test -p soclens-connectors --test live_e2e_cloud_byol slack -- --ignored --nocapture
     ```

---

## Part 6 — Security Hygiene & Anti-Leak Checklist

Before running live tests, opening a PR, or sharing screenshots/logs, verify EVERY item below:

- [ ] **Never commit `.env`, `settings.json`, keyfiles, certificates, or real tokens.** Keep `labs/e2e-free-soc/.env` gitignored with `chmod 0600`. Activate repository hooks once per clone:
  ```bash
  git config core.hooksPath .githooks
  ```
- [ ] **Store credentials in SOCLens OS Keyring / Local Encrypted Vault or PAM.** SOCLens v4.0 encrypts local secrets with **Argon2id + HKDF-SHA512 + AES-256-GCM-SIV** (`0600` files / `0700` dirs, atomic writes, `zeroize` secret buffers, fail-closed if OS keyring is unavailable and no master passphrase is supplied). For zero secrets on disk, connect local **OpenBao**, **Akeyless Free**, or **Bitwarden** (`bw serve`).
- [ ] **Use ONLY RFC 2606 & RFC 5737 synthetic data in tests, fixtures, tickets, and lab alerts:**
  - Domains: `example.com`, `example.org`, `example.net`, `*.example.test` (never real employer, customer, or internal domains).
  - IPv4 blocks: `192.0.2.0/24` (TEST-NET-1), `198.51.100.0/24` (TEST-NET-2), `203.0.113.0/24` (TEST-NET-3).
- [ ] **NEVER upload sensitive files, emails, or internal URLs to public sandboxes (VirusTotal, urlscan.io, MalwareBazaar).** Anything uploaded to public tiers becomes **globally downloadable** by paid subscribers and threat actors. Use passive hash/IOC lookups only, and keep `validate_external_ioc_target` active so private/RFC 1918 IPs never leave your network.
- [ ] **Never commit local user home directory paths or invisible Unicode characters.** Use `$HOME`, `~`, `%APPDATA%`, or `/path/to/...` in docs and scripts — never hardcoded personal home directories. Both `leak_check` (`soclens-core`) and `.githooks/pre-commit` fail closed on hardcoded user paths, secret patterns, and invisible Unicode / BiDi override characters (`U+200B–U+200D`, `U+202A–U+202E`, `U+2066–U+2069`, `U+E0000–U+E007F`).
- [ ] **Restrict destructive response tests to throwaway sandboxes.** Never run endpoint isolation (`contain`, `isolate`), user suspension (`suspend_user`, `revoke_sessions`), or firewall blocks (`block_ip`, `firewall-drop`) against production assets or your sole admin account.
- [ ] **Rotate or revoke short-lived dev/trial tokens when finished**, and tear down local lab volumes (`docker compose ... down -v`) once E2E verification completes.
- [ ] **Run the full deterministic verification suite before every commit/PR:**
  ```bash
  cargo run --locked -p soclens-core --example leak_check
  gitleaks detect --no-banner --redact
  cargo fmt --all -- --check
  cargo clippy --workspace --all-targets -- -D warnings
  cargo test --workspace
  cargo test -p soclens-arch-tests
  ```
