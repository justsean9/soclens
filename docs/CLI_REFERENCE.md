# SOCLens CLI Reference

SOCLens exposes a unified CLI across all platforms:
- **Linux / macOS:** `soclens` or `python -m soclens`
- **Windows PowerShell:** `.\soclens.ps1` (or `.venv\Scripts\soclens.ps1`) or `python -m soclens`

```bash
soclens --help
soclens --version
```

---

## Global Flags

| Flag | Description |
|---|---|
| `--version` / `-V` | Print installed version and exit |
| `--dry-run` / `-d` | Enforce read-only simulation mode across APIs and mutations |
| `--json` | Emit clean machine-readable JSON on `stdout` |
| `--admin` | Unlock Admin mode (Web UI admin views or gated administrative commands) |
| `-k` / `--insecure` / `--no-verify-ssl` | Disable TLS certificate verification (for corporate SSL-inspecting proxies; works before or after any subcommand) |
| `--ca-bundle <PATH>` | Use a custom CA certificate bundle PEM file (overrides `RF_CA_BUNDLE`) |

---

## Subcommand Overview

| Subcommand | Purpose |
|---|---|
| `web` | Launch the standalone 6-view Web UI (`--port`, `--no-browser`, `--admin`, `--workspace`, `--dry-run`) |
| `watchlist` | Manage all 21 Recorded Future list types, CSV delta sync, liveness checks, and brand logo hash monitoring |
| `rf` | Query Recorded Future Entity Match, Connect v2, SOAR v3, Alerts v3, Playbook Alerts, Cases, and Sandbox v0 |
| `research` | Unified RF + 16 passive OSINT dossiers, capability probes, Links Graph, Analyst Notes, Actors, Malware, TAXII 2.1, ASI, PFI, RiskRecon |
| `splunk` | Run Splunk SPL searches, list indexes/saved searches, dispatch searches, and operate Splunk ES Mission Control v2 / ES 7.x |
| `s1` | Query SentinelOne Management API v2.1 threats, cloud alerts, agents, sites, exclusions, and blocklist indicators |
| `llm` | Interact with Ollama, OpenAI-compatible, Gemini, and Microsoft Copilot agents (`status`, `models`, `agents`, `chat`, `kill`, `policy`) |
| `settings` | Manage encrypted per-user settings, named profiles, and AES-256-GCM encryption modes |
| `secrets` | Test, list, map, and hydrate credentials from 5 PAM / Secret Managers (`test`, `list`, `fields`, `map`, `unmap`, `pull`) |
| `db` | Inspect, test, migrate, and manage SQLite / PostgreSQL / MySQL storage backends |
| `mock-api` | Launch and manage local DB-derived, strictly pseudonymized mock RF & SentinelOne HTTP API servers |
| `bundle` | Package SOCLens (with optional offline `wheelhouse/`) into an air-gapped deployment ZIP |

---

## 1. Web UI (`web`)

```bash
soclens web                                    # Launch Web UI & open browser in --app mode
soclens web --port 8765 --dry-run              # Explicit port in read-only safe simulation
soclens web --admin --no-browser               # Print tokenized localhost URL with Admin unlocked
```

---

## 2. Threat Research & 16 Free Passive OSINT Feeds (`research`)

Investigate any IP, domain, hash, URL, CVE, malware family, threat actor, MITRE ATT&CK technique, email, ASN, or company in one unified dossier. For domains and URLs, SOCLens automatically resolves the primary public hosting IP via DNS-over-HTTPS and chains IP intelligence without ever connecting directly to potentially malicious targets.

### Built-In Free Passive OSINT Sources (13 Zero-Key + 3 Optional Free-Key)

| Source | Category | Cost / Key | What Analysts Get |
|---|---|---|---|
| **WHOIS / RDAP** (`rdap.org`) | WHOIS | Free (No key) | Registrar, registrant, domain age & newly-registered (<= 30d) flag, abuse email, CIDR |
| **DNS & Email Auth** (Cloudflare / Google DoH) | DNS | Free (No key) | A, AAAA, NS, MX, TXT, CNAME, SOA, CAA, PTR, SPF/DMARC posture, DNSSEC |
| **IP Geolocation & ISP** (`ipwho.is`) | Network | Free (No key) | Country, city, coordinates, timezone, ASN, ISP/Org (auto-chained for domains) |
| **BGP Routing & ASN** (RIPEstat) | Network | Free (No key) | Announced BGP prefix, origin ASN(s), holder, abuse contacts (auto-chained) |
| **Shodan InternetDB** | Network | Free (No key) | Open ports + service hints, CPEs, known CVEs, hostnames, tags (auto-chained) |
| **Certificate Transparency** (`crt.sh`) | Certificates | Free (No key) | Historical TLS certs, issuers, deduplicated subdomains/SANs |
| **URLScan.io Public Search** | Web Intel | Free (Optional key) | Historical web scans, malicious/phishing verdicts, page titles, screenshot links |
| **SANS ISC / DShield** | Reputation | Free (No key) | Global sensor attack counts, distinct targets attacked, threat feeds |
| **Wayback Machine CDX** | Web Intel | Free (No key) | Historical snapshots & safe passive archive links without touching live sites |
| **AlienVault / LevelBlue OTX** | Reputation | Free (Optional key) | Community pulses, malware families, adversaries, ATT&CK IDs, passive DNS |
| **GreyNoise Community** | Reputation | Free (Optional key) | Mass-scanner Noise vs. benign RIOT classification (`benign` / `malicious`) |
| **CIRCL Hashlookup (NSRL)** | File Intel | Free (No key) | Known-good software / OS file verification for MD5, SHA-1, and SHA-256 |
| **MITRE CVE + FIRST EPSS + CISA KEV** | Vulnerability | Free (No key) | CVSS score/vector, CWEs, exploit probability (EPSS), CISA KEV active-exploit status |
| **VirusTotal v3** | Reputation | Free API Key | Multi-engine AV/URL/domain/IP/hash detections, categories, reputation (`VT_API_KEY`) |
| **AbuseIPDB v2** | Reputation | Free API Key | Abuse confidence %, report count, Tor exit flag, ISP/usage type (`ABUSEIPDB_API_KEY`) |
| **abuse.ch Suite** | Reputation | Free Auth-Key | Single `ABUSECH_AUTH_KEY` unlocks **ThreatFox** + **URLhaus** + **MalwareBazaar** |

```bash
# Unified Recorded Future + Free Passive OSINT dossier
soclens research investigate badsite.example --output report.md
soclens research investigate 198.51.100.42 --json
soclens research investigate CVE-2021-44228 --deep
soclens research investigate 8.8.8.8 --no-osint           # Recorded Future only
soclens research investigate badsite.example --osint-only # Free OSINT only (no RF token needed)

# Standalone Free Passive OSINT CLI (works with zero RF credentials)
soclens research osint --list-sources
soclens research osint 1.1.1.1
soclens research osint badsite.example --sources rdap,dns,shodan,virustotal --json

# Probe token entitlements across Recorded Future API surfaces
soclens research capabilities

# Direct Recorded Future research APIs
soclens research links ip:8.8.8.8 --timeframe -30d --scope medium
soclens research notes --title "Ransomware" --published -30d --limit 10
soclens research actors --query "APT29" --limit 10
soclens research actors --map
soclens research malware --query "Cobalt Strike" --nl --field sha256
soclens research rules --entity O7NRMb --types sigma,yara,snort
soclens research risk --history ip:8.8.8.8 --from -30d
soclens research identity --domains example.com
soclens research fusion --ls /public
soclens research taxii2 --collections --root default
soclens research sandbox --list org --limit 10
```

---

## 3. Splunk Core & Splunk Enterprise Security (`splunk`)

```bash
# Splunk Core
soclens splunk check
soclens splunk indexes
soclens splunk saved-searches
soclens splunk search 'index=main | stats count by sourcetype' --earliest -24h --json
soclens splunk dispatch "My Saved Search"

# Splunk Enterprise Security (Mission Control v2 + ES 7.x fallback)
soclens splunk es notables --limit 25 --json
soclens splunk es enrich --limit 10
soclens splunk es correlations
soclens splunk es threat-intel --query 198.51.100.42
soclens splunk es assets --query WKSTN-01
soclens splunk es identities --query j.smith
soclens splunk es risk --limit 20
soclens splunk es investigations --limit 20
soclens splunk es custom-fields
```

---

## 4. SentinelOne EDR (`s1`)

```bash
soclens s1 --help
# Query threats, cloud/STAR alerts, agents, sites, exclusions, and blocklist indicators
# Destructive/admin operations require --admin, confirmation (--yes / SOCLENS_AUTO_APPROVE), and respect --dry-run
```

---

## 5. Recorded Future SOC APIs & Watchlists (`rf` & `watchlist`)

```bash
# Recorded Future SOC APIs
soclens rf apis
soclens rf entity-match "Cobalt Strike" --types Malware
soclens rf lookup ip 198.51.100.10 --json
soclens rf company example.com
soclens rf enrich --ip 198.51.100.10 --domain bad.example
soclens rf triage phishing --domain lookalike.example
soclens rf alerts --limit 20 --json
soclens rf playbook-alerts --categories domain_abuse,malicious_sites
soclens rf cases --limit 20
soclens rf sandbox --query suspicious.exe
soclens rf fields ip
soclens rf extension ip 8.8.8.8 GreyNoiseIntelligence

# Watchlist Management (all 21 Recorded Future list types)
soclens watchlist list [--type brand] [--json]
soclens watchlist create "Brand Logo Hashes" --type brand
soclens watchlist info <LIST_ID>
soclens watchlist status <LIST_ID>
soclens watchlist entities <LIST_ID> [--json]
soclens watchlist add <LIST_ID> InternetDomainName example.com
soclens watchlist remove <LIST_ID> InternetDomainName example.com
soclens watchlist sync <LIST_ID> domains.csv --type InternetDomainName --dry-run
soclens watchlist export <LIST_ID> --output exported.csv --format csv

# Brand Logo Extraction, Hashing & Continuous Sync
soclens watchlist validate-logos <BRAND_LIST_ID> --domains example.com,brand.org
soclens watchlist sync-logos <BRAND_LIST_ID> --domains-file domains.txt --ignore-hashes-file ignored_hashes.txt
soclens watchlist sync-logos <BRAND_LIST_ID> --domains-file domains.txt --watch --interval 3600
soclens watchlist brand-issues <BRAND_LIST_ID>
```

---

## 6. Agentic AI & LLM CLI (`llm`)

```bash
soclens llm status
soclens llm models
soclens llm agents
soclens llm chat "Investigate 198.51.100.42 across Splunk and passive OSINT" --tools --max-tool-steps 10
soclens llm chat --provider m365_copilot "Summarize phishing indicators"
soclens llm policy
soclens llm kill --on       # Engage Global AI Kill Switch
soclens llm kill --off      # Disengage Kill Switch
```

---

## 7. Settings, PAM Secret Stores, Database, Mock API & Bundling

```bash
# Encrypted Per-User Settings & Profiles
soclens settings path
soclens settings set rf_api_token "your_api_key"
soclens settings import-env
soclens settings show
soclens settings encrypt --passphrase
soclens settings unlock
soclens settings lock

# Pluggable PAM / Secret Manager CLI
soclens secrets test
soclens secrets list
soclens secrets fields
soclens secrets map splunk_token "vault://secret/data/soc/splunk#token"
soclens secrets pull

# Storage Backend Management
soclens db --help

# Local Pseudonymized Mock API Server
soclens mock-api --help

# Air-Gapped Bundle Creation
soclens bundle --wheelhouse --target-platform win_amd64 --output soclens_win64.zip
```
