# SOCLens v4.0 — Free Self-Hosted Local Docker E2E SOC Labs

Zero-SaaS, loopback-only (`127.0.0.1`) Docker Compose profiles for running live wire-protocol E2E tests against **7 self-hosted SOC platforms**, **OpenBao PAM**, and **Mailpit + Rspamd**.

> **Security Invariants:**
> - **Every** published port binds strictly to `127.0.0.1`.
> - Zero hardcoded real credentials: copy `.env.example` to a local gitignored `.env` (`chmod 0600`) and replace every placeholder.
> - **Sequential Execution Rule:** Start **one** heavy SIEM/CTI profile at a time, run its live `--ignored` smoke test, and tear down (`down -v`) before starting the next profile so a 16–32 GB workstation does not OOM.

---

## 1. Host Prerequisites & Local `.env` Bootstrap

```bash
# 1. Linux virtual memory limit required for OpenSearch, Elastic Security, and Wazuh
sudo sysctl -w vm.max_map_count=262144
# (Raise to 1048575 only when starting the `opencti` profile: sudo sysctl -w vm.max_map_count=1048575)

# 2. Copy the secret-free template into a private local .env (NEVER commit .env!)
cp labs/e2e-free-soc/.env.example labs/e2e-free-soc/.env
chmod 0600 labs/e2e-free-soc/.env

# 3. Edit labs/e2e-free-soc/.env and replace placeholders:
#    - Generate UUIDv4 for OPENCTI_ADMIN_TOKEN (`uuidgen`)
#    - Generate 40-char hex for MISP_ADMIN_KEY (`openssl rand -hex 20`)
#    - Set >= 32-char key for ELASTIC_KIBANA_ENCRYPTION_KEY (`openssl rand -hex 24`)
```

---

## 2. Profile & Port Matrix (`127.0.0.1` Only)

| Profile | Services | Localhost Endpoint(s) | Est. RAM | Notes / Gotchas |
| :--- | :--- | :--- | :---: | :--- |
| **`openbao`** | OpenBao 2.2.2 (KV v2 dev mode) | `http://127.0.0.1:18200` | ~128 MB | Vault-compatible PAM (`secret_provider = "hashicorp_vault"`). |
| **`mailpit`** | Mailpit + Rspamd | SMTP `127.0.0.1:11025`, UI/API `http://127.0.0.1:18025`, Rspamd `http://127.0.0.1:11333` | ~128 MB | Local email capture + spam/phishing scoring sandbox. |
| **`opensearch`** | OpenSearch 2.19.8 + Security Analytics | `http://127.0.0.1:19200` *(or `https://` if `OPENSEARCH_DISABLE_SECURITY_PLUGIN=false`)* | ~2 GB | Security Analytics plugin bundled; `GET /_plugins/_security_analytics/alerts?detectorType=windows`. |
| **`elastic`** | Elasticsearch 8.17 + `elastic-init` + Kibana 8.17 | ES `http://127.0.0.1:19201`, Kibana `http://127.0.0.1:15601` | ~3–4 GB | `elastic-init` automatically sets `kibana_system` password. Visit Kibana **Security -> Alerts** once (or create a rule) to init `.alerts-security.alerts-default`. |
| **`wazuh`** | Cert Generator + Wazuh Indexer 4.11.2 + Wazuh Manager 4.11.2 | Manager `https://127.0.0.1:55000`, Indexer `https://127.0.0.1:19202` | ~3–4 GB | Ephemeral certs generated into Docker volume `wazuh_certs` (zero `.pem` files on host). Manager JWT TTL is 900s; vulns live in Indexer `wazuh-states-vulnerabilities-*`. |
| **`dfir-iris`** | IRIS v2.4 App + Worker + Nginx + Postgres + RabbitMQ | `https://127.0.0.1:18443` | ~2 GB | Nginx auto-mints self-signed cert in volume; Swagger at `/api-docs`; REST API at `/api/v2/...`. |
| **`misp`** | MISP Core + MariaDB 10.11 + Valkey 7.2 | `https://127.0.0.1:18444` | ~2–3 GB | Send **raw** `Authorization: <MISP_ADMIN_KEY>` (**NO** `Bearer` prefix!) + `Accept: application/json`. |
| **`opencti`** | OpenCTI 6.4.12 Platform + Worker + ES + Redis + MinIO + RabbitMQ | `http://127.0.0.1:18080/graphql` | ~6–8 GB | `POST /graphql` only (`GET` -> `405`). Requires valid UUIDv4 `OPENCTI_ADMIN_TOKEN` and `vm.max_map_count=1048575`. |
| **`splunk-core`** | Splunk Enterprise Core (`splunk/splunk:latest`) | Web `http://127.0.0.1:18000`, REST `https://127.0.0.1:18089` | ~2–4 GB | First boot takes 1–3 min (`Ansible playbook complete`). 60-day trial (or import 6-month 10 GB Dev License). Core SPL only (no ES). |

---

## 3. Startup, Smoke Verification & Seeding Examples

Use `--env-file labs/e2e-free-soc/.env` (or let Compose auto-load `labs/e2e-free-soc/.env` alongside `docker-compose.yml`):

```bash
COMPOSE="docker compose -f labs/e2e-free-soc/docker-compose.yml"

# Validate rendered config without starting containers
$COMPOSE config >/dev/null
```

### 3.1 `openbao` (Vault KV v2 PAM)
```bash
$COMPOSE --profile openbao up -d
# Seed a synthetic test secret into KV v2 (`secret/data/soclens/test`)
set -a && source labs/e2e-free-soc/.env && set +a
curl -fsS -X POST "http://127.0.0.1:18200/v1/secret/data/soclens/test" \
  -H "X-Vault-Token: ${OPENBAO_DEV_ROOT_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"data":{"demo_key":"rfc2606-synthetic-value"}}'
```

### 3.2 `mailpit` (Email + Rspamd Sandbox)
```bash
$COMPOSE --profile mailpit up -d
curl -fsS "http://127.0.0.1:18025/api/v1/info"
curl -fsS "http://127.0.0.1:11333/ping"
```

### 3.3 `opensearch` (OpenSearch Security Analytics)
```bash
$COMPOSE --profile opensearch up -d
# Check cluster health and Security Analytics alerts endpoint (with DISABLE_SECURITY_PLUGIN=true)
curl -fsS "http://127.0.0.1:19200/_cluster/health"
curl -fsS "http://127.0.0.1:19200/_plugins/_security_analytics/alerts?detectorType=windows"
```

### 3.4 `elastic` (Elastic Security Basic Free)
```bash
$COMPOSE --profile elastic up -d
set -a && source labs/e2e-free-soc/.env && set +a
# Mint a scoped API key on Elasticsearch
curl -fsS -X POST --user "elastic:${ELASTIC_PASSWORD}" \
  -H "Content-Type: application/json" \
  "http://127.0.0.1:19201/_security/api_key" \
  -d '{"name":"soclens-e2e-lab"}'
# Verify Kibana status (all Kibana POST APIs require `kbn-xsrf: true`)
curl -fsS "http://127.0.0.1:15601/api/status" | head -c 200
```

### 3.5 `wazuh` (Wazuh Manager + Indexer)
```bash
$COMPOSE --profile wazuh up -d
set -a && source labs/e2e-free-soc/.env && set +a
# Authenticate to Wazuh Manager REST API (:55000) to obtain a 900s JWT
curl -sk -X POST --user "${WAZUH_API_USERNAME}:${WAZUH_API_PASSWORD}" \
  "https://127.0.0.1:55000/security/user/authenticate"
# Check Wazuh Indexer (:19202) — note: bundled default admin password is used unless re-hashed via securityadmin.sh
curl -sk --user "${WAZUH_INDEXER_USERNAME}:${WAZUH_INDEXER_PASSWORD}" \
  "https://127.0.0.1:19202/_cat/indices?v"
```

### 3.6 `dfir-iris` (DFIR-IRIS v2.4)
```bash
$COMPOSE --profile dfir-iris up -d
# Inspect initial startup logs if confirming admin bootstrap, then fetch user API key in UI (My Settings -> API Key)
$COMPOSE --profile dfir-iris logs iris-app | tail -n 40
# Smoke test v2 API (replace token via env var)
curl -sk "https://127.0.0.1:18443/api/v2/cases?page=1&per_page=10" \
  -H "Authorization: Bearer ${SOCLENS_E2E_IRIS_API_KEY}"
```

### 3.7 `misp` (MISP Core)
```bash
$COMPOSE --profile misp up -d
set -a && source labs/e2e-free-soc/.env && set +a
# CRITICAL: Raw API key in Authorization header (NO Bearer prefix!)
curl -sk "https://127.0.0.1:18444/users/view/me" \
  -H "Authorization: ${MISP_ADMIN_KEY}" \
  -H "Accept: application/json"
```

### 3.8 `opencti` (OpenCTI 6.x GraphQL)
```bash
sudo sysctl -w vm.max_map_count=1048575
$COMPOSE --profile opencti up -d
set -a && source labs/e2e-free-soc/.env && set +a
# GraphQL endpoint accepts POST only (GET returns 405)
curl -fsS -X POST "http://127.0.0.1:18080/graphql" \
  -H "Authorization: Bearer ${OPENCTI_ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"query":"query { about { version } }"}'
```

### 3.9 `splunk-core` (Splunk Enterprise Core)
```bash
$COMPOSE --profile splunk-core up -d
# Wait for Ansible provisioning to finish (~1-3 min)
$COMPOSE --profile splunk-core logs -f splunk-core
curl -sk "https://127.0.0.1:18089/services/server/info" | head -n 20
```

---

## 4. Clean Teardown (`down -v`)

Always tear down containers **and** ephemeral volumes before switching to the next heavy profile:

```bash
# Single profile teardown
docker compose -f labs/e2e-free-soc/docker-compose.yml --profile "$PROFILE" down -v

# Full cleanup across all 9 profiles
docker compose -f labs/e2e-free-soc/docker-compose.yml \
  --profile openbao --profile mailpit --profile opensearch --profile elastic \
  --profile wazuh --profile dfir-iris --profile misp --profile opencti \
  --profile splunk-core down -v
```

See [docs/SOLO_DEV_FREE_ACCOUNTS_AND_E2E_GUIDE.md](../../docs/SOLO_DEV_FREE_ACCOUNTS_AND_E2E_GUIDE.md) for the complete 46-integration solo-developer manual (including free cloud accounts, all 16 passive OSINT feeds, and opt-in `--ignored` Cargo smoke tests).
