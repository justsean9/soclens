# SOCLens v4.0 — Free Self-Hosted Local Docker E2E SOC Labs

Zero-SaaS, loopback-only (`127.0.0.1`) Docker Compose profiles for running live wire-protocol E2E tests against **7 self-hosted SOC platforms**, **OpenBao PAM**, and **Mailpit + Rspamd**.

> **Security & Lab Invariants:**
> - **Every** published port binds strictly to `127.0.0.1` (optional port overrides `IRIS_HOST_PORT`, `MISP_HOST_PORT`, `OPENCTI_HOST_PORT` remain `127.0.0.1`-bound).
> - Zero hardcoded real credentials: copy `.env.example` to a local gitignored `.env` (`chmod 0600`) and replace every placeholder.
> - Ephemeral TLS certificates (`wazuh_certs`, `iris_certs`, `misp_certs`) live exclusively inside Docker volumes with `0600` private keys — zero `.pem` files are ever written to the host repo.
> - All services include updater opt-out labels (`wud.watch: "false"`, `com.centurylinklabs.watchtower.enable: "false"`).
> - **Sequential Execution Rule:** Start **one** heavy SIEM/CTI profile at a time, run its live `--ignored` Cargo smoke test, and tear down (`down -v`) before starting the next profile so a 16–32 GB workstation does not OOM.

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

## 2. Live-Verified Profile & Port Matrix (`127.0.0.1` Only)

| Profile | Live-Verified Images / Services | Localhost Endpoint(s) | Est. RAM | Notes / Gotchas |
| :--- | :--- | :--- | :---: | :--- |
| **`openbao`** | `ghcr.io/openbao/openbao:2.2.2` (KV v2 dev mode) | `http://127.0.0.1:18200` | ~128 MB | Vault-compatible PAM (`secret_provider = "hashicorp_vault"`). |
| **`mailpit`** | `axllent/mailpit:latest` + `rspamd/rspamd:latest` | SMTP `127.0.0.1:11025`, UI/API `http://127.0.0.1:18025`, Rspamd `http://127.0.0.1:11333` | ~128 MB | Local email capture + spam/phishing scoring sandbox. |
| **`opensearch`** | `opensearchproject/opensearch:2.19.8` (Security Analytics bundled) | `http://127.0.0.1:19200` *(or `https://` if `OPENSEARCH_DISABLE_SECURITY_PLUGIN=false`)* | ~2 GB | `GET /_plugins/_security_analytics/alerts?detectorType=windows`. |
| **`elastic`** | `elasticsearch:8.17.0` + `elastic-init` + `kibana:8.17.0` (Basic Free) | ES `http://127.0.0.1:19201`, Kibana `http://127.0.0.1:15601` | ~3–4 GB | `elastic-init` sets `kibana_system` password automatically. Set `SOCLENS_E2E_ELASTIC_WRITEBACK=1` to also exercise Kibana `POST /api/detection_engine/signals/status` writeback (`kbn-xsrf: true`). |
| **`wazuh`** | `wazuh-certs-generator:0.0.2` + `wazuh-indexer:4.11.2` + `wazuh-indexer-init` + `wazuh-manager:4.11.2` | Manager `https://127.0.0.1:55000`, Indexer `https://127.0.0.1:19202` | ~3–4 GB | `wazuh-indexer-init` applies `${WAZUH_INDEXER_PASSWORD}` over mTLS automatically; certs stay in `wazuh_certs` volume; Manager JWT TTL is 900s; vulns live in Indexer `wazuh-states-vulnerabilities-*`. |
| **`dfir-iris`** | `ghcr.io/dfir-iris/iriswebapp_{app,db,nginx}:v2.4.25` + `iris-certs-gen` + `mirror.gcr.io/library/rabbitmq:3.13-management-alpine` | `https://127.0.0.1:${IRIS_HOST_PORT:-18443}` | ~2 GB | `iris-certs-gen` creates ephemeral `0600` TLS key in `iris_certs` volume; Swagger at `/api-docs`; connector supports `/api/v2/*` with v2.4 route fallback. |
| **`misp`** | `ghcr.io/misp/misp-docker/{misp-core,misp-nginx}:latest` (MISP 2.5.53) + `misp-certs-gen` + `mirror.gcr.io/library/mariadb:10.11` + `ghcr.io/valkey-io/valkey:7.2-alpine` | `https://127.0.0.1:${MISP_HOST_PORT:-18444}` | ~2–3 GB | `misp-nginx` fronts `misp-core` FastCGI `:9002` with `0600` TLS key in `misp_certs`. Send **raw** `Authorization: <MISP_ADMIN_KEY>` (**NO** `Bearer` prefix!) + `Accept: application/json`. |
| **`opencti`** | `ghcr.io/opencti-platform/opencti/{platform,worker}:6.5.10` + `elasticsearch:8.17.0` + `mirror.gcr.io/library/{redis,rabbitmq}` + `cgr.dev/chainguard/minio:latest` | `http://127.0.0.1:${OPENCTI_HOST_PORT:-18080}/graphql` | ~6–8 GB | `POST /graphql` only (`GET` -> `405`). Requires valid UUIDv4 `OPENCTI_ADMIN_TOKEN` and `vm.max_map_count=1048575`. |
| **`splunk-core`** | `splunk/splunk:10.6.2` (includes `SPLUNK_GENERAL_TERMS=--accept-sgt-current-at-splunk-com` & `SPLUNK_START_ARGS=--accept-license`) | Web `http://127.0.0.1:18000`, REST `https://127.0.0.1:18089` | ~2–4 GB | First boot takes 1–3 min (`Ansible playbook complete`). 60-day trial (or import 6-month 10 GB Dev License). Core SPL only (no ES). |

---

## 3. Exact Cargo Live E2E Commands (`--ignored`)

Default `cargo test --workspace` stays 100% offline and deterministic (every live test is `#[ignore]`). Load your local `.env` (`set -a && source labs/e2e-free-soc/.env && set +a`) and run one profile at a time:

```bash
# Validate rendered Compose config without starting containers
docker compose --env-file labs/e2e-free-soc/.env.example -f labs/e2e-free-soc/docker-compose.yml --profile '*' config >/dev/null

# Phase 0 — Zero-key Public OSINT (no Docker/keys needed), Mailpit, Splunk Core
cargo test -p soclens-connectors --test live_e2e_phase0 live_e2e_osint -- --ignored --nocapture
cargo test -p soclens-connectors --test live_e2e_phase0 live_e2e_mailpit -- --ignored --nocapture
SPLUNK_ADMIN_PASSWORD="${SPLUNK_ADMIN_PASSWORD}" \
  cargo test -p soclens-connectors --test live_e2e_phase0 live_e2e_splunk -- --ignored --nocapture

# OpenBao PAM (127.0.0.1:18200)
OPENBAO_DEV_ROOT_TOKEN="${OPENBAO_DEV_ROOT_TOKEN}" \
  cargo test -p soclens-secrets --test live_e2e_pam -- --ignored --nocapture

# Local Docker SOC Labs (start ONE profile, source labs/e2e-free-soc/.env, run test, then `down -v`)
cargo test -p soclens-connectors --test live_e2e_docker_soc live_e2e_opensearch -- --ignored --nocapture
SOCLENS_E2E_ELASTIC_WRITEBACK=1 \
  cargo test -p soclens-connectors --test live_e2e_docker_soc live_e2e_elastic -- --ignored --nocapture
cargo test -p soclens-connectors --test live_e2e_docker_soc live_e2e_wazuh -- --ignored --nocapture
cargo test -p soclens-connectors --test live_e2e_docker_soc live_e2e_dfir_iris -- --ignored --nocapture
cargo test -p soclens-connectors --test live_e2e_docker_soc live_e2e_misp -- --ignored --nocapture
cargo test -p soclens-connectors --test live_e2e_docker_soc live_e2e_opencti -- --ignored --nocapture

# Cloud Free & BYOL (14 tests; unset env vars cleanly skip)
cargo test -p soclens-connectors --test live_e2e_cloud_byol -- --ignored --nocapture
```

---

## 4. Confirmed Live E2E Verification Results (10/10 Live PASS + 14/14 Cloud/BYOL)

| Stack / Profile | Test Suite & Function | Status | Live Wire Evidence |
| :--- | :--- | :---: | :--- |
| **Zero-Key Public OSINT** | `live_e2e_phase0::live_e2e_osint_zero_key_and_optional_keyed` | **PASS** | All 6 zero-key feeds `ok` (`shodan_internetdb`, `rdap_bgp` AS13335, `cisa_kev` Log4Shell, `nvd_epss` EPSS/CVSS, `osv_dev` GHSA, `crt_sh`) + all 16 feeds blocked on private IP `10.0.0.1` |
| **`openbao`** (`2.2.2`) | `live_e2e_pam::live_e2e_openbao_kv2_write_and_fetch` | **PASS** | KV v2 write + `fetch_pam_secrets` read-back + fail-closed bad-token redaction |
| **`mailpit`** (`+ rspamd`) | `live_e2e_phase0::live_e2e_mailpit_eml_ingest` | **PASS** | Rspamd `/ping` `pong`; SMTP ingest (`:11025`) + raw `.eml` fetch (`:18025`) + `parse_eml_to_alert` |
| **`opensearch`** (`2.19.8`) | `live_e2e_docker_soc::live_e2e_opensearch_security_analytics` | **PASS** | Cluster `soclens-opensearch-lab` v2.19.8 connected + detectors/findings/alerts + empty-ack guard |
| **`elastic`** (`8.17.0`) | `live_e2e_docker_soc::live_e2e_elastic_security` | **PASS** | ES v8.17.0 connected, seeded alert fetched & searched, AND `SOCLENS_E2E_ELASTIC_WRITEBACK=1` Kibana `signals/status` writeback |
| **`wazuh`** (`4.11.2`) | `live_e2e_docker_soc::live_e2e_wazuh_manager_and_indexer` | **PASS** | Manager API v4.11.2 JWT + Indexer alerts/vulns query + active-response newline guard |
| **`dfir-iris`** (`v2.4.25`) | `live_e2e_docker_soc::live_e2e_dfir_iris_alerts_cases_iocs` | **PASS** | Alerts/cases list, status update, alert-to-case escalation, and `add_case_ioc` (type 76 `ip-any`) |
| **`misp`** (`2.5.53`) | `live_e2e_docker_soc::live_e2e_misp_events_attributes_sightings` | **PASS** | PyMISP version check, published event fetch, attribute search, and sighting writeback (`values[]`) |
| **`opencti`** (`6.5.10`) | `live_e2e_docker_soc::live_e2e_opencti_graphql_observables_incidents_notes` | **PASS** | GraphQL version `6.5.10`, observable search, incident fetch, and `noteAdd` mutation (`attribute_abstract`) |
| **`splunk-core`** (`10.6.2`) | `live_e2e_phase0::live_e2e_splunk_core_connection_indexes_and_search` | **PASS** | Connected (`Splunk 10.6.2.5`), read-only `eventcount` index listing, `makeresults`, `\| delete` guard blocked |
| **Cloud / BYOL (14)** | `live_e2e_cloud_byol -- --ignored` | **14/14 clean-skip** | All 14 Cloud Free & BYOL smoke tests cleanly skip when credentials are unset |

---

## 5. Manual Curl Smoke Checks & Seeding Snippets

```bash
COMPOSE="docker compose -f labs/e2e-free-soc/docker-compose.yml"
set -a && source labs/e2e-free-soc/.env && set +a

# openbao (KV v2 write)
$COMPOSE --profile openbao up -d
curl -fsS -X POST "http://127.0.0.1:18200/v1/secret/data/soclens/test" \
  -H "X-Vault-Token: ${OPENBAO_DEV_ROOT_TOKEN}" -H "Content-Type: application/json" \
  -d '{"data":{"demo_key":"rfc2606-synthetic-value"}}'

# mailpit + rspamd
$COMPOSE --profile mailpit up -d
curl -fsS "http://127.0.0.1:18025/api/v1/info" && curl -fsS "http://127.0.0.1:11333/ping"

# opensearch
$COMPOSE --profile opensearch up -d
curl -fsS "http://127.0.0.1:19200/_plugins/_security_analytics/alerts?detectorType=windows"

# elastic (ES + Kibana)
$COMPOSE --profile elastic up -d
curl -fsS "http://127.0.0.1:15601/api/status" | head -c 200

# wazuh (Manager JWT + Indexer)
$COMPOSE --profile wazuh up -d
printf 'user = "%s:%s"\n' "${WAZUH_API_USERNAME}" "${WAZUH_API_PASSWORD}" | \
  curl -sk -K - -X POST "https://127.0.0.1:55000/security/user/authenticate"

# dfir-iris (v2.4.25; fetch user API key in UI under My Settings -> API Key)
$COMPOSE --profile dfir-iris up -d
curl -sk "https://127.0.0.1:${IRIS_HOST_PORT:-18443}/api/v2/cases?page=1&per_page=10" \
  -H "Authorization: Bearer ${SOCLENS_E2E_IRIS_API_KEY}"

# misp (raw Authorization header — NO Bearer prefix!)
$COMPOSE --profile misp up -d
curl -sk "https://127.0.0.1:${MISP_HOST_PORT:-18444}/users/view/me" \
  -H "Authorization: ${MISP_ADMIN_KEY}" -H "Accept: application/json"

# opencti (POST /graphql only)
sudo sysctl -w vm.max_map_count=1048575
$COMPOSE --profile opencti up -d
curl -fsS -X POST "http://127.0.0.1:${OPENCTI_HOST_PORT:-18080}/graphql" \
  -H "Authorization: Bearer ${OPENCTI_ADMIN_TOKEN}" -H "Content-Type: application/json" \
  -d '{"query":"query { about { version } }"}'

# splunk-core (wait ~1-3 min for Ansible bootstrap)
$COMPOSE --profile splunk-core up -d
curl -sk "https://127.0.0.1:18089/services/server/info" | head -n 20
```

---

## 6. Clean Teardown (`down -v`)

Always tear down containers **and** ephemeral volumes before switching to the next heavy profile:

```bash
# Single profile teardown
docker compose -f labs/e2e-free-soc/docker-compose.yml --profile "$PROFILE" down -v --remove-orphans

# Full cleanup across ALL 9 profiles (removes containers, networks, and ephemeral volumes)
docker compose -f labs/e2e-free-soc/docker-compose.yml --profile '*' down -v --remove-orphans

# Delete local .env when finished so zero temporary lab credentials remain on disk
rm -f labs/e2e-free-soc/.env
```

See [docs/SOLO_DEV_FREE_ACCOUNTS_AND_E2E_GUIDE.md](../../docs/SOLO_DEV_FREE_ACCOUNTS_AND_E2E_GUIDE.md) for the complete 46-integration solo-developer manual (free cloud accounts, all 16 passive OSINT feeds, commercial trials, and anti-leak hygiene).
