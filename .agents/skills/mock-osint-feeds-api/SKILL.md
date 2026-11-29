---
name: mock-osint-feeds-api
description: Use this skill when building a local configurable fake OSINT server covering all 16 passive threat intelligence feeds (21 endpoint keys) in soclens/osint.py so OSINT lookups and AI enrichment run offline with deterministic synthetic IOC intelligence.
---

# Mock Passive OSINT Feeds API Skill (`soclens/osint.py`)

Use this skill to create a single configurable loopback HTTP server that multiplexes all 21 external endpoints in `OSINTClient.DEFAULT_ENDPOINTS` (`soclens/osint.py`) across 16 free and optional-key passive OSINT feeds, preventing real external traffic or real org IOC exposure during isolated testing.

## Why One Multiplexed Mock Server Works Best

`OSINTClient.__init__(config=..., endpoints=...)` (`soclens/osint.py`) accepts an `endpoints: Mapping[str, str]` dictionary overriding every external URL key cleanly! Hosting one local `ThreadingHTTPServer` on `http://127.0.0.1:<port>` with path prefixes lets a single mock endpoint handle all 21 feeds:

```python
MOCK_OSINT_ENDPOINTS = {
    "doh_primary": f"{base}/doh",
    "doh_fallback": f"{base}/doh-fallback",
    "rdap": f"{base}/rdap",
    "geoip": f"{base}/geoip",
    "ripestat": f"{base}/ripestat",
    "shodan_internetdb": f"{base}/shodan",
    "crtsh": f"{base}/crtsh",
    "urlscan": f"{base}/urlscan",
    "dshield": f"{base}/dshield",
    "wayback": f"{base}/wayback",
    "otx": f"{base}/otx",
    "greynoise": f"{base}/greynoise",
    "hashlookup": f"{base}/hashlookup",
    "cveawg": f"{base}/cveawg",
    "epss": f"{base}/epss",
    "cisa_kev": f"{base}/cisa_kev/kev.json",
    "virustotal": f"{base}/vt",
    "abuseipdb": f"{base}/abuseipdb",
    "threatfox": f"{base}/threatfox",
    "urlhaus": f"{base}/urlhaus",
    "malwarebazaar": f"{base}/malwarebazaar",
}
```

## Endpoint Contract Checklist (Verify Against `soclens/osint.py`)

1. **DoH (`doh_primary`, `doh_fallback`):** `GET /doh?name=<dom>&type=<A|AAAA|MX|TXT|NS>` (accept JSON `Accept: application/dns-json`) -> Return RFC 8484 JSON `{"Status": 0, "Answer": [{"name": dom, "type": 1, "TTL": 300, "data": "198.51.100.42"}]}`.
2. **RDAP (`rdap`):** `GET /rdap/ip/{ip}` & `GET /rdap/domain/{dom}` -> Return `handle`, `name`, `startAddress`, `endAddress`, `events` (registration/expiration), `entities` with synthetic registrar `"SimRegistrar.example"`.
3. **GeoIP (`geoip`):** `GET /geoip/{ip}` -> Return `{"ip": ip, "success": true, "country": "Syntheticland", "country_code": "ZZ", "connection": {"asn": 64512, "org": "SimNet Research AS", "isp": "SimNet Transit"}}`.
4. **RIPEstat (`ripestat`):** `GET /ripestat/network-info/data.json?resource={ip}` & `/prefix-overview/data.json` -> Return `{"status": "ok", "data": {"asns": ["64512"], "prefix": "198.51.100.0/24"}}`.
5. **Shodan InternetDB (`shodan_internetdb`):** `GET /shodan/{ip}` -> Return `{"ip": ip, "ports": [443, 8443], "cpes": [], "hostnames": ["ioc-host.sim-threat.invalid"], "tags": ["self-signed"], "vulns": ["CVE-2024-0001"]}`.
6. **crt.sh (`crtsh`):** `GET /crtsh/?q=%.{dom}&output=json` -> Return `[{"issuer_name": "CN=SimCA", "common_name": dom, "name_value": dom, "not_before": "...", "not_after": "..."}]`.
7. **URLScan.io (`urlscan`):** `GET /urlscan/search/?q=...` (check optional `API-Key` header if configured for key testing) -> Return `{"results": [{"page": {"domain": dom, "ip": "198.51.100.42"}, "task": {"uuid": "sim-scan-1", "time": "..."}}]}`.
8. **SANS DShield (`dshield`):** `GET /dshield/ip/{ip}?json` -> Return `{"ip": {"number": ip, "count": 42, "attacks": 12, "asname": "SIMNET-AS"}}`.
9. **Wayback CDX (`wayback`):** `GET /wayback?url=...&output=json` -> Return header row + capture rows `[["urlkey", "timestamp", "original", "mimetype", "statuscode"], ...]`.
10. **AlienVault OTX (`otx`):** `GET /otx/indicators/{type}/{val}/general` (check optional `X-OTX-API-KEY`) -> Return `{"pulse_info": {"count": 2, "pulses": [{"name": "Synthetic C2 Infrastructure", "tags": ["c2"]}]}}`.
11. **GreyNoise (`greynoise`):** `GET /greynoise/{ip}` (check `key` header if auth enforced) -> Return `{"ip": ip, "noise": true, "riot": false, "classification": "malicious", "name": "Simulated Scanner"}`.
12. **CIRCL hashlookup (`hashlookup`):** `GET /hashlookup/{sha256|sha1|md5}/{hash}` -> Return `200` with benign metadata for known synthetic clean hashes or `404` for unknown/malicious synthetic hashes.
13. **MITRE CVE AWG / FIRST EPSS / CISA KEV:**
    - `GET /cveawg/{cve_id}` -> CVE 5.0 JSON record (`cveMetadata`, `containers.cna`).
    - `GET /epss?cve={cve_id}` -> `{"status": "OK", "data": [{"cve": cve_id, "epss": "0.84210", "percentile": "0.97120"}]}`.
    - `GET /cisa_kev/kev.json` -> `{"catalogVersion": "2026.01.01-sim", "vulnerabilities": [...]}`.
14. **API-Keyed Feeds (VirusTotal, AbuseIPDB, abuse.ch):**
    - `GET /vt/{ip_addresses|domains|files}/{val}` (check `x-apikey`) -> Return v3 `{"data": {"attributes": {"last_analysis_stats": {"malicious": 9, "suspicious": 2, "harmless": 58}}}}`.
    - `GET /abuseipdb/check?ipAddress={ip}` (check `Key`) -> Return `{"data": {"ipAddress": ip, "abuseConfidenceScore": 87, "totalReports": 19}}`.
    - `POST /threatfox`, `POST /urlhaus/...`, `POST /malwarebazaar` (check `Auth-Key` header) -> Return `{"query_status": "ok", "data": [...]}`.

## Synthetic Correlation & Security Guidelines

- Derive deterministic verdicts/ASNs/ports from an HMAC seed + the queried IOC so synthetic indicators from Mock RF/S1 alerts (`dom-*.sim-threat.invalid`, RFC 5737 `198.51.100.*`, `203.0.113.*`, `192.0.2.*`, synthetic hashes) correlate cleanly across Mock RF, Mock S1, and Mock OSINT!
- Only seed RFC 2606 / RFC 5737 / RFC 3849 test entities; never echo real domains/IPs or call out to public internet during `mock_ai_real_data_isolation=true`.
- When integrating into `WebRuntimeState.get_osint_client()`, override `endpoints=MOCK_OSINT_ENDPOINTS` whenever `is_mock_isolation_active()` and Mock OSINT is running, and ensure `osint_timeout` & `no_proxy` bypass localhost cleanly.

## Verification

- Test `OSINTClient(endpoints=..., config=...).lookup(indicator)` for IPv4, domain, hash, URL, and CVE across both auth-enforced and unauthenticated modes.
- Run `uv run python scripts/check_leaks.py`, `uv run --with ruff ruff check soclens tests`, and `uv run --with pytest pytest tests/test_osint.py -v`.
