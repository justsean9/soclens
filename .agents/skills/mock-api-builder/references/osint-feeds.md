# Pure-Rust Mock Passive OSINT Feeds (`crates/soclens-connectors/src/osint.rs`)

Implement a single in-memory `MockOsintProvider` dispatching by normalized feed key and IOC type (`Ipv4`, `Ipv6`, `Domain`, `Url`, `Hash`, `Cve`) with deterministic HMAC-seeded verdicts and zero external network calls.

## Feed Fixtures (All 16 Passive Feeds)
1. **DNS & Infrastructure (No-Key):**
   - `doh_primary` / `doh_fallback`: resolve `*.sim-threat.invalid` to `198.51.100.42` / `2001:db8::42`.
   - `rdap`, `geoip`, `ripestat`: ASN `64512` (`SimNet Research AS`), country `ZZ`, prefix `198.51.100.0/24`, registrar `SimRegistrar.example`.
   - `shodan_internetdb`: ports `[443, 8443]`, tags `["self-signed"]`, hostnames `["ioc-host.sim-threat.invalid"]`, CVEs `["CVE-2024-0001"]`.
   - `crtsh`, `urlscan`, `dshield`, `wayback`: deterministic certificate, scan, attack-count, and archive fixtures.
2. **Threat Intel & Vulnerability Feeds:**
   - `otx`, `greynoise`, `hashlookup`: synthetic pulses, scanner classifications, and known-clean vs. unknown hash verdicts.
   - `cveawg`, `epss`, `cisa_kev`: CVE 5.0 JSON records, EPSS scores (`0.84210`), and synthetic KEV entries.
3. **API-Keyed Feeds:**
   - `virustotal` (`x-apikey`), `abuseipdb` (`Key`), `threatfox` / `urlhaus` / `malwarebazaar` (`Auth-Key`): verify header presence/redaction in capture state and support toggleable `401`/`429`/timeout faults.

## Mandatory Negative Test Coverage
1. **Private/Internal IP Egress Blocking:** Assert RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), loopback (`127.0.0.0/8`, `::1`), link-local (`169.254.0.0/16`, `fe80::/10`), and CGNAT (`100.64.0.0/10`) addresses are never forwarded to external OSINT providers (including `shodan_internetdb`).
2. **Path & Query Encoding:** Assert indicators containing `/`, `?`, `#`, `..`, whitespace, or Unicode control chars are validated and percent-encoded before request construction.
3. **Zero Real IOCs:** Use only RFC 2606 domains, RFC 5737/3849 IPs, and synthetic hashes.

```bash
cargo test -p soclens-connectors && cargo test -p soclens-core && cargo test -p soclens-arch-tests
cargo run --locked -p soclens-core --example leak_check
```
