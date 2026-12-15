---
name: mock-osint-feeds-api
description: Pure-Rust in-memory trait and fixture mocking guide covering all 16 passive OSINT threat intelligence feeds in SOCLens v4.0 (zero HTTP servers, zero external network calls during tests).
---

# Pure-Rust Mock Passive OSINT Feeds Skill (`crates/soclens-connectors/src/osint.rs`)

Use this skill when building or extending Pure-Rust in-memory test doubles for SOCLens's 16 passive OSINT feeds so enrichment, AI research tools, and IOC normalization run 100% offline with zero listening ports and zero external network egress.

> **ZERO-WEBSERVER INVARIANT:** Never spawn a local HTTP server or bind `TcpListener` to mock OSINT feeds. Inject an in-memory Rust trait / fixture provider (see `.agents/skills/mock-api-builder/SKILL.md`).

## In-Memory Multiplexed Provider Pattern

Implement a single in-memory `MockOsintProvider` dispatching by normalized feed key and IOC type (`Ipv4`, `Ipv6`, `Domain`, `Url`, `Hash`, `Cve`) with deterministic HMAC-seeded verdicts:

1. **DNS & Infrastructure (No-Key Passive Feeds):**
   - `doh_primary` / `doh_fallback`: synthetic A/AAAA/MX/TXT/NS answers resolving `*.sim-threat.invalid` to `198.51.100.42` / `2001:db8::42`.
   - `rdap`, `geoip`, `ripestat`: synthetic ASN `64512` (`SimNet Research AS`), country code `ZZ`, prefix `198.51.100.0/24`, registrar `SimRegistrar.example`.
   - `shodan_internetdb`: synthetic ports (`[443, 8443]`), tags (`["self-signed"]`), hostnames (`["ioc-host.sim-threat.invalid"]`), CVEs (`["CVE-2024-0001"]`).
   - `crtsh`, `urlscan`, `dshield`, `wayback`: deterministic certificate, scan, attack-count, and archive capture fixtures.
2. **Threat Intel & Vulnerability Feeds:**
   - `otx`, `greynoise`, `hashlookup`: synthetic pulses, scanner classifications, and known-clean vs unknown hash verdicts.
   - `cveawg`, `epss`, `cisa_kev`: deterministic CVE 5.0 JSON records, EPSS scores (`0.84210`), and synthetic KEV catalog entries.
3. **API-Keyed Feeds:**
   - `virustotal` (`x-apikey`), `abuseipdb` (`Key`), `threatfox` / `urlhaus` / `malwarebazaar` (`Auth-Key`): verify header presence/redaction in mock capture state and return deterministic verdict payloads (plus toggleable `401`/`429`/timeout faults).

## Mandatory Security & Negative Test Coverage

1. **Private/Internal IP Egress Blocking:** Assert that RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), loopback (`127.0.0.0/8`, `::1`), link-local (`169.254.0.0/16`, `fe80::/10`), and carrier-grade NAT (`100.64.0.0/10`) addresses are **never** forwarded to external OSINT providers (including `shodan_internetdb`).
2. **Path & Query Encoding:** Assert indicators containing `/`, `?`, `#`, `..`, whitespace, or Unicode control chars are validated and percent-encoded before any request construction.
3. **Zero Real IOCs:** Seed tests exclusively with RFC 2606 domains, RFC 5737 / RFC 3849 IPs, and synthetic hashes so `soclens leak-check` passes cleanly.

## Verification

```bash
cargo test -p soclens-connectors
cargo test -p soclens-core
cargo test -p soclens-arch-tests
cargo run --locked -p soclens-core --example leak_check
```
