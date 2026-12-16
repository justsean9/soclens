import type { OsintFeedCatalogResponse, OsintFeedHit, OsintFeedStatus, OsintLookupBundle } from "../types";

const BASE_CATALOG_FEEDS: Omit<OsintFeedStatus, "enabled" | "configured">[] = [
  {
    id: "shodan_internetdb",
    display_name: "Shodan InternetDB",
    tier: "zero_key",
    category: "Infrastructure",
    supported_kinds: ["ipv4"],
    description: "Fast passive port, CPE, hostname, and CVE index for public IPv4 hosts.",
    what_it_returns: "Open ports, hostnames, CPEs, known CVEs, and service tags",
    setting_key: null,
    setting_label: null,
    cache_note: "Live",
  },
  {
    id: "rdap_bgp",
    display_name: "RIPEstat BGP / ASN",
    tier: "zero_key",
    category: "Infrastructure",
    supported_kinds: ["ipv4", "ipv6"],
    description: "Regional Internet Registry BGP routing and autonomous system ownership.",
    what_it_returns: "Announced BGP prefix, origin ASN, organization holder, and routing status",
    setting_key: null,
    setting_label: null,
    cache_note: "Live",
  },
  {
    id: "crt_sh",
    display_name: "crt.sh CT Logs",
    tier: "zero_key",
    category: "Infrastructure",
    supported_kinds: ["domain"],
    description: "Certificate Transparency log search for domain certificates and subdomains.",
    what_it_returns: "Certificate Transparency entries, unique subdomains/CNs, CA issuers, and issuance dates",
    setting_key: null,
    setting_label: null,
    cache_note: "Live",
  },
  {
    id: "nvd_epss",
    display_name: "NVD 2.0 + FIRST EPSS",
    tier: "zero_key",
    category: "Vulnerability",
    supported_kinds: ["cve"],
    description: "NIST NVD vulnerability metadata paired with FIRST EPSS exploitation probability.",
    what_it_returns: "CVSS v4.0/v3.1 base score, vector, CWE, description, and 30-day EPSS exploit probability",
    setting_key: "nvd_api_key",
    setting_label: "NVD API Key (optional rate boost)",
    cache_note: "Live",
  },
  {
    id: "cisa_kev",
    display_name: "CISA KEV Catalog",
    tier: "zero_key",
    category: "Vulnerability",
    supported_kinds: ["cve"],
    description: "CISA Known Exploited Vulnerabilities catalog with mandatory remediation deadlines.",
    what_it_returns: "Known Exploited Vulnerabilities status, vendor/product, remediation due date, and ransomware use",
    setting_key: null,
    setting_label: null,
    cache_note: "6h cache",
  },
  {
    id: "osv_dev",
    display_name: "Google OSV.dev",
    tier: "zero_key",
    category: "Vulnerability",
    supported_kinds: ["cve"],
    description: "Open-source vulnerability database across ecosystems and advisory aliases.",
    what_it_returns: "Open-source vulnerability advisories, affected packages/ecosystems, and GHSA aliases",
    setting_key: null,
    setting_label: null,
    cache_note: "Live",
  },
  {
    id: "virustotal",
    display_name: "VirusTotal v3",
    tier: "api_key",
    category: "Reputation",
    supported_kinds: ["ipv4", "ipv6", "domain", "url", "sha256", "sha1", "md5"],
    description: "Multi-engine AV/URL reputation verdicts and community score.",
    what_it_returns: "Malicious, suspicious, and harmless vendor counts plus reputation score",
    setting_key: "virustotal_api_key",
    setting_label: "VirusTotal API Key",
    cache_note: "Live",
  },
  {
    id: "abuseipdb",
    display_name: "AbuseIPDB v2",
    tier: "api_key",
    category: "Reputation",
    supported_kinds: ["ipv4", "ipv6"],
    description: "Crowdsourced IP abuse confidence and ISP/country attribution.",
    what_it_returns: "Abuse confidence percentage, 90-day report volume, ISP, and country",
    setting_key: "abuseipdb_api_key",
    setting_label: "AbuseIPDB API Key",
    cache_note: "Live",
  },
  {
    id: "greynoise",
    display_name: "GreyNoise v3",
    tier: "api_key",
    category: "Reputation",
    supported_kinds: ["ipv4"],
    description: "Distinguishes opportunistic internet scanners and benign RIOT services.",
    what_it_returns: "Classification, internet noise flag, benign RIOT status, and actor name",
    setting_key: "greynoise_api_key",
    setting_label: "GreyNoise API Key",
    cache_note: "Live",
  },
  {
    id: "urlscan",
    display_name: "urlscan.io",
    tier: "api_key",
    category: "Reputation",
    supported_kinds: ["ipv4", "domain", "url", "sha256"],
    description: "Passive search across historical urlscan.io web page captures.",
    what_it_returns: "Historical scan hit count, latest page domain, and capture metadata",
    setting_key: "urlscan_api_key",
    setting_label: "URLScan.io API Key",
    cache_note: "Live",
  },
  {
    id: "alienvault_otx",
    display_name: "AlienVault OTX",
    tier: "api_key",
    category: "Threat Intel",
    supported_kinds: ["ipv4", "ipv6", "domain", "url", "sha256", "sha1", "md5", "cve"],
    description: "Community threat pulses and adversary indicator sightings.",
    what_it_returns: "Pulse count, top pulse names, and community threat tags",
    setting_key: "alienvault_otx_api_key",
    setting_label: "AlienVault OTX API Key",
    cache_note: "Live",
  },
  {
    id: "pulsedive",
    display_name: "Pulsedive",
    tier: "api_key",
    category: "Threat Intel",
    supported_kinds: ["ipv4", "ipv6", "domain", "url"],
    description: "Aggregated indicator risk scoring, threat families, and feed sightings.",
    what_it_returns: "Risk level, linked threat count, and contributing feed count",
    setting_key: "pulsedive_api_key",
    setting_label: "Pulsedive API Key",
    cache_note: "Live",
  },
  {
    id: "threatfox",
    display_name: "abuse.ch ThreatFox",
    tier: "api_key",
    category: "Malware & C2",
    supported_kinds: ["ipv4", "domain", "url", "md5", "sha256"],
    description: "Curated IOC database tracking active malware C2 infrastructure.",
    what_it_returns: "IOC match count, malware family, and confidence level",
    setting_key: "abusech_auth_key",
    setting_label: "abuse.ch Auth-Key",
    cache_note: "Live",
  },
  {
    id: "malwarebazaar",
    display_name: "abuse.ch MalwareBazaar",
    tier: "api_key",
    category: "Malware & C2",
    supported_kinds: ["sha256", "sha1", "md5"],
    description: "Malware sample repository with file metadata and YARA/signature tags.",
    what_it_returns: "Malware signature, file name, file type, and sample tags",
    setting_key: "abusech_auth_key",
    setting_label: "abuse.ch Auth-Key",
    cache_note: "Live",
  },
  {
    id: "urlhaus",
    display_name: "abuse.ch URLhaus",
    tier: "api_key",
    category: "Malware & C2",
    supported_kinds: ["ipv4", "domain", "url", "md5", "sha256"],
    description: "Active malware distribution URLs, payload hosts, and hash sightings.",
    what_it_returns: "Malicious URL count, payload status, and threat classification",
    setting_key: "abusech_auth_key",
    setting_label: "abuse.ch Auth-Key",
    cache_note: "Live",
  },
  {
    id: "feodo_tracker",
    display_name: "abuse.ch Feodo Tracker",
    tier: "api_key",
    category: "Malware & C2",
    supported_kinds: ["ipv4"],
    description: "Botnet C2 IP blocklist tracking Emotet, QakBot, Pikabot, and Dridex.",
    what_it_returns: "Botnet malware family, C2 port, online status, and ASN",
    setting_key: "abusech_auth_key",
    setting_label: "abuse.ch Auth-Key",
    cache_note: "5m cache",
  },
  {
    id: "recorded_future",
    display_name: "Recorded Future",
    tier: "commercial",
    category: "Threat Intel",
    supported_kinds: ["ipv4", "domain", "url", "cve", "sha256", "sha1", "md5", "email"],
    description: "Enterprise threat intelligence risk score, evidence rules, and criticality.",
    what_it_returns: "Composite risk score (0-100), criticality level, and evidence summary",
    setting_key: "rf_api_token",
    setting_label: "Recorded Future API Token",
    cache_note: "Live",
  },
];

export function buildDevPreviewOsintCatalog(
  osintEnabled: boolean,
  rfEnabled: boolean,
  configuredSecretKeys: Set<string>,
): OsintFeedCatalogResponse {
  return {
    osint_enabled: osintEnabled,
    recorded_future_enabled: rfEnabled,
    feeds: BASE_CATALOG_FEEDS.map((spec) => {
      const isRf = spec.id === "recorded_future";
      const enabled = isRf ? rfEnabled : osintEnabled;
      const configured =
        spec.tier === "zero_key"
          ? osintEnabled
          : isRf
            ? configuredSecretKeys.has("rf_api_token") || configuredSecretKeys.has("rf_token")
            : Boolean(spec.setting_key && configuredSecretKeys.has(spec.setting_key));
      return { ...spec, enabled, configured };
    }),
  };
}

export function buildDevPreviewOsintLookup(
  rawIndicator: string,
  catalog: OsintFeedCatalogResponse,
): OsintLookupBundle {
  const indicator = rawIndicator.trim();
  const lower = indicator.toLowerCase();
  const kind = /^cve-\d{4}-\d+$/i.test(indicator)
    ? "cve"
    : /^(?:h(?:xx|tt)ps?):\/\//i.test(indicator)
      ? "url"
      : /^[a-f0-9]{64}$/i.test(indicator)
        ? "sha256"
        : /^[a-f0-9]{40}$/i.test(indicator)
          ? "sha1"
          : /^[a-f0-9]{32}$/i.test(indicator)
            ? "md5"
            : /^\d{1,3}(\.\d{1,3}){3}$/.test(indicator)
              ? "ipv4"
              : "domain";

  const isMaliciousCve = lower === "cve-2024-3094";
  const isNoteworthyIp = lower === "198.51.100.42" || lower === "1.1.1.1";

  const feeds: OsintFeedHit[] = catalog.feeds.map((spec) => {
    if (spec.id === "recorded_future" && (!spec.enabled || !spec.configured)) {
      return {
        feed: spec.id,
        display_name: spec.display_name,
        tier: spec.tier,
        status: "needs_key",
        verdict: "unconfigured",
        summary: "Configure Recorded Future API Token in Settings -> Connectors",
        latency_ms: 0,
      };
    }

    if (!spec.supported_kinds.includes(kind)) {
      return {
        feed: spec.id,
        display_name: spec.display_name,
        tier: spec.tier,
        status: "not_applicable",
        verdict: "info",
        summary: `Feed does not support ${kind} indicators`,
        latency_ms: 0,
      };
    }

    if (spec.tier === "api_key" && !spec.configured) {
      return {
        feed: spec.id,
        display_name: spec.display_name,
        tier: spec.tier,
        status: "needs_key",
        verdict: "unconfigured",
        summary: `Configure ${spec.setting_key ?? "API key"} in Settings -> Connectors`,
        latency_ms: 0,
      };
    }

    if (spec.id === "shodan_internetdb") {
      const vulns = isNoteworthyIp ? ["CVE-2024-6387"] : [];
      return {
        feed: spec.id,
        display_name: spec.display_name,
        tier: spec.tier,
        status: "ok",
        verdict: vulns.length > 0 ? "suspicious" : "info",
        summary: "Open ports: 3, Known CVEs: 1, Hostnames: 1 (CVE-2024-6387) [tags: cloud]",
        latency_ms: 42,
        score: vulns.length > 0 ? 65 : null,
        metrics: [
          { label: "Open Ports", value: "22, 80, 443" },
          { label: "Hostnames", value: "edge.example.net" },
          { label: "Known CVEs", value: vulns.join(", ") || "None" },
          { label: "Software / CPEs", value: "cpe:/a:openbsd:openssh:9.6" },
        ],
        tags: ["22/tcp", "443/tcp", ...vulns, "cloud"],
        raw_data: { ip: indicator, ports: [22, 80, 443], vulns, hostnames: ["edge.example.net"] },
      };
    }

    if (spec.id === "rdap_bgp") {
      return {
        feed: spec.id,
        display_name: spec.display_name,
        tier: spec.tier,
        status: "ok",
        verdict: "info",
        summary: "RIPEstat BGP prefix: 198.51.100.0/24, origin: AS64496 (EXAMPLE-ASN), announced: yes",
        latency_ms: 68,
        metrics: [
          { label: "BGP Prefix", value: "198.51.100.0/24" },
          { label: "Origin ASN", value: "AS64496" },
          { label: "Organization / Holder", value: "EXAMPLE-ASN — Documentation Network" },
          { label: "BGP Announced", value: "yes" },
        ],
        tags: ["AS64496", "198.51.100.0/24"],
        raw_data: { prefix: "198.51.100.0/24", asns: ["64496"], announced: true },
      };
    }

    if (spec.id === "crt_sh") {
      return {
        feed: spec.id,
        display_name: spec.display_name,
        tier: spec.tier,
        status: "ok",
        verdict: "info",
        summary: `4 CT cert(s), 2 unique CN(s); latest 2026-11-10 (Let's Encrypt E6)`,
        latency_ms: 95,
        metrics: [
          { label: "CT Certificates", value: "4" },
          { label: "Unique CNs", value: "2" },
          { label: "Latest Issuer", value: "Let's Encrypt E6" },
          { label: "Latest Not Before", value: "2026-11-10" },
          { label: "Observed CNs", value: `${indicator}, www.${indicator}` },
        ],
        tags: [indicator, `www.${indicator}`],
        raw_data: [{ common_name: indicator, issuer_name: "Let's Encrypt E6", not_before: "2026-11-10" }],
      };
    }

    if (spec.id === "nvd_epss") {
      const score = isMaliciousCve ? 100 : 75;
      return {
        feed: spec.id,
        display_name: spec.display_name,
        tier: spec.tier,
        status: "ok",
        verdict: isMaliciousCve ? "malicious" : "suspicious",
        summary: isMaliciousCve
          ? "FIRST EPSS: 0.89200 (percentile: 0.99400) | NVD CVSS: 10.0 (CRITICAL)"
          : "FIRST EPSS: 0.14200 (percentile: 0.81200) | NVD CVSS: 7.5 (HIGH)",
        latency_ms: 84,
        score,
        metrics: [
          { label: "CVSS Score", value: isMaliciousCve ? "10.0 (CRITICAL, v3.1)" : "7.5 (HIGH, v3.1)" },
          { label: "EPSS Probability", value: isMaliciousCve ? "89.20% (0.89200)" : "14.20% (0.14200)" },
          { label: "EPSS Percentile", value: isMaliciousCve ? "99.4%" : "81.2%" },
          { label: "CWE", value: "CWE-506" },
          { label: "Description", value: "Supply-chain backdoor in upstream compression library." },
        ],
        tags: [isMaliciousCve ? "CRITICAL" : "HIGH", "CWE-506"],
        raw_data: { cve: indicator.toUpperCase(), cvss: isMaliciousCve ? 10.0 : 7.5, epss: isMaliciousCve ? 0.892 : 0.142 },
      };
    }

    if (spec.id === "cisa_kev") {
      return {
        feed: spec.id,
        display_name: spec.display_name,
        tier: spec.tier,
        status: "ok",
        verdict: isMaliciousCve ? "malicious" : "info",
        summary: isMaliciousCve
          ? "CISA KEV match: Tukaani XZ Utils — Embedded Malicious Code (due: 2024-04-19, ransomware: Unknown)"
          : "Not listed in CISA KEV (1240 catalog entries)",
        latency_ms: 19,
        score: isMaliciousCve ? 95 : null,
        metrics: isMaliciousCve
          ? [
              { label: "Vendor / Product", value: "Tukaani XZ Utils" },
              { label: "Due Date", value: "2024-04-19" },
              { label: "Ransomware Use", value: "Unknown" },
              { label: "Required Action", value: "Downgrade or upgrade to uncompromised release." },
            ]
          : [
              { label: "Status", value: "Not Listed" },
              { label: "Catalog Entries", value: "1240" },
            ],
        tags: isMaliciousCve ? ["CISA KEV"] : [],
      };
    }

    if (spec.id === "osv_dev") {
      return {
        feed: spec.id,
        display_name: spec.display_name,
        tier: spec.tier,
        status: "ok",
        verdict: "suspicious",
        summary: "Upstream supply-chain compromise advisory (affected packages: 2) [aliases: GHSA-rxwq-x6h5-x525]",
        latency_ms: 51,
        score: 60,
        metrics: [
          { label: "Affected Packages", value: "2" },
          { label: "Packages", value: "Debian:xz-utils, Alpine:xz" },
          { label: "Aliases", value: "GHSA-rxwq-x6h5-x525" },
        ],
        tags: ["GHSA-rxwq-x6h5-x525"],
      };
    }

    const rfMalicious = isMaliciousCve || lower === "198.51.100.42" || lower === "malicious.example.com";
    return {
      feed: spec.id,
      display_name: spec.display_name,
      tier: spec.tier,
      status: "ok",
      verdict: rfMalicious ? "malicious" : "clean",
      summary: rfMalicious
        ? `Risk Score: 84 — High-confidence threat indicator in Recorded Future preview`
        : `Risk Score: 5 — No elevated risk rules triggered`,
      latency_ms: 73,
      score: rfMalicious ? 84 : 5,
      metrics: [
        { label: "Risk Score", value: rfMalicious ? "84/100" : "5/100" },
        { label: "Criticality", value: rfMalicious ? "malicious" : "clean" },
        { label: "Entity Type", value: kind },
      ],
      tags: [rfMalicious ? "malicious" : "clean"],
    };
  });

  return {
    indicator,
    kind,
    feeds,
    queried_at: new Date().toISOString(),
    duration_ms: 112,
  };
}
