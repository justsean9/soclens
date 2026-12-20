import type {
  ExtractedIoc,
  OfflineDecodeMode,
  OfflineDecodeResult,
} from "../../../views/threat/threatTypes";
import { maskOptimisticPrompt } from "../../../lib/promptRedaction";

export const MAX_OFFLINE_DECODE_BYTES = 65536;
const MAX_JWT_REDACT_DEPTH = 32;
const SENSITIVE_JWT_NEEDLES = [
  "password",
  "passwd",
  "pwd",
  "passphrase",
  "secret",
  "token",
  "apikey",
  "privatekey",
  "hash",
  "ntlm",
  "bcrypt",
  "argon",
  "salt",
  "plaintext",
  "credential",
  "cookie",
  "sessionid",
  "authorization",
  "bearer",
] as const;

function isSensitiveJwtKey(key: string): boolean {
  const norm = key.replace(/[^a-zA-Z0-9]/g, "").toLowerCase();
  return SENSITIVE_JWT_NEEDLES.some((needle) => norm.includes(needle));
}

function redactJwtJsonValue(val: unknown, depth = 0): unknown {
  if (depth > MAX_JWT_REDACT_DEPTH) return "[REDACTED:depth]";
  if (typeof val === "string") return maskOptimisticPrompt(val);
  if (Array.isArray(val)) return val.map((item) => redactJwtJsonValue(item, depth + 1));
  if (val && typeof val === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
      out[k] = isSensitiveJwtKey(k) ? "[REDACTED]" : redactJwtJsonValue(v, depth + 1);
    }
    return out;
  }
  return val;
}

export interface ContextualIndicatorCandidate {
  value: string;
  kind: ExtractedIoc["kind"] | "ipv6" | "jwt" | "base64";
  isPrivateOrReserved: boolean;
  suggestedMode?: OfflineDecodeMode;
}

const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder("utf-8", { fatal: false });
const utf16LeDecoder = new TextDecoder("utf-16le", { fatal: false });

const FORBIDDEN_INVISIBLE_RE =
  /[\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u1806\u180B-\u180F\u200B-\u200F\u202A-\u202E\u2060-\u206F\u3164\uFE00-\uFE0F\uFEFF\uFFA0\uFFF0-\uFFF8\u{1BCA0}-\u{1BCA3}\u{1D173}-\u{1D17A}\u{E0000}-\u{E0FFF}]/u;

export function utf8ByteLength(text: string): number {
  return utf8Encoder.encode(text).byteLength;
}

function parseIpv4Part(label: string): number | null {
  if (!label) return null;
  if (/^0[xX][0-9a-fA-F]+$/.test(label)) {
    const val = Number.parseInt(label.slice(2), 16);
    return Number.isSafeInteger(val) && val >= 0 ? val : null;
  }
  if (/^0[0-7]+$/.test(label)) {
    const val = Number.parseInt(label, 8);
    return Number.isSafeInteger(val) && val >= 0 ? val : null;
  }
  if (/^\d+$/.test(label)) {
    const val = Number.parseInt(label, 10);
    return Number.isSafeInteger(val) && val >= 0 ? val : null;
  }
  return null;
}

function parseIpv4ToUint32(raw: string): number | null {
  const clean = raw.trim().replace(/\.+$/, "");
  if (!clean || clean.includes(":")) return null;
  const parts = clean.split(".");
  if (parts.length < 1 || parts.length > 4) return null;
  // Require explicit hex/decimal uint32 for single-label forms so short numbers like "2026"
  // are only treated as IPs when written as `0x...` or large 32-bit values (>= 2^24 or 0).
  const nums: number[] = [];
  for (const part of parts) {
    const parsed = parseIpv4Part(part);
    if (parsed === null) return null;
    nums.push(parsed);
  }
  if (parts.length === 1) {
    const v = nums[0];
    if (v > 0xffffffff) return null;
    if (!/^0[xX]/.test(parts[0]) && v !== 0 && v < 0x01000000) return null;
    return v >>> 0;
  }
  for (let i = 0; i < nums.length - 1; i += 1) {
    if (nums[i] > 255) return null;
  }
  const tail = nums[nums.length - 1];
  if (parts.length === 2) {
    if (tail > 0xffffff) return null;
    return (((nums[0] << 24) >>> 0) + tail) >>> 0;
  }
  if (parts.length === 3) {
    if (tail > 0xffff) return null;
    return ((((nums[0] << 24) >>> 0) + (nums[1] << 16) + tail) >>> 0);
  }
  if (tail > 255) return null;
  return ((((nums[0] << 24) >>> 0) + (nums[1] << 16) + (nums[2] << 8) + tail) >>> 0);
}

function isNonPublicIpv4Uint32(ip: number): boolean {
  const o0 = (ip >>> 24) & 0xff;
  const o1 = (ip >>> 16) & 0xff;
  const o2 = (ip >>> 8) & 0xff;
  return (
    o0 === 0 || // 0.0.0.0/8 unspecified/this-network
    o0 === 10 || // 10.0.0.0/8 RFC 1918
    (o0 === 100 && (o1 & 0xc0) === 64) || // 100.64.0.0/10 CGNAT
    o0 === 127 || // 127.0.0.0/8 loopback
    (o0 === 169 && o1 === 254) || // 169.254.0.0/16 link-local & metadata
    (o0 === 172 && o1 >= 16 && o1 <= 31) || // 172.16.0.0/12 RFC 1918
    (o0 === 192 && o1 === 0 && o2 === 0) || // 192.0.0.0/24 IETF protocol
    (o0 === 192 && o1 === 0 && o2 === 2) || // 192.0.2.0/24 TEST-NET-1
    (o0 === 192 && o1 === 88 && o2 === 99) || // 192.88.99.0/24 6to4 relay anycast
    (o0 === 192 && o1 === 168) || // 192.168.0.0/16 RFC 1918
    (o0 === 198 && (o1 & 0xfe) === 18) || // 198.18.0.0/15 benchmarking
    (o0 === 198 && o1 === 51 && o2 === 100) || // 198.51.100.0/24 TEST-NET-2
    (o0 === 203 && o1 === 0 && o2 === 113) || // 203.0.113.0/24 TEST-NET-3
    o0 >= 224 // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved/broadcast
  );
}

function parseIpv6Segments(raw: string): { segments: number[]; hasZone: boolean } | null {
  let clean = raw.trim();
  if (clean.startsWith("[") && clean.endsWith("]")) {
    clean = clean.slice(1, -1);
  }
  const zoneIdx = clean.indexOf("%");
  const hasZone = zoneIdx >= 0;
  if (hasZone) {
    clean = clean.slice(0, zoneIdx);
  }
  if (!clean.includes(":")) return null;
  if (clean.includes(":::")) return null;
  const halves = clean.split("::");
  if (halves.length > 2) return null;

  const parseSide = (side: string): number[] | null => {
    if (!side) return [];
    const tokens = side.split(":");
    const out: number[] = [];
    for (let i = 0; i < tokens.length; i += 1) {
      const tok = tokens[i];
      if (!tok) return null;
      if (tok.includes(".")) {
        if (i !== tokens.length - 1) return null;
        const v4 = parseIpv4ToUint32(tok);
        if (v4 === null) return null;
        out.push((v4 >>> 16) & 0xffff, v4 & 0xffff);
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(tok)) return null;
        out.push(Number.parseInt(tok, 16));
      }
    }
    return out;
  };

  const left = parseSide(halves[0]);
  if (!left) return null;
  if (halves.length === 1) return left.length === 8 ? { segments: left, hasZone } : null;
  const right = parseSide(halves[1]);
  if (!right) return null;
  const missing = 8 - left.length - right.length;
  return missing < 1 ? null : { segments: [...left, ...new Array<number>(missing).fill(0), ...right], hasZone };
}

function isNonPublicIpv6(s: number[], hasZone: boolean): boolean {
  if (hasZone) return true;
  const zero5 = s[0] === 0 && s[1] === 0 && s[2] === 0 && s[3] === 0 && s[4] === 0;
  if (zero5 && s[5] === 0 && s[6] === 0 && (s[7] === 0 || s[7] === 1)) return true; // :: / ::1
  if (zero5 && s[5] === 0xffff) return isNonPublicIpv4Uint32((((s[6] << 16) >>> 0) + s[7]) >>> 0); // ::ffff:0:0/96
  if ((zero5 && s[5] === 0) || (s[0] === 0 && s[1] === 0 && s[2] === 0 && s[3] === 0 && s[4] === 0xffff && s[5] === 0)) return true;
  return (
    (s[0] & 0xff00) === 0xff00 || (s[0] & 0xfe00) === 0xfc00 || (s[0] & 0xffc0) === 0xfe80 ||
    (s[0] & 0xffc0) === 0xfec0 || (s[0] === 0x2001 && (s[1] === 0x0db8 || s[1] === 0 || (s[1] === 0x0002 && s[2] === 0))) ||
    (s[0] === 0x3fff && (s[1] & 0xf000) === 0) || (s[0] === 0x2001 && ((s[1] & 0xfff0) === 0x0010 || (s[1] & 0xfff0) === 0x0020)) ||
    (s[0] === 0x0100 && s[1] === 0 && s[2] === 0 && s[3] === 0) ||
    (s[0] === 0x0064 && s[1] === 0xff9b && ((s[2] === 0 && s[3] === 0 && s[4] === 0 && s[5] === 0) || s[2] === 1)) ||
    s[0] === 0x2002
  );
}

/**
 * Returns `true` for private, loopback, link-local, CGNAT, unspecified, multicast,
 * documentation, ULA, IPv4-mapped non-public IPv6, and obfuscated IPv4 encodings.
 */
export function isPrivateOrReservedIp(value: string): boolean {
  let candidate = value.trim();
  if (!candidate) return false;
  if (candidate.startsWith("[")) {
    const closeIdx = candidate.indexOf("]");
    if (closeIdx > 1) candidate = candidate.slice(1, closeIdx);
  } else if (/^\d{1,3}(?:\.\d{1,3}){3}:\d+$/.test(candidate)) {
    candidate = candidate.slice(0, candidate.lastIndexOf(":"));
  }
  const v6 = parseIpv6Segments(candidate);
  if (v6) return isNonPublicIpv6(v6.segments, v6.hasZone);
  const v4 = parseIpv4ToUint32(candidate);
  if (v4 !== null) return isNonPublicIpv4Uint32(v4);
  return false;
}

/**
 * Fail-closed guard for external OSINT lookups: blocks non-public IPs, local/internal domains,
 * URLs wrapping blocked hosts, and control/invisible characters.
 */
export function isPrivateOrReservedTarget(raw: string): boolean {
  const trimmed = raw.trim();
  if (!trimmed) return true;
  if (FORBIDDEN_INVISIBLE_RE.test(trimmed) || /[\u0000-\u001F\u007F]/.test(trimmed)) return true;

  let host = trimmed;
  const lower = trimmed.toLowerCase();
  if (/^h(?:tt|xx)ps?:\/\//i.test(lower)) {
    const rawAfterScheme = trimmed.replace(/^h(?:tt|xx)ps?:\/\//i, "");
    const rawAuthority = rawAfterScheme.split(/[/?#\\]/, 1)[0] ?? "";
    if (rawAuthority.includes("@")) return true;
    if (rawAuthority.includes("%")) return true;
    const normalized = trimmed.replace(/^hxxp(s?):\/\//i, "http$1://");
    try {
      const parsed = new URL(normalized);
      host = parsed.hostname;
    } catch {
      return true;
    }
  } else if (trimmed.includes("@") && !trimmed.includes(" ")) {
    host = trimmed.slice(trimmed.lastIndexOf("@") + 1);
    host = host.split(/[/?#\\]/, 1)[0] ?? "";
  } else if (!trimmed.includes(" ")) {
    host = host.split(/[/?#\\]/, 1)[0] ?? "";
  }

  host = host.trim();
  if (host.includes("%")) return true;
  if (host.startsWith("[")) {
    const closeIdx = host.indexOf("]");
    if (closeIdx <= 1) return true;
    host = host.slice(1, closeIdx);
  } else if (/^[^:\s]+:\d+$/.test(host)) {
    host = host.slice(0, host.lastIndexOf(":"));
  }
  host = host.replace(/\.+$/, "").toLowerCase();
  if (!host) return true;
  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host === "home.arpa" ||
    host.endsWith(".home.arpa") ||
    host === "metadata" ||
    host === "metadata.google.internal"
  ) {
    return true;
  }
  if (!host.includes(".") && !parseIpv6Segments(host)) {
    return true;
  }
  return isPrivateOrReservedIp(host);
}

function decodeBase64Bytes(raw: string): Uint8Array | { error: string; code: "invalid_input" | "too_large" } {
  const compact = raw.replace(/\s+/g, "");
  if (!compact) return { error: "Base64 input is empty.", code: "invalid_input" };
  let normalized = compact.replace(/-/g, "+").replace(/_/g, "/");
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(normalized)) {
    return { error: "Input contains non-Base64 characters.", code: "invalid_input" };
  }
  const rem = normalized.length % 4;
  if (rem === 1) return { error: "Invalid Base64 length.", code: "invalid_input" };
  if (rem > 0) normalized += "=".repeat(4 - rem);
  const padCount = normalized.endsWith("==") ? 2 : normalized.endsWith("=") ? 1 : 0;
  const estimatedBytes = Math.floor((normalized.length * 3) / 4) - padCount;
  if (estimatedBytes > MAX_OFFLINE_DECODE_BYTES) {
    return { error: "Decoded payload exceeds 64 KiB offline decode limit.", code: "too_large" };
  }
  try {
    const bin = atob(normalized);
    if (bin.length > MAX_OFFLINE_DECODE_BYTES) {
      return { error: "Decoded payload exceeds 64 KiB offline decode limit.", code: "too_large" };
    }
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) bytes[i] = bin.charCodeAt(i);
    return bytes;
  } catch {
    return { error: "Base64 decoding failed.", code: "invalid_input" };
  }
}

function decodeBase64UrlSegment(seg: string): string | null {
  if (!seg || !/^[A-Za-z0-9_-]+$/.test(seg)) return null;
  const res = decodeBase64Bytes(seg);
  if (!(res instanceof Uint8Array)) return null;
  return utf8Decoder.decode(res);
}

const URL_RE = /\bhttps?:\/\/[^\s"'<>)]{1,512}/gi;
const EMAIL_RE = /\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}\b/g;
const SHA256_RE = /\b[0-9a-fA-F]{64}\b/g;
const MD5_RE = /\b[0-9a-fA-F]{32}\b/g;
const CVE_RE = /\bCVE-\d{4}-\d{4,7}\b/gi;
const IPV4_RE = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
const DOMAIN_RE = /\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+(?:[A-Za-z]{2,24})\b/g;
const JWT_RE = /\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{0,}\b/g;

const IGNORED_FILE_TLDS = new Set(["exe", "dll", "ps1", "bat", "cmd", "sh", "txt", "log", "yml", "yaml", "json", "zip"]);

export function extractIocs(text: string): ExtractedIoc[] {
  const slice = text.length > MAX_OFFLINE_DECODE_BYTES ? text.slice(0, MAX_OFFLINE_DECODE_BYTES) : text;
  const seen = new Set<string>();
  const out: ExtractedIoc[] = [];
  const push = (ioc: ExtractedIoc) => {
    const key = `${ioc.kind}:${ioc.value.toLowerCase()}`;
    if (seen.has(key) || out.length >= 200) return;
    seen.add(key);
    out.push(ioc);
  };

  for (const m of slice.matchAll(URL_RE)) {
    push({ kind: "url", value: m[0].replace(/[.,;]+$/, "") });
  }
  for (const m of slice.matchAll(EMAIL_RE)) {
    push({ kind: "email", value: m[0] });
  }
  for (const m of slice.matchAll(CVE_RE)) {
    push({ kind: "cve", value: m[0].toUpperCase() });
  }
  for (const m of slice.matchAll(SHA256_RE)) {
    push({ kind: "sha256", value: m[0].toLowerCase() });
  }
  for (const m of slice.matchAll(MD5_RE)) {
    push({ kind: "md5", value: m[0].toLowerCase() });
  }
  for (const m of slice.matchAll(IPV4_RE)) {
    const parts = m[0].split(".");
    if (parts.every((p) => Number.parseInt(p, 10) >= 0 && Number.parseInt(p, 10) <= 255)) {
      push({ kind: "ipv4", value: m[0], isPrivateOrReserved: isPrivateOrReservedIp(m[0]) });
    }
  }
  for (const m of slice.matchAll(DOMAIN_RE)) {
    const val = m[0].toLowerCase();
    const tld = val.slice(val.lastIndexOf(".") + 1);
    if (!IGNORED_FILE_TLDS.has(tld)) {
      push({ kind: "domain", value: val });
    }
  }
  return out;
}

export function decodeOffline(mode: OfflineDecodeMode, rawInput: string): OfflineDecodeResult {
  if (typeof rawInput !== "string") {
    return { ok: false, mode, code: "invalid_input", error: "Input must be text." };
  }
  if (utf8ByteLength(rawInput) > MAX_OFFLINE_DECODE_BYTES) {
    return {
      ok: false,
      mode,
      code: "too_large",
      error: "Input exceeds 64 KiB offline decode limit.",
    };
  }
  const trimmed = rawInput.trim();
  if (!trimmed) {
    return { ok: false, mode, code: "invalid_input", error: "Input is empty." };
  }

  let output = "";
  let warning: string | undefined;
  let jwtHeader: Record<string, unknown> | undefined;
  let jwtPayload: Record<string, unknown> | undefined;
  let unverified: boolean | undefined;

  if (mode === "base64") {
    const bytes = decodeBase64Bytes(trimmed);
    if (!(bytes instanceof Uint8Array)) return { ok: false, mode, code: bytes.code, error: bytes.error };
    output = utf8Decoder.decode(bytes);
  } else if (mode === "powershell_utf16le") {
    const bytes = decodeBase64Bytes(trimmed);
    if (!(bytes instanceof Uint8Array)) return { ok: false, mode, code: bytes.code, error: bytes.error };
    if (bytes.byteLength === 0 || bytes.byteLength % 2 !== 0) {
      return {
        ok: false,
        mode,
        code: "invalid_output",
        error: "PowerShell UTF-16LE payload must contain an even, non-empty number of bytes.",
      };
    }
    output = utf16LeDecoder.decode(bytes);
  } else if (mode === "url") {
    try {
      output = decodeURIComponent(trimmed);
    } catch {
      return { ok: false, mode, code: "invalid_input", error: "Malformed URL percent-encoding." };
    }
  } else if (mode === "hex") {
    const clean = trimmed.replace(/0[xX]/g, "").replace(/[\s:-]+/g, "");
    if (!clean || clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) {
      return {
        ok: false,
        mode,
        code: "invalid_input",
        error: "Hex input must have an even number of hexadecimal digits.",
      };
    }
    const byteCount = clean.length / 2;
    if (byteCount > MAX_OFFLINE_DECODE_BYTES) {
      return {
        ok: false,
        mode,
        code: "output_too_large",
        error: "Decoded output exceeds 64 KiB offline decode limit.",
      };
    }
    const bytes = new Uint8Array(byteCount);
    for (let i = 0; i < byteCount; i += 1) {
      bytes[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    }
    output = utf8Decoder.decode(bytes);
  } else if (mode === "jwt") {
    const parts = trimmed.split(".");
    if (parts.length < 2 || parts.length > 3 || !parts[0] || !parts[1]) {
      return { ok: false, mode, code: "invalid_input", error: "Input is not a valid JWT structure." };
    }
    if (parts.length === 3 && parts[2] && !/^[A-Za-z0-9_-]+$/.test(parts[2])) {
      return { ok: false, mode, code: "invalid_input", error: "JWT signature segment is invalid." };
    }
    const headerRaw = decodeBase64UrlSegment(parts[0]);
    const payloadRaw = decodeBase64UrlSegment(parts[1]);
    if (!headerRaw || !payloadRaw) {
      return { ok: false, mode, code: "invalid_input", error: "Failed to decode JWT Base64URL segments." };
    }
    try {
      const parsedHeader: unknown = JSON.parse(headerRaw);
      const parsedPayload: unknown = JSON.parse(payloadRaw);
      if (
        !parsedHeader ||
        typeof parsedHeader !== "object" ||
        Array.isArray(parsedHeader) ||
        !parsedPayload ||
        typeof parsedPayload !== "object" ||
        Array.isArray(parsedPayload)
      ) {
        return { ok: false, mode, code: "invalid_output", error: "JWT header and payload must be JSON objects." };
      }
      jwtHeader = redactJwtJsonValue(parsedHeader) as Record<string, unknown>;
      jwtPayload = redactJwtJsonValue(parsedPayload) as Record<string, unknown>;
      output = JSON.stringify({ header: jwtHeader, payload: jwtPayload }, null, 2);
      unverified = true;
      warning = "Unverified offline inspection only — JWT signature was NOT cryptographically verified.";
    } catch {
      return { ok: false, mode, code: "invalid_output", error: "JWT segments are not valid JSON." };
    }
  }

  const outBytes = utf8ByteLength(output);
  if (outBytes > MAX_OFFLINE_DECODE_BYTES) {
    return {
      ok: false,
      mode,
      code: "output_too_large",
      error: "Decoded output exceeds 64 KiB offline decode limit.",
    };
  }

  return {
    ok: true,
    mode,
    output,
    byteLength: outBytes,
    iocs: extractIocs(output),
    warning,
    jwtHeader,
    jwtPayload,
    unverified,
  };
}

function looksLikeBase64Token(token: string): boolean {
  if (token.length < 16 || token.length > MAX_OFFLINE_DECODE_BYTES) return false;
  if (/^[0-9a-fA-F]+$/.test(token)) return false;
  if (/^[A-Za-z]+$/.test(token) && token.length < 24) return false;
  if (!/^[A-Za-z0-9+/_-]+=*$/.test(token)) return false;
  return token.length % 4 === 0 || /[+/_=-]/.test(token);
}

/**
 * Inspect highlighted/right-clicked text across views for IOCs, JWTs, or Base64 blobs.
 */
export function detectContextualIndicators(rawSelection: string): ContextualIndicatorCandidate[] {
  const trimmed = rawSelection.trim();
  if (!trimmed || trimmed.length > MAX_OFFLINE_DECODE_BYTES) return [];
  const results: ContextualIndicatorCandidate[] = [];
  const seen = new Set<string>();
  const add = (candidate: ContextualIndicatorCandidate) => {
    const key = `${candidate.kind}:${candidate.value}`;
    if (seen.has(key) || results.length >= 12) return;
    seen.add(key);
    results.push(candidate);
  };

  for (const m of trimmed.matchAll(JWT_RE)) {
    add({ value: m[0], kind: "jwt", isPrivateOrReserved: false, suggestedMode: "jwt" });
  }
  for (const ioc of extractIocs(trimmed)) {
    const isNonHost = ioc.kind === "sha256" || ioc.kind === "md5" || ioc.kind === "cve";
    add({
      value: ioc.value,
      kind: ioc.kind,
      isPrivateOrReserved: isNonHost
        ? false
        : (ioc.isPrivateOrReserved ?? isPrivateOrReservedTarget(ioc.value)),
    });
  }
  if (!trimmed.includes(" ") && parseIpv6Segments(trimmed)) {
    add({
      value: trimmed,
      kind: "ipv6",
      isPrivateOrReserved: isPrivateOrReservedIp(trimmed),
    });
  }
  const tokens = trimmed.split(/\s+/);
  for (const token of tokens) {
    if (token.includes(".") || token.includes("://")) continue;
    if (looksLikeBase64Token(token)) {
      add({ value: token, kind: "base64", isPrivateOrReserved: false, suggestedMode: "base64" });
    }
  }
  return results;
}
