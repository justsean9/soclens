#!/usr/bin/env python3
"""Repository anti-leak guardrail scanner for SOCLens.

Prevents accidental publication of:
  1. Real customer/organization domains or emails inside ``tests/`` (enforces
     RFC 2606 reserved domains such as ``*.example``, ``*.test``, ``*.local``,
     ``*.internal`` plus a tightly curated vendor/generic allowlist).
  2. Live API keys, tokens, and private keys in tracked/staged files.
  3. Sensitive runtime/local files (keys, settings, brand CSVs, .env files).
  4. Optional local denylist terms from ``.soclens_leak_denylist.txt`` (gitignored),
     user-global ``~/.config/soclens/leak_denylist.txt`` (or
     ``SOCLENS_LEAK_DENYLIST_FILE``), or ``SOCLENS_LEAK_DENYLIST``
     (comma-separated env var).

Exit codes:
  0  Clean — no leak findings.
  1  Blocked — one or more leak findings detected.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

# RFC 2606 / RFC 6761 reserved suffixes always safe in tests and examples
SAFE_DOMAIN_SUFFIXES: tuple[str, ...] = (
    ".example",
    ".example.com",
    ".example.org",
    ".example.net",
    ".example.test",
    ".test",
    ".local",
    ".invalid",
    ".internal",
    ".localhost",
    ".corp",
)

# Tightly curated allowlist of well-known public vendor / API / generic test domains
# permitted in tests/. Do NOT add real customer, employer, or bank domains here.
ALLOWED_TEST_DOMAINS: frozenset[str] = frozenset(
    {
        # RFC 2606 / generic synthetic placeholders
        "localhost",
        "example.com",
        "example.org",
        "example.net",
        "example.test",
        "acme.com",
        "contoso.com",
        "contoso.sharepoint.com",
        "fabrikam.com",
        "mybank.com",
        "bank.com",
        "evil.com",
        "evil.org",
        "victim.com",
        "ex.com",
        "test.com",
        "test.org",
        "demo.com",
        "corp.com",
        "a.com",
        "b.com",
        "b.org",
        "c.com",
        "foo.com",
        "bar.com",
        "img.com",
        "good.com",
        "host.com",
        "old.com",
        "new.com",
        "auto.com",
        "alpha.com",
        "another.com",
        "single.com",
        "offline.com",
        "domain.com",
        "domain1.com",
        "domain2.com",
        "brand.com",
        "brand.org",
        "badsite.com",
        "malicious-domain.com",
        "domainbank.com",
        "entitybank.com",
        "entitystudio.com",
        "irisbank.com",
        "metrobank.com",
        "quartzbank.com",
        "ridgebank.com",
        "zeta.com",
        "1stexample.com",
        "abcslot-company.com",
        "comment.com",
        "commented-out.org",
        "cloud.com",
        "future.com",
        "one.net",
        "b.bank",
        "bank.co",
        "l.cdn-fileserver.com",
        "live.com",
        "t.me",
        # Well-known public platforms / APIs / standards referenced by SOCLens
        "github.com",
        "api.github.com",
        "raw.githubusercontent.com",
        "users.noreply.github.com",
        "pypi.org",
        "files.pythonhosted.org",
        "python.org",
        "www.python.org",
        "docs.python.org",
        "recordedfuture.com",
        "api.recordedfuture.com",
        "app.recordedfuture.com",
        "sandbox.recordedfuture.com",
        "googleapis.com",
        "generativelanguage.googleapis.com",
        "api.openai.com",
        "api.anthropic.com",
        "api.virustotal.com",
        "www.virustotal.com",
        "virustotal.com",
        "api.abuseipdb.com",
        "www.abuseipdb.com",
        "api.greynoise.io",
        "viz.greynoise.io",
        "urlscan.io",
        "api.shodan.io",
        "www.shodan.io",
        "shodan.io",
        "internetdb.shodan.io",
        "otx.alienvault.com",
        "crt.sh",
        "ipinfo.io",
        "rdap.arin.net",
        "rdap.org",
        "web.archive.org",
        "archive.org",
        "attack.mitre.org",
        "cve.mitre.org",
        "nvd.nist.gov",
        "cwe.mitre.org",
        "schema.ocsf.io",
        "schema.org",
        "www.w3.org",
        "w3.org",
        "developer.mozilla.org",
        "datatracker.ietf.org",
        "www.rfc-editor.org",
        "json-schema.org",
        "docs.splunk.com",
        "splunkcloud.com",
        "www.elastic.co",
        "elastic.co",
        "learn.microsoft.com",
        "graph.microsoft.com",
        "login.microsoftonline.com",
        "directline.botframework.com",
        "env.api.powerplatform.com",
        "default1234.7e.environment.api.powerplatform.com",
        "security.microsoft.com",
        "portal.azure.com",
        "docs.sentinelone.net",
        "sentinelone.net",
        "tenant.sentinelone.net",
        "usea1.sentinelone.net",
        "tenant-secret.sentinelone.net",
        "soc-demo.sentinelone.net",
        "api.bitwarden.com",
        "vault.bitwarden.com",
        "identity.bitwarden.com",
        "my.1password.com",
        "1password.com",
        "api.akeyless.io",
        "api.securitytrails.com",
        "api.riskrecon.com",
        "pfi.regemini.com",
        "seal.digicert.com",
        "letsencrypt.org",
        "logging.apache.org",
        "google.com",
        "bing.com",
        "facebook.com",
        "dns.google",
        "cloudflare-dns.com",
        "api.ipify.org",
    }
)

# Sensitive files that must never be tracked or committed
FORBIDDEN_FILENAMES: frozenset[str] = frozenset(
    {
        ".env",
        "apikey.key",
        ".settings.key",
        ".soclens_settings.key",
        "settings.json",
        ".soclens_settings.json",
        ".soclens_tui_settings.json",
        "brands.csv",
        "watchlist.csv",
        "discovered_images.json",
        "brand_sync_state.json",
        ".soclens_leak_denylist.txt",
    }
)

FORBIDDEN_SUFFIXES: tuple[str, ...] = (".pem", ".p12", ".pfx", ".jks", ".kdbx")

# High-confidence secret patterns (checked on non-test files, and on test files unless marked)
SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("GitHub Classic PAT", re.compile(r"\bghp_[A-Za-z0-9]{30,}\b")),
    ("GitHub Fine-Grained PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{40,}\b")),
    ("GitLab PAT", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b")),
    ("Google/Gemini API Key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("OpenAI Project Key", re.compile(r"\bsk-proj-[A-Za-z0-9_-]{32,}\b")),
    ("Anthropic API Key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{32,}\b")),
    ("Stripe Live Key", re.compile(r"\b[sr]k_live_[0-9A-Za-z]{20,}\b")),
    ("PyPI API Token", re.compile(r"\bpypi-AgEI[A-Za-z0-9_-]{30,}\b")),
    ("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Slack Token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{20,}\b")),
    ("Slack Webhook URL", re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{16,}")),
    ("Private Key Block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----")),
)

URL_DOMAIN_RE = re.compile(
    r"(?:https?|wss?)://([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9-]+)+)(?:[:/\s\"'<>)\],]|$)",
    re.IGNORECASE,
)
EMAIL_DOMAIN_RE = re.compile(
    r"\b[a-zA-Z0-9._%+-]+@([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z]{2,})+)\b",
    re.IGNORECASE,
)
IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")

# Generic/synthetic home directory usernames allowed in examples and tests
SAFE_HOME_USERNAMES: frozenset[str] = frozenset(
    {
        "admin",
        "analyst",
        "asmith",
        "demo",
        "example",
        "jdoe",
        "public",
        "test",
        "user",
        "username",
        "your_user",
        "youruser",
    }
)
UNIX_HOME_PATH_RE = re.compile(
    r"(?:^|[\s\"'(`])(/(?:home|Users)/([A-Za-z0-9._-]+)(?:/[^\s\"'`),;]*)?)"
)
WINDOWS_HOME_PATH_RE = re.compile(
    r"C:\\{1,2}Users\\{1,2}([A-Za-z0-9._-]+)(?:\\{1,2}[^\s\"'`),;]*)?",
    re.IGNORECASE,
)

SKIP_PATH_PREFIXES: tuple[str, ...] = (
    "wheelhouse/",
    ".git/",
    ".venv/",
    "node_modules/",
)
SKIP_FILES: frozenset[str] = frozenset(
    {
        "uv.lock",
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
    }
)


@dataclass(frozen=True)
class LeakFinding:
    path: str
    line: int
    kind: str
    detail: str


def is_safe_test_domain(domain: str) -> bool:
    """Return True if *domain* is an RFC 2606/6761 synthetic domain or allowlisted vendor."""
    dom = domain.strip().lower().rstrip(".")
    if not dom or IP_RE.match(dom):
        return True
    if dom in ALLOWED_TEST_DOMAINS:
        return True
    if any(dom.endswith(suffix) for suffix in SAFE_DOMAIN_SUFFIXES):
        return True
    # Allow subdomains of explicitly allowlisted vendor/generic domains (e.g. sub.recordedfuture.com)
    for allowed in ALLOWED_TEST_DOMAINS:
        if dom.endswith("." + allowed):
            return True
    return False


def _read_denylist_file(path: Path) -> list[str]:
    """Read newline-delimited denylist terms (ignoring ``#`` comments) from *path*."""
    if not path.is_file():
        return []
    terms: list[str] = []
    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.split("#", 1)[0].strip().lower()
        if line:
            terms.append(line)
    return terms


def _global_denylist_path() -> Path | None:
    """Return the user-global denylist file path (env override or ``~/.config/soclens``)."""
    override = os.environ.get("SOCLENS_LEAK_DENYLIST_FILE", "").strip()
    if override:
        return Path(override).expanduser()
    try:
        return Path.home() / ".config" / "soclens" / "leak_denylist.txt"
    except RuntimeError:
        return None


def load_local_denylist(repo_root: Path) -> list[str]:
    """Load optional private denylist terms from env var, repo file, and user-global config."""
    terms: list[str] = []
    env_val = os.environ.get("SOCLENS_LEAK_DENYLIST", "").strip()
    if env_val:
        terms.extend(t.strip().lower() for t in env_val.split(",") if t.strip())
    terms.extend(_read_denylist_file(repo_root / ".soclens_leak_denylist.txt"))
    global_path = _global_denylist_path()
    if global_path is not None:
        terms.extend(_read_denylist_file(global_path))
    return sorted(set(terms))


def _should_skip_path(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/")
    if norm in SKIP_FILES:
        return True
    return any(norm.startswith(prefix) for prefix in SKIP_PATH_PREFIXES)


def scan_text(
    rel_path: str,
    text: str,
    *,
    denylist: list[str] | None = None,
) -> list[LeakFinding]:
    """Scan a single file's text for domain leaks, secret leaks, and denylist hits."""
    findings: list[LeakFinding] = []
    norm = rel_path.replace("\\", "/")
    base = Path(norm).name

    if base in FORBIDDEN_FILENAMES or base.startswith(".env.") or any(base.endswith(s) for s in FORBIDDEN_SUFFIXES):
        findings.append(
            LeakFinding(
                path=norm,
                line=1,
                kind="forbidden_file",
                detail=f"Sensitive file '{base}' must not be committed to git.",
            )
        )

    if _should_skip_path(norm):
        return findings

    is_test_file = norm.startswith("tests/")
    is_scanner_self = norm in ("scripts/check_leaks.py", "tests/test_leak_guardrails.py")
    deny_terms = denylist or []

    for lineno, line in enumerate(text.splitlines(), 1):
        if "leak-guard: ignore" in line:
            continue

        # 1. Domain & email enforcement in tests/
        if is_test_file and not is_scanner_self:
            for match in URL_DOMAIN_RE.finditer(line):
                dom = match.group(1)
                if not is_safe_test_domain(dom):
                    findings.append(
                        LeakFinding(
                            path=norm,
                            line=lineno,
                            kind="non_rfc2606_test_domain",
                            detail=(
                                f"Disallowed domain '{dom}' in test URL. "
                                "Use an RFC 2606 reserved domain (e.g. '*.example', '*.example.test', '*.local')."
                            ),
                        )
                    )
            for match in EMAIL_DOMAIN_RE.finditer(line):
                dom = match.group(1)
                if not is_safe_test_domain(dom):
                    findings.append(
                        LeakFinding(
                            path=norm,
                            line=lineno,
                            kind="non_rfc2606_test_email",
                            detail=(
                                f"Disallowed email domain '{dom}' in test. "
                                "Use an RFC 2606 reserved domain (e.g. 'user@org.example')."
                            ),
                        )
                    )

        # 2. High-confidence live secret patterns (outside test files & redactor regex definitions)
        if not is_test_file and not is_scanner_self:
            for label, pattern in SECRET_PATTERNS:
                if pattern.search(line):
                    findings.append(
                        LeakFinding(
                            path=norm,
                            line=lineno,
                            kind="potential_secret",
                            detail=f"Potential {label} detected.",
                        )
                    )

        # 3. Local user home directory paths (personal system path leaks)
        if not is_scanner_self:
            for match in UNIX_HOME_PATH_RE.finditer(line):
                full_path, username = match.group(1), match.group(2)
                if username.lower() not in SAFE_HOME_USERNAMES:
                    findings.append(
                        LeakFinding(
                            path=norm,
                            line=lineno,
                            kind="local_home_path",
                            detail=f"Local user home path '{full_path}' must not be committed.",
                        )
                    )
            for match in WINDOWS_HOME_PATH_RE.finditer(line):
                username = match.group(1)
                if username.lower() not in SAFE_HOME_USERNAMES:
                    findings.append(
                        LeakFinding(
                            path=norm,
                            line=lineno,
                            kind="local_home_path",
                            detail=f"Local Windows user path '{match.group(0)}' must not be committed.",
                        )
                    )

        # 4. Optional local private denylist
        if deny_terms and not is_scanner_self:
            lower_line = line.lower()
            for term in deny_terms:
                if term in lower_line:
                    findings.append(
                        LeakFinding(
                            path=norm,
                            line=lineno,
                            kind="denylist_match",
                            detail=f"Matched local denylist entry (len={len(term)}).",
                        )
                    )

    return findings


def _git_output(repo_root: Path, args: list[str]) -> str:
    return subprocess.check_output(
        ["git", *args],
        cwd=str(repo_root),
        text=True,
        encoding="utf-8",
        errors="ignore",
        stderr=subprocess.DEVNULL,
    )


def scan_repository(repo_root: Path, *, staged_only: bool = False) -> list[LeakFinding]:
    """Scan either staged files (for pre-commit) or all tracked files in *repo_root*."""
    denylist = load_local_denylist(repo_root)
    findings: list[LeakFinding] = []

    if staged_only:
        raw = _git_output(repo_root, ["diff", "--cached", "--name-only", "--diff-filter=ACMR"])
        paths = [p.strip() for p in raw.splitlines() if p.strip()]
        for rel in paths:
            try:
                content = _git_output(repo_root, ["show", f":{rel}"])
            except subprocess.CalledProcessError:
                continue
            findings.extend(scan_text(rel, content, denylist=denylist))
    else:
        raw = _git_output(repo_root, ["ls-files"])
        paths = [p.strip() for p in raw.splitlines() if p.strip()]
        for rel in paths:
            file_path = repo_root / rel
            if not file_path.is_file():
                continue
            try:
                content = file_path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            findings.extend(scan_text(rel, content, denylist=denylist))

    return findings


def scan_git_diff(repo_root: Path, diff_range: str) -> list[LeakFinding]:
    """Scan added lines across a git commit/diff range for secrets, leaks, or denylist hits."""
    denylist = load_local_denylist(repo_root)
    raw = _git_output(repo_root, ["diff", "--unified=0", "--no-color", diff_range])
    findings: list[LeakFinding] = []
    cur_file = ""
    cur_line = 0
    for raw_line in raw.splitlines():
        if raw_line.startswith("+++ b/"):
            cur_file = raw_line[6:].strip()
            cur_line = 0
        elif raw_line.startswith("@@ "):
            m = re.search(r"\+(\d+)", raw_line)
            if m:
                cur_line = int(m.group(1))
        elif raw_line.startswith("+") and not raw_line.startswith("+++"):
            if cur_file:
                added_findings = scan_text(cur_file, raw_line[1:], denylist=denylist)
                for f in added_findings:
                    findings.append(
                        LeakFinding(
                            path=f.path,
                            line=max(1, cur_line),
                            kind=f.kind,
                            detail=f.detail,
                        )
                    )
            cur_line += 1
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SOCLens anti-leak guardrail scanner")
    parser.add_argument(
        "--staged",
        action="store_true",
        help="Scan only git-staged files (for pre-commit hooks).",
    )
    parser.add_argument(
        "--diff-range",
        type=str,
        default=None,
        help="Scan added lines in a git commit range (e.g. BASE..HEAD).",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=None,
        help="Repository root directory (defaults to git top-level).",
    )
    args = parser.parse_args(argv)

    if args.repo_root is not None:
        repo_root = args.repo_root.resolve()
    else:
        top = subprocess.check_output(["git", "rev-parse", "--show-toplevel"], text=True).strip()
        repo_root = Path(top).resolve()

    if args.diff_range:
        findings = scan_git_diff(repo_root, args.diff_range)
        scope = f"git diff {args.diff_range}"
    else:
        findings = scan_repository(repo_root, staged_only=args.staged)
        scope = "staged files" if args.staged else "tracked repository files"
    if findings:
        print(f"LEAK GUARD FAILED: {len(findings)} issue(s) found:", file=sys.stderr)
        for f in findings:
            print(f"  [{f.kind}] {f.path}:{f.line} — {f.detail}", file=sys.stderr)
        print(
            "\nFix these findings before committing/pushing. "
            "In tests/, always use RFC 2606 reserved domains (*.example, *.example.test, *.local).",
            file=sys.stderr,
        )
        return 1

    print(f"LEAK GUARD OK: scanned {scope} with 0 findings.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
