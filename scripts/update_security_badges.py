#!/usr/bin/env python3
"""Generate live Shields.io endpoint JSON files from GitHub security APIs.

Designed to run inside GitHub Actions (`.github/workflows/security-badges.yml`)
using `gh api` authenticated via `GH_TOKEN`, writing JSON endpoints to an
output directory that is published to the orphan `badges` branch.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
from collections import Counter
from pathlib import Path
from typing import Any

_REPO_RE = re.compile(r"^([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)$")

_LANG_LABELS: dict[str, str] = {
    "python": "Python",
    "javascript-typescript": "JS/TS",
    "c-cpp": "C",
    "swift": "Swift",
    "actions": "Actions",
}

_LANG_ORDER: tuple[str, ...] = (
    "python",
    "javascript-typescript",
    "c-cpp",
    "swift",
    "actions",
)

_SEVERITY_RANK: tuple[str, ...] = ("critical", "high", "medium", "low")
_SEVERITY_COLORS: dict[str, str] = {
    "critical": "critical",
    "high": "red",
    "medium": "orange",
    "low": "yellow",
}


def _gh_api_paginated(endpoint: str) -> list[dict[str, Any]]:
    """Query a GitHub REST array endpoint across all pages using `gh api`."""
    proc = subprocess.run(
        ["gh", "api", "--paginate", "--slurp", endpoint],
        check=True,
        capture_output=True,
        text=True,
    )
    pages = json.loads(proc.stdout or "[]")
    items: list[dict[str, Any]] = []
    if isinstance(pages, list):
        for page in pages:
            if isinstance(page, list):
                items.extend(entry for entry in page if isinstance(entry, dict))
            elif isinstance(page, dict):
                items.append(page)
    return items


def _normalize_codeql_severity(alert: dict[str, Any]) -> str:
    raw_rule = alert.get("rule")
    rule: dict[str, Any] = raw_rule if isinstance(raw_rule, dict) else {}
    raw = str(
        rule.get("security_severity_level") or rule.get("severity") or "medium"
    ).lower()
    mapping = {
        "critical": "critical",
        "high": "high",
        "error": "high",
        "medium": "medium",
        "warning": "medium",
        "low": "low",
        "note": "low",
    }
    return mapping.get(raw, "medium")


def _highest_severity(counts: Counter[str]) -> str:
    for level in _SEVERITY_RANK:
        if counts.get(level, 0) > 0:
            return level
    return "medium"


def _format_alert_message(total: int, counts: Counter[str]) -> tuple[str, str]:
    if total == 0:
        return "0 open", "brightgreen"
    highest = _highest_severity(counts)
    top_count = counts.get(highest, 0)
    suffix = f" ({top_count} {highest})" if top_count > 0 else ""
    return f"{total} open{suffix}", _SEVERITY_COLORS.get(highest, "orange")


def _extract_codeql_languages(analyses: list[dict[str, Any]]) -> list[str]:
    seen: set[str] = set()
    for entry in analyses:
        tool = entry.get("tool")
        tool_name = tool.get("name") if isinstance(tool, dict) else None
        if tool_name != "CodeQL":
            continue
        category = str(entry.get("category") or "")
        if category.startswith("/language:"):
            lang = category.split(":", 1)[1].strip().lower()
            if lang:
                seen.add(lang)
    ordered = [lang for lang in _LANG_ORDER if lang in seen]
    ordered.extend(sorted(lang for lang in seen if lang not in _LANG_ORDER))
    return ordered


def _latest_codeql_timestamp(analyses: list[dict[str, Any]]) -> str:
    timestamps = [
        str(entry.get("created_at") or "")
        for entry in analyses
        if (entry.get("tool") or {}).get("name") == "CodeQL" and entry.get("created_at")
    ]
    return max(timestamps) if timestamps else "unknown"


def _write_json(path: Path, payload: dict[str, Any]) -> None:
    path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def generate_badges(repo: str, output_dir: Path) -> None:
    """Fetch live CodeQL and Dependabot metrics and emit Shields endpoint JSONs."""
    match = _REPO_RE.fullmatch(repo.strip())
    if not match:
        raise ValueError(f"Invalid GitHub repository slug: {repo!r}")
    owner, repo_name = match.groups()
    clean_repo = f"{owner}/{repo_name}"

    output_dir.mkdir(parents=True, exist_ok=True)

    # 1. CodeQL open & historical alerts + recent language coverage on main
    raw_code_alerts = _gh_api_paginated(
        f"repos/{clean_repo}/code-scanning/alerts?tool_name=CodeQL&per_page=100"
    )
    codeql_alerts = [
        alert
        for alert in raw_code_alerts
        if (alert.get("tool") or {}).get("name") == "CodeQL"
    ]
    codeql_open = [a for a in codeql_alerts if a.get("state") == "open"]
    codeql_fixed = sum(1 for a in codeql_alerts if a.get("state") == "fixed")
    codeql_dismissed = sum(1 for a in codeql_alerts if a.get("state") == "dismissed")
    codeql_severities = Counter(_normalize_codeql_severity(a) for a in codeql_open)
    codeql_msg, codeql_color = _format_alert_message(len(codeql_open), codeql_severities)

    analyses = _gh_api_paginated(
        f"repos/{clean_repo}/code-scanning/analyses?ref=refs/heads/main&per_page=50"
    )
    languages = _extract_codeql_languages(analyses)
    lang_display = " · ".join(_LANG_LABELS.get(lang, lang) for lang in languages)
    coverage_msg = lang_display or "configured"
    last_codeql_scan = _latest_codeql_timestamp(analyses)

    # 2. Dependabot open & historical vulnerability alerts
    dependabot_alerts = _gh_api_paginated(
        f"repos/{clean_repo}/dependabot/alerts?per_page=100"
    )
    dependabot_open = [a for a in dependabot_alerts if a.get("state") == "open"]
    dependabot_fixed = sum(1 for a in dependabot_alerts if a.get("state") == "fixed")
    dependabot_dismissed = sum(
        1 for a in dependabot_alerts if a.get("state") == "dismissed"
    )
    dep_severities = Counter(
        str((alert.get("security_advisory") or {}).get("severity") or "medium").lower()
        for alert in dependabot_open
    )
    dep_msg, dep_color = _format_alert_message(len(dependabot_open), dep_severities)

    # 3. Open Dependabot dependency update PRs
    open_prs = _gh_api_paginated(f"repos/{clean_repo}/pulls?state=open&per_page=100")
    dep_prs = [
        pr
        for pr in open_prs
        if (pr.get("user") or {}).get("login") == "dependabot[bot]"
    ]
    if dep_prs:
        noun = "PR" if len(dep_prs) == 1 else "PRs"
        pr_msg, pr_color = f"{len(dep_prs)} open {noun}", "blue"
    else:
        pr_msg, pr_color = "up to date", "brightgreen"

    _write_json(
        output_dir / "codeql-alerts.json",
        {
            "schemaVersion": 1,
            "label": "CodeQL Alerts",
            "message": codeql_msg,
            "color": codeql_color,
            "namedLogo": "github",
            "logoColor": "white",
            "cacheSeconds": 300,
        },
    )
    _write_json(
        output_dir / "codeql-coverage.json",
        {
            "schemaVersion": 1,
            "label": "CodeQL Languages",
            "message": coverage_msg,
            "color": "blue" if languages else "lightgrey",
            "namedLogo": "github",
            "logoColor": "white",
            "cacheSeconds": 300,
        },
    )
    _write_json(
        output_dir / "dependabot-alerts.json",
        {
            "schemaVersion": 1,
            "label": "Dependabot Alerts",
            "message": dep_msg,
            "color": dep_color,
            "namedLogo": "dependabot",
            "logoColor": "white",
            "cacheSeconds": 300,
        },
    )
    _write_json(
        output_dir / "dependabot-updates.json",
        {
            "schemaVersion": 1,
            "label": "Dependabot",
            "message": pr_msg,
            "color": pr_color,
            "namedLogo": "dependabot",
            "logoColor": "white",
            "cacheSeconds": 300,
        },
    )

    readme = "\n".join(
        [
            "# Live Security Telemetry & Badge Endpoints",
            "",
            (
                f"Auto-generated from `main` in [`{clean_repo}`](https://github.com/{clean_repo}) "
                "by [`.github/workflows/security-badges.yml`](https://github.com/"
                f"{clean_repo}/blob/main/.github/workflows/security-badges.yml)."
            ),
            "",
            "| Security Check | Open | Fixed | Dismissed | Details | Endpoint |",
            "|---|---:|---:|---:|---|---|",
            (
                f"| **CodeQL SAST** | `{codeql_msg}` | `{codeql_fixed}` | `{codeql_dismissed}` | "
                f"`{coverage_msg}` (last scan: `{last_codeql_scan}`) | `codeql-alerts.json` |"
            ),
            (
                f"| **Dependabot Alerts** | `{dep_msg}` | `{dependabot_fixed}` | `{dependabot_dismissed}` | "
                f"Dependency PRs: `{pr_msg}` | `dependabot-alerts.json` |"
            ),
            "",
            "## Public Verification Links",
            "",
            f"- **CodeQL Workflow Runs:** https://github.com/{clean_repo}/actions/workflows/codeql.yml",
            f"- **Leak Guard Workflow Runs:** https://github.com/{clean_repo}/actions/workflows/leak-guard.yml",
            f"- **OpenSSF Scorecard Report:** https://scorecard.dev/viewer/?uri=github.com/{clean_repo}",
            f"- **Dependabot PRs:** https://github.com/{clean_repo}/pulls?q=is%3Apr+author%3Aapp%2Fdependabot",
            f"- **Security Policy:** https://github.com/{clean_repo}/blob/main/SECURITY.md",
            "",
        ]
    )
    (output_dir / "README.md").write_text(readme, encoding="utf-8")

    print(
        f"Generated live badges for {clean_repo}: "
        f"CodeQL={codeql_msg} (fixed={codeql_fixed}, dismissed={codeql_dismissed}), "
        f"Coverage={coverage_msg}, "
        f"DependabotAlerts={dep_msg} (fixed={dependabot_fixed}, dismissed={dependabot_dismissed}), "
        f"DependabotPRs={pr_msg}"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--repo",
        default=os.environ.get("GITHUB_REPOSITORY", ""),
        help="GitHub repository slug (owner/name). Defaults to $GITHUB_REPOSITORY.",
    )
    parser.add_argument(
        "--output-dir",
        required=True,
        type=Path,
        help="Directory to write Shields.io endpoint JSON files into.",
    )
    args = parser.parse_args()
    generate_badges(args.repo, args.output_dir)


if __name__ == "__main__":
    main()
