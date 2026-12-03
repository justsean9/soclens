#!/usr/bin/env python3
"""Enforce zero active CodeQL alerts in SARIF analysis outputs.

Used by `.github/workflows/codeql.yml` to fail CodeQL jobs whenever any
un-suppressed finding is present in a generated SARIF file, preventing PRs or
pushes with CodeQL alerts from landing cleanly on `main`.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class SarifFinding:
    """Single active (non-suppressed) CodeQL finding extracted from SARIF."""

    sarif_path: str
    rule_id: str
    level: str
    artifact_uri: str
    start_line: int | None
    message: str


def _discover_sarif_files(targets: list[Path]) -> list[Path]:
    files: list[Path] = []
    for target in targets:
        if target.is_file():
            files.append(target)
        elif target.is_dir():
            files.extend(sorted(p for p in target.rglob("*.sarif") if p.is_file()))
        else:
            raise FileNotFoundError(f"SARIF target does not exist: {target}")
    # Preserve deterministic order while deduplicating
    seen: set[Path] = set()
    unique: list[Path] = []
    for path in files:
        resolved = path.resolve()
        if resolved not in seen:
            seen.add(resolved)
            unique.append(path)
    return unique


def _rule_default_levels(run: dict[str, Any]) -> dict[str, str]:
    levels: dict[str, str] = {}
    tool = run.get("tool")
    if not isinstance(tool, dict):
        return levels
    driver = tool.get("driver")
    if isinstance(driver, dict):
        for rule in driver.get("rules") or ():
            if not isinstance(rule, dict):
                continue
            rid = str(rule.get("id") or "").strip()
            default_cfg = rule.get("defaultConfiguration")
            lvl = (
                str(default_cfg.get("level") or "").strip()
                if isinstance(default_cfg, dict)
                else ""
            )
            props = rule.get("properties")
            sec_sev = (
                str(props.get("security-severity") or "").strip()
                if isinstance(props, dict)
                else ""
            )
            if rid:
                levels[rid] = lvl or (f"security-severity:{sec_sev}" if sec_sev else "warning")
    return levels


def parse_sarif_findings(sarif_path: Path) -> list[SarifFinding]:
    """Parse a SARIF 2.1.0 document and return all active (non-suppressed) results."""
    raw = json.loads(sarif_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or not isinstance(raw.get("runs"), list):
        raise ValueError(f"Invalid SARIF file (missing 'runs' list): {sarif_path}")

    findings: list[SarifFinding] = []
    for run in raw["runs"]:
        if not isinstance(run, dict):
            continue
        default_levels = _rule_default_levels(run)
        results = run.get("results") or []
        if not isinstance(results, list):
            continue
        for res in results:
            if not isinstance(res, dict):
                continue
            suppressions = res.get("suppressions")
            if isinstance(suppressions, list) and any(
                isinstance(s, dict) and s.get("status", "accepted") != "rejected"
                for s in suppressions
            ):
                continue
            rule_id = str(res.get("ruleId") or "unknown-rule")
            level = str(res.get("level") or default_levels.get(rule_id) or "warning")
            artifact_uri = "<unknown>"
            start_line: int | None = None
            locations = res.get("locations")
            if isinstance(locations, list) and locations:
                first_loc = locations[0]
                if isinstance(first_loc, dict):
                    phys = first_loc.get("physicalLocation")
                    if isinstance(phys, dict):
                        art = phys.get("artifactLocation")
                        if isinstance(art, dict) and art.get("uri"):
                            artifact_uri = str(art["uri"])
                        region = phys.get("region")
                        if isinstance(region, dict) and isinstance(region.get("startLine"), int):
                            start_line = region["startLine"]
            msg_obj = res.get("message")
            raw_msg = (
                str(msg_obj.get("text") or "")
                if isinstance(msg_obj, dict)
                else str(msg_obj or "")
            )
            first_line_msg = raw_msg.splitlines()[0].strip() if raw_msg.strip() else ""
            findings.append(
                SarifFinding(
                    sarif_path=str(sarif_path),
                    rule_id=rule_id,
                    level=level,
                    artifact_uri=artifact_uri,
                    start_line=start_line,
                    message=first_line_msg[:200],
                )
            )
    return findings


def _write_step_summary(
    label: str,
    sarif_files: list[Path],
    findings: list[SarifFinding],
    max_alerts: int,
) -> None:
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
    if not summary_path:
        return
    status_badge = "PASS" if len(findings) <= max_alerts else "FAIL"
    lines = [
        f"### CodeQL Zero-Alert Gate (`{label}`): **{status_badge}**",
        "",
        f"- SARIF files scanned: `{len(sarif_files)}`",
        f"- Active CodeQL alerts: `{len(findings)}` (max allowed: `{max_alerts}`)",
        "",
    ]
    if findings:
        lines.append("| Rule | Level | Location | Message |")
        lines.append("|---|---|---|---|")
        for f in findings[:50]:
            loc = f"`{f.artifact_uri}:{f.start_line}`" if f.start_line else f"`{f.artifact_uri}`"
            safe_msg = f.message.replace("|", "\\|")
            lines.append(f"| `{f.rule_id}` | `{f.level}` | {loc} | {safe_msg} |")
        if len(findings) > 50:
            lines.append(f"\n_...and {len(findings) - 50} additional alert(s)._")
        lines.append("")
    with Path(summary_path).open("a", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "targets",
        nargs="+",
        type=Path,
        help="SARIF file(s) or directories containing *.sarif files.",
    )
    parser.add_argument(
        "--max-alerts",
        type=int,
        default=0,
        help="Maximum allowed active CodeQL findings (default: 0).",
    )
    parser.add_argument(
        "--label",
        default="codeql",
        help="Human-readable label for logs and GitHub step summary.",
    )
    args = parser.parse_args(argv)

    try:
        sarif_files = _discover_sarif_files(args.targets)
    except FileNotFoundError as exc:
        print(f"[-] {exc}", file=sys.stderr)
        return 2

    if not sarif_files:
        print("[-] No SARIF files found in target path(s).", file=sys.stderr)
        return 2

    all_findings: list[SarifFinding] = []
    for path in sarif_files:
        try:
            all_findings.extend(parse_sarif_findings(path))
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"[-] Failed to parse SARIF {path}: {exc}", file=sys.stderr)
            return 2

    _write_step_summary(args.label, sarif_files, all_findings, args.max_alerts)

    if len(all_findings) > args.max_alerts:
        print(
            f"[-] CodeQL gate FAILED ({args.label}): found {len(all_findings)} active alert(s) "
            f"across {len(sarif_files)} SARIF file(s) (max allowed: {args.max_alerts}).",
            file=sys.stderr,
        )
        for finding in all_findings:
            loc = (
                f"{finding.artifact_uri}:{finding.start_line}"
                if finding.start_line is not None
                else finding.artifact_uri
            )
            print(
                f"  - [{finding.level}] {finding.rule_id} @ {loc}: {finding.message}",
                file=sys.stderr,
            )
        return 1

    print(
        f"[+] CodeQL gate PASSED ({args.label}): 0 active alerts across "
        f"{len(sarif_files)} SARIF file(s)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
