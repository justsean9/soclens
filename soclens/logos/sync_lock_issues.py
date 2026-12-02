"""Brand sync file locking, PID liveness checks, and issue analysis/sorting."""

from __future__ import annotations

import ctypes
import json
import logging
import os
import re
import socket
import sys
import time
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from soclens.logos.extractor import (
    is_ignored_domain,
)

logger = logging.getLogger("soclens.logos.brand_sync")

DEFAULT_STATE_FILENAME = "brand_sync_state.json"
DEFAULT_LOCK_FILENAME = ".brand_sync.lock"
BRAND_SYNC_ISSUE_CATEGORIES: tuple[str, ...] = (
    "all",
    "missing_hashes",
    "silent_zero_hashes",
    "domain_errors",
    "image_errors",
    "failing_grace",
    "duplicate_hashes",
)
BRAND_SYNC_ISSUE_LABELS: dict[str, str] = {
    "all": "All Issues",
    "missing_hashes": "Missing Hashes (0)",
    "silent_zero_hashes": "Zero Hashes (No Error)",
    "domain_errors": "Domain / HTTP / Bot Errors",
    "image_errors": "Image Fetch / Validation Errors",
    "failing_grace": "Repeated Failures (Grace Risk)",
    "duplicate_hashes": "Shared / Duplicate Hashes",
}
BRAND_ROW_SORT_FIELDS: tuple[str, ...] = (
    "none",
    "domain",
    "status",
    "hashes",
    "failures",
    "detail",
    "severity",
)
BRAND_DOMAIN_SORT_FIELDS: tuple[str, ...] = (
    "domain",
    "hashes",
    "failures",
    "selected",
    "issues",
)
_BRAND_ROW_SORT_ALIASES: dict[str, str] = {
    "none": "none",
    "default": "none",
    "domain": "domain",
    "key": "domain",
    "status": "status",
    "hashes": "hashes",
    "hash_count": "hashes",
    "count": "hashes",
    "failures": "failures",
    "consecutive_failures": "failures",
    "detail": "detail",
    "reason": "detail",
    "severity": "severity",
}
_ANNOTATION_DOMAINS_RE = re.compile(
    r"brand image for\s+([a-zA-Z0-9.-]+(?::\d+)?(?:\s*,\s*[a-zA-Z0-9.-]+(?::\d+)?)*)",
    re.IGNORECASE,
)


class SyncLockError(RuntimeError):
    """Raised when an active brand sync process already holds the lockfile."""


def _utc_now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def is_pid_alive(pid: int) -> bool:
    """Return True if a process with ``pid`` appears alive on POSIX or Windows."""
    if not isinstance(pid, int) or pid <= 0:
        return False

    bs_mod = sys.modules.get("soclens.logos.brand_sync")
    os_name = bs_mod.os.name if (bs_mod is not None and hasattr(bs_mod, "os")) else os.name
    if os_name == "nt":
        win_dll_cls = getattr(ctypes, "WinDLL", None)
        if win_dll_cls is None:
            return False
        kernel32 = win_dll_cls("kernel32", use_last_error=True)
        c_void_p = ctypes.c_void_p
        c_ulong = ctypes.c_ulong
        c_int = ctypes.c_int

        open_process = kernel32.OpenProcess
        open_process.argtypes = [c_ulong, c_int, c_ulong]
        open_process.restype = c_void_p

        get_exit_code = kernel32.GetExitCodeProcess
        get_exit_code.argtypes = [c_void_p, ctypes.POINTER(c_ulong)]
        get_exit_code.restype = c_int

        close_handle = kernel32.CloseHandle
        close_handle.argtypes = [c_void_p]
        close_handle.restype = c_int

        process_query_limited_information = 0x1000
        still_active = 259
        error_access_denied = 5
        handle = open_process(process_query_limited_information, 0, pid)
        if not handle:
            get_last_error = getattr(ctypes, "get_last_error", None)
            err = get_last_error() if callable(get_last_error) else 0
            return bool(err == error_access_denied)
        try:
            exit_code = c_ulong()
            if get_exit_code(handle, ctypes.byref(exit_code)):
                return bool(exit_code.value == still_active)
            return False
        finally:
            close_handle(handle)

    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


class SyncLock:
    """Cross-platform atomic lockfile using ``O_CREAT | O_EXCL`` with stale-PID recovery."""

    def __init__(self, lock_path: str | Path, stale_seconds: float = 7200.0) -> None:
        self.lock_path = Path(lock_path).expanduser()
        self.stale_seconds = stale_seconds
        self._acquired = False
        self._owner_pid: int | None = None

    def acquire(self) -> None:
        """Acquire the lockfile, recovering stale locks or raising ``SyncLockError``."""
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        current_host = socket.gethostname()
        current_pid = os.getpid()

        for _ in range(3):
            try:
                fd = os.open(
                    self.lock_path,
                    os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                    0o644,
                )
            except FileExistsError:
                is_stale, holder_pid = self._inspect_existing_lock(current_host)
                if is_stale:
                    logger.warning(
                        "Removing stale brand sync lock at '%s' (previous PID: %s)",
                        self.lock_path,
                        holder_pid,
                    )
                    self.lock_path.unlink(missing_ok=True)
                    continue
                raise SyncLockError(
                    f"Brand sync lock held by PID {holder_pid} at {self.lock_path}"
                )

            payload = json.dumps(
                {
                    "pid": current_pid,
                    "hostname": current_host,
                    "acquired_at": _utc_now_iso(),
                    "epoch": time.time(),
                }
            ).encode("utf-8")
            try:
                os.write(fd, payload)
            finally:
                os.close(fd)
            self._acquired = True
            self._owner_pid = current_pid
            return

        raise SyncLockError(f"Failed to acquire brand sync lock at {self.lock_path}")

    def _inspect_existing_lock(self, current_host: str) -> tuple[bool, Any]:
        now = time.time()
        try:
            stat_info = self.lock_path.stat()
            mtime = stat_info.st_mtime
        except FileNotFoundError:
            return True, None

        try:
            raw = self.lock_path.read_text(encoding="utf-8")
            data = json.loads(raw)
        except Exception:
            if (now - mtime) > 5.0:
                return True, "unknown"
            return False, "unknown"

        if not isinstance(data, dict):
            return ((now - mtime) > 5.0), "unknown"

        holder_pid = data.get("pid")
        holder_host = data.get("hostname")
        raw_epoch = data.get("epoch")
        lock_time = float(raw_epoch) if isinstance(raw_epoch, (int, float)) else mtime

        if (now - lock_time) > self.stale_seconds:
            return True, holder_pid

        if (
            holder_host == current_host
            and isinstance(holder_pid, int)
            and not is_pid_alive(holder_pid)
        ):
            return True, holder_pid

        return False, holder_pid

    def release(self) -> None:
        """Release the lockfile if still owned by the current process."""
        if not self._acquired:
            return
        try:
            if self.lock_path.exists():
                try:
                    data = json.loads(self.lock_path.read_text(encoding="utf-8"))
                    if isinstance(data, dict) and data.get("pid") not in (None, self._owner_pid):
                        return
                except Exception:
                    pass
                self.lock_path.unlink(missing_ok=True)
        finally:
            self._acquired = False
            self._owner_pid = None

    def __enter__(self) -> SyncLock:
        self.acquire()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.release()

@dataclass(frozen=True)
class BrandSyncIssue:
    """Structured issue diagnostic record produced from Brand Sync state, runs, or watchlists."""

    category: str
    categories: tuple[str, ...]
    severity: str
    severity_rank: int
    domain: str
    hash_count: int
    consecutive_failures: int
    status: str
    reason: str
    last_attempt: str = ""
    last_success: str = ""
    sha256: str = ""
    domains: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serialize issue record into a JSON-friendly dictionary."""
        return {
            "category": self.category,
            "categories": list(self.categories),
            "severity": self.severity,
            "severity_rank": self.severity_rank,
            "domain": self.domain,
            "hash_count": self.hash_count,
            "consecutive_failures": self.consecutive_failures,
            "status": self.status,
            "reason": self.reason,
            "last_attempt": self.last_attempt,
            "last_success": self.last_success,
            "sha256": self.sha256,
            "domains": list(self.domains),
        }


@dataclass(frozen=True)
class BrandSyncIssuesReport:
    """Aggregated health summary and categorized issues across Brand Sync domains."""

    source: str
    total_domains: int
    healthy_domains: int
    missing_hashes_count: int
    silent_zero_hashes_count: int
    domain_errors_count: int
    image_errors_count: int
    failing_grace_count: int
    duplicate_hashes_count: int
    never_synced_count: int
    issues: tuple[BrandSyncIssue, ...]
    category_counts: dict[str, int]
    domain_hash_counts: dict[str, int]
    domain_failure_counts: dict[str, int]

    def to_dict(self) -> dict[str, Any]:
        """Serialize report summary and issues into a JSON-friendly dictionary."""
        return {
            "source": self.source,
            "total_domains": self.total_domains,
            "healthy_domains": self.healthy_domains,
            "missing_hashes_count": self.missing_hashes_count,
            "silent_zero_hashes_count": self.silent_zero_hashes_count,
            "domain_errors_count": self.domain_errors_count,
            "image_errors_count": self.image_errors_count,
            "failing_grace_count": self.failing_grace_count,
            "duplicate_hashes_count": self.duplicate_hashes_count,
            "never_synced_count": self.never_synced_count,
            "category_counts": dict(self.category_counts),
            "domain_hash_counts": dict(self.domain_hash_counts),
            "domain_failure_counts": dict(self.domain_failure_counts),
            "issues": [issue.to_dict() for issue in self.issues],
        }


def analyze_brand_sync_issues(
    *,
    state: Mapping[str, Any] | None = None,
    watchlist_domains: Iterable[str] | None = None,
    target_hashes: Mapping[str, Any] | None = None,
    existing_entries: Sequence[Mapping[str, Any]] | None = None,
    domain_errors: Mapping[str, str] | None = None,
    image_errors: Mapping[str, Sequence[str]] | None = None,
    scoped_domains: Iterable[str] | None = None,
    grace_failures: int = 3,
) -> BrandSyncIssuesReport:
    """Analyze brand sync state, watchlist coverage, and live run errors into typed issue dashboards."""
    from soclens.logos.brand_sync import _extract_entry_domains

    raw_domains_val = state.get("domains") if isinstance(state, Mapping) else None
    raw_state_domains: Mapping[str, Any] = (
        raw_domains_val if isinstance(raw_domains_val, Mapping) else {}
    )
    has_live_run = (
        target_hashes is not None
        or scoped_domains is not None
        or domain_errors is not None
        or image_errors is not None
    )
    has_state = bool(raw_state_domains)
    has_audit = watchlist_domains is not None or existing_entries is not None

    active_sources = sum(1 for flag in (has_live_run, has_state, has_audit) if flag)
    if active_sources > 1:
        source = "combined"
    elif has_live_run:
        source = "sync_run"
    elif has_audit:
        source = "watchlist_audit"
    else:
        source = "state"

    records: dict[str, dict[str, Any]] = {}

    def _ensure_rec(dom: str) -> dict[str, Any]:
        clean = dom.strip().lower()
        if clean not in records:
            records[clean] = {
                "hashes": set(),
                "failures": 0,
                "domain_error": "",
                "image_errors": [],
                "last_attempt": "",
                "last_success": "",
                "never_synced": False,
            }
        return records[clean]

    state_hash_owners: dict[str, set[str]] = {}
    for raw_dom, raw_info in raw_state_domains.items():
        dom = str(raw_dom).strip().lower()
        if not dom:
            continue
        info: Mapping[str, Any] = raw_info if isinstance(raw_info, Mapping) else {}
        rec = _ensure_rec(dom)
        hashes_set = {
            str(h).strip().lower() for h in (info.get("hashes") or []) if str(h).strip()
        }
        rec["hashes"] = hashes_set
        for h in hashes_set:
            state_hash_owners.setdefault(h, set()).add(dom)
        rec["failures"] = int(info.get("consecutive_failures") or 0)
        rec["domain_error"] = str(info.get("last_error") or "").strip()
        rec["last_attempt"] = str(info.get("last_attempt") or "").strip()
        rec["last_success"] = str(info.get("last_success") or "").strip()

    if existing_entries is not None:
        for entry in existing_entries:
            if not isinstance(entry, Mapping):
                continue
            ent = entry.get("entity")
            ent_map: Mapping[str, Any] = ent if isinstance(ent, Mapping) else {}
            ent_type = str(ent_map.get("type") or "").strip().lower()
            if ent_type and ent_type != "hash":
                continue
            sha = str(ent_map.get("name") or "").strip().lower()
            if not sha:
                continue
            owners = _extract_entry_domains(entry, sha, state_hash_owners)
            for owner in owners:
                owner_clean = owner.strip().lower()
                if owner_clean:
                    _ensure_rec(owner_clean)["hashes"].add(sha)

    if has_live_run:
        run_domain_hashes: dict[str, set[str]] = {}
        for sha_raw, meta in (target_hashes or {}).items():
            sha = str(sha_raw).strip().lower()
            if not sha:
                continue
            meta_map: Mapping[str, Any] = meta if isinstance(meta, Mapping) else {}
            target_owners = meta_map.get("domains") or (
                [meta_map.get("domain")] if meta_map.get("domain") else []
            )
            for owner in target_owners:
                owner_clean = str(owner).strip().lower()
                if owner_clean:
                    run_domain_hashes.setdefault(owner_clean, set()).add(sha)

        run_dom_errors: dict[str, str] = {
            str(k).strip().lower(): str(v).strip()
            for k, v in (domain_errors or {}).items()
            if str(k).strip()
        }
        run_img_errors: dict[str, list[str]] = {
            str(k).strip().lower(): [str(e).strip() for e in (v or []) if str(e).strip()]
            for k, v in (image_errors or {}).items()
            if str(k).strip()
        }

        run_scope: set[str] = {
            str(d).strip().lower() for d in (scoped_domains or ()) if str(d).strip()
        }
        run_scope.update(run_domain_hashes.keys())
        run_scope.update(run_dom_errors.keys())
        run_scope.update(run_img_errors.keys())

        for dom in run_scope:
            rec = _ensure_rec(dom)
            found = run_domain_hashes.get(dom, set())
            d_err = run_dom_errors.get(dom, "")
            i_errs = run_img_errors.get(dom, [])
            rec["hashes"] = set(found)
            rec["domain_error"] = d_err
            rec["image_errors"] = list(i_errs)
            rec["never_synced"] = False
            if d_err or (i_errs and not found):
                rec["failures"] = max(int(rec["failures"]), 1)
            elif found:
                rec["failures"] = 0

    if watchlist_domains is not None:
        for raw_dom in watchlist_domains:
            dom = str(raw_dom).strip().lower()
            if not dom or is_ignored_domain(dom):
                continue
            if dom not in records:
                rec = _ensure_rec(dom)
                rec["never_synced"] = True

    hash_to_domains: dict[str, set[str]] = {}
    domain_hash_counts: dict[str, int] = {}
    domain_failure_counts: dict[str, int] = {}
    issues_list: list[BrandSyncIssue] = []
    healthy_domains = 0
    never_synced_count = 0

    for dom in sorted(records):
        rec = records[dom]
        hashes_set = rec["hashes"]
        hash_count = len(hashes_set)
        failures = int(rec["failures"])
        d_err = str(rec["domain_error"]).strip()
        i_errs = list(rec["image_errors"])
        never_synced = bool(rec["never_synced"])

        domain_hash_counts[dom] = hash_count
        domain_failure_counts[dom] = failures
        for h in hashes_set:
            hash_to_domains.setdefault(h, set()).add(dom)

        cats: list[str] = []
        if hash_count == 0:
            cats.append("missing_hashes")
        if never_synced:
            never_synced_count += 1
        if hash_count == 0 and not never_synced and not d_err and not i_errs and failures == 0:
            cats.append("silent_zero_hashes")
        if d_err:
            cats.append("domain_errors")
        if i_errs:
            cats.append("image_errors")
        if failures >= 1:
            cats.append("failing_grace")

        if not cats:
            healthy_domains += 1
            continue

        grace_limit = max(1, int(grace_failures))
        if never_synced:
            status = "NEVER SYNCED"
            reason = "In domain watchlist with 0 tracked hashes (not yet synced)"
        elif hash_count == 0:
            if failures >= grace_limit:
                status = "GRACE EXCEEDED"
            elif d_err:
                status = "NO HASHES (ERR)"
            elif i_errs:
                status = "NO HASHES (IMG ERR)"
            else:
                status = "NO HASHES (0 LOGOS)"

            reason_parts: list[str] = []
            if d_err:
                reason_parts.append(d_err)
            if i_errs:
                reason_parts.append(f"Image errors ({len(i_errs)}): {'; '.join(i_errs)}")
            if reason_parts:
                reason = "0 hashes | " + " | ".join(reason_parts)
            elif failures >= 1:
                reason = f"0 brand image hashes ({failures} consecutive failure(s))"
            else:
                reason = "0 brand image hashes extracted (no HTTP/connection error recorded)"
        else:
            if failures >= grace_limit:
                status = "GRACE EXCEEDED"
            elif failures >= 1:
                status = f"FAILING ({failures}/{grace_limit})"
            elif d_err:
                status = "DOMAIN ERROR"
            else:
                status = f"IMG ERR ({len(i_errs)})"

            reason_parts = []
            if d_err:
                reason_parts.append(d_err)
            if i_errs:
                reason_parts.append(f"Image errors ({len(i_errs)}): {'; '.join(i_errs)}")
            reason = " | ".join(reason_parts) if reason_parts else f"{failures} consecutive failure(s)"

        if hash_count == 0 or failures >= grace_limit:
            severity = "critical"
            severity_rank = 0
        elif d_err or failures >= 2:
            severity = "high"
            severity_rank = 1
        else:
            severity = "medium"
            severity_rank = 2

        issues_list.append(
            BrandSyncIssue(
                category=cats[0],
                categories=tuple(cats),
                severity=severity,
                severity_rank=severity_rank,
                domain=dom,
                hash_count=hash_count,
                consecutive_failures=failures,
                status=status,
                reason=reason,
                last_attempt=str(rec["last_attempt"]),
                last_success=str(rec["last_success"]),
            )
        )

    for sha, doms_set in sorted(hash_to_domains.items()):
        if len(doms_set) > 1:
            sorted_doms = tuple(sorted(doms_set))
            issues_list.append(
                BrandSyncIssue(
                    category="duplicate_hashes",
                    categories=("duplicate_hashes",),
                    severity="low",
                    severity_rank=3,
                    domain=f"{sha[:16]}...",
                    hash_count=len(sorted_doms),
                    consecutive_failures=0,
                    status=f"SHARED ({len(sorted_doms)} DOMAINS)",
                    reason=f"Shared across {len(sorted_doms)} domains: {', '.join(sorted_doms)}",
                    sha256=sha,
                    domains=sorted_doms,
                )
            )

    issues_list.sort(
        key=lambda item: (
            item.severity_rank,
            -item.consecutive_failures,
            item.hash_count,
            item.domain.lower(),
        )
    )

    category_counts: dict[str, int] = {"all": len(issues_list)}
    for cat in BRAND_SYNC_ISSUE_CATEGORIES:
        if cat == "all":
            continue
        category_counts[cat] = sum(1 for item in issues_list if cat in item.categories)

    return BrandSyncIssuesReport(
        source=source,
        total_domains=len(records),
        healthy_domains=healthy_domains,
        missing_hashes_count=category_counts["missing_hashes"],
        silent_zero_hashes_count=category_counts["silent_zero_hashes"],
        domain_errors_count=category_counts["domain_errors"],
        image_errors_count=category_counts["image_errors"],
        failing_grace_count=category_counts["failing_grace"],
        duplicate_hashes_count=category_counts["duplicate_hashes"],
        never_synced_count=never_synced_count,
        issues=tuple(issues_list),
        category_counts=category_counts,
        domain_hash_counts=domain_hash_counts,
        domain_failure_counts=domain_failure_counts,
    )


def sort_brand_rows(
    rows: Sequence[Mapping[str, Any]],
    *,
    sort_by: str = "domain",
    descending: bool = False,
) -> list[dict[str, Any]]:
    """Sort Brand Logos table row dictionaries by text or numeric columns."""
    canonical = _BRAND_ROW_SORT_ALIASES.get(sort_by.strip().lower())
    if canonical is None:
        valid = ", ".join(BRAND_ROW_SORT_FIELDS)
        raise ValueError(f"Unsupported brand sort field '{sort_by}'. Valid options: {valid}")
    materialized = [dict(row) for row in rows]
    if canonical == "none":
        return materialized

    if canonical in ("hashes", "failures", "severity"):
        numeric_rows: list[tuple[int, tuple[str, str, int], dict[str, Any]]] = []
        missing_rows: list[tuple[tuple[str, str, int], dict[str, Any]]] = []
        key_name = {
            "hashes": "hash_count",
            "failures": "consecutive_failures",
            "severity": "severity_rank",
        }[canonical]

        for idx, row in enumerate(materialized):
            tie = (
                str(row.get("domain") or "").strip().casefold(),
                str(row.get("status") or "").strip().casefold(),
                idx,
            )
            raw_val = row.get(key_name)
            if isinstance(raw_val, bool) or raw_val is None or raw_val == "":
                missing_rows.append((tie, row))
            else:
                try:
                    numeric_rows.append((int(raw_val), tie, row))
                except (TypeError, ValueError):
                    missing_rows.append((tie, row))

        numeric_rows.sort(key=lambda item: item[1])
        numeric_rows.sort(key=lambda item: item[0], reverse=descending)
        missing_rows.sort(key=lambda item: item[0])
        return [item[2] for item in numeric_rows] + [item[1] for item in missing_rows]

    non_empty: list[tuple[str, tuple[str, str, int], dict[str, Any]]] = []
    empty: list[tuple[tuple[str, str, int], dict[str, Any]]] = []
    for idx, row in enumerate(materialized):
        raw = str(row.get(canonical) or "").strip()
        tie = (
            str(row.get("domain") or "").strip().casefold(),
            str(row.get("status") or "").strip().casefold(),
            idx,
        )
        if raw:
            non_empty.append((raw.casefold(), tie, row))
        else:
            empty.append((tie, row))

    non_empty.sort(key=lambda item: item[1])
    non_empty.sort(key=lambda item: item[0], reverse=descending)
    empty.sort(key=lambda item: item[0])
    return [item[2] for item in non_empty] + [item[1] for item in empty]


def sort_brand_issues(
    issues: Sequence[BrandSyncIssue],
    *,
    sort_by: str = "severity",
    descending: bool = False,
) -> list[BrandSyncIssue]:
    """Sort ``BrandSyncIssue`` records by ``severity``, ``domain``, ``status``, ``hashes``, ``failures``, or ``detail``."""
    canonical = _BRAND_ROW_SORT_ALIASES.get(sort_by.strip().lower())
    if canonical is None:
        valid = ", ".join(BRAND_ROW_SORT_FIELDS)
        raise ValueError(f"Unsupported brand issue sort field '{sort_by}'. Valid options: {valid}")
    if canonical == "none":
        return list(issues)

    indexed = [
        {
            "_idx": idx,
            "domain": issue.domain,
            "status": issue.status,
            "hash_count": issue.hash_count,
            "consecutive_failures": issue.consecutive_failures,
            "detail": issue.reason,
            "severity_rank": issue.severity_rank,
        }
        for idx, issue in enumerate(issues)
    ]
    ordered = sort_brand_rows(indexed, sort_by=canonical, descending=descending)
    return [issues[int(row["_idx"])] for row in ordered]


def filter_brand_issues(
    issues: Sequence[BrandSyncIssue],
    *,
    category: str = "all",
    query: str = "",
) -> list[BrandSyncIssue]:
    """Filter ``BrandSyncIssue`` records by issue category and case-insensitive search tokens."""
    clean_cat = category.strip().lower() or "all"
    if clean_cat not in BRAND_SYNC_ISSUE_CATEGORIES:
        valid = ", ".join(BRAND_SYNC_ISSUE_CATEGORIES)
        raise ValueError(f"Unsupported brand issue category '{category}'. Valid options: {valid}")
    tokens = query.strip().casefold().split()

    filtered: list[BrandSyncIssue] = []
    for issue in issues:
        if clean_cat != "all" and clean_cat not in issue.categories:
            continue
        if tokens:
            haystack = " ".join(
                (
                    issue.domain,
                    issue.status,
                    issue.reason,
                    issue.sha256,
                    " ".join(issue.domains),
                    " ".join(issue.categories),
                )
            ).casefold()
            if not all(tok in haystack for tok in tokens):
                continue
        filtered.append(issue)
    return filtered


def sort_brand_domains(
    domains: Sequence[str],
    *,
    sort_by: str = "domain",
    descending: bool = False,
    state_domains: Mapping[str, Mapping[str, Any]] | None = None,
    hash_counts: Mapping[str, int] | None = None,
    failure_counts: Mapping[str, int] | None = None,
    selected_domains: set[str] | None = None,
) -> list[str]:
    """Sort watchlist domain strings by domain name, hash count, failure count, selection, or issue status."""
    key_mode = sort_by.strip().lower()
    if key_mode not in BRAND_DOMAIN_SORT_FIELDS:
        valid = ", ".join(BRAND_DOMAIN_SORT_FIELDS)
        raise ValueError(f"Unsupported domain sort field '{sort_by}'. Valid options: {valid}")

    resolved_hashes: dict[str, int] = {
        str(k).strip().lower(): int(v) for k, v in (hash_counts or {}).items()
    }
    resolved_failures: dict[str, int] = {
        str(k).strip().lower(): int(v) for k, v in (failure_counts or {}).items()
    }
    if state_domains:
        for raw_dom, raw_info in state_domains.items():
            dom = str(raw_dom).strip().lower()
            if not dom or not isinstance(raw_info, Mapping):
                continue
            if dom not in resolved_hashes:
                resolved_hashes[dom] = len(raw_info.get("hashes") or [])
            if dom not in resolved_failures:
                resolved_failures[dom] = int(raw_info.get("consecutive_failures") or 0)

    selected_cf = {d.strip().lower() for d in (selected_domains or set())}

    def _sort_key(dom: str) -> tuple[Any, ...]:
        dom_cf = dom.strip().lower()
        h_cnt = resolved_hashes.get(dom_cf, 0)
        f_cnt = resolved_failures.get(dom_cf, 0)
        is_sel = 1 if dom_cf in selected_cf else 0
        if key_mode == "domain":
            return (dom_cf,)
        if key_mode == "hashes":
            return (h_cnt, dom_cf)
        if key_mode == "failures":
            return (f_cnt, -h_cnt, dom_cf)
        if key_mode == "selected":
            return (is_sel, dom_cf)
        has_issue = 0 if (h_cnt == 0 or f_cnt > 0) else 1
        return (has_issue, -f_cnt, h_cnt, dom_cf)

    ordered = sorted(domains, key=_sort_key)
    if descending:
        if key_mode == "domain":
            ordered.sort(key=lambda d: d.strip().lower(), reverse=True)
        elif key_mode == "hashes":
            ordered.sort(key=lambda d: (resolved_hashes.get(d.strip().lower(), 0),), reverse=True)
        elif key_mode == "failures":
            ordered.sort(
                key=lambda d: (
                    resolved_failures.get(d.strip().lower(), 0),
                    -resolved_hashes.get(d.strip().lower(), 0),
                ),
                reverse=True,
            )
        elif key_mode == "selected":
            ordered.sort(
                key=lambda d: (1 if d.strip().lower() in selected_cf else 0,),
                reverse=True,
            )
        else:
            ordered.reverse()
    return ordered
