"""HTTP session management, retry/backoff fetching, and batch logo runner."""

from __future__ import annotations

import concurrent.futures
import csv
import logging
import math
import os
import random
import threading
import urllib.parse
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from typing import Any

import requests
from requests.adapters import HTTPAdapter

from soclens.core_config.config import (
    ConfiguredSession,
    suppress_insecure_ssl_warnings,
)
from soclens.logos.hashing import (
    load_ignored_hashes,
)
from soclens.logos.keywords_models import (
    _DOMAIN_HEADER_NAMES,
    _RETRY_STATUS_CODES,
    DomainExtractionResult,
    ExtractorConfig,
)

logger = logging.getLogger("soclens.logos.extractor")

def _build_session(config: ExtractorConfig) -> requests.Session:
    session = ConfiguredSession()
    pool_size = max(4, config.max_workers)
    adapter = HTTPAdapter(pool_connections=pool_size, pool_maxsize=pool_size)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    session.headers.update({"User-Agent": config.user_agent})
    session.verify = config.verify_ssl
    if config.verify_ssl is False:
        suppress_insecure_ssl_warnings()
    return session


def _parse_retry_after(raw_value: Any) -> float | None:
    if not isinstance(raw_value, str):
        return None
    cleaned = raw_value.strip()
    if not cleaned:
        return None
    try:
        delay = float(cleaned)
    except ValueError:
        return None
    if not math.isfinite(delay) or delay < 0:
        return None
    return min(delay, 30.0)


def _session_get(
    session: requests.Session,
    url: str,
    *,
    headers: Mapping[str, str],
    timeout: float,
    verify: bool | str,
    stream: bool = False,
) -> requests.Response:
    if verify is False:
        suppress_insecure_ssl_warnings()
    return session.get(
        url,
        headers=headers,
        timeout=timeout,
        verify=verify,
        stream=stream,
    )


def _fetch_with_retry(
    session: requests.Session,
    url: str,
    config: ExtractorConfig,
    *,
    stream: bool = False,
) -> requests.Response:
    headers = {"User-Agent": config.user_agent}
    last_exc: requests.RequestException | None = None
    attempts = max(1, config.max_retries + 1)

    for attempt in range(attempts):
        try:
            resp = _session_get(
                session,
                url,
                headers=headers,
                timeout=config.timeout,
                verify=config.verify_ssl,
                stream=stream,
            )
        except requests.exceptions.SSLError:
            raise
        except requests.exceptions.RequestException as exc:
            last_exc = exc
            if attempt >= attempts - 1:
                raise
            delay = config.backoff_base * (2**attempt) + random.uniform(0.0, 0.25)
            import time

            time.sleep(delay)
            continue

        status = getattr(resp, "status_code", 200)
        if status in _RETRY_STATUS_CODES and attempt < attempts - 1:
            retry_after = None
            if status == 429 and isinstance(getattr(resp, "headers", None), Mapping):
                retry_after = _parse_retry_after(resp.headers.get("Retry-After"))
            try:
                resp.close()
            except Exception:
                pass
            delay = (
                retry_after
                if retry_after is not None
                else config.backoff_base * (2**attempt) + random.uniform(0.0, 0.25)
            )
            import time

            time.sleep(delay)
            continue

        return resp

    if last_exc is not None:
        raise last_exc
    raise requests.exceptions.RequestException(f"Failed to fetch {url}")


def _read_response_bytes(resp: requests.Response, max_bytes: int) -> tuple[bytes | None, str | None]:
    """Read up to ``max_bytes`` from a streaming response, returning ``(data, error_reason)``."""
    try:
        headers = getattr(resp, "headers", None)
        if isinstance(headers, Mapping):
            raw_len = headers.get("Content-Length") or headers.get("content-length")
            if isinstance(raw_len, (str, int)):
                try:
                    if int(str(raw_len).strip()) > max_bytes:
                        return None, f"Content-Length exceeds {max_bytes} byte limit"
                except ValueError:
                    pass

        iter_fn = getattr(resp, "iter_content", None)
        if callable(iter_fn):
            chunks: list[bytes] = []
            total = 0
            saw_bytes_chunk = False
            iterated_cleanly = False
            try:
                iterator = iter_fn(chunk_size=65536)
                saw_non_bytes = False
                for chunk in iterator:
                    if not isinstance(chunk, (bytes, bytearray)):
                        saw_non_bytes = True
                        break
                    saw_bytes_chunk = True
                    if not chunk:
                        continue
                    total += len(chunk)
                    if total > max_bytes:
                        return None, f"Image exceeds {max_bytes} byte limit"
                    chunks.append(bytes(chunk))
                if not saw_non_bytes:
                    iterated_cleanly = True
            except (requests.exceptions.RequestException, OSError) as exc:
                return None, f"Stream read error: {exc}"
            except TypeError:
                saw_bytes_chunk = False

            if saw_bytes_chunk or (
                iterated_cleanly
                and isinstance(resp, requests.Response)
                and getattr(resp, "_content_consumed", False) is True
                and getattr(resp, "_content", None) is False
            ):
                return b"".join(chunks), None

        try:
            raw_content = getattr(resp, "content", b"")
        except RuntimeError:
            return b"", None
        if isinstance(raw_content, (bytes, bytearray)):
            data = bytes(raw_content)
            if len(data) > max_bytes:
                return None, f"Image exceeds {max_bytes} byte limit"
            return data, None
        return b"", None
    finally:
        try:
            resp.close()
        except Exception:
            pass

def extract_domains_logos(
    domains: Iterable[str],
    ignored_hashes: Mapping[str, str] | None = None,
    config: ExtractorConfig | None = None,
    session: requests.Session | None = None,
    *,
    progress_callback: Callable[[int, int, str, DomainExtractionResult], None] | None = None,
) -> list[DomainExtractionResult]:
    """Extract brand logos across multiple domains using bounded concurrency in input order."""
    domain_list = [d.strip() for d in domains if d and d.strip()]
    if not domain_list:
        return []

    from soclens.logos.html_candidates import extract_domain_logos

    cfg = config or ExtractorConfig()
    active_ignored = (
        dict(ignored_hashes) if ignored_hashes is not None else load_ignored_hashes()
    )
    total = len(domain_list)
    worker_count = max(1, min(cfg.max_workers, total))

    if worker_count == 1:
        single_results: list[DomainExtractionResult] = []
        for idx, dom in enumerate(domain_list, 1):
            res = extract_domain_logos(
                dom,
                idx=idx,
                total=total,
                ignored_hashes=active_ignored,
                config=cfg,
                session=session,
            )
            single_results.append(res)
            if progress_callback is not None:
                try:
                    progress_callback(idx, total, dom, res)
                except Exception:
                    pass
        return single_results

    thread_local = threading.local()
    created_sessions: list[requests.Session] = []
    sessions_lock = threading.Lock()

    def _get_thread_session() -> requests.Session:
        if session is not None:
            return session
        sess = getattr(thread_local, "session", None)
        if sess is None:
            sess = _build_session(cfg)
            thread_local.session = sess
            with sessions_lock:
                created_sessions.append(sess)
        return sess

    results: list[DomainExtractionResult | None] = [None] * total

    def _worker(pos: int, dom: str) -> tuple[int, DomainExtractionResult]:
        res = extract_domain_logos(
            dom,
            idx=pos + 1,
            total=total,
            ignored_hashes=active_ignored,
            config=cfg,
            session=_get_thread_session(),
        )
        return pos, res

    completed = 0
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=worker_count) as executor:
            futures = [
                executor.submit(_worker, pos, dom) for pos, dom in enumerate(domain_list)
            ]
            for fut in concurrent.futures.as_completed(futures):
                pos, res = fut.result()
                results[pos] = res
                completed += 1
                if progress_callback is not None:
                    try:
                        progress_callback(completed, total, domain_list[pos], res)
                    except Exception:
                        pass
    finally:
        for sess in created_sessions:
            try:
                sess.close()
            except Exception:
                pass

    return [r for r in results if r is not None]


def get_domain_image_hash(
    domain: str,
    idx: int = 1,
    total: int = 1,
    ignored_hashes: Mapping[str, str] | None = None,
    *,
    config: ExtractorConfig | None = None,
    session: requests.Session | None = None,
) -> tuple[list[dict[str, str]], int, str | None, list[str], list[dict[str, Any]]]:
    """Legacy 5-tuple wrapper around ``extract_domain_logos``."""
    from soclens.logos.html_candidates import extract_domain_logos

    res = extract_domain_logos(
        domain=domain,
        idx=idx,
        total=total,
        ignored_hashes=ignored_hashes,
        config=config,
        session=session,
    )
    return res.to_legacy_tuple()


def _normalize_domain_cell(raw_val: str) -> str | None:
    cleaned = raw_val.strip()
    if not cleaned:
        return None
    if cleaned.startswith(("#", "//")):
        return None
    # Strip inline comment
    if "#" in cleaned:
        cleaned = cleaned.split("#", 1)[0].strip()
    if not cleaned:
        return None

    lowered = cleaned.lower()
    if lowered in _DOMAIN_HEADER_NAMES:
        return None

    if "://" in cleaned:
        parsed = urllib.parse.urlparse(cleaned)
        host = (parsed.hostname or "").lower().strip().rstrip(".")
        try:
            port = parsed.port
        except ValueError:
            port = None
    else:
        # Strip path/query/fragment if someone passed 'example.com/login'
        host_part = cleaned.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        port = None
        if ":" in host_part:
            host_part, raw_port = host_part.split(":", 1)
            if raw_port.isdigit():
                parsed_port = int(raw_port)
                if 1 <= parsed_port <= 65535:
                    port = parsed_port
        host = host_part.lower().strip().rstrip(".")

    if not host or "." not in host or " " in host:
        return None
    if port is not None and port not in (80, 443):
        return f"{host}:{port}"
    return host


def load_domains_file(file_path: str | os.PathLike[str]) -> list[str]:
    """Load and normalize unique domains from a text or multi-column CSV file."""
    path = Path(file_path).expanduser()
    if not path.is_file():
        logger.warning("Domains file not found: %s", path)
        print(f"[-] Domains file not found: {path}")
        return []

    domains: list[str] = []
    seen: set[str] = set()
    domain_col_idx: int | None = None
    checked_header = False

    try:
        with path.open(mode="r", encoding="utf-8-sig", newline="") as fh:
            filtered_lines = (
                line
                for line in fh
                if line.strip() and not line.lstrip().startswith(("#", "//"))
            )
            reader = csv.reader(filtered_lines)
            for row in reader:
                if not row:
                    continue
                if not checked_header:
                    checked_header = True
                    lowered_cells = [c.strip().lower() for c in row]
                    for preferred in ("domain", "domains", "hostname", "host", "site", "url"):
                        if preferred in lowered_cells:
                            domain_col_idx = lowered_cells.index(preferred)
                            break
                    if domain_col_idx is not None or (
                        len(lowered_cells) == 1 and lowered_cells[0] in _DOMAIN_HEADER_NAMES
                    ):
                        continue
                    if any(cell in _DOMAIN_HEADER_NAMES for cell in lowered_cells):
                        # Multi-column CSV header without 'domain' (e.g. 'name,type,id,...')
                        if "name" in lowered_cells:
                            domain_col_idx = lowered_cells.index("name")
                        continue

                idx = domain_col_idx if domain_col_idx is not None else 0
                if idx >= len(row):
                    continue
                normalized = _normalize_domain_cell(row[idx])
                if normalized and normalized not in seen:
                    seen.add(normalized)
                    domains.append(normalized)
    except Exception as exc:
        logger.warning("Error reading domains file '%s': %s", path, exc)
        print(f"[-] Error reading domains file: {exc}")
        return []

    return domains
