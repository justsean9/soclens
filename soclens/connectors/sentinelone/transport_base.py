"""SentinelOne HTTP transport, pagination, SSL, and scope parameter base class."""

from __future__ import annotations

import math
import random
import threading
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any, Self

import requests
from requests.adapters import HTTPAdapter

from soclens.connectors.sentinelone.errors_guards import (
    _RETRYABLE_STATUS_CODES,
    _TIMESTAMP_SORT_FIELDS,
    API_PREFIX,
    MAX_EXCLUSION_CLONE_RPS,
    MAX_PAGE_SIZE,
    SentinelOneAuthError,
    SentinelOneError,
    SentinelOneRateLimitError,
    _assert_safe_mutation_body,
    _csv_param,
    _extract_error_details,
    _normalize_id_list,
    _parse_retry_after,
    logger,
    sort_s1_records_newest_first,
)
from soclens.core_config.config import (
    ConfigurationError,
    ConfiguredSession,
    S1TierConfig,
    SentinelOneConfig,
    get_s1_tier_config,
    get_sentinelone_config,
    suppress_insecure_ssl_warnings,
)


class SentinelOneTransportBase:
    """Base transport for SentinelOne Management API v2.1."""

    if TYPE_CHECKING:
        def clone_exclusions(self, *args: Any, **kwargs: Any) -> dict[str, Any]: ...

    def __init__(
        self,
        *,
        console_url: str | None = None,
        api_token: str | None = None,
        account_id: str | None = None,
        site_id: str | None = None,
        verify_ssl: bool | str | Path | None = None,
        timeout: float | None = None,
        max_retries: int = 3,
        backoff_base: float = 0.5,
        stop_event: threading.Event | None = None,
        session: requests.Session | None = None,
        config: SentinelOneConfig | None = None,
        tier_config: S1TierConfig | None = None,
        max_requests_per_second: float = MAX_EXCLUSION_CLONE_RPS,
    ) -> None:
        if config is None:
            config = get_sentinelone_config(
                console_url=console_url,
                api_token=api_token,
                account_id=account_id,
                site_id=site_id,
                verify_ssl=verify_ssl,
                timeout=timeout,
                required=False,
            )
        self.config = config
        self.console_url: str = config.console_url
        self._api_token: str | None = config.api_token
        self.account_id: str | None = config.account_id
        self.site_id: str | None = config.site_id
        self.verify_ssl: bool | str = config.verify_ssl
        self.timeout: float = config.timeout
        self.max_retries: int = max(0, int(max_retries))
        self.backoff_base: float = max(0.01, float(backoff_base))
        self.stop_event: threading.Event = stop_event if stop_event is not None else threading.Event()
        self._tier_config: S1TierConfig | None = tier_config
        max_rps = float(max_requests_per_second)
        if not math.isfinite(max_rps) or max_rps <= 0:
            raise ValueError("max_requests_per_second must be a finite positive number.")
        self.max_requests_per_second: float = min(max_rps, MAX_EXCLUSION_CLONE_RPS)
        self._owns_session: bool = session is None

        if self.verify_ssl is False:
            suppress_insecure_ssl_warnings()

        self.session: requests.Session = session if session is not None else ConfiguredSession()
        if self._owns_session:
            adapter = HTTPAdapter(pool_connections=10, pool_maxsize=20)
            self.session.mount("https://", adapter)
            self.session.mount("http://", adapter)
        self.session.verify = self.verify_ssl
        self.session.headers.update(
            {
                "Accept": "application/json",
                "Content-Type": "application/json",
            }
        )
        if self._api_token:
            self.session.headers["Authorization"] = f"ApiToken {self._api_token}"


    @property
    def has_auth(self) -> bool:
        """Return True if console URL and API token are both configured."""
        return bool(self.console_url and self._api_token)


    @property
    def tier_config(self) -> S1TierConfig:
        """Return explicit or live-resolved ``S1TierConfig``."""
        if self._tier_config is not None:
            return self._tier_config
        return get_s1_tier_config()


    def classify_site(
        self,
        site_name: str,
        site_id: str | None = None,
    ) -> tuple[str, str | None, str | None]:
        """Classify a site into ``(tier, site_code, tenant_id)``."""
        return self.tier_config.classify_site(site_name, site_id=site_id)


    def enrich_sites_with_tiers(
        self,
        sites: Sequence[Mapping[str, Any]],
    ) -> list[dict[str, Any]]:
        """Attach ``tier``, ``siteCode``, and ``tenantId`` metadata to site dicts."""
        cfg = self.tier_config
        enriched: list[dict[str, Any]] = []
        for site in sites:
            item = dict(site)
            site_name = str(item.get("name") or item.get("siteName") or "")
            raw_id = item.get("id")
            site_id = str(raw_id).strip() if raw_id is not None else None
            tier, site_code, tenant_id = cfg.classify_site(site_name, site_id=site_id)
            item["tier"] = tier
            item["siteCode"] = site_code
            item["tenantId"] = tenant_id
            enriched.append(item)
        return enriched


    def __enter__(self) -> Self:
        return self


    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()


    def close(self) -> None:
        """Close the underlying pooled ``requests.Session`` if owned by this client."""
        if self._owns_session:
            try:
                self.session.close()
            except Exception:
                pass


    def _ensure_configured(self) -> None:
        if not self.console_url or not self._api_token:
            raise ConfigurationError(
                "SentinelOne credentials are required. "
                "Set S1_CONSOLE_URL (or SENTINELONE_URL) and "
                "S1_API_TOKEN (or SENTINELONE_API_TOKEN)."
            )


    def _sleep(self, seconds: float) -> None:
        """Sleep up to ``seconds``, aborting early if ``stop_event`` is signalled."""
        if seconds <= 0:
            return
        if self.stop_event.wait(seconds):
            raise SentinelOneError("SentinelOne request cancelled.", reason="cancelled")


    def _build_url(self, path: str) -> str:
        clean_path = path.lstrip("/")
        if clean_path.startswith("web/api/"):
            return f"{self.console_url}/{clean_path}"
        return f"{self.console_url}{API_PREFIX}/{clean_path}"


    def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Execute an authenticated SentinelOne v2.1 API request with backoff retries."""
        self._ensure_configured()
        if self.stop_event.is_set():
            raise SentinelOneError("SentinelOne request cancelled.", reason="cancelled")
        _assert_safe_mutation_body(method, path, json_body)

        url = self._build_url(path)
        clean_params = (
            {k: v for k, v in params.items() if v is not None} if params is not None else None
        )
        attempts = self.max_retries + 1

        for attempt in range(attempts):
            if self.stop_event.is_set():
                raise SentinelOneError("SentinelOne request cancelled.", reason="cancelled")
            try:
                response = self.session.request(
                    method=method.upper(),
                    url=url,
                    params=clean_params,
                    json=json_body,
                    timeout=self.timeout,
                    verify=self.verify_ssl,
                )
            except requests.RequestException as exc:
                if attempt < attempts - 1:
                    delay = self.backoff_base * (2**attempt) + random.uniform(0.0, 0.25)
                    logger.warning(
                        "SentinelOne %s %s failed (%s); retrying in %.2fs (%d/%d)",
                        method,
                        path,
                        exc,
                        delay,
                        attempt + 1,
                        self.max_retries,
                    )
                    self._sleep(delay)
                    continue
                raise SentinelOneError(
                    f"Network error calling SentinelOne {method} {path}: {exc}",
                    endpoint=path,
                ) from exc

            status = response.status_code
            if status in (401, 403):
                detail, err_list = _extract_error_details(response)
                raise SentinelOneAuthError(
                    f"SentinelOne authentication/authorization failed (HTTP {status}): {detail}",
                    status_code=status,
                    endpoint=path,
                    errors=err_list,
                    reason="unauthorized" if status == 401 else "forbidden",
                )

            if status in _RETRYABLE_STATUS_CODES:
                detail, err_list = _extract_error_details(response)
                retry_after = _parse_retry_after(response.headers.get("Retry-After"))
                if attempt < attempts - 1:
                    delay = (
                        retry_after
                        if retry_after is not None
                        else self.backoff_base * (2**attempt) + random.uniform(0.0, 0.25)
                    )
                    logger.warning(
                        "SentinelOne %s %s returned HTTP %d; retrying in %.2fs (%d/%d)",
                        method,
                        path,
                        status,
                        delay,
                        attempt + 1,
                        self.max_retries,
                    )
                    self._sleep(delay)
                    continue
                if status == 429:
                    raise SentinelOneRateLimitError(
                        f"SentinelOne rate limit exceeded (HTTP 429): {detail}",
                        status_code=429,
                        endpoint=path,
                        errors=err_list,
                        retry_after=retry_after,
                    )
                raise SentinelOneError(
                    f"SentinelOne server error (HTTP {status}): {detail}",
                    status_code=status,
                    endpoint=path,
                    errors=err_list,
                )

            if status >= 400:
                detail, err_list = _extract_error_details(response)
                raise SentinelOneError(
                    f"SentinelOne API error (HTTP {status}) on {path}: {detail}",
                    status_code=status,
                    endpoint=path,
                    errors=err_list,
                )

            if not response.content:
                return {"data": {}}
            try:
                parsed = response.json()
            except ValueError as exc:
                raise SentinelOneError(
                    f"Invalid JSON response from SentinelOne {path}: {exc}",
                    status_code=status,
                    endpoint=path,
                ) from exc
            if isinstance(parsed, dict):
                return parsed
            return {"data": parsed}

        raise SentinelOneError(f"SentinelOne request failed after retries: {path}", endpoint=path)


    def _paginate(
        self,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        limit: int | None = None,
        max_pages: int | None = None,
        nested_data_key: str | None = None,
        on_page: Callable[[int, int | None], None] | None = None,
    ) -> list[dict[str, Any]]:
        """Iterate SentinelOne cursor-paginated endpoints until exhausted or ``limit`` reached."""
        collected: list[dict[str, Any]] = []
        cursor: str | None = None
        target_limit: int | None = max(1, int(limit)) if limit is not None else None
        page_cap: int | None = max(1, int(max_pages)) if max_pages is not None else None
        base_params = dict(params or {})
        seen_cursors: set[str] = set()
        consecutive_empty_pages = 0
        page_count = 0

        while page_cap is None or page_count < page_cap:
            if target_limit is not None:
                remaining = target_limit - len(collected)
                if remaining <= 0:
                    break
                page_limit = min(MAX_PAGE_SIZE, remaining)
            else:
                page_limit = MAX_PAGE_SIZE

            page_params = dict(base_params)
            page_params["limit"] = page_limit
            if cursor:
                page_params["cursor"] = cursor

            payload = self._request("GET", path, params=page_params)
            page_count += 1

            raw_data = payload.get("data")
            items: list[Any]
            if isinstance(raw_data, list):
                items = raw_data
            elif isinstance(raw_data, dict) and nested_data_key:
                nested = raw_data.get(nested_data_key)
                items = nested if isinstance(nested, list) else []
            else:
                items = []

            page_added = 0
            for item in items:
                if isinstance(item, dict):
                    collected.append(item)
                    page_added += 1
                    if target_limit is not None and len(collected) >= target_limit:
                        break

            pagination = payload.get("pagination")
            total_items: int | None = None
            if isinstance(pagination, dict):
                raw_total = pagination.get("totalItems")
                if raw_total is not None and not isinstance(raw_total, bool):
                    try:
                        total_items = int(raw_total)
                    except (TypeError, ValueError):
                        total_items = None

            if on_page is not None:
                on_page(len(collected), total_items)

            if target_limit is not None and len(collected) >= target_limit:
                break

            raw_next = pagination.get("nextCursor") if isinstance(pagination, dict) else None
            next_cursor = str(raw_next).strip() if raw_next is not None else ""
            if not next_cursor or next_cursor.lower() == "null":
                break
            if next_cursor in seen_cursors:
                logger.warning(
                    "SentinelOne %s pagination repeated cursor %r; stopping to avoid loop.",
                    path,
                    next_cursor,
                )
                break
            seen_cursors.add(next_cursor)

            if page_added == 0:
                consecutive_empty_pages += 1
                if consecutive_empty_pages >= 5:
                    logger.warning(
                        "SentinelOne %s returned %d consecutive empty pages with nextCursor; stopping.",
                        path,
                        consecutive_empty_pages,
                    )
                    break
            else:
                consecutive_empty_pages = 0

            cursor = next_cursor

        sort_by = str(base_params.get("sortBy") or "").strip()
        if sort_by in _TIMESTAMP_SORT_FIELDS:
            descending = str(base_params.get("sortOrder") or "desc").strip().lower() != "asc"
            collected = sort_s1_records_newest_first(collected, descending=descending)

        return collected


    def _scope_params(
        self,
        *,
        account_ids: Sequence[str] | str | None = None,
        site_ids: Sequence[str] | str | None = None,
        group_ids: Sequence[str] | str | None = None,
    ) -> dict[str, Any]:
        """Build default account/site/group query parameters from explicit args or config."""
        params: dict[str, Any] = {}
        if account_ids is None and site_ids is None and group_ids is None:
            if self.account_id:
                params["accountIds"] = self.account_id
            if self.site_id:
                params["siteIds"] = self.site_id
            return params
        acc = _csv_param(account_ids)
        site = _csv_param(site_ids)
        grp = _csv_param(group_ids)
        if acc:
            params["accountIds"] = acc
        if site:
            params["siteIds"] = site
        if grp:
            params["groupIds"] = grp
        return params


    def _scope_filter_dict(
        self,
        *,
        account_ids: Sequence[str] | str | None = None,
        site_ids: Sequence[str] | str | None = None,
        group_ids: Sequence[str] | str | None = None,
    ) -> dict[str, Any]:
        """Build a JSON ``filter`` object for SentinelOne scoped POST/DELETE calls."""
        flt: dict[str, Any] = {}
        if account_ids is None and site_ids is None and group_ids is None:
            if self.account_id:
                flt["accountIds"] = [self.account_id]
            if self.site_id:
                flt["siteIds"] = [self.site_id]
            return flt
        if account_ids is not None:
            flt["accountIds"] = _normalize_id_list(account_ids, field_name="account_ids")
        if site_ids is not None:
            flt["siteIds"] = _normalize_id_list(site_ids, field_name="site_ids")
        if group_ids is not None:
            flt["groupIds"] = _normalize_id_list(group_ids, field_name="group_ids")
        return flt
