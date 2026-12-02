"""Splunk Search Head REST HTTP transport, auth, retry, and rate-limiting base."""

from __future__ import annotations

import hashlib
import random
import threading
import time
from typing import Any, Self
from urllib.parse import quote, urlsplit

import requests
from requests.adapters import HTTPAdapter
from requests.auth import HTTPBasicAuth

from soclens.connectors.splunk.models import (
    _RETRYABLE_STATUS_CODES,
    _extract_first_entry_content,
    _get_splunk_rate_bucket,
    _parse_retry_after,
    _SplunkRateLimitBucket,
    _suppress_insecure_ssl_warnings,
    logger,
)
from soclens.core_config.config import ConfiguredSession, get_splunk_config


class SplunkTransportMixin:
    """Base HTTP transport, TLS/auth, and Mission Control rate-limiting for Splunk."""

    def __init__(
        self,
        host: str | None = None,
        token: str | None = None,
        username: str | None = None,
        password: str | None = None,
        app: str | None = None,
        verify_ssl: bool | str | None = None,
        session: requests.Session | None = None,
        request_timeout: float = 15.0,
        max_retries: int = 3,
        backoff_base: float = 0.5,
        poll_interval: float = 2.0,
        stop_event: threading.Event | None = None,
        rate_limit_enabled: bool | None = None,
    ) -> None:
        config = get_splunk_config(
            host=host,
            token=token,
            username=username,
            password=password,
            app=app,
            verify_ssl=verify_ssl,
            required=True,
        )
        self.config = config
        self.host = config.host
        self.token = config.token
        self.username = config.username
        self.password = config.password
        self.app = config.app
        self.verify_ssl: bool | str = config.verify_ssl
        self.request_timeout = request_timeout
        self.max_retries = max(0, max_retries)
        self.backoff_base = max(0.0, backoff_base)
        self.poll_interval = max(0.05, poll_interval)
        self._custom_stop_event = stop_event is not None
        self.stop_event: threading.Event = (
            stop_event if stop_event is not None else threading.Event()
        )

        if self.verify_ssl is False:
            _suppress_insecure_ssl_warnings()

        self.headers: dict[str, str] = {}
        self.auth: HTTPBasicAuth | None = None

        if self.token:
            self.headers["Authorization"] = f"Bearer {self.token}"
        elif self.username and self.password:
            self.auth = HTTPBasicAuth(self.username, self.password)

        self._owns_session = session is None
        self._rate_limit_enabled = (
            (self._owns_session and self.backoff_base > 0.0)
            if rate_limit_enabled is None
            else bool(rate_limit_enabled)
        )
        auth_material = f"{self.token or ''}\0{self.username or ''}"
        self._rate_auth_key = hashlib.sha256(auth_material.encode("utf-8")).hexdigest()[:16]
        if session is not None:
            self.session = session
        else:
            self.session = ConfiguredSession()
            adapter = HTTPAdapter(pool_connections=32, pool_maxsize=32)
            self.session.mount("http://", adapter)
            self.session.mount("https://", adapter)

    def close(self) -> None:
        """Close the underlying HTTP session if owned by this client."""
        if self._owns_session:
            self.session.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def _build_url(self, path: str) -> str:
        """Join a relative REST path onto ``self.host``."""
        if path.startswith(("http://", "https://")):
            return path
        clean_path = path if path.startswith("/") else f"/{path}"
        return f"{self.host}{clean_path}"

    def _encode_app(self, app: str | None = None) -> str:
        target_app = (app or self.app).strip() if (app or self.app) else self.app
        if target_app == "-":
            return "-"
        return quote(str(target_app), safe="")

    def _compute_backoff(
        self,
        attempt: int,
        retry_after: float | None = None,
        *,
        status_code: int | None = None,
    ) -> float:
        if retry_after is not None:
            return min(max(retry_after, 0.0), 30.0)
        if self.backoff_base <= 0.0:
            return 0.0
        if status_code == 429:
            # Mission Control v2 omits Retry-After on HTTP 429 and blocks for a 10s window;
            # escalate past the window across retries so parallel/subsequent calls recover.
            base = min(max(self.backoff_base * 5.0 * (2**attempt), 2.5 * (2**attempt)), 15.0)
            return base * random.uniform(0.85, 1.15)
        base = min(self.backoff_base * (2**attempt), 10.0)
        return base * random.uniform(0.75, 1.25)

    def _rate_bucket_for_request(self, method: str, full_url: str) -> _SplunkRateLimitBucket:
        path_lower = urlsplit(full_url).path.lower()
        if "/public/v2" in path_lower:
            bname = "mc_v2_get" if str(method).upper() == "GET" else "mc_v2_write"
        else:
            bname = "splunk_rest"
        return _get_splunk_rate_bucket(self.host, self._rate_auth_key, bname)

    def _acquire_rate_slot(
        self,
        bucket: _SplunkRateLimitBucket,
        *,
        deadline: float | None = None,
    ) -> None:
        if not self._rate_limit_enabled:
            return
        while True:
            if self.stop_event.is_set():
                raise RuntimeError("Splunk request cancelled (shutdown requested).")
            wait_s = 0.0
            with bucket.lock:
                now = time.monotonic()
                if bucket.cooldown_until > now:
                    wait_s = bucket.cooldown_until - now
                elif bucket.max_requests > 0:
                    cutoff = now - bucket.window_seconds
                    while bucket.timestamps and bucket.timestamps[0] <= cutoff:
                        bucket.timestamps.popleft()
                    if len(bucket.timestamps) >= bucket.max_requests:
                        wait_s = max(
                            0.02,
                            (bucket.timestamps[0] + bucket.window_seconds) - now + 0.02,
                        )
                    else:
                        bucket.timestamps.append(now)
                        return
                else:
                    return
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("Search execution deadline exceeded.")
                wait_s = min(wait_s, remaining)
            if not self._sleep_or_cancel(min(wait_s, 1.0)):
                raise RuntimeError("Splunk request cancelled (shutdown requested).")

    def _record_rate_cooldown(
        self,
        bucket: _SplunkRateLimitBucket,
        seconds: float,
    ) -> None:
        if not self._rate_limit_enabled:
            return
        dur = max(0.0, float(seconds))
        if dur <= 0.0:
            return
        with bucket.lock:
            until = time.monotonic() + dur
            if until > bucket.cooldown_until:
                bucket.cooldown_until = until

    def _sleep_or_cancel(self, seconds: float) -> bool:
        """Sleep up to ``seconds``; return False if ``stop_event`` is set."""
        if self.stop_event.is_set():
            return False
        delay = max(0.0, float(seconds))
        if self._custom_stop_event:
            return not self.stop_event.wait(delay)
        time.sleep(delay)
        return not self.stop_event.is_set()

    def _request(
        self,
        method: str,
        url: str,
        *,
        timeout: float | None = None,
        deadline: float | None = None,
        **kwargs: Any,
    ) -> requests.Response:
        full_url = self._build_url(url)
        base_timeout = timeout if timeout is not None else self.request_timeout
        last_exc: requests.exceptions.RequestException | None = None
        rate_bucket = (
            self._rate_bucket_for_request(method, full_url)
            if self._rate_limit_enabled
            else None
        )

        for attempt in range(self.max_retries + 1):
            if self.stop_event.is_set():
                raise RuntimeError("Splunk request cancelled (shutdown requested).")
            if rate_bucket is not None:
                self._acquire_rate_slot(rate_bucket, deadline=deadline)
            req_timeout = base_timeout
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("Search execution deadline exceeded.")
                req_timeout = min(base_timeout, max(0.1, remaining))

            try:
                response = self.session.request(
                    method,
                    full_url,
                    headers=self.headers,
                    auth=self.auth,
                    verify=self.verify_ssl,
                    timeout=req_timeout,
                    **kwargs,
                )
            except requests.exceptions.RequestException as exc:
                last_exc = exc
                if attempt >= self.max_retries:
                    raise
                delay = self._compute_backoff(attempt)
                if deadline is not None:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError("Search execution deadline exceeded.") from exc
                    delay = min(delay, remaining)
                logger.warning(
                    "Splunk %s %s failed (%s); retrying in %.2fs (attempt %d/%d).",
                    method,
                    full_url,
                    exc,
                    delay,
                    attempt + 1,
                    self.max_retries,
                )
                if not self._sleep_or_cancel(delay):
                    raise RuntimeError("Splunk request cancelled (shutdown requested).") from exc
                continue

            if response.status_code not in _RETRYABLE_STATUS_CODES:
                return response

            retry_after = (
                _parse_retry_after(response.headers.get("Retry-After"))
                if response.status_code == 429
                else None
            )
            delay = self._compute_backoff(
                attempt,
                retry_after=retry_after,
                status_code=response.status_code,
            )
            if response.status_code == 429 and rate_bucket is not None:
                cooldown_s = (
                    retry_after
                    if retry_after is not None
                    else max(delay, min(max(self.backoff_base * 5.0, 3.0), 10.0))
                )
                self._record_rate_cooldown(rate_bucket, cooldown_s)

            if attempt >= self.max_retries:
                return response

            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return response
                delay = min(delay, remaining)
            logger.warning(
                "Splunk %s %s returned HTTP %d; retrying in %.2fs (attempt %d/%d).",
                method,
                full_url,
                response.status_code,
                delay,
                attempt + 1,
                self.max_retries,
            )
            if not self._sleep_or_cancel(delay):
                raise RuntimeError("Splunk request cancelled (shutdown requested).")

        if last_exc is not None:  # pragma: no cover - defensive fallback
            raise last_exc
        raise RuntimeError("Unexpected retry loop exit")  # pragma: no cover

    def check_connection(self) -> bool:
        """Verifies connectivity to Splunk."""
        info_url = f"{self.host}/services/server/info?output_mode=json"
        try:
            response = self._request("GET", info_url, timeout=self.request_timeout)
            if response.status_code == 200:
                data = response.json()
                content = _extract_first_entry_content(data)
                version = content.get("version", "Unknown")
                logger.info("Connected to Splunk API. Server version: %s", version)
                return True
        except (requests.exceptions.RequestException, ValueError, TypeError) as e:
            logger.debug("Connection check via server/info failed: %s", e)

        context_url = f"{self.host}/services/authentication/currentcontext?output_mode=json"
        try:
            response = self._request("GET", context_url, timeout=self.request_timeout)
            if response.status_code == 200:
                data = response.json()
                content = _extract_first_entry_content(data)
                username = content.get("username", "Unknown")
                logger.info("Connected to Splunk API. Authenticated user: %s", username)
                return True
        except (requests.exceptions.RequestException, ValueError, TypeError) as e:
            logger.error("Failed to connect to Splunk API at %s: %s", self.host, e)
            return False

        return False

