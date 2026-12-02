"""Sigma rule caching, RF download, search, and interactive REPL."""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import Any

from soclens.connectors.recorded_future import RecordedFutureError
from soclens.core_config.config import ConfigurationError, get_workspace_dir
from soclens.intel_engines.sigma.config import (
    CACHE_FILE_NAME,
    SigmaConfigurationError,
    _resolve_client_token,
)
from soclens.intel_engines.sigma.converter_export import (
    _facade_attr,
    enrich_rules_in_place,
    flatten_rules,
    print_sourcing_validation,
)

logger = logging.getLogger("soclens.intel_engines.sigma")

def _load_cached_rules(cache_path: str) -> list[dict[str, Any]]:
    with _facade_attr("open", open)(cache_path, encoding="utf-8") as f:
        loaded = json.load(f)
    if not isinstance(loaded, list):
        raise RuntimeError(f"Invalid Sigma rule cache format in '{cache_path}': expected a list.")
    rules: list[dict[str, Any]] = loaded
    if enrich_rules_in_place(rules):
        Path(cache_path).parent.mkdir(parents=True, exist_ok=True)
        with _facade_attr("open", open)(cache_path, "w", encoding="utf-8") as wf:
            json.dump(rules, wf, indent=2)
    print_sourcing_validation(rules)
    return rules


def load_rules(
    client: Any,
    refresh: bool = False,
    days: int | None = None,
    cache_dir: str | Path | None = None,
) -> list[dict[str, Any]]:
    """Load Insikt Group Sigma rules from local cache or Recorded Future Detection Rule API."""
    resolved_dir = get_workspace_dir(cache_dir)
    cache_path = os.fspath(resolved_dir / CACHE_FILE_NAME)
    token = _resolve_client_token(client)

    if days is not None:
        if not token:
            raise SigmaConfigurationError(
                "Recorded Future API token is not set; cannot fetch recent detection rules."
            )
        raw_rules = client.search_detection_rules(days=days)
        if raw_rules is None:
            raise RuntimeError("API fetch failed while retrieving detection rules.")
        return flatten_rules(raw_rules)

    cache_exists = _facade_attr("os", os).path.exists(cache_path)

    if not refresh and cache_exists:
        try:
            return _load_cached_rules(cache_path)
        except (json.JSONDecodeError, ValueError, RuntimeError, OSError) as exc:
            logger.warning(
                "Corrupted or unreadable Sigma cache at %s (%s); refreshing from API.",
                cache_path,
                exc,
            )
            cache_exists = False

    if refresh or not cache_exists:
        if not token:
            if not cache_exists:
                raise SigmaConfigurationError(
                    "Recorded Future API token is not set and no cache file exists."
                )
            logger.warning("API token not set. Using existing cache file at %s.", cache_path)
            print("Warning: API token not set. Using existing cache file.")
            return _load_cached_rules(cache_path)

        try:
            raw_rules = client.search_detection_rules()
        except (RecordedFutureError, ConfigurationError) as exc:
            if cache_exists:
                logger.warning("API fetch failed (%s). Falling back to cached rules.", exc)
                print(f"Warning: API fetch failed ({exc}). Falling back to cached rules.")
                return _load_cached_rules(cache_path)
            raise

        if raw_rules is None:
            if cache_exists:
                logger.warning("API fetch returned None. Falling back to cached rules.")
                print("Warning: API fetch failed. Falling back to cached rules.")
                return _load_cached_rules(cache_path)
            raise RuntimeError("API fetch failed and no cached rules available.")

        flat_rules = flatten_rules(raw_rules)
        if cache_exists and not flat_rules:
            try:
                existing_rules = _load_cached_rules(cache_path)
                if existing_rules:
                    logger.warning(
                        "API refresh returned 0 rules; preserving existing %d cached rules.",
                        len(existing_rules),
                    )
                    print(
                        "Warning: API refresh returned 0 rules. "
                        "Preserving existing cached rules."
                    )
                    return existing_rules
            except (OSError, ValueError, RuntimeError) as exc:
                logger.warning("Failed to read existing cache during empty refresh guard: %s", exc)

        Path(cache_path).parent.mkdir(parents=True, exist_ok=True)
        with _facade_attr("open", open)(cache_path, "w", encoding="utf-8") as f:
            json.dump(flat_rules, f, indent=2)
        print_sourcing_validation(flat_rules)
        return flat_rules

    return _load_cached_rules(cache_path)

def search_rules(rules: list[dict[str, Any]], query: str) -> list[dict[str, Any]]:
    """Search Sigma rules by keyword match across title, rule set, filename, description, and YAML."""
    if not query.strip():
        return []

    terms = query.lower().split()
    results: list[tuple[int, dict[str, Any]]] = []

    for r in rules:
        score = 0
        title = str(r.get("title") or "").lower()
        set_title = str(r.get("rule_set_title") or "").lower()
        filename = str(r.get("file_name") or "").lower()
        desc = str(r.get("description") or "").lower()
        content = str(r.get("content") or "").lower()

        for term in terms:
            term_matched = False
            if term in title:
                score += 15
                term_matched = True
            if term in set_title:
                score += 10
                term_matched = True
            if term in filename:
                score += 8
                term_matched = True
            if term in desc:
                score += 5
                term_matched = True
            if term in content:
                score += 2
                term_matched = True

            if not term_matched:
                score = 0
                break

        if score > 0:
            results.append((score, r))

    results.sort(key=lambda x: (-x[0], str(x[1].get("title") or "")))
    return [item[1] for item in results]


def print_rule(rule: dict[str, Any]) -> None:
    """Pretty-print a Sigma rule summary and full YAML content to stdout."""
    print("\n" + "=" * 80)
    print(f"RULE: {rule.get('title')}")
    print("=" * 80)
    print(f"File Name:    {rule.get('file_name')}")
    print(f"RF Rule ID:   {rule.get('rule_id')}")
    print(f"Log Source:   {rule.get('product', 'N/A')}")
    print(f"Splunk Index: {rule.get('index', 'N/A')}")
    print(f"Level:        {rule.get('level')}")
    print(f"Author:       {rule.get('author')}")
    print(f"Description:  {rule.get('description')}")

    refs = rule.get("references")
    if refs:
        print("References:")
        if isinstance(refs, list):
            for ref in refs:
                print(f"  - {ref}")
        else:
            print(f"  - {refs}")

    print("-" * 80)
    content = rule.get("content")
    if content:
        print(str(content).strip())
    print("=" * 80 + "\n")


def interactive_loop(
    rules: list[dict[str, Any]],
    client: Any,
    cache_dir: str | Path | None = None,
) -> None:
    """Interactive terminal loop for searching and viewing Sigma rules."""
    print(f"\nLoaded {len(rules)} rules. Ready for search!")
    print("Type 'exit' or 'quit' to end, or '--refresh' to update rules from API.")

    while True:
        try:
            query = input("\nEnter search query (or 'exit' to return to menu): ").strip()
        except (KeyboardInterrupt, EOFError):
            print("\nReturning to Sigma Rules menu...")
            break

        if not query:
            continue

        if query.lower() in ("exit", "quit"):
            print("Returning to Sigma Rules menu...")
            break

        if query.lower() == "--refresh":
            try:
                rules = _facade_attr("load_rules", load_rules)(client, refresh=True, cache_dir=cache_dir)
                print(f"Cache refreshed. Loaded {len(rules)} rules.")
            except (RecordedFutureError, ConfigurationError, RuntimeError) as exc:
                logger.warning("Failed to refresh Sigma rules: %s", exc)
                print(f"Warning: Failed to refresh rules: {exc}")
            continue

        matches = search_rules(rules, query)

        if not matches:
            print(f"No rules found matching '{query}'.")
            continue

        if len(matches) == 1:
            print("\nFound 1 match:")
            print_rule(matches[0])
            continue

        print(f"\nFound {len(matches)} matching rules:")
        display_limit = min(len(matches), 15)
        for idx in range(display_limit):
            r = matches[idx]
            print(f"  {idx + 1:2d}. {r.get('title')} ({r.get('file_name')})")

        if len(matches) > 15:
            print(f"  ... and {len(matches) - 15} more matches.")

        while True:
            try:
                choice = input(
                    f"\nSelect a number to view (1-{display_limit}), "
                    "or press Enter to search again (or 'exit' to return to menu): "
                ).strip()
            except (KeyboardInterrupt, EOFError):
                choice = ""

            if not choice:
                break

            if choice.lower() in ("exit", "quit"):
                print("Returning to Sigma Rules menu...")
                return

            try:
                num = int(choice)
                if 1 <= num <= display_limit:
                    print_rule(matches[num - 1])
                    break
                print(f"Please enter a number between 1 and {display_limit}.")
            except ValueError:
                print("Invalid input. Please enter a valid number or press Enter.")
