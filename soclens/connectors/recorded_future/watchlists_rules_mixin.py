"""Recorded Future watchlists, entity tags, and detection rules mixin."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import quote

from soclens.connectors.recorded_future.constants_errors import (
    _RF_AVAILABLE_ENTITY_TAGS_SET,
    AUTO_RESOLVED_ENTITY_TYPES,
    ENTITY_ID_PREFIXES,
    LIST_TYPES,
    MAX_ENTITY_TAGS,
    RF_ID_PREFIXES,
    ListType,
    RecordedFutureAPIError,
    _is_rf_entity_id,
    _require_non_empty,
)
from soclens.connectors.recorded_future.soc_core_mixin import RecordedFutureSOCCoreMixin


class RecordedFutureWatchlistsRulesMixin(RecordedFutureSOCCoreMixin):
    """Mixin for Watch Lists, Entity Tags, and Detection Rules."""

    def get_watchlists(
        self,
        list_types: Iterable[str | ListType] | str | ListType | None = None,
        name: str | None = None,
        limit: int = 100,
        *,
        include_all_types: bool = True,
    ) -> list[dict[str, Any]]:
        """Search Watch Lists, querying all 21 types by default to bypass the 100-item cap."""
        clamped_limit = max(1, min(limit, 100))
        queries: list[dict[str, Any]] = []

        if list_types is not None:
            if isinstance(list_types, (str, ListType)):
                normalized_types = [str(list_types)]
            else:
                normalized_types = [str(t) for t in list_types]
            for list_type in normalized_types:
                q: dict[str, Any] = {"type": list_type, "limit": clamped_limit}
                if name:
                    q["name"] = name
                queries.append(q)
        elif name is not None or not include_all_types:
            q = {"limit": clamped_limit}
            if name:
                q["name"] = name
            queries.append(q)
        else:
            queries.append({"limit": clamped_limit})
            for list_type in LIST_TYPES:
                queries.append({"type": list_type, "limit": clamped_limit})

        lists_by_id: dict[str, dict[str, Any]] = {}
        unkeyed: list[dict[str, Any]] = []

        for query in queries:
            if self._stop_event is not None and self._stop_event.is_set():
                break
            response = self._request("POST", "/list/search", json_data=query)
            data = self._json_or_raise(response, "/list/search")
            if isinstance(data, list):
                for lst in data:
                    if not isinstance(lst, dict):
                        continue
                    list_id = lst.get("id")
                    if isinstance(list_id, str) and list_id:
                        lists_by_id[list_id] = lst
                    else:
                        unkeyed.append(lst)

        combined = list(lists_by_id.values()) + unkeyed
        combined.sort(key=lambda item: str(item.get("name", "")).lower())
        return combined


    def create_list(self, name: str, list_type: str | ListType) -> dict[str, Any]:
        """Create a new Recorded Future Watch List / Entity List."""
        clean_name = name.strip()
        if not clean_name:
            raise ValueError("List name cannot be empty.")

        resolved_type = ListType(str(list_type).strip()).value
        payload: dict[str, Any] = {"name": clean_name, "type": resolved_type}
        response = self._request("POST", "/list/create", json_data=payload)
        data = self._json_or_raise(response, "/list/create")
        return data if isinstance(data, dict) else {"name": clean_name, "type": resolved_type}


    def get_list_info(self, list_id: str) -> dict[str, Any]:
        """Retrieve metadata and ownership details for a Watch List."""
        clean_id = _require_non_empty(list_id, "list_id")
        endpoint = f"/list/{quote(clean_id, safe=':')}/info"
        response = self._request("GET", endpoint)
        data = self._json_or_raise(response, endpoint)
        return data if isinstance(data, dict) else {}


    def get_list_status(self, list_id: str) -> dict[str, Any]:
        """Retrieve Watch List entity count and processing status."""
        clean_id = _require_non_empty(list_id, "list_id")
        endpoint = f"/list/{quote(clean_id, safe=':')}/status"
        response = self._request("GET", endpoint)
        data = self._json_or_raise(response, endpoint)
        if isinstance(data, dict):
            size = data.get("size")
            if isinstance(size, int):
                self._warn_if_near_capacity(size, clean_id)
            return data
        return {}


    def get_watchlist_entities(self, list_id: str) -> list[dict[str, Any]]:
        """Retrieve all entities and contexts in a Watch List."""
        clean_id = _require_non_empty(list_id, "list_id")
        endpoint = f"/list/{quote(clean_id, safe=':')}/entities"
        response = self._request("GET", endpoint)
        data = self._json_or_raise(response, endpoint)
        if isinstance(data, list):
            self._warn_if_near_capacity(len(data), clean_id)
            return data
        return []


    def add_entity(
        self,
        list_id: str,
        entity_type: str,
        entity_value: str | None = None,
        context: dict[str, Any] | None = None,
        *,
        name: str | None = None,
        is_id: bool | None = None,
        resolve: bool = False,
        check_limit: bool = False,
        current_size: int | None = None,
    ) -> dict[str, Any]:
        """Add a single entity (or update its context) in a Watch List."""
        clean_list_id = _require_non_empty(list_id, "list_id")
        target_value = entity_value if entity_value is not None else name
        if target_value is None or not target_value.strip():
            raise ValueError("Entity value cannot be empty.")

        if current_size is not None:
            self._warn_if_near_capacity(current_size, clean_list_id)
        elif check_limit:
            self.get_list_status(clean_list_id)

        entity_ref = self._build_entity_ref(
            entity_type,
            target_value,
            is_id=is_id,
            resolve=resolve,
        )
        payload: dict[str, Any] = {"entity": entity_ref}
        if context is not None:
            payload["context"] = context

        endpoint = f"/list/{quote(clean_list_id, safe=':')}/entity/add"
        response = self._request("POST", endpoint, json_data=payload)
        try:
            data = response.json()
        except (ValueError, TypeError):
            data = None
        return data if isinstance(data, dict) else {"result": "added"}


    def _resolve_list_entity_id(
        self,
        list_id: str,
        entity_type: str,
        entity_value: str,
        *,
        use_entity_match: bool = True,
    ) -> str | None:
        """Resolve a Watch List entity value/name to its Recorded Future entity ID."""
        clean_val = entity_value.strip()
        if not clean_val:
            return None

        clean_type = entity_type.strip()
        norm_type = AUTO_RESOLVED_ENTITY_TYPES.get(clean_type.lower(), clean_type)
        val_cf = clean_val.casefold()
        type_cf = norm_type.casefold()

        known_prefix = next(
            (prefix for key, prefix in ENTITY_ID_PREFIXES.items() if key.lower() == type_cf),
            "",
        )
        prefixed_candidate_cf = (
            f"{known_prefix}{clean_val}".casefold() if known_prefix else None
        )

        entries = self.get_watchlist_entities(list_id)

        ci_id_matches: list[str] = []
        typed_name_matches: list[str] = []
        any_name_matches: list[str] = []
        list_ids: set[str] = set()

        for entry in entries:
            if not isinstance(entry, dict):
                continue
            ent = entry.get("entity")
            if not isinstance(ent, dict):
                continue
            eid = str(ent.get("id") or "").strip()
            if not eid:
                continue
            list_ids.add(eid)
            if eid == clean_val:
                return eid

            eid_cf = eid.casefold()
            if eid_cf == val_cf or (
                prefixed_candidate_cf is not None and eid_cf == prefixed_candidate_cf
            ):
                if eid not in ci_id_matches:
                    ci_id_matches.append(eid)

            ename = str(ent.get("name") or "").strip()
            if ename and ename.casefold() == val_cf:
                etype = str(ent.get("type") or "").strip()
                if etype and etype.casefold() == type_cf:
                    if eid not in typed_name_matches:
                        typed_name_matches.append(eid)
                if eid not in any_name_matches:
                    any_name_matches.append(eid)

        if len(ci_id_matches) == 1:
            return ci_id_matches[0]
        if len(ci_id_matches) > 1:
            raise ValueError(
                f"Multiple entities matching ID '{clean_val}' found in watchlist '{list_id}': "
                f"{', '.join(ci_id_matches)}. Pass the exact case-sensitive Entity ID."
            )

        if len(typed_name_matches) == 1:
            return typed_name_matches[0]
        if len(typed_name_matches) > 1:
            raise ValueError(
                f"Multiple entities named '{clean_val}' ({norm_type}) found in watchlist '{list_id}': "
                f"{', '.join(typed_name_matches)}. Pass the exact Entity ID."
            )
        if len(any_name_matches) == 1:
            return any_name_matches[0]
        if len(any_name_matches) > 1:
            raise ValueError(
                f"Multiple entities named '{clean_val}' found in watchlist '{list_id}': "
                f"{', '.join(any_name_matches)}. Pass the exact Entity ID."
            )

        if use_entity_match:
            matches = self.entity_match(clean_val, types=[norm_type], limit=5)
            matched_ids = list(
                dict.fromkeys(
                    str(m.get("id") or "").strip()
                    for m in matches
                    if isinstance(m, dict) and str(m.get("id") or "").strip()
                )
            )
            in_list = [cid for cid in matched_ids if cid in list_ids]
            if len(in_list) == 1:
                return in_list[0]
            if matched_ids:
                return matched_ids[0]

        return None


    def remove_entity(
        self,
        list_id: str,
        entity_id_or_value: str | None = None,
        entity_type: str | None = None,
        *,
        entity_id: str | None = None,
        is_id: bool | None = None,
        resolve: bool = True,
    ) -> dict[str, Any]:
        """Remove a single entity from a Watch List by RF ID or by type + name."""
        clean_list_id = _require_non_empty(list_id, "list_id")
        target_value = entity_id_or_value if entity_id_or_value is not None else entity_id
        if target_value is None or not target_value.strip():
            raise ValueError("Entity ID or value cannot be empty.")

        clean = target_value.strip()
        endpoint = f"/list/{quote(clean_list_id, safe=':')}/entity/remove"

        if entity_type is None or not entity_type.strip() or is_id is True:
            entity_ref: dict[str, str] = {"id": clean}
        else:
            raw_type = entity_type.strip()
            norm_type = AUTO_RESOLVED_ENTITY_TYPES.get(raw_type.lower(), raw_type)
            lower = clean.lower()
            if not lower.startswith(("http://", "https://")) and lower.startswith(RF_ID_PREFIXES):
                entity_ref = {"id": clean}
            elif norm_type.lower() in AUTO_RESOLVED_ENTITY_TYPES:
                entity_ref = {"type": norm_type, "name": clean}
            elif resolve:
                resolved_id = self._resolve_list_entity_id(
                    clean_list_id,
                    norm_type,
                    clean,
                    use_entity_match=True,
                )
                if resolved_id:
                    entity_ref = {"id": resolved_id}
                else:
                    known_prefix = next(
                        (
                            prefix
                            for key, prefix in ENTITY_ID_PREFIXES.items()
                            if key.lower() == norm_type.lower()
                        ),
                        "",
                    )
                    if known_prefix:
                        entity_ref = {"id": f"{known_prefix}{clean}"}
                    elif is_id is None and _is_rf_entity_id(norm_type, clean):
                        entity_ref = {"id": clean}
                    else:
                        raise RecordedFutureAPIError(
                            404,
                            f"Could not resolve {norm_type} '{clean}' in watchlist "
                            f"'{clean_list_id}' or via Entity Match",
                            reason="entity_not_found",
                            endpoint=endpoint,
                        )
            else:
                entity_ref = self._build_entity_ref(
                    entity_type,
                    clean,
                    is_id=is_id,
                    resolve=False,
                )

        payload: dict[str, Any] = {"entity": entity_ref}
        response = self._request("POST", endpoint, json_data=payload)
        try:
            data = response.json()
        except (ValueError, TypeError):
            data = None
        return data if isinstance(data, dict) else {"result": "removed"}


    def get_text_entries(self, list_id: str) -> list[str]:
        """Retrieve entries from a ``text`` type list."""
        clean_id = _require_non_empty(list_id, "list_id")
        endpoint = f"/list/{quote(clean_id, safe=':')}/textEntries"
        response = self._request("GET", endpoint)
        data = self._json_or_raise(response, endpoint)
        if isinstance(data, list):
            return [str(item) for item in data]
        return []


    def get_entities_with_tags(self, list_id: str) -> list[dict[str, Any]]:
        """Retrieve entities along with their applied tags (``company`` lists)."""
        clean_id = _require_non_empty(list_id, "list_id")
        endpoint = f"/list/{quote(clean_id, safe=':')}/entitiesWithTags"
        response = self._request("GET", endpoint)
        data = self._json_or_raise(response, endpoint)
        if isinstance(data, list):
            self._warn_if_near_capacity(len(data), clean_id)
            return data
        return []


    def replace_entity_tags(
        self,
        list_id: str,
        entity: dict[str, str] | str,
        tags: Sequence[str] | Iterable[str],
        *,
        entity_type: str | None = None,
        validate_tags: bool = False,
    ) -> dict[str, Any]:
        """Replace all predefined tags on a ``company`` Watch List entity (max 9 tags)."""
        clean_list_id = _require_non_empty(list_id, "list_id")
        if isinstance(tags, (str, bytes)):
            raise ValueError("tags must be a sequence of tag strings, not a single string or bytes.")

        tags_list = list(tags)
        if len(tags_list) > MAX_ENTITY_TAGS:
            raise ValueError(
                f"Recorded Future supports at most {MAX_ENTITY_TAGS} tags per entity "
                f"(got {len(tags_list)})."
            )

        if validate_tags:
            cleaned_tags: list[str] = []
            invalid_tags: list[str] = []
            for raw_tag in tags_list:
                if not isinstance(raw_tag, str) or not raw_tag.strip():
                    raise ValueError("Each Recorded Future entity tag must be a non-empty string.")
                slug = raw_tag.strip()
                if slug not in _RF_AVAILABLE_ENTITY_TAGS_SET:
                    invalid_tags.append(slug)
                else:
                    cleaned_tags.append(slug)
            if invalid_tags:
                raise ValueError(
                    f"Unsupported Recorded Future entity tag slug(s): {', '.join(invalid_tags)}."
                )
            tags_payload = cleaned_tags
        else:
            tags_payload = tags_list

        if isinstance(entity, dict):
            entity_ref = dict(entity)
        else:
            entity_ref = self._build_entity_ref(entity_type, entity, resolve=False)

        payload: dict[str, Any] = {"entity": entity_ref, "tags": tags_payload}
        endpoint = f"/list/{quote(clean_list_id, safe=':')}/entity/tags"
        response = self._request("POST", endpoint, json_data=payload)
        data = self._json_or_raise(response, endpoint)
        return data if isinstance(data, dict) else {}


    def search_detection_rules(
        self,
        days: int | None = None,
        rule_types: list[str] | None = None,
        entities: list[str] | None = None,
        title: str | None = None,
        limit: int = 50,
        *,
        doc_id: str | None = None,
        tagged_entities: bool = False,
        paginate: bool = True,
    ) -> list[dict[str, Any]]:
        """Search Detection Rules (Sigma, YARA, Snort) using ``result`` and ``next_offset``."""
        filter_obj: dict[str, Any] = {
            "types": list(rule_types) if rule_types is not None else ["sigma"],
        }
        if days is not None:
            time_limit = (datetime.now(UTC) - timedelta(days=days)).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            )
            filter_obj["updated"] = {"after": time_limit}
        if entities:
            filter_obj["entities"] = list(entities)
        if title:
            filter_obj["title"] = title
        if doc_id:
            filter_obj["doc_id"] = doc_id

        payload: dict[str, Any] = {
            "filter": filter_obj,
            "limit": max(1, limit),
        }
        if tagged_entities:
            payload["tagged_entities"] = True

        rules: list[dict[str, Any]] = []
        seen_offsets: set[str] = set()

        while True:
            response = self._request("POST", "/detection-rule/search", json_data=payload)
            res_json = self._json_or_raise(response, "/detection-rule/search")
            if not isinstance(res_json, dict):
                break
            batch = res_json.get("result", [])
            if isinstance(batch, list):
                rules.extend(batch)

            next_offset = res_json.get("next_offset")
            if (
                not paginate
                or not isinstance(next_offset, str)
                or not next_offset
                or next_offset in seen_offsets
            ):
                break
            seen_offsets.add(next_offset)
            payload["offset"] = next_offset

        return rules


    def get_detection_rule_entities(self) -> list[dict[str, Any]]:
        """List entities associated with Detection Rules for filtering."""
        endpoint = "/detection-rule-relation/entity/list"
        response = self._request("GET", endpoint)
        data = self._json_or_raise(response, endpoint)
        return data if isinstance(data, list) else []


    def get_detection_rule_entity_types(self) -> list[dict[str, Any]]:
        """List entity types associated with Detection Rules."""
        endpoint = "/detection-rule-relation/entity/types"
        response = self._request("GET", endpoint)
        data = self._json_or_raise(response, endpoint)
        return data if isinstance(data, list) else []
