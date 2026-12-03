"""In-memory rustworkx.PyDiGraph analytics engine over durable SOC entities and edges."""

from __future__ import annotations

import threading
from collections.abc import Callable, Sequence
from typing import Any

import rustworkx as rx


class EntityGraphEngine:
    """Sub-millisecond k-hop neighborhood, attack-path, and centrality engine."""

    def __init__(self, storage: Any | Callable[[], Any | None] | None = None) -> None:
        self._storage_ref = storage
        self._lock = threading.RLock()

    def _resolve_storage(self) -> Any | None:
        if self._storage_ref is None:
            return None
        if callable(self._storage_ref) and not hasattr(self._storage_ref, "list_entities"):
            try:
                return self._storage_ref()
            except Exception:
                return None
        return self._storage_ref

    def _build_graph(
        self,
        *,
        as_of_epoch: float | None = None,
        tenant_id: str | None = None,
    ) -> tuple[rx.PyDiGraph, dict[str, int], dict[int, dict[str, Any]], list[dict[str, Any]]]:
        stor = self._resolve_storage()
        graph = rx.PyDiGraph()
        id_to_idx: dict[str, int] = {}
        idx_to_entity: dict[int, dict[str, Any]] = {}
        if stor is None:
            return graph, id_to_idx, idx_to_entity, []

        entities = stor.list_entities(tenant_id=tenant_id, limit=2000)
        for ent in entities:
            eid = str(ent["entity_id"])
            idx = graph.add_node(ent)
            id_to_idx[eid] = idx
            idx_to_entity[idx] = ent

        edges = stor.list_entity_edges(as_of_epoch=as_of_epoch, tenant_id=tenant_id, limit=10000)
        valid_edges: list[dict[str, Any]] = []
        for edge in edges:
            s_idx = id_to_idx.get(str(edge["src_entity_id"]))
            d_idx = id_to_idx.get(str(edge["dst_entity_id"]))
            if s_idx is None or d_idx is None:
                continue
            graph.add_edge(s_idx, d_idx, edge)
            valid_edges.append(edge)
        return graph, id_to_idx, idx_to_entity, valid_edges

    @staticmethod
    def _match_seed_indices(
        seed_keys: Sequence[str],
        idx_to_entity: dict[int, dict[str, Any]],
    ) -> list[int]:
        clean_seeds = [str(k or "").strip().lower() for k in seed_keys if str(k or "").strip()]
        if not clean_seeds:
            return []
        matched: list[int] = []
        for idx, ent in idx_to_entity.items():
            eid = str(ent.get("entity_id") or "").lower()
            cname = str(ent.get("canonical_name") or "").lower()
            dname = str(ent.get("display_name") or "").lower()
            aliases = [str(a).lower() for a in (ent.get("aliases") or [])]
            for s in clean_seeds:
                if s == eid or s == cname or s == dname or s in aliases or (len(s) >= 4 and (s in cname or s in dname)):
                    matched.append(idx)
                    break
        return matched

    def neighborhood(
        self,
        seed_keys: Sequence[str],
        *,
        max_hops: int = 2,
        as_of_epoch: float | None = None,
        tenant_id: str | None = None,
        max_nodes: int = 60,
    ) -> dict[str, Any]:
        """Extract k-hop undirected ego-graph around matching ``seed_keys``."""
        hops = max(1, min(int(max_hops), 4))
        with self._lock:
            graph, _id_to_idx, idx_to_entity, _edges = self._build_graph(
                as_of_epoch=as_of_epoch, tenant_id=tenant_id
            )
            seeds = self._match_seed_indices(seed_keys, idx_to_entity)
            if not seeds:
                return {"nodes": [], "edges": [], "seed_entity_ids": []}

            visited: set[int] = set(seeds)
            frontier: set[int] = set(seeds)
            for _ in range(hops):
                next_frontier: set[int] = set()
                for n_idx in frontier:
                    for nb in set(graph.successor_indices(n_idx)) | set(graph.predecessor_indices(n_idx)):
                        if nb not in visited:
                            visited.add(nb)
                            next_frontier.add(nb)
                            if len(visited) >= max_nodes:
                                break
                    if len(visited) >= max_nodes:
                        break
                frontier = next_frontier
                if not frontier or len(visited) >= max_nodes:
                    break

            nodes = [idx_to_entity[i] for i in visited if i in idx_to_entity]
            sub_edges: list[dict[str, Any]] = []
            for u, v, data in graph.weighted_edge_list():
                if u in visited and v in visited and isinstance(data, dict):
                    sub_edges.append(data)
            return {
                "nodes": nodes,
                "edges": sub_edges,
                "seed_entity_ids": [idx_to_entity[i]["entity_id"] for i in seeds],
            }

    def shortest_attack_paths(
        self,
        src_key: str,
        dst_key: str,
        *,
        as_of_epoch: float | None = None,
        tenant_id: str | None = None,
        max_paths: int = 5,
    ) -> list[list[dict[str, Any]]]:
        """Find shortest connecting paths between ``src_key`` and ``dst_key`` via rustworkx."""
        with self._lock:
            graph, _id_to_idx, idx_to_entity, _edges = self._build_graph(
                as_of_epoch=as_of_epoch, tenant_id=tenant_id
            )
            src_indices = self._match_seed_indices([src_key], idx_to_entity)
            dst_indices = self._match_seed_indices([dst_key], idx_to_entity)
            if not src_indices or not dst_indices:
                return []

            undirected = graph.to_undirected()
            paths_out: list[list[dict[str, Any]]] = []
            for s_idx in src_indices[:3]:
                for d_idx in dst_indices[:3]:
                    if s_idx == d_idx:
                        continue
                    try:
                        raw_paths = rx.all_shortest_paths(undirected, s_idx, d_idx)
                    except Exception:
                        raw_paths = []
                    for p in raw_paths[:max_paths]:
                        paths_out.append([idx_to_entity[n] for n in p if n in idx_to_entity])
                        if len(paths_out) >= max_paths:
                            return paths_out
            return paths_out

    def high_centrality_nodes(
        self,
        *,
        tenant_id: str | None = None,
        as_of_epoch: float | None = None,
        top_n: int = 10,
    ) -> list[dict[str, Any]]:
        """Identify jump boxes, domain controllers, and high-blast-radius accounts."""
        with self._lock:
            graph, _id_to_idx, idx_to_entity, _edges = self._build_graph(
                as_of_epoch=as_of_epoch, tenant_id=tenant_id
            )
            if graph.num_nodes() == 0:
                return []
            scores = rx.betweenness_centrality(graph, normalized=True)
            ranked = sorted(scores.items(), key=lambda kv: kv[1], reverse=True)[: max(1, top_n)]
            out: list[dict[str, Any]] = []
            for idx, score in ranked:
                ent = dict(idx_to_entity[idx])
                ent["betweenness_centrality"] = round(float(score), 4)
                out.append(ent)
            return out

    def to_cytoscape_elements(
        self,
        *,
        query: str = "",
        tenant_id: str | None = None,
        as_of_epoch: float | None = None,
        max_hops: int = 2,
    ) -> dict[str, Any]:
        """Serialize graph (or k-hop subgraph) into Cytoscape.js elements with compound parent boxes."""
        if query.strip():
            hood = self.neighborhood(
                [query.strip()],
                max_hops=max_hops,
                as_of_epoch=as_of_epoch,
                tenant_id=tenant_id,
            )
            nodes = hood["nodes"]
            edges = hood["edges"]
        else:
            stor = self._resolve_storage()
            nodes = stor.list_entities(tenant_id=tenant_id, limit=200) if stor else []
            node_ids = {n["entity_id"] for n in nodes}
            all_edges = (
                stor.list_entity_edges(as_of_epoch=as_of_epoch, tenant_id=tenant_id, limit=1000)
                if stor
                else []
            )
            edges = [
                e for e in all_edges if e["src_entity_id"] in node_ids and e["dst_entity_id"] in node_ids
            ]

        elements: list[dict[str, Any]] = []
        parents_added: set[str] = set()
        for ent in nodes:
            parent_id = ""
            zone = str(ent.get("cim_entity_zone") or "").strip()
            tid = str(ent.get("tenant_id") or "").strip()
            if tid:
                parent_id = f"cluster:tenant:{tid}"
                if parent_id not in parents_added:
                    parents_added.add(parent_id)
                    elements.append({"data": {"id": parent_id, "label": f"Tenant: {tid}", "entity_type": "cluster"}})
            elif zone:
                parent_id = f"cluster:zone:{zone}"
                if parent_id not in parents_added:
                    parents_added.add(parent_id)
                    elements.append({"data": {"id": parent_id, "label": f"Zone: {zone}", "entity_type": "cluster"}})

            attrs = ent.get("attributes") or {}
            node_data: dict[str, Any] = {
                "id": ent["entity_id"],
                "label": ent.get("display_name") or ent["canonical_name"],
                "entity_type": ent["entity_type"],
                "tenant_id": tid,
                "cim_entity_zone": zone,
                "locked": bool(ent.get("locked", False)),
                "watchlist": bool(attrs.get("watchlist", False)),
                "priority": str(attrs.get("priority") or ""),
                "masqueraded": bool(attrs.get("masqueraded", False)),
                "terminated": bool(attrs.get("terminated", False)),
            }
            if parent_id and ent["entity_id"] != parent_id:
                node_data["parent"] = parent_id
            elements.append({"data": node_data})

        for edge in edges:
            elements.append(
                {
                    "data": {
                        "id": edge["edge_id"],
                        "source": edge["src_entity_id"],
                        "target": edge["dst_entity_id"],
                        "label": edge["rel_type"],
                        "rel_type": edge["rel_type"],
                        "confidence": edge["confidence"],
                        "valid_until": edge.get("valid_until"),
                    }
                }
            )
        return {"elements": elements, "node_count": len(nodes), "edge_count": len(edges)}
