"""StorageManager domain repository mixin: QueryTelemetryRepoMixin."""

from __future__ import annotations

import time
from collections.abc import Mapping
from typing import Any

from sqlalchemy import insert, select
from sqlalchemy.orm import Session

from soclens.agent.audit import redact_sensitive_data
from soclens.storage_repos.entity_graph_repo import EntityGraphRepoMixin
from soclens.storage_repos.tables import query_telemetry_table


class QueryTelemetryRepoMixin(EntityGraphRepoMixin):
    """Persistence and scorecard aggregation for connector ``query_telemetry``."""

    @staticmethod
    def _row_to_telemetry_dict(row: Mapping[Any, Any]) -> dict[str, Any]:
        return {
            "id": int(row.get("id") or 0),
            "run_id": str(row.get("run_id") or ""),
            "event_key": str(row.get("event_key") or ""),
            "connector": str(row.get("connector") or ""),
            "tool_name": str(row.get("tool_name") or ""),
            "target_scope": str(row.get("target_scope") or ""),
            "tenant_id": str(row.get("tenant_id") or ""),
            "query_fingerprint": str(row.get("query_fingerprint") or ""),
            "strategy": str(row.get("strategy") or "monolithic"),
            "window_seconds": float(row.get("window_seconds") or 0.0),
            "slice_count": int(row.get("slice_count") or 1),
            "slice_seconds": float(row.get("slice_seconds") or 0.0),
            "duration_ms": float(row.get("duration_ms") or 0.0),
            "scan_count": int(row.get("scan_count") or 0),
            "event_count": int(row.get("event_count") or 0),
            "result_count": int(row.get("result_count") or 0),
            "scan_efficiency": float(row.get("scan_efficiency") or 0.0),
            "ok": bool(row.get("ok", True)),
            "timed_out": bool(row.get("timed_out", False)),
            "error_code": str(row.get("error_code") or ""),
            "query_preview": str(row.get("query_preview") or ""),
            "created_at": float(row.get("created_at") or 0.0),
        }

    def record_query_telemetry(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        """Persist one query execution telemetry record (redacted)."""
        self._ensure_ready()
        now = float(payload.get("created_at") or time.time())
        preview = str(
            redact_sensitive_data(str(payload.get("query_preview") or ""), preserve_env_var_refs=True)
        )[:2000]
        scan_cnt = max(0, int(payload.get("scan_count") or 0))
        res_cnt = max(0, int(payload.get("result_count") or 0))
        raw_eff = payload.get("scan_efficiency")
        eff = float(raw_eff) if raw_eff is not None else round(res_cnt / max(scan_cnt, 1), 6)
        vals = {
            "run_id": str(payload.get("run_id") or "")[:128],
            "event_key": str(payload.get("event_key") or "")[:512],
            "connector": str(payload.get("connector") or "splunk")[:64],
            "tool_name": str(payload.get("tool_name") or "")[:128],
            "target_scope": str(payload.get("target_scope") or "")[:256],
            "tenant_id": str(payload.get("tenant_id") or "")[:256],
            "query_fingerprint": str(payload.get("query_fingerprint") or "")[:128],
            "strategy": str(payload.get("strategy") or "monolithic")[:64],
            "window_seconds": float(payload.get("window_seconds") or 0.0),
            "slice_count": max(1, int(payload.get("slice_count") or 1)),
            "slice_seconds": float(payload.get("slice_seconds") or 0.0),
            "duration_ms": max(0.0, float(payload.get("duration_ms") or 0.0)),
            "scan_count": scan_cnt,
            "event_count": max(0, int(payload.get("event_count") or 0)),
            "result_count": res_cnt,
            "scan_efficiency": eff,
            "ok": bool(payload.get("ok", True)),
            "timed_out": bool(payload.get("timed_out", False)),
            "error_code": str(payload.get("error_code") or "")[:128],
            "query_preview": preview,
            "created_at": now,
        }

        def _tx(sess: Session) -> dict[str, Any]:
            res = sess.execute(insert(query_telemetry_table).values(**vals))
            pk_row = getattr(res, "inserted_primary_key", None)
            pk = int(pk_row[0]) if pk_row else 0
            return {"id": pk, **vals}

        return self._run_write_tx(_tx)

    def list_query_telemetry(
        self,
        *,
        connector: str | None = None,
        tenant_id: str | None = None,
        run_id: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        self._ensure_ready()
        stmt = select(query_telemetry_table)
        if connector:
            stmt = stmt.where(query_telemetry_table.c.connector == str(connector).strip())
        if tenant_id:
            stmt = stmt.where(query_telemetry_table.c.tenant_id == str(tenant_id).strip())
        if run_id:
            stmt = stmt.where(query_telemetry_table.c.run_id == str(run_id).strip())
        stmt = stmt.order_by(query_telemetry_table.c.created_at.desc()).limit(max(1, min(int(limit), 1000)))
        with self.session() as sess:
            rows = sess.execute(stmt).mappings().all()
        return [self._row_to_telemetry_dict(r) for r in rows]

    def get_query_scorecard(self, *, tenant_id: str | None = None, limit: int = 500) -> dict[str, Any]:
        """Compute p50/p95 duration_ms, scan_count/result_count ratio, and timeout % by connector/scope."""
        rows = self.list_query_telemetry(tenant_id=tenant_id, limit=limit)
        groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
        for r in rows:
            key = (str(r.get("connector") or "unknown"), str(r.get("target_scope") or "default"))
            groups.setdefault(key, []).append(r)

        items: list[dict[str, Any]] = []
        for (conn_name, scope), grp in sorted(groups.items()):
            durs = sorted(float(x.get("duration_ms") or 0.0) for x in grp)
            n = len(durs)
            p50 = durs[n // 2] if n else 0.0
            p95 = durs[min(n - 1, int(n * 0.95))] if n else 0.0
            tot_scan = sum(int(x.get("scan_count") or 0) for x in grp)
            tot_res = sum(int(x.get("result_count") or 0) for x in grp)
            timeouts = sum(1 for x in grp if x.get("timed_out"))
            items.append(
                {
                    "connector": conn_name,
                    "target_scope": scope,
                    "executions": n,
                    "p50_duration_ms": round(p50, 1),
                    "p95_duration_ms": round(p95, 1),
                    "scan_to_result_ratio": round(tot_scan / max(tot_res, 1), 2),
                    "timeout_pct": round((timeouts * 100.0) / max(n, 1), 1),
                    "latest_strategy": str(grp[0].get("strategy") or "monolithic"),
                }
            )
        return {"total_executions": len(rows), "scorecards": items}
