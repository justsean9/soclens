"""Tier 1 E2E tests — Area 5 (F6, F7, F12): Unified Queue, Legacy Alerts/Images, Local IOCs & Research."""

from __future__ import annotations

import json

import pytest

from soclens.agent_orchestrator import InvestigationResult
from soclens.alert_cache import CACHE_SOURCE_RF, CACHE_SOURCE_RF_PLAYBOOK
from soclens.event_tracker import normalize_unique_event
from tests.e2e_v28.conftest import V28ClientBundle

pytestmark = [
    pytest.mark.e2e,
    pytest.mark.tier1,
    pytest.mark.feature("F6"),
    pytest.mark.feature("F7"),
    pytest.mark.feature("F12"),
]


@pytest.mark.feature("F6")
def test_queue_aggregates_all_sources_with_counts_ages_tenant_and_ai_verdict(
    authed_v28_client: V28ClientBundle,
) -> None:
    """GET /api/queue aggregates ES, S1, and RF with source counts, cache ages, tenant, and AI verdict."""
    splunk_finding = authed_v28_client.mocks["splunk"].state["findings"][0]
    es_event = normalize_unique_event("splunk_es", splunk_finding)
    authed_v28_client.runtime.event_ai_store.attach_ai_response(
        es_event,
        InvestigationResult(
            run_id="run-queue-1",
            event_key=es_event.event_key,
            mode="full_investigation",
            provider="openai",
            model="qwen2.5-coder:7b",
            question="Triage es-fnd-001",
            answer_markdown=(
                "Verdict: True Positive — suspicious PowerShell.\n"
                "Scope: wkstn-01 (TENANT_ALPHA).\n"
                "Action: Close as TP."
            ),
            tool_calls=[],
            blocked_actions=[],
            status="completed",
        ),
    )

    resp = authed_v28_client.client.get(
        "/api/queue?refresh=1&sources=splunk_es,sentinelone,recorded_future"
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["ok"] is True

    counts = body["counts_by_source"]
    assert counts["splunk_es"] >= 1
    assert counts["sentinelone"] >= 1
    assert counts["recorded_future"] >= 1
    assert isinstance(body["cache_ages"], dict)

    items = body["items"]
    blob = json.dumps(items)
    assert "es-fnd-001" in blob
    assert "s1-thr-001" in blob
    assert "s1-cld-001" in blob
    assert "task:pb-dom-001" in blob
    assert "rf-alert-v3-1" in blob
    assert "TENANT_ALPHA" in blob
    assert "MDR-ALPHA" in blob

    es_item = next(
        (
            it
            for it in items
            if "es-fnd-001" in json.dumps(it)
        ),
        None,
    )
    assert es_item is not None
    assert es_item["ai_verdict"] == "true_positive"
    assert es_item["panel_count"] >= 1
    assert "True Positive" in es_item["short_note"]


@pytest.mark.feature("F6")
def test_queue_filters_by_sources_tenant_severity_status_verdict_q_and_limit(
    authed_v28_client: V28ClientBundle,
) -> None:
    """GET /api/queue applies sources, tenant, severity, status, verdict, q, and limit filters."""
    splunk_finding = authed_v28_client.mocks["splunk"].state["findings"][0]
    es_event = normalize_unique_event("splunk_es", splunk_finding)
    authed_v28_client.runtime.event_ai_store.attach_ai_response(
        es_event,
        InvestigationResult(
            run_id="run-queue-filter-1",
            event_key=es_event.event_key,
            mode="full_investigation",
            provider="openai",
            model="qwen2.5-coder:7b",
            question="Triage",
            answer_markdown="Verdict: True Positive (Malicious)\nLine 2\nLine 3",
            tool_calls=[],
            blocked_actions=[],
            status="completed",
        ),
    )

    warm = authed_v28_client.client.get("/api/queue?refresh=1")
    assert warm.status_code == 200

    r_src = authed_v28_client.client.get("/api/queue?sources=sentinelone")
    assert r_src.status_code == 200
    s1_items = r_src.json()["items"]
    assert s1_items
    assert all("s1" in str(it.get("source_kind") or it.get("source") or "").lower() for it in s1_items)

    r_tenant = authed_v28_client.client.get("/api/queue?tenant=TENANT_ALPHA")
    assert r_tenant.status_code == 200
    tenant_items = r_tenant.json()["items"]
    assert tenant_items
    assert any("es-fnd-001" in json.dumps(it) for it in tenant_items)
    assert all("MDR-ALPHA" not in json.dumps(it) for it in tenant_items)

    r_sev = authed_v28_client.client.get("/api/queue?severity=high")
    assert r_sev.status_code == 200
    assert r_sev.json()["items"]

    r_status = authed_v28_client.client.get("/api/queue?status=New")
    assert r_status.status_code == 200
    assert r_status.json()["items"]

    r_verdict = authed_v28_client.client.get("/api/queue?verdict=true_positive")
    assert r_verdict.status_code == 200
    verdict_items = r_verdict.json()["items"]
    assert verdict_items
    assert all(it.get("ai_verdict") == "true_positive" for it in verdict_items)
    es_verdict_item = next((it for it in verdict_items if "es-fnd-001" in json.dumps(it)), None)
    assert es_verdict_item is not None
    assert "True Positive" in es_verdict_item["short_note"]

    r_fp = authed_v28_client.client.get("/api/queue?verdict=false_positive")
    assert r_fp.status_code == 200
    assert all("es-fnd-001" not in json.dumps(it) for it in r_fp.json()["items"])

    r_q = authed_v28_client.client.get("/api/queue?q=PowerShell")
    assert r_q.status_code == 200
    assert any("PowerShell" in json.dumps(it) for it in r_q.json()["items"])

    r_limit = authed_v28_client.client.get("/api/queue?limit=1")
    assert r_limit.status_code == 200
    assert len(r_limit.json()["items"]) == 1


@pytest.mark.feature("F7")
def test_legacy_alerts_and_alert_image_routes_work_with_cache(
    authed_v28_client: V28ClientBundle,
) -> None:
    """GET /api/alerts and GET /api/alerts/image/{image_key} serve cached items and PNG bytes."""
    png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
    rt = authed_v28_client.runtime
    rt.alert_cache.put(
        CACHE_SOURCE_RF_PLAYBOOK,
        [{"id": "task:pb-dom-001", "title": "Lookalike Domain"}],
        meta={
            "image_keys": {
                "task:pb-dom-001": [["domain_abuse", "img-dom-1", "domain_abuse__pb-dom-001__img-dom-1"]]
            }
        },
    )
    rt.alert_cache.put_image_bytes("domain_abuse__pb-dom-001__img-dom-1", png_bytes)

    r_alerts = authed_v28_client.client.get(
        f"/api/alerts?source={CACHE_SOURCE_RF_PLAYBOOK}&q=Lookalike"
    )
    assert r_alerts.status_code == 200
    alerts_body = r_alerts.json()
    assert alerts_body["ok"] is True
    assert alerts_body["count"] == 1
    assert alerts_body["items"][0]["id"] == "task:pb-dom-001"

    r_img = authed_v28_client.client.get("/api/alerts/image/domain_abuse__pb-dom-001__img-dom-1")
    assert r_img.status_code == 200
    assert r_img.content == png_bytes
    assert r_img.headers.get("content-type") == "image/png"
    assert "no-store" in r_img.headers.get("cache-control", "")


@pytest.mark.feature("F12")
def test_local_iocs_returns_sightings_and_alerts_history(
    authed_v28_client: V28ClientBundle,
) -> None:
    """GET /api/local/iocs returns persisted IOC sightings and alerts_history matches."""
    rt = authed_v28_client.runtime
    rt.storage.upsert_ioc_sighting(
        indicator="198.51.100.42",
        indicator_type="ip",
        source="splunk_es",
        event_key="splunk_es::TENANT_ALPHA::es-fnd-001",
        context={"host": "wkstn-01"},
    )
    rt.alert_cache.put(
        CACHE_SOURCE_RF,
        [{"id": "rf-alert-v3-1", "title": "C2 198.51.100.42"}],
    )

    resp = authed_v28_client.client.get("/api/local/iocs?ioc=198.51.100.42&limit=20")
    assert resp.status_code == 200
    body = resp.json()
    assert body["ok"] is True
    assert body["query"] == "198.51.100.42"
    assert len(body["sightings"]) >= 1
    assert body["sightings"][0]["indicator_norm"] == "198.51.100.42"
    assert len(body["alerts_history"]) >= 1


@pytest.mark.feature("F12")
def test_research_sources_and_rf_target_research_dossier(
    authed_v28_client: V28ClientBundle,
) -> None:
    """GET /api/research/sources and POST /api/research (include_osint=False) work offline via RF mock."""
    r_sources = authed_v28_client.client.get("/api/research/sources")
    assert r_sources.status_code == 200
    src_body = r_sources.json()
    assert src_body["ok"] is True
    assert src_body["rf_modules"]
    assert src_body["osint_modules"]
    assert src_body["osint_sources"]

    r_research = authed_v28_client.client.post(
        "/api/research",
        json={
            "target": "198.51.100.42",
            "include_rf": True,
            "include_osint": False,
        },
        headers=authed_v28_client.headers,
    )
    assert r_research.status_code == 200
    res_body = r_research.json()
    assert res_body["ok"] is True
    dossier_blob = json.dumps(res_body["dossier"])
    assert "198.51.100.42" in dossier_blob
    assert "89" in dossier_blob


@pytest.mark.feature("F6")
def test_queue_gracefully_degrades_when_one_source_returns_error(
    authed_v28_client: V28ClientBundle,
) -> None:
    """GET /api/queue degrades gracefully when one upstream source fails with HTTP 403."""
    authed_v28_client.mocks["s1"].queue_fault(
        "/web/api/v2.1/threats",
        403,
        body={"errors": [{"code": 403001, "title": "Forbidden"}]},
    )

    resp = authed_v28_client.client.get(
        "/api/queue?refresh=1&sources=splunk_es,sentinelone,recorded_future"
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["ok"] is True
    blob = json.dumps(body["items"])
    assert "es-fnd-001" in blob
    assert "rf-alert-v3-1" in blob or "task:pb-dom-001" in blob
