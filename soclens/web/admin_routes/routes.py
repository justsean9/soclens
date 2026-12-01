"""Starlette route table registration."""

from __future__ import annotations

from starlette.routing import Route

from .auth_policy_onboarding import (
    admin_ai_policy_endpoint,
    admin_auth_lock_endpoint,
    admin_auth_lock_tier2_endpoint,
    admin_auth_set_password_endpoint,
    admin_auth_set_tier2_password_endpoint,
    admin_auth_status_endpoint,
    admin_auth_unlock_endpoint,
    admin_auth_unlock_tier2_endpoint,
    admin_controlled_settings_endpoint,
    onboarding_complete_endpoint,
    onboarding_configure_db_endpoint,
    onboarding_setup_admin_endpoint,
    onboarding_setup_user_endpoint,
    onboarding_status_endpoint,
)
from .brand_logos import (
    admin_brand_logo_preview_endpoint,
    admin_brand_logos_endpoint,
)
from .dashboard_watchlists import (
    admin_dashboard_endpoint,
    admin_watchlists_endpoint,
)
from .detections_cluster import (
    admin_branding_endpoint,
    admin_cluster_status_endpoint,
    admin_es_detections_endpoint,
    admin_sigma_endpoint,
    admin_splunk_bundle_endpoint,
)

ADMIN_ROUTES: list[Route] = [
    Route("/api/onboarding/status", onboarding_status_endpoint, methods=["GET"]),
    Route("/api/onboarding/configure-db", onboarding_configure_db_endpoint, methods=["POST"]),
    Route("/api/onboarding/setup-admin", onboarding_setup_admin_endpoint, methods=["POST"]),
    Route("/api/onboarding/setup-user", onboarding_setup_user_endpoint, methods=["POST"]),
    Route("/api/onboarding/complete", onboarding_complete_endpoint, methods=["POST"]),
    Route("/api/admin/auth/status", admin_auth_status_endpoint, methods=["GET"]),
    Route("/api/admin/auth/unlock", admin_auth_unlock_endpoint, methods=["POST"]),
    Route("/api/admin/auth/lock", admin_auth_lock_endpoint, methods=["POST"]),
    Route("/api/admin/auth/set-password", admin_auth_set_password_endpoint, methods=["POST"]),
    Route("/api/admin/auth/unlock-tier2", admin_auth_unlock_tier2_endpoint, methods=["POST"]),
    Route("/api/admin/auth/lock-tier2", admin_auth_lock_tier2_endpoint, methods=["POST"]),
    Route("/api/admin/auth/set-tier2-password", admin_auth_set_tier2_password_endpoint, methods=["POST"]),
    Route("/api/admin/ai-policy", admin_ai_policy_endpoint, methods=["GET", "POST", "PATCH"]),
    Route("/api/admin/controlled-settings", admin_controlled_settings_endpoint, methods=["GET", "POST"]),
    Route("/api/admin/dashboard", admin_dashboard_endpoint, methods=["GET", "POST"]),
    Route("/api/admin/cluster-status", admin_cluster_status_endpoint, methods=["GET"]),
    Route("/api/admin/branding", admin_branding_endpoint, methods=["GET", "POST"]),
    Route("/api/admin/watchlists", admin_watchlists_endpoint, methods=["GET", "POST"]),
    Route("/api/admin/brand-logos", admin_brand_logos_endpoint, methods=["GET", "POST"]),
    Route("/api/admin/brand-logos/preview", admin_brand_logo_preview_endpoint, methods=["GET"]),
    Route("/api/admin/sigma", admin_sigma_endpoint, methods=["GET", "POST"]),
    Route("/api/admin/splunk-bundle", admin_splunk_bundle_endpoint, methods=["GET", "POST"]),
    Route("/api/admin/es-detections", admin_es_detections_endpoint, methods=["GET", "POST"]),
]
