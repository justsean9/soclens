"""Starlette route table registration."""

from __future__ import annotations

from starlette.routing import Route

from .core_profiles import (
    activate_profile_endpoint,
    clear_profile_endpoint,
    delete_profile_endpoint,
    get_identity_endpoint,
    get_settings_endpoint,
    get_timezone_endpoint,
    list_profiles_endpoint,
    lock_settings_endpoint,
    post_identity_endpoint,
    post_settings_endpoint,
    post_timezone_endpoint,
    reset_settings_endpoint,
    test_db_endpoint,
    unlock_settings_endpoint,
)
from .health_connections import (
    hydrate_secrets_endpoint,
    settings_health_endpoint,
    test_connections_endpoint,
)
from .secrets_rf_mapping import (
    auto_map_rf_users_endpoint,
    delete_rf_user_mapping_endpoint,
    get_rf_user_mappings_endpoint,
    post_rf_user_mapping_endpoint,
    secrets_catalog_endpoint,
    secrets_fields_endpoint,
    secrets_map_endpoint,
    secrets_status_endpoint,
    secrets_test_endpoint,
    user_hydrate_secrets_endpoint,
)
from .user_profile_auth import (
    delete_user_credentials_endpoint,
    get_user_profile_endpoint,
    post_user_credentials_endpoint,
    post_user_profile_endpoint,
    user_auth_lock_endpoint,
    user_auth_setup_endpoint,
    user_auth_unlock_endpoint,
)

SETTINGS_ROUTES: list[Route] = [
    Route("/api/settings", get_settings_endpoint, methods=["GET"]),
    Route("/api/settings", post_settings_endpoint, methods=["POST"]),
    Route("/api/settings/reset", reset_settings_endpoint, methods=["POST"]),
    Route("/api/settings/health", settings_health_endpoint, methods=["GET"]),
    Route("/api/settings/unlock", unlock_settings_endpoint, methods=["POST"]),
    Route("/api/settings/lock", lock_settings_endpoint, methods=["POST"]),
    Route("/api/settings/test-db", test_db_endpoint, methods=["POST"]),
    Route("/api/settings/profiles", list_profiles_endpoint, methods=["GET"]),
    Route("/api/settings/profiles/activate", activate_profile_endpoint, methods=["POST"]),
    Route("/api/settings/profiles/delete", delete_profile_endpoint, methods=["POST"]),
    Route("/api/settings/profiles/clear", clear_profile_endpoint, methods=["POST"]),
    Route("/api/settings/hydrate-secrets", hydrate_secrets_endpoint, methods=["POST"]),
    Route("/api/settings/secrets/status", secrets_status_endpoint, methods=["GET"]),
    Route("/api/settings/secrets/test", secrets_test_endpoint, methods=["POST"]),
    Route("/api/settings/secrets/catalog", secrets_catalog_endpoint, methods=["POST"]),
    Route("/api/settings/secrets/fields", secrets_fields_endpoint, methods=["POST"]),
    Route("/api/settings/secrets/map", secrets_map_endpoint, methods=["POST"]),
    Route("/api/settings/test-connections", test_connections_endpoint, methods=["POST"]),
    Route("/api/timezone", get_timezone_endpoint, methods=["GET"]),
    Route("/api/timezone", post_timezone_endpoint, methods=["POST"]),
    Route("/api/identity", get_identity_endpoint, methods=["GET"]),
    Route("/api/identity", post_identity_endpoint, methods=["POST"]),
    Route("/api/user/profile", get_user_profile_endpoint, methods=["GET"]),
    Route("/api/user/profile", post_user_profile_endpoint, methods=["POST"]),
    Route("/api/user/auth/setup", user_auth_setup_endpoint, methods=["POST"]),
    Route("/api/user/auth/unlock", user_auth_unlock_endpoint, methods=["POST"]),
    Route("/api/user/auth/lock", user_auth_lock_endpoint, methods=["POST"]),
    Route("/api/user/credentials", post_user_credentials_endpoint, methods=["POST"]),
    Route("/api/user/credentials", delete_user_credentials_endpoint, methods=["DELETE"]),
    Route("/api/user/hydrate-secrets", user_hydrate_secrets_endpoint, methods=["POST"]),
    Route("/api/rf/user-mappings", get_rf_user_mappings_endpoint, methods=["GET"]),
    Route("/api/rf/user-mappings", post_rf_user_mapping_endpoint, methods=["POST"]),
    Route("/api/rf/user-mappings", delete_rf_user_mapping_endpoint, methods=["DELETE"]),
    Route("/api/rf/user-mappings/auto-map", auto_map_rf_users_endpoint, methods=["POST"]),
]
