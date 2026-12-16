import type { AuthStatusPayload, RoleElevationStatusPayload } from "../../types";

export function makeUnlockedAuthStatus(
  overrides: Partial<AuthStatusPayload> = {},
): AuthStatusPayload {
  return {
    phase: "unlocked",
    os_auth: {
      available: false,
      method: "unavailable",
      detail: "Test environment",
    },
    unlock_mode: "os_native",
    idle_auto_lock_minutes: 0,
    os_identity: "alice",
    backend_kind: "sqlite",
    role_elevation: {
      base_role: "admin",
      effective_role: "admin",
      elevated_until_epoch_ms: null,
      can_write_admin_settings: true,
    },
    admin_settings_key_present: false,
    db_connection_error: null,
    ...overrides,
  };
}

export function makeRoleElevationStatus(
  overrides: Partial<RoleElevationStatusPayload> = {},
): RoleElevationStatusPayload {
  return {
    base_role: "admin",
    effective_role: "admin",
    elevated_until_epoch_ms: null,
    can_write_admin_settings: true,
    is_shared_db: false,
    policies: [],
    ...overrides,
  };
}
