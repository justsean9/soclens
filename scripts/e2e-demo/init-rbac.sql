-- Idempotent PostgreSQL RBAC roles and grants for SOCLens v4.0 E2E Demo.
-- Executed with: psql -v demo_pass='<ephemeral-or-demo-pass>' -f init-rbac.sql
-- Matches probe_postgres_session_identity() in src-tauri/src/state_persistence.rs.

SELECT set_config('soclens.e2e_demo_pass', :'demo_pass', false);

DO $$
DECLARE
    v_pass TEXT := current_setting('soclens.e2e_demo_pass');
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'soclens_admin') THEN
        CREATE ROLE soclens_admin NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'soclens_analyst') THEN
        CREATE ROLE soclens_analyst NOLOGIN;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'carol_admin') THEN
        EXECUTE format('CREATE ROLE carol_admin LOGIN PASSWORD %L', v_pass);
    ELSE
        EXECUTE format('ALTER ROLE carol_admin WITH LOGIN PASSWORD %L', v_pass);
    END IF;
    GRANT soclens_admin TO carol_admin;

    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'bob_lead') THEN
        EXECUTE format('CREATE ROLE bob_lead LOGIN PASSWORD %L', v_pass);
    ELSE
        EXECUTE format('ALTER ROLE bob_lead WITH LOGIN PASSWORD %L', v_pass);
    END IF;
    GRANT soclens_admin TO bob_lead;

    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'alice_analyst') THEN
        EXECUTE format('CREATE ROLE alice_analyst LOGIN PASSWORD %L', v_pass);
    ELSE
        EXECUTE format('ALTER ROLE alice_analyst WITH LOGIN PASSWORD %L', v_pass);
    END IF;
    GRANT soclens_analyst TO alice_analyst;
END $$;

CREATE SCHEMA IF NOT EXISTS soclens_v4;
GRANT USAGE, CREATE ON SCHEMA soclens_v4 TO soclens_admin;
GRANT USAGE ON SCHEMA soclens_v4 TO soclens_analyst;
GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA soclens_v4 TO soclens_admin;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA soclens_v4 TO soclens_analyst;
ALTER DEFAULT PRIVILEGES IN SCHEMA soclens_v4 GRANT ALL PRIVILEGES ON TABLES TO soclens_admin;
ALTER DEFAULT PRIVILEGES IN SCHEMA soclens_v4 GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO soclens_analyst;

GRANT USAGE ON SCHEMA public TO soclens_admin, soclens_analyst;
