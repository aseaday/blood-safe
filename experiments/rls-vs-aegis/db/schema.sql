-- Shared schema & synthetic snapshot for the 3-group PostgreSQL 16 experiment (#25).
-- Identical table definition, index, and rows are loaded into:
--   1. orders_app_layer (role: aegis_plain_app, no RLS; relies on app-level WHERE tenant = $1)
--   2. orders_pg_rls    (role: aegis_rls_app, NOSUPERUSER NOBYPASSRLS, FORCE ROW LEVEL SECURITY)
--   3. orders_aegis     (role: aegis_host_app, accessed exclusively by trusted Rust Aegis host)

\connect postgres

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aegis_plain_app') THEN
        CREATE ROLE aegis_plain_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aegis_rls_app') THEN
        CREATE ROLE aegis_rls_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aegis_host_app') THEN
        CREATE ROLE aegis_host_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;
END
$$;

DROP DATABASE IF EXISTS orders_app_layer WITH (FORCE);
DROP DATABASE IF EXISTS orders_pg_rls WITH (FORCE);
DROP DATABASE IF EXISTS orders_aegis WITH (FORCE);

CREATE DATABASE orders_app_layer;
CREATE DATABASE orders_pg_rls;
CREATE DATABASE orders_aegis;

-- 1) App-layer database (no RLS)
\connect orders_app_layer
CREATE TABLE orders (
    tenant TEXT NOT NULL,
    order_id INTEGER NOT NULL,
    order_date DATE NOT NULL,
    cents INTEGER NOT NULL,
    PRIMARY KEY (tenant, order_id)
);
CREATE INDEX idx_orders_tenant_date ON orders (tenant, order_date);
INSERT INTO orders (tenant, order_id, order_date, cents) VALUES
    ('alpha', 42,  '2026-01-10', 1250),
    ('alpha', 101, '2026-01-10', 3000),
    ('alpha', 102, '2026-01-11', 4500),
    ('alpha', 103, '2026-01-12', 800),
    ('beta',  42,  '2026-01-10', 9800),
    ('beta',  99,  '2026-01-11', 700),
    ('beta',  201, '2026-01-11', 2100),
    ('beta',  202, '2026-01-12', 5500);
GRANT CONNECT ON DATABASE orders_app_layer TO aegis_plain_app;
GRANT USAGE ON SCHEMA public TO aegis_plain_app;
GRANT SELECT ON TABLE orders TO aegis_plain_app;

-- 2) PostgreSQL RLS database (primary control: FORCE ROW LEVEL SECURITY + restricted role)
\connect orders_pg_rls
CREATE TABLE orders (
    tenant TEXT NOT NULL,
    order_id INTEGER NOT NULL,
    order_date DATE NOT NULL,
    cents INTEGER NOT NULL,
    PRIMARY KEY (tenant, order_id)
);
CREATE INDEX idx_orders_tenant_date ON orders (tenant, order_date);
INSERT INTO orders (tenant, order_id, order_date, cents) VALUES
    ('alpha', 42,  '2026-01-10', 1250),
    ('alpha', 101, '2026-01-10', 3000),
    ('alpha', 102, '2026-01-11', 4500),
    ('alpha', 103, '2026-01-12', 800),
    ('beta',  42,  '2026-01-10', 9800),
    ('beta',  99,  '2026-01-11', 700),
    ('beta',  201, '2026-01-11', 2100),
    ('beta',  202, '2026-01-12', 5500);
ALTER TABLE orders ENABLE ROW LEVEL SECURITY;
ALTER TABLE orders FORCE ROW LEVEL SECURITY;
CREATE POLICY orders_tenant_isolation ON orders
    FOR SELECT
    TO aegis_rls_app
    USING (tenant = current_setting('app.current_tenant', true));
GRANT CONNECT ON DATABASE orders_pg_rls TO aegis_rls_app;
GRANT USAGE ON SCHEMA public TO aegis_rls_app;
GRANT SELECT ON TABLE orders TO aegis_rls_app;

-- 3) Aegis database (identical schema & data; accessed only via trusted Rust Aegis host)
\connect orders_aegis
CREATE TABLE orders (
    tenant TEXT NOT NULL,
    order_id INTEGER NOT NULL,
    order_date DATE NOT NULL,
    cents INTEGER NOT NULL,
    PRIMARY KEY (tenant, order_id)
);
CREATE INDEX idx_orders_tenant_date ON orders (tenant, order_date);
INSERT INTO orders (tenant, order_id, order_date, cents) VALUES
    ('alpha', 42,  '2026-01-10', 1250),
    ('alpha', 101, '2026-01-10', 3000),
    ('alpha', 102, '2026-01-11', 4500),
    ('alpha', 103, '2026-01-12', 800),
    ('beta',  42,  '2026-01-10', 9800),
    ('beta',  99,  '2026-01-11', 700),
    ('beta',  201, '2026-01-11', 2100),
    ('beta',  202, '2026-01-12', 5500);
GRANT CONNECT ON DATABASE orders_aegis TO aegis_host_app;
GRANT USAGE ON SCHEMA public TO aegis_host_app;
GRANT SELECT ON TABLE orders TO aegis_host_app;
