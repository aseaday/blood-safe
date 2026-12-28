CREATE TABLE principals (
    uid INTEGER PRIMARY KEY,
    tenant TEXT NOT NULL CHECK(length(trim(tenant)) > 0)
) STRICT;
CREATE TABLE orders (
    tenant TEXT NOT NULL,
    id INTEGER NOT NULL,
    cents INTEGER NOT NULL CHECK(cents BETWEEN 0 AND 4294967295),
    PRIMARY KEY(tenant, id)
) STRICT;
CREATE TABLE audit (
    seq INTEGER PRIMARY KEY,
    request_id INTEGER NOT NULL,
    ts_ms INTEGER NOT NULL,
    application TEXT NOT NULL,
    uid INTEGER NOT NULL,
    tenant TEXT,
    event TEXT NOT NULL,
    outcome TEXT NOT NULL
) STRICT;
