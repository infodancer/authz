-- See the PostgreSQL migration of the same name for why this is a new table.

-- +goose Up
CREATE TABLE authz_grants (
    user_id     TEXT NOT NULL CHECK (user_id <> ''),
    module      TEXT NOT NULL DEFAULT '',
    role        TEXT NOT NULL,
    granted_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    granted_by  TEXT NOT NULL,
    PRIMARY KEY (user_id, module, role)
);

-- +goose Down
DROP TABLE authz_grants;
