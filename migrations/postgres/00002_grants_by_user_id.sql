-- Grants are keyed on the host's user id instead of the login's issuer and
-- subject, which change when a login provider moves and orphan every grant.
--
-- This is a new table, not a change to authz_user_roles, because only the host
-- can say which user an issuer and subject belong to. Rows stay in the old
-- table, where nothing reads them, until the host calls migrate.AdoptPostgres.

-- +goose Up
CREATE TABLE authz_grants (
    user_id     TEXT        NOT NULL CHECK (user_id <> ''),
    module      TEXT        NOT NULL DEFAULT '',
    role        TEXT        NOT NULL,
    granted_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    granted_by  TEXT        NOT NULL,
    PRIMARY KEY (user_id, module, role)
);

-- +goose Down
DROP TABLE authz_grants;
