# authz

[![CI](https://github.com/infodancer/authz/actions/workflows/ci.yml/badge.svg)](https://github.com/infodancer/authz/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/infodancer/authz.svg)](https://pkg.go.dev/github.com/infodancer/authz)
[![Go Report Card](https://goreportcard.com/badge/github.com/infodancer/authz)](https://goreportcard.com/report/github.com/infodancer/authz)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

> **Experimental — internal use.** This library is developed for
> [infodancer](https://github.com/infodancer) and [matthewjhunter](https://github.com/matthewjhunter)
> projects. The API is unstable and may change without notice.

A small authorization layer for Go web applications. authz provides a
role store keyed on `(user id, module, role)` plus a resolver
that maps an authenticated identity into a list of granted roles. It is
deliberately decoupled from authentication: it never reads roles from
JWT claims, federated or otherwise.

## The trust model

```
+----------+      +---------------+      +------------------+
| OIDC IdP | ---> | host auth-N   | ---> | authz.Resolver   |
| (any)    |      | (cookie/JWT)  |      | (this library)   |
+----------+      +---------------+      +------------------+
                          |                       |
                          v                       v
                 identity (user id,         roles, looked up
                  email, name)              in local store
```

- **Identity** is whatever the host's auth-N layer produces. The host
  validates the request and constructs an `authz.Identity`
  `(user id, email, name)` — from OIDC, mTLS, API keys, any
  scheme. authz never sees the request; it has no HTTP dependency.
- **The user id** is the host's own: the primary key of its users table,
  as text. A login's issuer and subject stay in that table. They change
  when a login provider moves, and grants keyed on them would stop
  matching the people who hold them.
- **Roles** are looked up in authz's own `authz_grants` table. They
  are never read from claims. Even for IdPs you control. Federated
  IdPs (Google, GitHub, ...) are treated identically to your own.
- **Grants** happen out-of-band via `authzctl` or an admin UI in the
  consuming application. There is no JIT seeding from claims and no
  trust-policy configuration.

This costs you centralized role management from the IdP. It buys
immediate revocation, a crisp audit trail, and a federation story
that works trivially.

## Schema

One table, two backends (PostgreSQL and SQLite). The shape is the same:

```sql
CREATE TABLE authz_grants (
    user_id     TEXT NOT NULL,
    module      TEXT NOT NULL DEFAULT '',  -- '' = global, otherwise module name
    role        TEXT NOT NULL,
    granted_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    granted_by  TEXT NOT NULL,
    PRIMARY KEY (user_id, module, role)
);
```

Migrations ship in `migrations/{postgres,sqlite}/` and run via the
module's own goose tree (table `authz_goose_db_version`) so they don't
collide with the host application's migration history. They are applied
through the separate `authz/migrate` package — import it only if you want
authz to manage its own schema; the root package stays free of goose.

## Use

```go
import (
    "github.com/infodancer/authz"
    "github.com/infodancer/authz/migrate"
)

// db is a *sql.DB opened with any PostgreSQL driver. A pgxpool host
// can wrap its pool with stdlib.OpenDBFromPool(pool).
if err := migrate.Postgres(ctx, db); err != nil {
    return err
}
store := authz.NewPostgresStore(db)

resolver := &authz.Resolver{
    Store:  store,
    Module: "faq",          // "" if this resolver checks global roles
}

// The host turns the request into an identity (anonymous requests are
// handled before this point), then asks authz for that identity's roles.
id := authz.Identity{UserID: userID, DisplayName: name, Email: email}
principal, err := resolver.Resolve(ctx, id)
```

Consumers that run their own migration tooling can skip `authz/migrate`
entirely and apply the SQL under `migrations/` themselves; importing only
`github.com/infodancer/authz` keeps the dependency footprint to the
standard library plus a database driver.

`principal.Roles` carries both global roles (`module = ''`) and roles
granted with `module = "faq"`, deduped. `principal.HasRole("admin")`
is the typical check.

## Bootstrap

```
authzctl --driver postgres --dsn $DATABASE_URL grant \
    42 admin --module faq --by matthew
```

`42` is the user's id in the host application. They need an account there
first, which usually means signing in once.

The CLI is also the canonical way to grant the first global admin
before any UI exists.

## Deleting a user

`authzpgx.Deleter` revokes everything a user holds as one step of a
[`deletion.Run`](https://pkg.go.dev/github.com/infodancer/web/account/deletion),
in the same transaction as the rest of the account.

## Upgrading from v0.1

v0.1 keyed grants on issuer and subject, in `authz_user_roles`. **After the
upgrade those grants confer nothing until the host adopts them.** Right after
`migrate.Postgres`, pass every user's logins:

```go
moved, unmatched, err := migrate.AdoptPostgres(ctx, db, []account.LegacyIdentity{
    {Issuer: iss, Subject: sub, UserID: userID},
    // ... one per user, plus one per issuer the user was known by before
})
```

It is safe to call on every start. Adopted rows leave the old table, so going
back to v0.1 afterwards means granting those roles again. Rows that match nobody
stay behind and are counted in `unmatched`.

## See also

- [DESIGN.md](DESIGN.md) — full architecture rationale
- [infodancer/oidclient](https://github.com/infodancer/oidclient) — the auth-N
  side of the same toolchain

## License

Apache-2.0. See [LICENSE](LICENSE).
