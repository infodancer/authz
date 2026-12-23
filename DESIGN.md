# authz — design

Status: v0.2. Grants are keyed on the host's user id; v0.1 keyed them on
issuer and subject (see §11).

## 1. Goals

- Provide a small, embeddable Go module that lets a host application
  decide whether an authenticated subject is allowed to perform an
  action.
- Be **authentication-agnostic**. The host's auth-N layer produces an
  identity; authz consumes it as an opaque interface.
- Be **module-aware**. Multiple modules in one host (faq, blog,
  newsletter, ...) share the same role table without their roles
  colliding.
- Be **federation-safe**. A user signed in via a federated IdP
  (Google, GitHub) is treated identically to a user signed in via the
  host's own Keycloak. No IdP, owned or otherwise, can grant a role
  the host didn't write to the local store.
- Be **revocable in real time**. Revoking a role takes effect on the
  next request, not on the next token refresh.

## 2. Non-goals (v0.1)

- **Per-resource permissions.** "Alice is admin of subsite 42" is not
  in authz. That belongs in the consuming module's own schema with a
  real foreign key. authz handles `(user id, module, role)`
  and nothing finer.
- **Role hierarchies / inheritance.** A user either has a role or they
  don't. If "admin implies editor" is wanted, the consuming code
  checks both — or the role-grant logic in the host writes both.
- **JIT seeding from JWT claims.** Tempting but a federation footgun.
  See §4.
- **Centralized role management from the IdP.** Same reason. Roles
  live exclusively in authz's database.
- **Distributed role replication.** Each host application has its own
  authz table. "Admin in osg" and "admin in sf" are independent
  grants for the same person.

## 3. The trust model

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

The clean separation:

- **The IdP authenticates.** It tells us this request belongs to OIDC
  subject `sub-abc123` at issuer `https://auth.example.com`. The host
  validates the token and finds the matching row in its users table.
  authz believes the id of that row.
- **The local store authorizes.** authz reads
  `authz_grants WHERE user_id = $1` and returns
  the granted roles. The host decides what to do with them.

Claims never carry roles, even from trusted issuers. Even from your
own Keycloak. Reasons:

1. **Federation cleanliness.** If `accounts.google.com` could ever
   contribute a role claim that authz read, the trust model would have
   to enumerate which IdPs are role-trusted and which aren't. By
   simply not reading role claims, this distinction collapses.
2. **Revocation latency.** A JWT with a one-hour expiry that includes
   `roles: ["admin"]` keeps that admin role for an hour after the IdP
   revokes it. Reading from the local store closes that gap.
3. **Audit clarity.** Every grant has a `granted_by` field that
   identifies the operator. There is no "this came from the JWT" case
   to disambiguate in the logs.

## 4. Schema

```sql
CREATE TABLE authz_grants (
    user_id     TEXT NOT NULL CHECK (user_id <> ''),
    module      TEXT NOT NULL DEFAULT '',
    role        TEXT NOT NULL,
    granted_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    granted_by  TEXT NOT NULL,
    PRIMARY KEY (user_id, module, role)
);
```

**user_id** is `account.UserID`: the host's own id for the user, as text. It
is opaque here and has no foreign key, because authz does not know the host's
users table.

**module** is the URL-safe name of the consuming module ("faq", "blog",
"sf") or the empty string for a global grant. The empty-string-not-NULL
convention sidesteps the Postgres NULL-distinct-in-unique-constraint
gotcha and makes the API symmetric: callers always pass a string.

**granted_by** is free-text but conventional:
- `cli:<operator>` — granted via authzctl
- `host:<application>:<endpoint>` — granted via the host's admin UI

**Idempotency.** The PK makes grants idempotent: `ON CONFLICT
(user_id, module, role) DO NOTHING`. Re-granting the same tuple is a
no-op; `granted_at` is preserved from the first grant so the audit
trail records when the role was actually conferred, not the last time
someone re-ran authzctl.

**SQLite parity.** The SQLite migration produces the same logical
schema with `TIMESTAMPTZ` mapped to `TEXT NOT NULL DEFAULT (datetime('now'))`.
Both backends pass the same Store-contract test suite.

## 5. The Store interface

```go
type Grant struct {
    UserID account.UserID
    Module, Role string
    GrantedBy string
}

// Holding is one row of the role table, returned by Holders for audit
// and the authzctl holders command. (Principal — see §6 — is the
// resolved-identity type and carries display data the store doesn't
// hold, so Holders returns Holding, not Principal.)
type Holding struct {
    UserID account.UserID
    Module, Role string
    GrantedAt time.Time
    GrantedBy string
}

type Store interface {
    // Roles returns every role granted to id where
    // module IN ('', requested). Result is deduplicated and sorted.
    Roles(ctx context.Context, id account.UserID, module string) ([]string, error)

    // Grant inserts a role assignment. Idempotent on the PK
    // (ON CONFLICT DO NOTHING), preserving the original granted_at.
    Grant(ctx context.Context, g Grant) error

    // Revoke removes a specific (user id, module, role) tuple.
    // Hard delete. No-op if the tuple doesn't exist.
    Revoke(ctx context.Context, id account.UserID, module, role string) error

    // Holders lists every grant of role across all modules. Returns up
    // to 10k rows; capped reports whether more existed than were
    // returned so the CLI can warn.
    Holders(ctx context.Context, role string) (holdings []Holding, capped bool, err error)
}
```

Both implementations live behind one `dbStore` on `database/sql`,
differing only by a dialect (placeholder syntax). Constructors:

```go
func NewPostgresStore(db *sql.DB) Store
func NewSQLiteStore(db *sql.DB) Store
```

authz imports **no** PostgreSQL driver in library code — the caller
opens the `*sql.DB` with their own driver (pgx stdlib, lib/pq, ...).
A pgxpool-based host wraps its pool in one line:

```go
sqlDB := stdlib.OpenDBFromPool(pool)   // shares the same underlying pool
store := authz.NewPostgresStore(sqlDB)
```

Both backends pass `store_test.go`'s table-driven test set (SQLite on a
temp file, PostgreSQL on testcontainers).

## 6. The Resolver

```go
type Identity struct {
    UserID account.UserID
    DisplayName, Email string
    EmailVerified bool
}

type Resolver struct {
    Store  Store
    Module string  // "" for a global checker; "faq" for the faq mount, etc.
}

func (r *Resolver) Resolve(ctx context.Context, id Identity) (*Principal, error)
```

authz has **no knowledge of HTTP**. It does not extract identity from a
request, validate tokens, or import `net/http`, `oidclient`, or any
auth-N package. The host owns authentication: it validates the request,
constructs an `Identity` value, and hands it to `Resolve`. Anonymous
requests never reach `Resolve` — the host short-circuits them before
asking about roles.

This is a deliberate boundary. Earlier drafts had authz own an
`IdentitySource interface { Identify(*http.Request) }`, which pulled
`net/http` into the package and put request handling on the wrong side
of the auth-N/auth-Z line. Taking a resolved `Identity` value instead
keeps authz a pure authorization library: identity in, roles out, no
I/O. (It also keeps request-derived data from flowing into the SQL layer
within this module, which a SQL taint analyzer would otherwise flag even
though every query is parameterized — see §5.)

The request → `Identity` step lives in the host (or a per-module
adapter such as faq's `faqauthz`): a few lines mapping a validated
session to `(user id, email, name)`.

`EmailVerified` is an identity-assurance fact, not a role. It reports
whether the auth-N layer confirmed control of the email address — either
the IdP's standard OIDC `email_verified` claim, or a verification flow
the host ran itself. authz never sets or stores it; the host populates it
when constructing the `Identity`, and `Resolve` threads it onto the
`Principal` so a caller can gate on it alongside roles. Modeling it as a
role would be a category error: nobody *grants* email-verification, so it
has no `granted_by`, and listing its `Holders` would be meaningless.

## 7. JIT, trust policies, and what they're not

Earlier design iterations included a per-issuer `TrustPolicy` that
mapped JWT role claims into local grants at login time. We dropped
it. The reasons:

- **It blurs the trust boundary.** Some claims are honored, others
  aren't, by configuration. The audit story becomes "I think this was
  granted by JIT from the Keycloak claim, unless an operator manually
  granted it, in which case granted_by would say that — let me check."
- **It complicates federation.** The minute one IdP's claims are
  honored, every other IdP becomes "the one whose claims we *don't*
  honor," which is a permissions decision dressed up as an integration
  detail.
- **It doesn't solve a real problem.** Bootstrapping admins is a
  one-time operation per consuming application. `authzctl grant` is
  enough. Ongoing admin grants happen rarely and benefit from an
  explicit operator action — that's the audit win.

If a future need arises for IdP-driven provisioning at scale, the
right pattern is **SCIM** (RFC 7644), not JIT-from-claims. SCIM is a
push protocol from the IdP into the application's user/role store and
respects the auth-Z/auth-N split. A future `infodancer/authzscim` is
imaginable as a peer module that writes to the same `authz_grants`
table. Not in v0.1 scope.

## 8. The CLI (authzctl)

```
authzctl --driver postgres --dsn $DATABASE_URL grant USER_ID ROLE [--module M] [--by OPERATOR]
authzctl --driver postgres --dsn $DATABASE_URL revoke USER_ID ROLE [--module M]
authzctl --driver postgres --dsn $DATABASE_URL roles USER_ID [--module M]
authzctl --driver postgres --dsn $DATABASE_URL holders ROLE
authzctl --driver postgres --dsn $DATABASE_URL migrate
```

- `--driver` defaults to postgres; `sqlite` is also supported.
- `--dsn` is the connection string (postgres URL or sqlite file path).
- `--by` defaults to `cli:$USER` so even casual operators get
  attribution without thinking about it.
- `migrate` runs the embedded goose migrations for the selected
  driver.

The CLI is the canonical bootstrap path: granting the first global
admin before any UI exists. After bootstrap, the host's admin UI is
expected to take over for routine operations.

## 9. Migrations and goose ownership

The module ships migrations under `migrations/{postgres,sqlite}/` and
runs them via goose with table name `authz_goose_db_version`. Distinct
from the host application's `goose_db_version` so the two trees don't
shadow each other when sharing a database.

The helpers live in a separate `authz/migrate` package, not the root, so
that goose is pulled in only by consumers that opt into authz-managed
migrations. The root package — `Store`, `Resolver`, and the identity
types — depends on nothing beyond the standard library and the
`infodancer/web/account` id type (itself standard library only), leaving the
database driver as the host's only added dependency for pure-`Store` use.

```go
// migrate.Postgres applies all pending authz migrations against db.
// Safe to call repeatedly.
func Postgres(ctx context.Context, db *sql.DB) error

// migrate.SQLite is the SQLite analogue. The host must have opened
// the connection with `?_pragma=foreign_keys(1)` or equivalent.
func SQLite(ctx context.Context, db *sql.DB) error
```

Consumer migration timing is the consumer's call. faq runs its own
`AutoMigrate` on startup; authz expects the same pattern. A host that
prefers its own migration tooling can ignore `authz/migrate` and apply
the embedded SQL directly.

## 10. Consuming the module

The faq integration is the reference case. Today faq embeds an admin
check that reads `claims.Roles` and matches against a config string.
The new shape:

```go
// faq calling code
resolver := &authz.Resolver{
    Source: hostOIDCAdapter,
    Store:  authz.NewPostgresStore(stdlib.OpenDBFromPool(pool)),
    Module: "faq",
}

faqMod, err := faq.New(faq.Config{
    DB:        pool,
    Resolver:  faqAuthzAdapter(resolver),  // ~15-line adapter to faquser.UserResolver
    // ...
})
```

The adapter projects `*authz.Principal` to `*faquser.User`:

```go
return &faquser.User{
    UserID: p.UserID,
    DisplayName: p.DisplayName,
    Email: p.Email,
    Admin: slices.Contains(p.Roles, "admin"),
}
```

`Admin` is the only role faq currently understands. Future faq work
might add `moderator`, `subsite-admin`, etc., but per-subsite admin
remains a faq-table concern (see §2) — authz's `(module, role)` pair
isn't fine-grained enough for that.

## 11. Resolved design decisions

The following were settled during the 2026-05-19 design conversation
that produced v0.1:

- **Re-grant preserves the original `granted_at`.** `ON CONFLICT
  (user_id, module, role) DO NOTHING`. Re-running authzctl
  grant against an existing tuple is a no-op. See §4.
- **Revoke is a hard delete.** No `revoked_at` column in v0.1.
  Revocation audit, if needed later, gets a separate
  `authz_revocations` table without changing the main table's hot
  path. See §5.
- **`authzctl holders` returns up to 10k rows.** Unbounded relative
  to grant-table sizes that realistic deployments will see (dozens
  to hundreds); the cap is a misuse guard, not a paging mechanism.
  Pagination revisited only if a real host hits the cap. See §5, §8.
- **The identity interface is `IdentitySource`, not `CookieValidator`.**
  The contract is identity-from-request; cookies are the typical
  implementation but not the contract. See §6.

Settled for v0.2:

- **Grants are keyed on the host's user id, not issuer and subject.** An
  issuer is a URL, and login providers move. When one does, the host updates
  its users table and every grant keyed on the old issuer stops matching,
  without an error: its admins are locked out. The host's id survives the
  move, and it is the id every other component already uses, so a user can be
  deleted everywhere with one value. The cost is that a person must have an
  account before they can be granted a role.
- **An invalid user id is an error from `Roles`, not an empty result.** It
  means the caller does not know who is asking.
- **v0.1 rows are moved, not rewritten in place.** Only the host can say which
  user a login belongs to, so the migration adds a table and
  `migrate.AdoptPostgres` moves rows when the host supplies the mapping. Until
  then the old grants confer nothing, which fails closed.

## 12. Roadmap

- **v0.1** — Store interface + Postgres + SQLite + Resolver + authzctl
  + migrations + first faq consumer. Tag when faq integrates cleanly
  and the two backend test suites both pass under CI.
- **v0.2** — `authz_revocations` audit table if a consumer needs it.
  Possible `authzscim` peer for SCIM-driven provisioning if a real
  external need emerges. Pagination on holders if a host hits the cap.
- **v1.0** — API stability commitment after a second non-faq consumer
  has exercised the interface and shaken out edge cases.

