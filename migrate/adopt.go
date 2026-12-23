package migrate

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/infodancer/web/account"
)

// Grants used to be keyed on a login's issuer and subject, in
// authz_user_roles. Only the host knows which user each belongs to, so these
// functions move the rows once the host says.
//
// Pass one entry for each user and issuer, including issuers the host has used
// in the past: a grant left behind by a login provider that moved is honored
// again once its old issuer is listed. Leave an issuer out to leave its grants
// unread.
//
// Safe to call on every start. A moved row is gone from the old table, and a
// grant the user already holds is kept as it is.

// AdoptPostgres moves old grants in a PostgreSQL database to authz_grants. It
// returns how many rows it moved and how many old rows matched nobody in ids;
// those stay where they are and confer nothing. It must run after [Postgres].
func AdoptPostgres(ctx context.Context, db *sql.DB, ids []account.LegacyIdentity) (moved, unmatched int64, err error) {
	return adopt(ctx, db, ids, pgAdoptSQL, pgForgetSQL)
}

// AdoptSQLite is [AdoptPostgres] for a SQLite database. It must run after
// [SQLite].
func AdoptSQLite(ctx context.Context, db *sql.DB, ids []account.LegacyIdentity) (moved, unmatched int64, err error) {
	return adopt(ctx, db, ids, sqliteAdoptSQL, sqliteForgetSQL)
}

const (
	pgAdoptSQL = `INSERT INTO authz_grants (user_id, module, role, granted_at, granted_by)
		SELECT $1, module, role, granted_at, granted_by FROM authz_user_roles
		WHERE issuer = $2 AND subject = $3
		ON CONFLICT (user_id, module, role) DO NOTHING`
	pgForgetSQL = `DELETE FROM authz_user_roles WHERE issuer = $1 AND subject = $2`

	sqliteAdoptSQL = `INSERT INTO authz_grants (user_id, module, role, granted_at, granted_by)
		SELECT ?, module, role, granted_at, granted_by FROM authz_user_roles
		WHERE issuer = ? AND subject = ?
		ON CONFLICT (user_id, module, role) DO NOTHING`
	sqliteForgetSQL = `DELETE FROM authz_user_roles WHERE issuer = ? AND subject = ?`
)

func adopt(ctx context.Context, db *sql.DB, ids []account.LegacyIdentity, copySQL, forgetSQL string) (moved, unmatched int64, err error) {
	if err := account.ValidateLegacy(ids); err != nil {
		return 0, 0, fmt.Errorf("authz: adopt: %w", err)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, fmt.Errorf("authz: adopt: begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	for _, l := range ids {
		if _, err := tx.ExecContext(ctx, copySQL, string(l.UserID), l.Issuer, l.Subject); err != nil {
			return 0, 0, fmt.Errorf("authz: adopt: copy grants of user %s: %w", l.UserID, err)
		}
		res, err := tx.ExecContext(ctx, forgetSQL, l.Issuer, l.Subject)
		if err != nil {
			return 0, 0, fmt.Errorf("authz: adopt: remove old grants of user %s: %w", l.UserID, err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return 0, 0, fmt.Errorf("authz: adopt: %w", err)
		}
		moved += n
	}
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM authz_user_roles`).Scan(&unmatched); err != nil {
		return 0, 0, fmt.Errorf("authz: adopt: count remaining: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, fmt.Errorf("authz: adopt: commit: %w", err)
	}
	return moved, unmatched, nil
}
