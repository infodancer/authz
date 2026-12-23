// Package authzpgx removes a user's role grants as part of deleting the user.
//
// It is separate from the root package so that a host using only the role
// store does not depend on pgx.
package authzpgx

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/infodancer/web/account"
	"github.com/infodancer/web/account/deletion"
)

// Deleter is authz's step in a user deletion. The zero value is ready to use.
type Deleter struct{}

var _ deletion.Deleter = Deleter{}

// DeleteUser revokes every role id holds, in every module. Grants id made to
// other people stand; granted_by is attribution text, not a reference.
func (Deleter) DeleteUser(ctx context.Context, tx pgx.Tx, id account.UserID) (int64, error) {
	if err := id.Validate(); err != nil {
		return 0, fmt.Errorf("authz: delete user: %w", err)
	}
	tag, err := tx.Exec(ctx, `DELETE FROM authz_grants WHERE user_id = $1`, string(id))
	if err != nil {
		return 0, fmt.Errorf("authz: delete user: %w", err)
	}
	return tag.RowsAffected(), nil
}
