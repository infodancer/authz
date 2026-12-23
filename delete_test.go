package authz

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/infodancer/authz/authzpgx"
	"github.com/infodancer/web/account"
	"github.com/infodancer/web/account/deletion"
)

func TestDeleteUser(t *testing.T) {
	ctx := context.Background()
	st := newPostgresTestStore(t)
	mustGrant(t, st, Grant{UserID: "1", Role: "admin", GrantedBy: "cli:test"})
	mustGrant(t, st, Grant{UserID: "1", Module: "faq", Role: "admin", GrantedBy: "cli:test"})
	mustGrant(t, st, Grant{UserID: "11", Role: "admin", GrantedBy: "host:1"})

	conn, err := st.(*dbStore).db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	err = conn.Raw(func(c any) error {
		px := c.(*stdlib.Conn).Conn()
		steps := []deletion.Step{{Name: "authz", Deleter: authzpgx.Deleter{}}}

		// Rolled back with the rest of the transaction when a later step fails.
		failing := append(steps[:1:1], deletion.Step{Name: "later", Deleter: deletion.Func(
			func(context.Context, pgx.Tx, account.UserID) (int64, error) { return 0, errors.New("boom") })})
		if _, err := deletion.Run(ctx, px, "1", failing); err == nil {
			t.Error("failing run reported success")
		}
		if r, _ := st.Roles(ctx, "1", ""); len(r) != 1 {
			t.Errorf("roles after a failed deletion = %v, want them kept", r)
		}

		for run, want := range []int64{2, 0} {
			res, err := deletion.Run(ctx, px, "1", steps)
			if err != nil {
				return err
			}
			if res[0].Rows != want {
				t.Errorf("run %d removed %d grants, want %d", run, res[0].Rows, want)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if h, _, err := st.Holders(ctx, "admin"); err != nil || len(h) != 1 || h[0].UserID != "11" {
		t.Errorf("holders = %v, %v; want only the other user", h, err)
	}
}
