package authz

import (
	"context"
	"database/sql"
	"slices"
	"testing"

	"github.com/infodancer/authz/migrate"
	"github.com/infodancer/web/account"
)

func TestAdopt(t *testing.T) {
	ctx := context.Background()
	const oldIss, newIss = "https://old.example", "https://new.example"
	eachBackend(t, func(t *testing.T, st Store) {
		s := st.(*dbStore)
		adopt := migrate.AdoptPostgres
		if s.sqlite {
			adopt = migrate.AdoptSQLite
		}
		mustExec(t, s.db, `INSERT INTO authz_user_roles (issuer, subject, module, role, granted_at, granted_by) VALUES
			('https://old.example', 'sub-1', '',    'admin',  '2026-01-02T03:04:05Z', 'cli:first'),
			('https://new.example', 'sub-1', '',    'admin',  '2026-02-02T03:04:05Z', 'cli:second'),
			('https://new.example', 'sub-2', 'faq', 'editor', '2026-01-02T03:04:05Z', 'cli:first'),
			('https://new.example', 'gone',  '',    'admin',  '2026-01-02T03:04:05Z', 'cli:first')`)

		// Nothing in the old table confers a role by itself.
		if r, err := st.Roles(ctx, "sub-1", ""); err != nil || len(r) != 0 {
			t.Fatalf("roles before adoption = %v, %v; want none", r, err)
		}

		// A list that names two users for one login changes nothing.
		if _, _, err := adopt(ctx, s.db, []account.LegacyIdentity{
			{Issuer: newIss, Subject: "sub-1", UserID: "1"}, {Issuer: newIss, Subject: "sub-1", UserID: "2"},
		}); err == nil {
			t.Fatal("ambiguous list accepted")
		}

		ids := []account.LegacyIdentity{
			{Issuer: oldIss, Subject: "sub-1", UserID: "1"},
			{Issuer: newIss, Subject: "sub-1", UserID: "1"},
			{Issuer: newIss, Subject: "sub-2", UserID: "2"},
			{Issuer: newIss, Subject: "sub-3", UserID: "3"},
		}
		for run, want := range [][2]int64{{3, 1}, {0, 1}} { // the second run finds nothing left to do
			moved, unmatched, err := adopt(ctx, s.db, ids)
			if err != nil {
				t.Fatal(err)
			}
			if moved != want[0] || unmatched != want[1] {
				t.Errorf("run %d: moved %d, unmatched %d; want %v", run, moved, unmatched, want)
			}
		}

		for id, want := range map[account.UserID][]string{"1": {"admin"}, "2": {"editor"}, "3": nil, "gone": nil} {
			got, err := st.Roles(ctx, id, "faq")
			if err != nil || !slices.Equal(got, want) {
				t.Errorf("roles of %s = %v, %v; want %v", id, got, err, want)
			}
		}
		h, _, err := st.Holders(ctx, "admin")
		if err != nil || len(h) != 1 {
			t.Fatalf("admin holders = %v, %v; want one", h, err)
		}
		if h[0].GrantedBy != "cli:first" || h[0].GrantedAt.UTC().Format("2006-01-02") != "2026-01-02" {
			t.Errorf("attribution lost: %+v", h[0])
		}
	})
}

func mustExec(t *testing.T, db *sql.DB, q string) {
	t.Helper()
	if _, err := db.ExecContext(context.Background(), q); err != nil {
		t.Fatal(err)
	}
}
