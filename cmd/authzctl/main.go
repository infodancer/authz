// Command authzctl manages the authz role store from the shell. It is the
// canonical bootstrap path: granting the first global admin before any
// admin UI exists, and the recovery path if a host's grant flow misbehaves.
//
// Usage:
//
//	authzctl --driver postgres --dsn $DATABASE_URL <command> [args]
//
// Commands:
//
//	grant   USER_ID ROLE [--module M] [--by WHO]
//	revoke  USER_ID ROLE [--module M]
//	roles   USER_ID [--module M]
//	holders ROLE
//	migrate
//
// USER_ID is the host application's id for the user, the primary key of its
// users table. The user must therefore have an account there first, which
// usually means signing in once.
package main

import (
	"context"
	"database/sql"
	"flag"
	"fmt"
	"os"
	"os/user"
	"strings"
	"text/tabwriter"

	"github.com/infodancer/authz"
	"github.com/infodancer/authz/migrate"
	"github.com/infodancer/web/account"
	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"
)

func main() {
	top := flag.NewFlagSet("authzctl", flag.ExitOnError)
	driver := top.String("driver", "postgres", "database driver: postgres or sqlite")
	dsn := top.String("dsn", "", "database connection string (or path for sqlite)")
	top.Usage = func() {
		fmt.Fprint(os.Stderr, usage)
	}
	_ = top.Parse(os.Args[1:])

	args := top.Args()
	if len(args) == 0 {
		top.Usage()
		os.Exit(2)
	}
	if *dsn == "" {
		fatal("--dsn is required")
	}

	cmd, rest := args[0], args[1:]
	if err := run(*driver, *dsn, cmd, rest); err != nil {
		fatal(err.Error())
	}
}

func run(driver, dsn, cmd string, args []string) error {
	ctx := context.Background()
	db, err := open(driver, dsn)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()

	switch cmd {
	case "migrate":
		if err := migrateFor(ctx, driver, db); err != nil {
			return err
		}
		fmt.Println("migrations applied")
		return nil

	case "grant":
		fs := flag.NewFlagSet("grant", flag.ExitOnError)
		module := fs.String("module", "", "module scope (empty = global)")
		by := fs.String("by", defaultBy(), "granted_by attribution")
		pos, err := parseArgs(fs, args)
		if err != nil {
			return err
		}
		if len(pos) != 2 {
			return fmt.Errorf("grant: want USER_ID ROLE, got %d args", len(pos))
		}
		if err := rejectPadded("user id", pos[0], "role", pos[1], "module", *module); err != nil {
			return err
		}
		g := authz.Grant{
			UserID: account.UserID(pos[0]), Module: *module,
			Role: pos[1], GrantedBy: *by,
		}
		if err := storeFor(driver, db).Grant(ctx, g); err != nil {
			return err
		}
		fmt.Printf("granted %s to user %s in module %q\n", g.Role, g.UserID, g.Module)
		return nil

	case "revoke":
		fs := flag.NewFlagSet("revoke", flag.ExitOnError)
		module := fs.String("module", "", "module scope (empty = global)")
		pos, err := parseArgs(fs, args)
		if err != nil {
			return err
		}
		if len(pos) != 2 {
			return fmt.Errorf("revoke: want USER_ID ROLE, got %d args", len(pos))
		}
		if err := rejectPadded("user id", pos[0], "role", pos[1], "module", *module); err != nil {
			return err
		}
		if err := storeFor(driver, db).Revoke(ctx, account.UserID(pos[0]), *module, pos[1]); err != nil {
			return err
		}
		fmt.Printf("revoked %s from user %s in module %q\n", pos[1], pos[0], *module)
		return nil

	case "roles":
		fs := flag.NewFlagSet("roles", flag.ExitOnError)
		module := fs.String("module", "", "module scope (empty = global only)")
		pos, err := parseArgs(fs, args)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return fmt.Errorf("roles: want USER_ID, got %d args", len(pos))
		}
		if err := rejectPadded("user id", pos[0], "module", *module); err != nil {
			return err
		}
		roles, err := storeFor(driver, db).Roles(ctx, account.UserID(pos[0]), *module)
		if err != nil {
			return err
		}
		for _, r := range roles {
			fmt.Println(r)
		}
		return nil

	case "holders":
		fs := flag.NewFlagSet("holders", flag.ExitOnError)
		pos, err := parseArgs(fs, args)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return fmt.Errorf("holders: want ROLE, got %d args", len(pos))
		}
		if err := rejectPadded("role", pos[0]); err != nil {
			return err
		}
		holdings, capped, err := storeFor(driver, db).Holders(ctx, pos[0])
		if err != nil {
			return err
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		_, _ = fmt.Fprintln(w, "USER_ID\tMODULE\tGRANTED_AT\tGRANTED_BY")
		for _, h := range holdings {
			module := h.Module
			if module == "" {
				module = "(global)"
			}
			_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\n",
				h.UserID, module, h.GrantedAt.Format("2006-01-02T15:04:05Z07:00"), h.GrantedBy)
		}
		_ = w.Flush()
		if capped {
			fmt.Fprintln(os.Stderr, "warning: result truncated at 10000 rows")
		}
		return nil

	default:
		return fmt.Errorf("unknown command %q", cmd)
	}
}

// parseArgs parses fs while allowing flags and positional arguments to be
// interspersed. The stdlib flag package stops at the first non-flag token;
// this loop resumes parsing after each positional so "grant USER ROLE
// --module faq" works as well as "grant --module faq USER ROLE".
func parseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return pos, nil
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
}

// rejectPadded errors if any value has leading or trailing whitespace.
// authzctl is the one place user id/role/module are entered by a
// human (often pasted), and a stray space or newline would store a key
// that never byte-matches the host's id at lookup time: a
// grant that silently does nothing. Args come in name, value pairs.
func rejectPadded(pairs ...string) error {
	for i := 0; i+1 < len(pairs); i += 2 {
		name, v := pairs[i], pairs[i+1]
		if strings.TrimSpace(v) != v {
			return fmt.Errorf("%s %q has leading or trailing whitespace", name, v)
		}
	}
	return nil
}

func open(driver, dsn string) (*sql.DB, error) {
	switch driver {
	case "postgres":
		return sql.Open("pgx", dsn)
	case "sqlite":
		return sql.Open("sqlite", dsn)
	default:
		return nil, fmt.Errorf("unknown driver %q (want postgres or sqlite)", driver)
	}
}

func storeFor(driver string, db *sql.DB) authz.Store {
	if driver == "sqlite" {
		return authz.NewSQLiteStore(db)
	}
	return authz.NewPostgresStore(db)
}

func migrateFor(ctx context.Context, driver string, db *sql.DB) error {
	if driver == "sqlite" {
		return migrate.SQLite(ctx, db)
	}
	return migrate.Postgres(ctx, db)
}

func defaultBy() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return "cli:" + u.Username
	}
	return "cli:unknown"
}

func fatal(msg string) {
	fmt.Fprintln(os.Stderr, "authzctl: "+msg)
	os.Exit(1)
}

const usage = `authzctl manages the authz role store.

Usage:
  authzctl --driver <postgres|sqlite> --dsn <conn> <command> [args]

Commands:
  grant   USER_ID ROLE [--module M] [--by WHO]   grant a role
  revoke  USER_ID ROLE [--module M]              revoke a role
  roles   USER_ID [--module M]                   list a user's roles
  holders ROLE                                   list grants of a role
  migrate                                        apply schema migrations

USER_ID is the host application's own id for the user.

Global flags:
  --driver  database driver (default postgres)
  --dsn     connection string, or file path for sqlite
`
