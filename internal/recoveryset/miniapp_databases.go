package recoveryset

import (
	"archive/tar"
	"fmt"
	"io"
	"os"

	"github.com/zoncaesaradmin/appliance-ctl/internal/miniapp"
	"github.com/zoncaesaradmin/appliance-ctl/internal/state"
)

// MiniAppDatabases projects the managed database contract from the installed
// or selected signed app receipt. A missing declared dump is a backup error.
func MiniAppDatabases(apps []state.MiniAppComponent) []string {
	var names []string
	for _, app := range apps {
		if app.Storage == "postgres" {
			names = append(names, (miniapp.App{ID: app.ID}).DatabaseName())
		}
	}
	return names
}

func RequireMiniAppDatabaseDumps(path string, names []string) error {
	if len(names) == 0 {
		return nil
	}
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	required := make(map[string]bool, len(names))
	for _, name := range names {
		required[name+".dump"] = false
	}
	archive := tar.NewReader(file)
	for {
		entry, err := archive.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("verify managed mini-app database archive: %w", err)
		}
		if seen, ok := required[entry.Name]; ok {
			if seen || entry.Typeflag != tar.TypeReg || entry.Size <= 0 {
				return fmt.Errorf("invalid managed mini-app database dump %s", entry.Name)
			}
			required[entry.Name] = true
		}
	}
	for name, seen := range required {
		if !seen {
			return fmt.Errorf("missing managed mini-app database dump %s", name)
		}
	}
	return nil
}

// Restore every reserved app database included in the logical archive, even
// if an app was removed from the current catalog. Selected apps receive a
// fresh isolated login before restoration; retired apps retain a NOLOGIN owner
// until a later signed app release is selected again.
func miniAppRestoreCommand() string {
	return `for dump in "$dumpdir"/zonapp_*.dump; do
  [ -f "$dump" ] || continue
  database="${dump##*/}"
  database="${database%.dump}"
  printf '%s\n' "$database" | grep -Eq '^zonapp_[a-z][a-z0-9_]{1,39}$'
  psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d postgres <<SQL
SELECT format('CREATE ROLE %I NOLOGIN', '$database') WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '$database') \gexec
SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '$database' AND pid <> pg_backend_pid();
DROP DATABASE IF EXISTS "$database";
CREATE DATABASE "$database" OWNER "$database";
SQL
  pg_restore --exit-on-error --no-owner --no-acl --role="$database" -U "$POSTGRES_USER" -d "$database" "$dump"
  psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d postgres <<'SQL'
SELECT format('REVOKE CONNECT ON DATABASE %I FROM PUBLIC', datname) FROM pg_database WHERE datallowconn \gexec
SQL
done`
}
