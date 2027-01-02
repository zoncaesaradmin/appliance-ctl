package install

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/zoncaesaradmin/appliance-ctl/internal/miniapp"
)

// The optional integration case executes the actual installer provisioning
// SQL against a disposable PostgreSQL server, with Kubernetes transport mocked.
func TestMiniAppDatabaseProvisioning(t *testing.T) {
	if os.Getenv("ZON_TEST_MINIAPP_POSTGRES") != "1" {
		t.Skip("use a disposable PostgreSQL instance with PGHOST and PGUSER set")
	}
	app := miniapp.App{ID: "fixture-bills", Storage: "postgres"}
	other := miniapp.App{ID: "fixture-other", Storage: "postgres"}
	sourceCNPG := false
	run := func(_ context.Context, _ string, args ...string) (string, error) {
		call := strings.Join(args, " ")
		switch {
		case strings.Contains(call, "get namespace"):
			return "Active", nil
		case strings.Contains(call, "get cluster.postgresql.cnpg.io/"):
			return `{"status":{"currentPrimary":"platform-postgres-ha-1","readyInstances":3}}`, nil
		case strings.Contains(call, "get secret"):
			selected := app
			if strings.Contains(call, other.DatabaseSecretName()) {
				selected = other
			}
			role := selected.DatabaseName()
			service, sslmode := "platform-postgres", "disable"
			if sourceCNPG {
				service, sslmode = "platform-postgres-ha-rw", "require"
			}
			password := strings.Repeat("X", 40)
			dsn := fmt.Sprintf("postgresql://%s:%s@%s.ace-infra.svc.cluster.local:5432/%s?sslmode=%s&connect_timeout=3&target_session_attrs=read-write", role, password, service, role, sslmode)
			secret, err := json.Marshal(map[string]any{"data": map[string][]byte{"username": []byte(role), "password": []byte(password), "dsn": []byte(dsn)}})
			return string(secret), err
		default:
			return "", fmt.Errorf("unexpected fixture call %s", call)
		}
	}
	input := func(ctx context.Context, data []byte, _ string, _ ...string) (string, error) {
		command := exec.CommandContext(ctx, "psql", "-q", "-d", "postgres", "-v", "ON_ERROR_STOP=1")
		command.Stdin = strings.NewReader(string(data))
		_, err := command.CombinedOutput()
		return "", err
	}
	for _, cnpg := range []bool{false, true} {
		sourceCNPG = cnpg
		if err := ProvisionMiniAppDatabases(context.Background(), run, input, "fixture", miniapp.Catalog{Apps: []miniapp.App{app, other}}, cnpg); err != nil {
			t.Fatal(err)
		}
	}
	query := func(database, sql string) string {
		t.Helper()
		command := exec.Command("psql", "-d", database, "-At", "-v", "ON_ERROR_STOP=1", "-c", sql)
		out, err := command.CombinedOutput()
		if err != nil {
			t.Fatalf("query fixture: %v %s", err, out)
		}
		return strings.TrimSpace(string(out))
	}
	if actual := query("postgres", "SELECT rolcanlogin AND NOT rolsuper AND NOT rolcreatedb AND NOT rolcreaterole FROM pg_roles WHERE rolname='zonapp_fixture_bills'"); actual != "t" {
		t.Fatalf("unexpected privileges: %s", actual)
	}
	if actual := query("postgres", "SELECT has_database_privilege('zonapp_fixture_bills','postgres','CONNECT')"); actual != "f" {
		t.Fatalf("app can connect to administrator database: %s", actual)
	}
	if actual := query("postgres", "SELECT has_database_privilege('zonapp_fixture_bills','zonapp_fixture_bills','CONNECT')"); actual != "t" {
		t.Fatalf("app cannot connect to its own database: %s", actual)
	}
	if actual := query("postgres", "SELECT has_database_privilege('zonapp_fixture_bills','zonapp_fixture_other','CONNECT')"); actual != "f" {
		t.Fatalf("app can connect to another app database: %s", actual)
	}

}
