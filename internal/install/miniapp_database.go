package install

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"

	"github.com/zoncaesaradmin/appliance-ctl/internal/cli"
	"github.com/zoncaesaradmin/appliance-ctl/internal/helm"
	"github.com/zoncaesaradmin/appliance-ctl/internal/miniapp"
	"github.com/zoncaesaradmin/appliance-ctl/internal/productconfig"
	"github.com/zoncaesaradmin/appliance-ctl/internal/recoveryset"
)

var miniAppDBPassword = regexp.MustCompile(`^[A-Za-z0-9]{40}$`)

// ProvisionMiniAppDatabases uses the selected writable platform PostgreSQL
// provider. The signed chart owns the credentials; the installer reconciles
// each dedicated login and database before starting any application writers.
func ProvisionMiniAppDatabases(ctx context.Context, run cli.Runner, input cli.InputRunner, kubeconfig string, catalog miniapp.Catalog, cnpg bool) error {
	if input == nil {
		input = cli.ExecInput
	}
	namespace := productconfig.InfrastructureNamespace
	for _, app := range catalog.Apps {
		if app.Storage != "postgres" {
			continue
		}
		raw, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "-n", namespace, "get", "secret", app.DatabaseSecretName(), "-o", "json")
		if err != nil {
			return fmt.Errorf("read %s database credentials", app.ID)
		}
		var secret struct {
			Data map[string][]byte `json:"data"`
		}
		if json.Unmarshal([]byte(raw), &secret) != nil || string(secret.Data["username"]) != app.DatabaseName() || !miniAppDBPassword.Match(secret.Data["password"]) {
			return fmt.Errorf("invalid %s database credentials", app.ID)
		}
		target := "statefulset/platform-postgres"
		service, sslmode := "platform-postgres", "disable"
		command := `exec psql -q -U "$POSTGRES_USER" -d postgres -v ON_ERROR_STOP=1`
		if cnpg {
			primary, err := recoveryset.CNPGPrimary(ctx, run, kubeconfig, namespace)
			if err != nil {
				return err
			}
			target = "pod/" + primary
			service, sslmode = "platform-postgres-ha-rw", "require"
			command = `export PGHOST=/controller/run; exec psql -q -U postgres -d postgres -v ON_ERROR_STOP=1`
		}
		role := app.DatabaseName()
		expectedDSN := fmt.Sprintf("postgresql://%s:%s@%s.%s.svc.cluster.local:5432/%s?sslmode=%s", role, secret.Data["password"], service, namespace, role, sslmode)
		if string(secret.Data["dsn"]) != expectedDSN {
			return fmt.Errorf("invalid %s database endpoint or credentials", app.ID)
		}
		// All identifiers come from the validated signed ID, and the secret
		// is a random alphanumeric chart value. Feed SQL over protected stdin;
		// never expose server errors that might include the password.
		sql := fmt.Sprintf(`SET log_statement = 'none';
SET log_min_error_statement = 'panic';
SELECT format('CREATE ROLE %%I', '%[1]s') WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '%[1]s') \gexec
ALTER ROLE "%[1]s" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION PASSWORD '%[2]s';
SELECT format('CREATE DATABASE %%I OWNER %%I', '%[1]s', '%[1]s') WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = '%[1]s') \gexec
ALTER DATABASE "%[1]s" OWNER TO "%[1]s";
SELECT format('REVOKE CONNECT ON DATABASE %%I FROM PUBLIC', datname) FROM pg_database WHERE datallowconn \gexec
`, role, string(secret.Data["password"]))
		if _, err := input(ctx, []byte(sql), "kubectl", "--kubeconfig", kubeconfig, "-n", namespace, "exec", "-i", target, "-c", "postgres", "--", "sh", "-ec", command); err != nil {
			return fmt.Errorf("provision %s database and isolated login failed", app.ID)
		}
		if _, err := helm.EnsureMiniAppDatabaseConnectionReplica(ctx, run, kubeconfig, namespace, productconfig.MiniAppsNamespace, app.DatabaseSecretName()); err != nil {
			return fmt.Errorf("replicate %s database credentials: %w", app.ID, err)
		}
	}
	return nil
}
