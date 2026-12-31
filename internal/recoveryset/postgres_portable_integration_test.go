package recoveryset

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Exercise the actual provider shell commands against isolated PostgreSQL
// instances. CNPG's socket path is substituted for a private local socket;
// Kubernetes placement and physical failover require the deployment exercise.
func TestPortablePostgresProviderRoundTrip(t *testing.T) {
	bin := os.Getenv("ZON_TEST_POSTGRES_BIN")
	if bin == "" {
		t.Skip("set ZON_TEST_POSTGRES_BIN to PostgreSQL 16 binaries")
	}
	root, err := os.MkdirTemp("", "zon-pg-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(root)
	// macOS temporary paths can exceed PostgreSQL's Unix socket path limit.
	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, pair := range []struct {
		name                   string
		sourceCNPG, targetCNPG bool
	}{
		{"common-cnpg-provider", true, true},
		{"singleton-to-cnpg", false, true}, {"cnpg-to-singleton", true, false},
	} {
		t.Run(pair.name, func(t *testing.T) {
			start := func(label string) (string, []string) {
				dir, err := os.MkdirTemp(root, label)
				if err != nil {
					t.Fatal(err)
				}
				env := append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "PGHOST="+dir, "PGPORT=55432", "PGUSER=postgres", "POSTGRES_USER=postgres", "POSTGRES_DB=controlplane", "POSTGRES_PASSWORD=integration-only")
				run := func(args ...string) {
					cmd := exec.Command(filepath.Join(bin, args[0]), args[1:]...)
					cmd.Env = env
					if out, err := cmd.CombinedOutput(); err != nil {
						t.Fatalf("%s: %v\n%s", args[0], err, out)
					}
				}
				run("initdb", "-D", filepath.Join(dir, "data"), "-U", "postgres", "-A", "trust", "--no-locale")
				run("pg_ctl", "-D", filepath.Join(dir, "data"), "-l", filepath.Join(dir, "server.log"), "-o", "-k "+dir+" -h '' -p 55432", "-w", "start")
				t.Cleanup(func() { run("pg_ctl", "-D", filepath.Join(dir, "data"), "-w", "-m", "immediate", "stop") })
				return dir, env
			}
			src, srcEnv := start("src")
			dst, dstEnv := start("dst")
			command := func(env []string, name string, args ...string) string {
				cmd := exec.Command(name, args...)
				cmd.Env = env
				out, err := cmd.Output()
				if err != nil {
					if e, ok := err.(*exec.ExitError); ok {
						t.Fatalf("%s: %v\n%s", name, err, e.Stderr)
					}
					t.Fatal(err)
				}
				return string(out)
			}
			query := func(env []string, db, sql string) string {
				return command(env, filepath.Join(bin, "psql"), "-v", "ON_ERROR_STOP=1", "-At", "-d", db, "-c", sql)
			}
			dbs := []string{"controlplane", "provider", "offering", "zonapp_bills"}
			for _, env := range [][]string{srcEnv, dstEnv} {
				for _, db := range dbs {
					query(env, "postgres", "CREATE ROLE "+db+" LOGIN")
					query(env, "postgres", "CREATE DATABASE "+db+" OWNER "+db)
					query(env, db, "CREATE EXTENSION pgcrypto")
				}
			}
			for _, db := range dbs {
				query(srcEnv, db, "SET ROLE "+db+"; CREATE TABLE durable_records (id bigint PRIMARY KEY, payload bytea NOT NULL); INSERT INTO durable_records VALUES (42, decode('0001deadbeef','hex')); CREATE INDEX payload_idx ON durable_records (payload)")
			}
			dump := databaseDumpCommand()
			if pair.sourceCNPG {
				dump = strings.ReplaceAll(cnpgDumpCommand(), "/controller/run", src)
			} else {
				dump = "export dumpdir=" + src + "\n" + dump
			}
			archive := command(srcEnv, "sh", "-ec", dump)
			file := filepath.Join(dst, "recovery-set.dump")
			restore := strings.ReplaceAll(DatabaseRestoreCommand(), "/tmp/", dst+"/")
			if pair.targetCNPG {
				file = filepath.Join(dst, "zon-recovery-set.dump")
				restore = strings.ReplaceAll(cnpgRestoreCommand(), "/controller/run", dst)
			}
			if err := os.WriteFile(file, []byte(archive), 0600); err != nil {
				t.Fatal(err)
			}
			if err := RequireMiniAppDatabaseDumps(file, []string{"zonapp_bills"}); err != nil {
				t.Fatal(err)
			}
			if err := RequireMiniAppDatabaseDumps(file, []string{"zonapp_missing"}); err == nil {
				t.Fatal("missing managed database was accepted")
			}
			command(dstEnv, "sh", "-ec", restore)
			if got := query(dstEnv, "postgres", "SELECT has_database_privilege('zonapp_bills','controlplane','CONNECT')"); got != "f\n" {
				t.Fatalf("managed app can connect to platform database: %q", got)
			}
			for _, db := range dbs {
				if got := query(dstEnv, db, "SELECT id || ':' || encode(payload,'hex') FROM durable_records"); got != "42:0001deadbeef\n" {
					t.Fatalf("%s data mismatch: %q", db, got)
				}
			}
		})
	}
}
