package productconfig

import "fmt"

// DatabaseConnectionDSN mirrors the signed chart connection secret. All
// managed database clients use the stable writable endpoint and a bounded dial.
func DatabaseConnectionDSN(role, password, service, namespace, database, sslMode string) string {
	return fmt.Sprintf("postgresql://%s:%s@%s.%s.svc.cluster.local:5432/%s?sslmode=%s&connect_timeout=3&target_session_attrs=read-write", role, password, service, namespace, database, sslMode)
}
