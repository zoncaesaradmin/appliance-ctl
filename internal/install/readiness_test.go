package install

import (
	"strings"
	"testing"
)

func TestInstallationReadinessSummaryIncludesProviderOnlyOffering(t *testing.T) {
	r := Resolved{EffectiveProfile: "provider-core", ProviderManagementEnabled: true, ApplicationIdentityEnabled: true, ApplicationAuthEnabled: true}
	summary := installationReadinessSummary(r, false)
	for _, service := range []string{"offering-svc", "provider-svc", "application-identity", "auth-service"} {
		if !strings.Contains(summary.Message, service) {
			t.Fatalf("provider-only readiness missing %s: %s", service, summary.Message)
		}
	}
}
