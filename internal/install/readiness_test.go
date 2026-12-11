package install

import (
	"strings"
	"testing"
)

func TestInstallationReadinessSummaryIncludesOfferingWithProviderManagement(t *testing.T) {
	r := Resolved{EffectiveProfile: "application-test", ProviderManagementEnabled: true, ApplicationIdentityEnabled: true, ApplicationAuthEnabled: true}
	summary := installationReadinessSummary(r, false)
	for _, service := range []string{"offering-svc", "provider-svc", "application-identity", "auth-service"} {
		if !strings.Contains(summary.Message, service) {
			t.Fatalf("provider-management readiness missing %s: %s", service, summary.Message)
		}
	}
}
