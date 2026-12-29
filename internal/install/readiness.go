package install

import (
	"fmt"
	"strings"
	"time"

	"github.com/zoncaesaradmin/appliance-ctl/internal/evidence"
)

// installationReadinessSummary records the profile-specific readiness contract
// that has been satisfied before installation continues to host finalization.
// The individual waits remain the authoritative gates; this check is a compact,
// operator-facing summary of the same contract.
func installationReadinessSummary(resolved Resolved, webUIEnabled bool) evidence.Check {
	infrastructure := []string{"blob-storage"}
	if resolved.PostgresImageReference != "" {
		name := "platform-postgres"
		if resolved.CNPGEnabled {
			name = CNPGClusterName
		}
		infrastructure = append([]string{name}, infrastructure...)
	}
	if resolved.MessageBrokerChartPath != "" {
		infrastructure = append(infrastructure, "message-broker")
	}
	core := []string{
		fmt.Sprintf("ace-infra (%s)", strings.Join(infrastructure, ", ")),
		"ace-control (controlplane)",
		"ace-core",
	}
	apps := []string{"ui-server"}
	if resolved.ApplicationAuthEnabled {
		apps = append(apps, "auth-service")
	}
	if resolved.AutomationsEnabled {
		apps = append(apps, "automation-runtime")
	}
	if resolved.ChannelIntegrationsEnabled {
		apps = append(apps, "channel-integration")
	}
	if resolved.OfferingEnabled() {
		apps = append(apps, "offering-svc")
	}
	if resolved.ProviderManagementEnabled {
		apps = append(apps, "provider-svc")
	}
	if resolved.ApplicationIdentityEnabled {
		apps = append(apps, "application-identity")
	}
	if resolved.GeoEnabled {
		apps = append(apps, "geo-data-api")
	}
	if resolved.HostEnabled {
		apps = append(apps, "host-agent")
	}
	core = append(core, fmt.Sprintf("ace-apps (%s)", strings.Join(apps, ", ")))

	optional := make([]string, 0, 4)
	if resolved.ArtifactEnabled {
		optional = append(optional, "artifacts (artifact-server)")
	}
	if resolved.DNSEnabled {
		optional = append(optional, "dns (dns-server)")
	}
	if resolved.InferenceEnabled {
		inference := "inference (inference-gateway)"
		if webUIEnabled {
			inference += " + Open WebUI"
		}
		optional = append(optional, inference)
	}

	sections := append([]string{}, core...)
	if len(optional) > 0 {
		sections = append(sections, "optional: "+strings.Join(optional, "; "))
	}

	return evidence.Check{
		ID:              "installation-readiness-summary",
		Category:        "k3s",
		Status:          evidence.StatusPass,
		Message:         fmt.Sprintf("profile %q passed readiness gates for %s", resolved.EffectiveProfile, strings.Join(sections, "; ")),
		Timestamp:       time.Now().UTC(),
		Idempotent:      true,
		SecretsRedacted: true,
	}
}
