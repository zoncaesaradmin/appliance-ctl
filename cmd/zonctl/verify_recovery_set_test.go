package main

import (
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/zoncaesaradmin/appliance-ctl/internal/metadatabundle"
	"github.com/zoncaesaradmin/appliance-ctl/internal/recoveryset"
	"github.com/zoncaesaradmin/appliance-ctl/internal/state"
	"github.com/zoncaesaradmin/appliance-ctl/internal/verify"
)

func TestPortableAssetPolicyRequiresEveryEnabledAsset(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "appliance-metadata-bundle-2.4.0.0.tar.zst")
	if err := metadatabundle.WriteProfileCatalogArchive(archive, "2.4.0.0", map[string][]string{
		"application-core": {"base", "commerce", "provider-management", "geo-spatial-store", "application-identity", "application-auth", "channel-integrations"},
	}); err != nil {
		t.Fatal(err)
	}
	digest, err := verify.Digest(archive)
	if err != nil {
		t.Fatal(err)
	}
	installed := &state.InstalledState{ApplianceProfile: "application-core", Components: state.Components{MetadataDigest: digest}}
	policy, err := portableAssetPolicy(installed, archive)
	if err != nil {
		t.Fatal(err)
	}
	assets := []recoveryset.RuntimeSecret{
		{Namespace: "ace-infra", Name: "geo-database-connection"},
		{Namespace: "ace-infra", Name: "provider-database-connection"},
		{Namespace: "ace-infra", Name: "offering-database-connection"},
		{Namespace: "ace-apps", Name: "application-identity-secrets"},
		{Namespace: "ace-core", Name: "auth-service-secrets"},
		{Namespace: "ace-apps", Name: "channel-integration-runtime", Data: map[string][]byte{"runtime.json": []byte("fixture")}},
	}
	if err := validatePortableAssets(policy, recoveryset.RuntimeState{Secrets: assets}); err != nil {
		t.Fatal(err)
	}
	for i, asset := range assets {
		t.Run(asset.Name, func(t *testing.T) {
			remaining := append([]recoveryset.RuntimeSecret{}, assets[:i]...)
			remaining = append(remaining, assets[i+1:]...)
			if err := validatePortableAssets(policy, recoveryset.RuntimeState{Secrets: remaining}); err == nil {
				t.Fatal("missing enabled recovery asset was accepted")
			}
		})
	}
	installed.Components.MetadataDigest = "sha256:" + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	if _, err := portableAssetPolicy(installed, archive); err == nil {
		t.Fatal("metadata archive differing from the signed receipt was accepted")
	}
}

func TestVerifyRecoverySetRequiresProtectedInputs(t *testing.T) {
	output, code := captureStdout(t, func() int {
		return run([]string{"verify-recovery-set", "--output", "json"})
	})
	if code != 2 || !json.Valid([]byte(output)) || !containsAll(output, `"command":"verify-recovery-set"`, `"status":"failed"`) {
		t.Fatalf("missing recovery inputs must fail closed with schema-valid evidence: %s (exit %d)", output, code)
	}
}
