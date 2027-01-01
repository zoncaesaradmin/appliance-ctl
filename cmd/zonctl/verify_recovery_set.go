package main

import (
	"encoding/json"
	"fmt"
	"path/filepath"

	"github.com/zoncaesaradmin/appliance-ctl/internal/install"
	"github.com/zoncaesaradmin/appliance-ctl/internal/productconfig"
	"github.com/zoncaesaradmin/appliance-ctl/internal/recoveryset"
	"github.com/zoncaesaradmin/appliance-ctl/internal/state"
	"github.com/zoncaesaradmin/appliance-ctl/internal/verify"
)

// portableAssetPolicy derives required recovery assets from the original
// receipt-pinned metadata archive. The profile and module mapping remain
// signed product inputs rather than a second capability table in the CLI.
func portableAssetPolicy(installed *state.InstalledState, archive string) (install.Resolved, error) {
	if installed == nil || installed.Components.MetadataDigest == "" || archive == "" {
		return install.Resolved{}, fmt.Errorf("portable recovery requires the original receipt-pinned metadata archive")
	}
	if err := verify.VerifyDigest(archive, installed.Components.MetadataDigest); err != nil {
		return install.Resolved{}, fmt.Errorf("portable recovery metadata differs from installed signed metadata: %w", err)
	}
	profiles, moduleCatalog, err := productconfig.LoadMetadataCatalogs(archive)
	if err != nil {
		return install.Resolved{}, err
	}
	profile, err := productconfig.ResolveApplianceProfileWithCatalog(installed.ApplianceProfile, "", profiles)
	if err != nil || profile != installed.ApplianceProfile {
		return install.Resolved{}, fmt.Errorf("portable recovery profile does not match the signed catalog")
	}
	has := func(capability productconfig.Capability) bool {
		return productconfig.HasCapabilityInCatalog(profile, capability, profiles)
	}
	selectedModules := productconfig.ResolveModulesWithCatalog(profile, profiles, productconfig.AlwaysEntitled{}, moduleCatalog)
	return install.Resolved{
		GeoEnabled:                 has(productconfig.CapabilityGeoSpatialStore),
		CommerceEnabled:            has(productconfig.CapabilityCommerce),
		ProviderManagementEnabled:  has(productconfig.CapabilityProviderManagement),
		ApplicationIdentityEnabled: has(productconfig.CapabilityApplicationIdentity),
		ApplicationAuthEnabled:     has(productconfig.CapabilityApplicationAuth),
		ChannelIntegrationsEnabled: has(productconfig.CapabilityChannelIntegrations),
		ArtifactEnabled:            productconfig.ModuleEnabled(selectedModules, productconfig.ModuleNameArtifactRegistry),
	}, nil
}

// runVerifyRecoverySet is deliberately read-only and can run off-cluster. It
// authenticates the encrypted recovery contents and verifies the runtime and
// provider contracts before a deployment coordinator accepts the checkpoint.
func runVerifyRecoverySet(opts cliOptions, result commandResult) commandResult {
	if opts.recoverySetPath == "" || opts.configurationArchiveKeyFile == "" || opts.recoveryMetadataArchive == "" {
		return finish(result, "failed", 2, "verify-recovery-set requires --recovery-set, --configuration-archive-key-file and --recovery-metadata-archive", nil)
	}
	portable, err := recoveryset.IsPortable(opts.recoverySetPath)
	if err != nil || !portable {
		return finish(result, "failed", 1, "verify-recovery-set requires an encrypted portable recovery set", nil)
	}
	key, err := readPortableRecoveryKey(opts.configurationArchiveKeyFile)
	if err != nil {
		return finish(result, "failed", 1, err.Error(), nil)
	}
	root, manifest, cleanup, err := recoveryset.OpenPortable(opts.recoverySetPath, key)
	if err != nil {
		return finish(result, "failed", 1, err.Error(), nil)
	}
	defer cleanup()
	if !manifest.DeclaresArtifact("installed-state.json") {
		return finish(result, "failed", 1, "recovery set has no declared installation receipt", nil)
	}
	installed, err := state.Load(filepath.Join(root, "installed-state.json"))
	if err != nil || installed == nil || installed.InstalledVersion != manifest.PlatformVersion || installed.InstalledReleaseID == "" {
		return finish(result, "failed", 1, "recovery set installation receipt is missing or mismatched", nil)
	}
	runtime, err := recoveryset.LoadRuntime(root, manifest, installed)
	if err != nil {
		return finish(result, "failed", 1, err.Error(), nil)
	}
	policy, err := portableAssetPolicy(installed, opts.recoveryMetadataArchive)
	if err == nil {
		err = validatePortableAssets(policy, runtime)
	}
	if err != nil {
		return finish(result, "failed", 1, err.Error(), nil)
	}
	if installed.Deployment.UsesHAAvailability() || manifest.DeclaresArtifact(recoveryset.BlobManifestPath) || manifest.DeclaresArtifact(recoveryset.MessagingManifestPath) {
		if err := recoveryset.ValidateProviderBackup(root, manifest, true, true); err != nil {
			return finish(result, "failed", 1, err.Error(), nil)
		}
	}
	clusterID := ""
	if installed.Cluster != nil {
		clusterID = installed.Cluster.ID
	}
	data, _ := json.Marshal(map[string]string{
		"recoverySetId": manifest.ID, "platformVersion": manifest.PlatformVersion,
		"releaseId": installed.InstalledReleaseID, "clusterId": clusterID,
		"applianceInstanceId": installed.ApplianceInstanceID,
	})
	return finish(result, "succeeded", 0, "authenticated portable recovery set and signed runtime asset policy verified", data)
}
