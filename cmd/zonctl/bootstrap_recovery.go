package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/zoncaesaradmin/appliance-ctl/internal/configarchive"
	"github.com/zoncaesaradmin/appliance-ctl/internal/install"
	"github.com/zoncaesaradmin/appliance-ctl/internal/recoveryset"
	"github.com/zoncaesaradmin/appliance-ctl/internal/state"
)

type bootstrapRecoveryInputs struct {
	databasePath  string
	blobPath      string
	setID         string
	configPayload []byte
	archiveID     string
}

// resolveBootstrapRecoveryInputs validates the recovery-set contract shared
// by ordinary install and embedded-etcd finalization. It is deliberately
// bundle-bound: a clean reinstall must never feed a database dump or desired
// configuration captured from one platform/PostgreSQL version into another.
func resolveBootstrapRecoveryInputs(opts cliOptions, resolved install.Resolved) (bootstrapRecoveryInputs, error) {
	if opts.bootstrapMode != string(install.BootstrapRestoreRecoverySet) {
		return bootstrapRecoveryInputs{}, nil
	}
	if opts.confirm != "restore-recovery-set" {
		return bootstrapRecoveryInputs{}, fmt.Errorf("--bootstrap-mode restore-recovery-set requires --confirm restore-recovery-set")
	}
	if strings.TrimSpace(opts.recoverySetPath) == "" {
		return bootstrapRecoveryInputs{}, fmt.Errorf("restore-recovery-set requires --recovery-set")
	}
	set, err := recoveryset.Load(opts.recoverySetPath)
	if err != nil {
		return bootstrapRecoveryInputs{}, fmt.Errorf("recovery-set verification failed: %w", err)
	}
	if err := recoveryset.VerifyFiles(opts.recoverySetPath, set); err != nil {
		return bootstrapRecoveryInputs{}, fmt.Errorf("recovery-set verification failed: %w", err)
	}
	if set.PlatformVersion != "" && strings.TrimSpace(resolved.BundleVersion) != "" && set.PlatformVersion != resolved.BundleVersion {
		return bootstrapRecoveryInputs{}, fmt.Errorf("recovery-set platform version does not match the signed bundle")
	}
	recoveredState, err := state.Load(filepath.Join(opts.recoverySetPath, "installed-state.json"))
	if err != nil || recoveredState == nil || recoveredState.Components.DatabaseEngine != "postgres" || recoveredState.Components.PostgresImageReference != resolved.PostgresImageReference {
		return bootstrapRecoveryInputs{}, fmt.Errorf("recovery-set database image is incompatible with the signed bundle")
	}
	if err := validateRecoveryDatabaseProvider(recoveredState, opts, resolved); err != nil {
		return bootstrapRecoveryInputs{}, err
	}
	if recoveredState.ApplianceName != opts.applianceName ||
		recoveredState.ApplianceProfile != resolved.EffectiveProfile ||
		recoveredState.DNSZone != opts.dnsZone {
		return bootstrapRecoveryInputs{}, fmt.Errorf("recovery-set appliance identity does not match the requested appliance")
	}
	var configPayload []byte
	archiveID := ""
	if set.ConfigurationArchive != "" {
		if strings.TrimSpace(opts.configurationArchiveKeyFile) == "" {
			return bootstrapRecoveryInputs{}, fmt.Errorf("recovery-set configuration archive requires --configuration-archive-key-file")
		}
		key, err := readConfigurationArchiveKey(opts.configurationArchiveKeyFile)
		if err != nil {
			return bootstrapRecoveryInputs{}, err
		}
		archive, err := os.ReadFile(filepath.Join(opts.recoverySetPath, set.ConfigurationArchive))
		if err != nil {
			return bootstrapRecoveryInputs{}, fmt.Errorf("read recovery-set configuration archive: %w", err)
		}
		archiveManifest, payload, err := configarchive.Open(archive, key)
		if err != nil {
			return bootstrapRecoveryInputs{}, fmt.Errorf("recovery-set configuration archive verification failed: %w", err)
		}
		configPayload = payload
		archiveID = archiveManifest.ArchiveID
	}
	blobPath := ""
	for _, artifact := range set.Artifacts {
		if artifact.Path == "blob-storage.tar" {
			blobPath = filepath.Join(opts.recoverySetPath, artifact.Path)
			break
		}
	}
	if blobPath == "" {
		return bootstrapRecoveryInputs{}, fmt.Errorf("system backup does not include required blob-storage artifact")
	}
	return bootstrapRecoveryInputs{
		databasePath:  filepath.Join(opts.recoverySetPath, set.Database.Path),
		blobPath:      blobPath,
		setID:         set.ID,
		configPayload: configPayload,
		archiveID:     archiveID,
	}, nil
}

func validateRecoveryDatabaseProvider(recovered *state.InstalledState, opts cliOptions, resolved install.Resolved) error {
	if recovered.Deployment.UsesCNPG() != opts.deploymentConfig.UsesCNPG() {
		return fmt.Errorf("recovery-set provider differs from the selected deployment; an explicit provider-migration procedure is required")
	}
	if recovered.Deployment.UsesCNPG() && recovered.Components.CNPGPostgresImageReference != resolved.CNPGPostgresImageReference {
		return fmt.Errorf("recovery-set CNPG operand differs from the signed bundle")
	}
	return nil
}
