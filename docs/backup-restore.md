# Backup and restore

Keep the signed appliance bundle separate from backups. A bundle supplies the
software; backups contain only appliance configuration and declared persistent
data.

## Configuration only

Export configuration as a portable encrypted archive. Keep the 32-byte key
file separately from the archive.

```bash
sudo zonctl configuration-export \
  --configuration-endpoint https://appliance.example \
  --configuration-token-file /secure/operator-token \
  --configuration-archive-key-file /secure/config.key \
  --configuration-archive /secure/appliance.zonconfig
```

After an appliance is running, import it with explicit replacement:

```bash
sudo zonctl configuration-import \
  --configuration-endpoint https://appliance.example \
  --configuration-token-file /secure/operator-token \
  --configuration-archive-key-file /secure/config.key \
  --configuration-archive /secure/appliance.zonconfig \
  --replace-configuration
```

The Admin **Backup & Restore** page and current `zonctl` use the same
configuration backup API. `configuration-list` reports verified archives and
identifies unavailable IDs when the appliance reports them.

## Portable appliance backup

Run on the installed bootstrap host with all enrolled nodes healthy. The
backup temporarily stops application writers and resumes their prior replica
counts when it finishes. Create a new 32-byte recovery key once, using a
protected directory outside the appliance data tree.

```bash
umask 077
openssl rand -out /secure/recovery.key 32
sudo zonctl backup \
  --cluster-inventory /secure/source-inventory.json \
  --recovery-set /secure/recovery-set \
  --portable-recovery \
  --configuration-archive-key-file /secure/recovery.key
```

The `--portable-recovery` option selects the encrypted portable recovery format. The set
includes the PostgreSQL databases and their connection credentials, durable
blob objects and JetStream state, installed identity and receipt, appliance
CA and signing material, supported persistent volumes and bootstrap-host
persistent application trees (including mini-app data, metadata, models and
workspaces). For embedded etcd it also captures the native snapshot and
original server token. Application configuration is included in the database.
For an additional independent configuration archive, supply `--configuration-endpoint` and `--configuration-token-file` as in
configuration export above.

For a planned reset, add `--keep-writers-fenced` to the portable backup.
After successful verification the writer fence remains journaled and only the
matching portable recovery set can authorize a factory reset. Failed backups
resume their recorded replica counts. The release runner's
`--clean-reinstall-preserve-data` workflow manages this option, independent
copies, per-server dry runs and signed restore automatically. Ordinary backups
resume application writers after capture.

### Recover an interrupted writer fence

For a three-server backup, the writer fence is recorded in the cluster's
`kube-system/zon-portable-backup-fence` ConfigMap, with the enrolled
coordinator identity, operation token, exact deployment UIDs and replica
counts. Status and verification report an unreleased fence. A normal retry
on the original coordinator reconciles its own fence under the lifecycle
lock.

If the coordinator is permanently unavailable, first fence that host outside
Kubernetes (for example, power it off and prevent it from restarting). Verify
that its backup and storage requests cannot continue. A NotReady node alone
does not establish that fact. On a surviving enrolled server with a healthy
local API, inspect the recorded owner token and run:

```bash
sudo zonctl backup-fence-recover \
  --cluster-inventory /secure/source-inventory.json \
  --node-name SURVIVING_NODE \
  --confirm fenced-backup-owner:OWNER_TOKEN
```

Use the exact owner token reported by diagnostics. The recovery command claims
the shared record with resource-version and enrolled UID checks, reconciles
the original replica counts and marks the record released. A failed recovery
can be retried by the same surviving owner. A pending portable cutover is
reserved for the verified cutover recovery/reset workflow. Never manually
erase the ConfigMap or change its replica receipt. A completed backup cleanup
removes protected local staging. Interrupted staging is journaled by exact
directory identity and removed on a safe retry; when a host is permanently
lost, protect and account for its encrypted volume as part of retirement.

Keep a copy of the enrolled source inventory JSON (the release runner generates
`/tmp/appliance-embedded-etcd-inventory-<version>.json` on the bootstrap host).
Store the entire recovery-set directory, original signed release packs and
metadata/application inputs off the appliance. Store the key separately.
On the independent recovery machine, use the original receipt-pinned metadata
archive to authenticate the recovery set before accepting it as a checkpoint:

```bash
zonctl verify-recovery-set \
  --recovery-set /secure/recovery-set \
  --configuration-archive-key-file /secure/recovery.key \
  --recovery-metadata-archive /secure/appliance-metadata-bundle-VERSION.tar.zst
```

The verifier checks the authenticated contents, source receipt, exact metadata
digest, provider backup manifests, and enabled runtime asset requirements.
A successful backup is a recovery point at the time that writers were fenced.
Later writes require another backup. An unsupported persistent claim or external
Geo snapshot store used for authoring causes the portable export to fail. Published Geo consumers back up their local geodata and applied snapshot receipt; recovery requires the original source and separately supplied credentials. A successful result
cannot silently omit those known dependencies. Diagnostics, logs and ephemeral
caches are outside the portable data contract.

On a single-server standard deployment, Geo snapshots use the retained local
directory `/data/zon/geo/snapshots` unless an external S3 destination is
explicitly configured. Older installers could select the managed blob provider
for this topology. Upgrade and portable recovery select the local directory
again only after verifying the previously selected managed snapshot prefix is
empty. Any existing shared snapshot history retains its recorded destination.

## Recover onto a fresh appliance

Use the original signed release version, matching mini-app and metadata inputs,
and the intended single-server or three-server inventory and profile. Copy the
set and mode-0600 key to the new bootstrap host. The topology and deployment
provider can differ from the source where supported by the logical data
providers. The installer verifies the archive before mutation and reconstructs
Kubernetes from the signed release, then restores data before starting writers.
The native etcd snapshot/token are retained for a separate same-cluster physical
recovery procedure; this fresh reconstruction does not import the old etcd
membership.

For the direct `zonctl` install/finalize entrypoint, pass:

```bash
--bootstrap-mode restore-recovery-set \
--recovery-set /secure/recovery-set \
--configuration-archive-key-file /secure/recovery.key \
--confirm restore-recovery-set
```

For the release runner, set `install.recovery_set_path` and
`install.recovery_key_file` to the absolute paths on the bootstrap target in
the usual install configuration. Set `release.version` to the original signed version in the build/publish YAML.
For `devhost_scp`, also set `install.recovery_bundle_export_dir` to the archived
export on the devhost. The ordinary release workflow skips build and source
pinning for recovery; leave refresh and clean-reinstall flags off. Existing
administrator and operator identities are recovered and bootstrap provisioning
is skipped. A failed import must be resumed using the same verified set.

## Retire an existing appliance for a recovery drill

Keep a verified portable recovery set and its key on independent storage before
resetting any enrolled server. Stop application writes before the final backup
when the recovery point is intended for a planned cutover. On each enrolled
server, supply the same recovery set and key. The dry run checks archive
integrity and the source appliance/enrollment identity without wiping storage.

```bash
sudo zonctl factory-reset --dry-run \
  --recovery-set /secure/recovery-set \
  --configuration-archive-key-file /secure/recovery.key \
  --confirm portable-recovery-reset --acknowledge-data-loss
```

After all members pass preflight, stop traffic to the source appliance and run
the same command without `--dry-run` on each enrolled server. The portable reset
retires the verified provider data while retaining prepared storage mountpoints.
Use the normal fresh inventory recovery workflow to restore the saved data.

For a completed single-server embedded-etcd appliance with standalone retained
providers, the explicit `--confirm clean-reinstall-discard-data
--acknowledge-data-loss --force-data-loss` reset also supports retiring the local
provider contents. The reset checks the installed and staged receipts and
directory ownership before stopping the appliance. Retired storage mount roots
remain available for fresh installation. Replicated providers and multi-server
retained deployments still require the verified portable recovery workflow.

## Legacy and in-place data recovery

The existing logical backup and `--recovery-data-only` workflows retain
the legacy logical data recovery format used by same-appliance migration. The
legacy format is not an independent portable appliance backup. For an existing
appliance, restore a compatible legacy recovery set only with explicit data-loss
acknowledgement:

```bash
sudo zonctl restore \
  --recovery-set /secure/legacy-recovery-set \
  --confirm restore-recovery-set \
  --acknowledge-data-loss
```

This replaces the logical PostgreSQL, blob and messaging data supported by that
set. Portable recovery sets use the fresh-install workflow above.
