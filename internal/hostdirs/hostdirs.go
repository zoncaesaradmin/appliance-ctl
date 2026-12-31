// Package hostdirs creates and owns the appliance-managed host
// directories that back static hostPath PersistentVolumes — directories
// zonctl must prepare itself rather than rely on Kubernetes to prepare
// correctly. Kubernetes' automatic fsGroup ownership recursion at mount
// time is designed around volumes Kubernetes itself provisions
// (emptyDir, CSI-backed PVs, K3s's own local-path-provisioner PVs); it
// is not reliably applied to arbitrary hostPath volumes. The appliance
// therefore seeds correct ownership itself before any release uses them.
package hostdirs

import (
	"fmt"
	"os"
)

// ApplianceSharedFSGID is the one numeric group ID shared across every
// appliance pod type that needs to read/write appliance-managed host
// storage: the control-plane pod, the UI sidecar, and every
// shared-storage workload. Each of those runs as a *different* runAsUser (there is
// deliberately no single "the appliance UID"), but all of them carry
// this GID via fsGroup, which is what actually grants shared access to
// a volume regardless of which UID created a given file in it. This
// value is independently maintained in appliance-code and must remain stable
// across releases.
//
// ApplianceDirOwnerUID is an arbitrary fixed owner for directories this
// package creates. It doesn't need to match any pod's runAsUser — group
// membership via fsGroup is what grants access — so root is used simply
// because it's always guaranteed to exist and never in conflict with an
// appliance pod's own UID.
const (
	ApplianceDirOwnerUID = 0
	ApplianceSharedFSGID = 20000

	// ControlPlaneDirOwnerUID is the fixed numeric identity for the main
	// control-plane pod.
	ControlPlaneDirOwnerUID = 10001
	// UIDirOwnerUID is the fixed numeric identity for the UI pod.
	UIDirOwnerUID = 10002
	// RegistryDirOwnerUID is the fixed numeric identity for the offline
	// artifact server registry pod (appliance-registry chart runAsUser).
	RegistryDirOwnerUID = 10003
	// DNSDirOwnerUID is the fixed numeric identity for the offline
	// LAN DNS (CoreDNS) pod (appliance-dns chart runAsUser). The wrapper
	// image tees CoreDNS stdout/stderr into /data/zon/logs/dns.
	DNSDirOwnerUID = 10004
	// HostAgentDirOwnerUID is the fixed numeric identity for the in-cluster
	// appliance host agent pod.
	HostAgentDirOwnerUID = 10005
	// InferenceDirOwnerUID is the fixed numeric identity for the offline
	// inference runtime pod (appliance-inference chart runAsUser). Distinct
	// from HostAgentDirOwnerUID even though both are non-root appliance
	// identities — never reuse service UIDs across components.
	InferenceDirOwnerUID = 10006
	// AutomationRuntimeDirOwnerUID is the fixed numeric identity for the
	// automation-runtime pod (metadata-bundle + DSL execution). Distinct from
	// InferenceDirOwnerUID — never reuse service UIDs across components.
	AutomationRuntimeDirOwnerUID = 10007
	// GeoDataAPIDirOwnerUID is the fixed numeric identity for the Geo API pod.
	GeoDataAPIDirOwnerUID = 10008
	// BlobStorageDirOwnerUID is the fixed numeric identity for the local
	// S3-compatible blob-storage service.
	BlobStorageDirOwnerUID = 10009
	// Application services use distinct fixed identities matching the chart.
	OfferingSvcDirOwnerUID = 10014
	ProviderSvcDirOwnerUID = 10017
	// ControlPlaneDatabaseDirOwnerUID is the fixed numeric identity of the
	// PostGIS image (Debian postgres user). The server owns its data directory
	// directly; unlike shared appliance storage, it must not be made writable
	// through the appliance-wide fsGroup.
	ControlPlaneDatabaseDirOwnerUID = 999
	CNPGDatabaseDirOwnerUID         = 26

	// ServiceLogDirMode keeps runtime service logs service-owner writable and
	// host-user readable/traversable (setgid + 0755 → 2755).
	ServiceLogDirMode = os.FileMode(0o755) | os.ModeSetgid
	// ServiceLogFileMode is the operator-facing mode for files under service
	// log directories (owner write, world read). Upstream tools such as zot may
	// create application.log as 0600; zonctl reseeds 0644 so host users can
	// `tail` without sudo.
	ServiceLogFileMode = os.FileMode(0o644)
	// SharedWritableDirMode is setgid + group-writable + host-readable (2775)
	// for operator-visible host paths that the control-plane writes via the
	// authenticated files API (runAsUser 10001, fsGroup 20000). Host users
	// can inspect with ls/cat like service log dirs. Private shared storage
	// that must stay host-opaque should keep 2770 instead.
	SharedWritableDirMode = os.FileMode(0o775) | os.ModeSetgid
	// PrivateServiceDirMode is for a service-private database directory. It is
	// intentionally not host-user readable and is not shared with any other
	// appliance workload.
	PrivateServiceDirMode = os.FileMode(0o700)

	// Retained node-local provider volumes are separate from singleton data.
	HAMessagingDataDir   = "/data/zon/message-broker-ha"
	HABlobStorageDataDir = "/data/zon/blob-storage-ha"
	// The dedicated clustered broker volumes use their own service identity.
	MessageBrokerDirOwnerUID = 10032

	// APIServerLogDir is the host-visible api-server (control-plane) log
	// directory under the shared appliance log tree.
	APIServerLogDir = "/data/zon/logs/api-server"
	// UILogDir is the host-visible UI log directory under the shared appliance
	// log tree.
	UILogDir = "/data/zon/logs/ui"
	// ArtifactServerLogDir is the host-visible artifact server log
	// directory under the shared appliance log tree.
	ArtifactServerLogDir = "/data/zon/logs/artifactserver"
	// ArtifactServerApplicationLog is the artifact server application log
	// file under ArtifactServerLogDir. Upstream zot creates this as 0600;
	// zonctl reseeds it to ServiceLogFileMode so host operators can read it.
	ArtifactServerApplicationLog = ArtifactServerLogDir + "/application.log"
	// DNSLogDir is the host-visible LAN DNS (CoreDNS) log directory under
	// the shared appliance log tree.
	DNSLogDir = "/data/zon/logs/dns"
	// InferenceLogDir is the host-visible inference runtime log directory
	// under the shared appliance log tree.
	InferenceLogDir = "/data/zon/logs/inference"
	// GeoDataAPILogDir is the host-visible Geo data API log directory under
	// the shared appliance log tree.
	GeoDataAPILogDir = "/data/zon/logs/geo-data-api"
	// GeoSnapshotDir is the private host directory for Geo-Zone snapshots
	// when S3 is not configured. The Geo API owns this path as UID 10008.
	GeoSnapshotDir = "/data/zon/geo/snapshots"
	// AutomationRuntimeLogDir is the host-visible automation-runtime log
	// directory under the shared appliance log tree.
	AutomationRuntimeLogDir = "/data/zon/logs/automation-runtime"
	// InferenceModelsDir is the host-visible model-weight tree mounted into
	// the inference runtime at /models (filled by zonctl models-import).
	InferenceModelsDir = "/data/zon/inference/models"
	// BlobStorageDir backs the foundation blob-storage pod in ace-control.
	// Consumers use its S3 API and never receive this host path.
	BlobStorageDir = "/data/zon/blob-storage"
	// ControlPlaneDatabaseDataDir backs the appliance-private control-plane
	// database StatefulSet.
	// It is prepared by zonctl before Helm creates the static hostPath PV.
	ControlPlaneDatabaseDataDir = "/data/zon/controlplane-database"
	CNPGDatabaseDataDir         = "/data/zon/cnpg-postgres"
	// HostAgentLogDir is the host-visible appliance host agent log directory
	// under the shared appliance log tree.
	HostAgentLogDir   = "/data/zon/logs/host-agent"
	OfferingSvcLogDir = "/data/zon/logs/offering-svc"
	ProviderSvcLogDir = "/data/zon/logs/provider-svc"
	// HostAgentDaemonLog is the host-side daemon log file under HostAgentLogDir.
	HostAgentDaemonLog = HostAgentLogDir + "/host-agentd.log"
	// MetadataBundlesDir is the host-visible tree of extracted appliance policy
	// bundles mounted into the control-plane pod at
	// {persistence.dataDir}/metadata-bundles.
	MetadataBundlesDir = "/data/zon/metadata-bundles"
)

// OwnedDir describes one appliance-managed host directory whose ownership and
// mode zonctl must seed before Kubernetes mounts it into a pod.
type OwnedDir struct {
	CheckID string
	Path    string
	UID     int
	GID     int
	Mode    os.FileMode
}

// RetainedProviderDirs describes the node-local storage contract shared by
// server preparation and ownership diagnostics.
func RetainedProviderDirs(database, messaging, blob bool) []OwnedDir {
	var dirs []OwnedDir
	if database {
		dirs = append(dirs, OwnedDir{CheckID: "cnpg-local-volume-owned", Path: CNPGDatabaseDataDir, UID: CNPGDatabaseDirOwnerUID, GID: CNPGDatabaseDirOwnerUID, Mode: PrivateServiceDirMode})
	}
	if messaging {
		dirs = append(dirs, OwnedDir{CheckID: "nats-local-volume-owned", Path: HAMessagingDataDir, UID: MessageBrokerDirOwnerUID, GID: MessageBrokerDirOwnerUID, Mode: PrivateServiceDirMode})
	}
	if blob {
		dirs = append(dirs, OwnedDir{CheckID: "blob-local-volume-owned", Path: HABlobStorageDataDir, UID: BlobStorageDirOwnerUID, GID: ApplianceSharedFSGID, Mode: PrivateServiceDirMode})
	}
	return dirs
}

// MiniAppLogDir is the host log directory for a signed Zonapp identity.
func MiniAppLogDir(id string, uid int) OwnedDir {
	name := "mini-app-" + id
	return OwnedDir{CheckID: name + "-log-directory-owned", Path: "/data/zon/logs/" + name, UID: uid, GID: uid, Mode: ServiceLogDirMode}
}

// ApplicationLogDirs declares service-private host log mounts. Their group is
// the service's own GID, not the shared workspace group. Logs survive lifecycle
// reruns, upgrades, and rollback; preparation never truncates their contents.
func ApplicationLogDirs(offering, provider bool) []OwnedDir {
	var dirs []OwnedDir
	if offering {
		dirs = append(dirs, OwnedDir{CheckID: "offering-svc-log-directory-owned", Path: OfferingSvcLogDir, UID: OfferingSvcDirOwnerUID, GID: OfferingSvcDirOwnerUID, Mode: ServiceLogDirMode})
	}
	if provider {
		dirs = append(dirs, OwnedDir{CheckID: "provider-svc-log-directory-owned", Path: ProviderSvcLogDir, UID: ProviderSvcDirOwnerUID, GID: ProviderSvcDirOwnerUID, Mode: ServiceLogDirMode})
	}
	return dirs
}

// ServiceLogDirs returns the host-visible log directories the selected
// capability set requires. Control-plane and UI always exist; automations
// runtime, host-agent, registry logs, DNS, and
// inference logs are added only when those capabilities are enabled.
// The files capability stores objects in foundation blob-storage, so it does
// not add a dedicated host directory here.
func ServiceLogDirs(includeArtifact, includeFiles, includeDNS, includeInference bool, includeOptional ...bool) []OwnedDir {
	_ = includeFiles
	hostEnabled := len(includeOptional) == 0 || includeOptional[0]
	actionsEnabled := len(includeOptional) < 2 || includeOptional[1]
	geoEnabled := len(includeOptional) >= 3 && includeOptional[2]
	dirs := []OwnedDir{
		{
			CheckID: "api-server-log-directory-owned",
			Path:    APIServerLogDir,
			UID:     ControlPlaneDirOwnerUID,
			GID:     ApplianceSharedFSGID,
			Mode:    ServiceLogDirMode,
		},
		{
			CheckID: "ui-log-directory-owned",
			Path:    UILogDir,
			UID:     UIDirOwnerUID,
			GID:     ApplianceSharedFSGID,
			Mode:    ServiceLogDirMode,
		},
	}
	if actionsEnabled {
		dirs = append(dirs, OwnedDir{
			CheckID: "automation-runtime-log-directory-owned",
			Path:    AutomationRuntimeLogDir,
			UID:     AutomationRuntimeDirOwnerUID,
			GID:     ApplianceSharedFSGID,
			Mode:    ServiceLogDirMode,
		})
	}
	if hostEnabled {
		dirs = append(dirs, OwnedDir{
			CheckID: "host-agent-log-directory-owned",
			Path:    HostAgentLogDir,
			UID:     HostAgentDirOwnerUID,
			GID:     ApplianceSharedFSGID,
			Mode:    ServiceLogDirMode,
		})
	}
	if includeArtifact {
		dirs = append(dirs, OwnedDir{
			CheckID: "artifactserver-log-directory-owned",
			Path:    ArtifactServerLogDir,
			UID:     RegistryDirOwnerUID,
			GID:     ApplianceSharedFSGID,
			Mode:    ServiceLogDirMode,
		})
	}
	if includeDNS {
		dirs = append(dirs, OwnedDir{
			CheckID: "dns-log-directory-owned",
			Path:    DNSLogDir,
			UID:     DNSDirOwnerUID,
			GID:     ApplianceSharedFSGID,
			Mode:    ServiceLogDirMode,
		})
	}
	if includeInference {
		dirs = append(dirs, OwnedDir{
			CheckID: "inference-log-directory-owned",
			Path:    InferenceLogDir,
			UID:     InferenceDirOwnerUID,
			GID:     ApplianceSharedFSGID,
			Mode:    ServiceLogDirMode,
		})
	}
	if geoEnabled {
		dirs = append(dirs, OwnedDir{
			CheckID: "geo-data-api-log-directory-owned",
			Path:    GeoDataAPILogDir,
			UID:     GeoDataAPIDirOwnerUID,
			GID:     ApplianceSharedFSGID,
			Mode:    ServiceLogDirMode,
		})
	}
	return dirs
}

// GeoSnapshotDirs returns the private local snapshot directory used when
// Geo is enabled and S3 is not the configured snapshot target.
func GeoSnapshotDirs(geoEnabled bool) []OwnedDir {
	if !geoEnabled {
		return nil
	}
	return []OwnedDir{{
		CheckID: "geo-snapshot-directory-owned",
		Path:    GeoSnapshotDir,
		UID:     GeoDataAPIDirOwnerUID,
		GID:     GeoDataAPIDirOwnerUID,
		Mode:    PrivateServiceDirMode,
	}}
}

// ServiceLogFiles returns host-visible log files that zonctl must seed (or
// re-chmod) in addition to ServiceLogDirs. Today this is only the artifact
// server's application.log, which upstream creates as 0600.
func ServiceLogFiles(includeArtifact, _ bool, includeHost ...bool) []OwnedDir {
	hostEnabled := len(includeHost) == 0 || includeHost[0]
	files := []OwnedDir(nil)
	if hostEnabled {
		files = append(files, OwnedDir{
			CheckID: "host-agent-daemon-log-readable",
			Path:    HostAgentDaemonLog,
			UID:     0,
			GID:     ApplianceSharedFSGID,
			Mode:    ServiceLogFileMode,
		})
	}
	if !includeArtifact {
		return files
	}
	files = append(files, OwnedDir{
		CheckID: "artifactserver-application-log-readable",
		Path:    ArtifactServerApplicationLog,
		UID:     RegistryDirOwnerUID,
		GID:     ApplianceSharedFSGID,
		Mode:    ServiceLogFileMode,
	})
	return files
}

// WorkspaceDirMode is deliberately world-readable and world-writable
// (not just group-writable via ApplianceSharedFSGID). An operator needs
// to be able to inspect — and, at their own risk, edit — cloned
// workspace content from a normal host login, not just from a process
// that happens to carry the shared fsGroup. This is a real widening of
// who can touch this one directory tree; it's confined to workspace
// storage and isn't the default posture for any other appliance-managed
// path.
//
// os.ModeSetgid is layered on top so every file or directory created
// under this tree — by a workflow pod, by an operator, or by an
// external rsync/scp push from a different device entirely — inherits
// group ApplianceSharedFSGID automatically, regardless of the creating
// process's own primary group. (Note: os.FileMode's setgid bit is the
// distinct os.ModeSetgid flag, not the raw octal 02000 Unix mode_t
// uses — combining it with plain octal here would silently do nothing.)
// The 0777 permission bits alone only govern who may create entries in
// the directory itself; they say nothing about the group ownership new
// entries get, and the appliance has no control over the umask of a
// remote rsync/scp session. Setgid is the one lever available on the
// receiving end to keep new content consistently group-accessible no
// matter which account wrote it.
const WorkspaceDirMode = os.FileMode(0o777) | os.ModeSetgid

// ChownFunc matches os.Chown's signature so tests can inject a fake
// instead of requiring the test process to run as root (arbitrary chown
// targets require root/CAP_CHOWN).
type ChownFunc func(path string, uid, gid int) error

// EnsureOwnedDir creates path (and any missing parents) if needed, and
// makes sure it is owned uid:gid with mode perm — fixing ownership and
// mode even if the directory already existed with the wrong owner, since
// that is exactly the state a host affected by the fsGroup gap this
// package exists to close is in.
func EnsureOwnedDir(path string, uid, gid int, perm os.FileMode, chown ChownFunc) error {
	if err := os.MkdirAll(path, perm); err != nil {
		return fmt.Errorf("hostdirs: create %s: %w", path, err)
	}
	if err := os.Chmod(path, perm); err != nil {
		return fmt.Errorf("hostdirs: chmod %s: %w", path, err)
	}
	if err := chown(path, uid, gid); err != nil {
		return fmt.Errorf("hostdirs: chown %s to %d:%d: %w", path, uid, gid, err)
	}
	return nil
}

// EnsureOwnedFile creates an empty file at path if missing, then forces
// ownership and mode. Used for operator-facing log files that an upstream
// process may create with a too-restrictive mode (for example zot 0600).
func EnsureOwnedFile(path string, uid, gid int, perm os.FileMode, chown ChownFunc) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDONLY, perm)
	if err != nil {
		return fmt.Errorf("hostdirs: create %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("hostdirs: close %s: %w", path, err)
	}
	if err := os.Chmod(path, perm); err != nil {
		return fmt.Errorf("hostdirs: chmod %s: %w", path, err)
	}
	if err := chown(path, uid, gid); err != nil {
		return fmt.Errorf("hostdirs: chown %s to %d:%d: %w", path, uid, gid, err)
	}
	return nil
}
