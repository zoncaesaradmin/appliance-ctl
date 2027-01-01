// Package deploymentconfig contains the non-secret install-time workload policy.
package deploymentconfig

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/zoncaesaradmin/appliance-ctl/internal/clustertopology"
)

const DefaultProfile = "single-node-postgres-v1"
const CNPGProfile = "cnpg-postgres-v1"
const CNPGK3sVersion = "v1.36.8+k3s1"
const CNPGStorageClass = "zon-local-ha"
const MessagingStorageClass = "zon-nats-ha"
const BlobStorageClass = "zon-blob-ha"

// Config is independent of product capabilities. A release supplies the chart
// defaults; the operator supplies only the overrides it intends to apply.
// A nil Config preserves the existing deployment contract.
type Config struct {
	Profile      string              `json:"profile,omitempty"`
	Availability string              `json:"availability,omitempty"`
	Ingress      *Ingress            `json:"ingress,omitempty"`
	Environment  string              `json:"environment,omitempty"`
	Database     *Database           `json:"database,omitempty"`
	Messaging    *Infrastructure     `json:"messaging,omitempty"`
	BlobStorage  *Infrastructure     `json:"blob_storage,omitempty"`
	Workloads    map[string]Workload `json:"workloads,omitempty"`
}

// Ingress is independent of the selected database and product profile.
type Ingress struct {
	Replicas     *int   `json:"replicas,omitempty"`
	LANVIP       string `json:"lan_vip,omitempty"`
	LANInterface string `json:"lan_interface,omitempty"`
}

func (c *Config) LANIngressVIP() string {
	if c == nil || c.Ingress == nil {
		return ""
	}
	return c.Ingress.LANVIP
}
func (c *Config) LANIngressInterface() string {
	if c == nil || c.Ingress == nil {
		return ""
	}
	return c.Ingress.LANInterface
}

func (c *Config) UsesHAAvailability() bool {
	return c != nil && c.Availability == "ha"
}

// IngressReplicas derives the HA default from the verified server inventory.
// The explicit override supports an incremental ingress-only rollout.
func (c *Config) IngressReplicas(nodes int) int {
	if c != nil && c.Ingress != nil && c.Ingress.Replicas != nil {
		return *c.Ingress.Replicas
	}
	if c.UsesHAAvailability() {
		return nodes
	}
	return 1
}

// GeoSnapshotPolicy records the selected snapshot target without credentials.
// Existing receipts may omit it; upgrades inspect the live Geo Deployment.
type GeoSnapshotPolicy struct {
	Enabled           bool   `json:"enabled"`
	Managed           bool   `json:"managed,omitempty"`
	Consumer          bool   `json:"consumer,omitempty"`
	SyncInterval      string `json:"syncInterval,omitempty"`
	Endpoint          string `json:"endpoint"`
	Bucket            string `json:"bucket"`
	Region            string `json:"region"`
	Prefix            string `json:"prefix"`
	CredentialsSecret string `json:"credentialsSecret"`
}

type Database struct {
	StorageClass string `json:"storage_class,omitempty"`
	StorageSize  string `json:"storage_size,omitempty"`
}

// Infrastructure selects a stateful provider layout and capacity per member.
// The verified inventory determines membership and replication.
type Infrastructure struct {
	Mode        string `json:"mode"`
	StorageSize string `json:"storage_size,omitempty"`
}

func (c *Config) UsesClusteredMessaging() bool {
	return c != nil && c.Messaging != nil && c.Messaging.Mode == "clustered"
}
func (c *Config) UsesDistributedBlob() bool {
	return c != nil && c.BlobStorage != nil && c.BlobStorage.Mode == "distributed"
}

// Retained storage is selected by the provider policy, independently of its
// replication mode. Both standalone and replicated providers use the same layout.
func (c *Config) UsesRetainedMessaging() bool {
	return c != nil && c.Messaging != nil
}
func (c *Config) UsesRetainedBlob() bool {
	return c != nil && c.BlobStorage != nil
}

// UsesInventoryPlacement indicates that application state is externalized to
// the common providers, making every enrolled server eligible for scheduling.
func (c *Config) UsesInventoryPlacement() bool {
	return c.UsesCNPG() && c.UsesRetainedBlob()
}
func (c *Config) MessagingReplicas(nodes int) int {
	if c.UsesClusteredMessaging() {
		return nodes
	}
	return 1
}
func (c *Config) BlobReplicas(nodes int) int {
	if c.UsesDistributedBlob() {
		return nodes
	}
	return 1
}

// RedundantReplicas selects the minimum count for surviving one server loss,
// bounded by the enrolled inventory.
func RedundantReplicas(nodes int) int {
	return min(2, nodes)
}

func (c *Config) MessagingStorageSize() string {
	if c.UsesRetainedMessaging() && c.Messaging.StorageSize != "" {
		return c.Messaging.StorageSize
	}
	return "2Gi"
}
func (c *Config) BlobStorageSize() string {
	if c.UsesRetainedBlob() {
		if c.BlobStorage.StorageSize != "" {
			return c.BlobStorage.StorageSize
		}
		if !c.UsesDistributedBlob() {
			return "8Gi"
		}
	}
	return "100Gi"
}

// InfrastructurePolicy binds the retained storage layout to a staged node.
func (c *Config) InfrastructurePolicy() string {
	var parts []string
	if c.UsesRetainedMessaging() {
		parts = append(parts, "nats:"+c.MessagingStorageSize())
	}
	if c.UsesRetainedBlob() {
		parts = append(parts, "blob:"+c.BlobStorageSize())
	}
	return strings.Join(parts, ",")
}

func (c *Config) UsesCNPG() bool {
	return c != nil && c.Profile == CNPGProfile
}

func (c *Config) DatabaseStorageSize() string {
	if c != nil && c.Database != nil && c.Database.StorageSize != "" {
		return c.Database.StorageSize
	}
	// The standard retained-provider preset fits the foundation disk baseline.
	// Older provider receipts retain their existing implicit capacity.
	if c.UsesRetainedBlob() && !c.UsesDistributedBlob() && c.UsesRetainedMessaging() && !c.UsesClusteredMessaging() {
		return "8Gi"
	}
	return "24Gi"
}

type Workload struct {
	Replicas  *int       `json:"replicas,omitempty"`
	Resources *Resources `json:"resources,omitempty"`
}

type Resources struct {
	Requests ResourcePair `json:"requests"`
	Limits   ResourcePair `json:"limits"`
}

type ResourcePair struct {
	CPU    Quantity `json:"cpu"`
	Memory Quantity `json:"memory"`
}

// Quantity accepts a string or integer from the install YAML/JSON. It is
// emitted as a quoted Kubernetes quantity when passed to Helm.
type Quantity string

func (q *Quantity) UnmarshalJSON(data []byte) error {
	var value string
	if err := json.Unmarshal(data, &value); err == nil && value != "" {
		*q = Quantity(value)
		return nil
	}
	var number json.Number
	if err := json.Unmarshal(data, &number); err != nil || number == "" {
		return fmt.Errorf("resource quantity must be a string or number")
	}
	*q = Quantity(number)
	return nil
}

// Parse accepts the non-secret configuration object passed by the coordinator.
// Unknown fields are rejected, including unimplemented infrastructure modes.
func Parse(raw string) (*Config, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	if len(raw) > 64*1024 {
		return nil, fmt.Errorf("deployment config exceeds 64 KiB")
	}
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	var config *Config
	if err := decoder.Decode(&config); err != nil {
		return nil, fmt.Errorf("deployment config: %w", err)
	}
	if config == nil {
		return nil, fmt.Errorf("deployment config must be an object")
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("deployment config must contain one object")
	}
	if err := config.Validate(); err != nil {
		return nil, err
	}
	return config, nil
}

// Validate only accepts the currently qualified provider contract. The future
// HA policy needs its own signed operator/operand inputs; requesting it must
// not silently deploy the singleton database.
func (c *Config) Validate() error {
	if c == nil {
		return nil
	}
	if c.Profile != "" && c.Profile != DefaultProfile && c.Profile != CNPGProfile {
		return fmt.Errorf("deployment config: profile %q is not supported by this release; available profiles: %s, %s", c.Profile, DefaultProfile, CNPGProfile)
	}
	if c.Availability != "" && c.Availability != "standard" && c.Availability != "ha" {
		return fmt.Errorf("deployment config: availability must be standard or ha")
	}
	if c.UsesHAAvailability() && !(c.UsesCNPG() && c.UsesClusteredMessaging() && c.UsesDistributedBlob()) {
		return fmt.Errorf("deployment config: HA availability requires CNPG, clustered messaging, and distributed blob storage")
	}
	if c.Ingress != nil && c.Ingress.Replicas != nil && (*c.Ingress.Replicas < 1 || *c.Ingress.Replicas > clustertopology.MaxEmbeddedEtcdV1Servers) {
		return fmt.Errorf("deployment config: ingress replicas must be from 1 to %d", clustertopology.MaxEmbeddedEtcdV1Servers)
	}
	if c.LANIngressVIP() != "" {
		addr, err := netip.ParseAddr(c.LANIngressVIP())
		if err != nil || !addr.Is4() || !addr.IsGlobalUnicast() || addr.String() != c.LANIngressVIP() {
			return fmt.Errorf("deployment config: ingress lan_vip must be a reserved unicast IPv4 address")
		}
		if c.Environment != "" && c.Environment != "lan" {
			return fmt.Errorf("deployment config: lan_vip is only supported on a LAN inventory")
		}
	}
	if c.LANIngressInterface() != "" && (c.LANIngressVIP() == "" || !regexp.MustCompile(`^[a-zA-Z0-9_.:-]{1,15}$`).MatchString(c.LANIngressInterface())) {
		return fmt.Errorf("deployment config: lan_interface requires a LAN VIP and a valid interface name")
	}
	if c.Environment != "" && c.Environment != "lan" && c.Environment != "aws" {
		return fmt.Errorf("deployment config: environment must be lan or aws")
	}
	if c.UsesCNPG() {
		if c.Database != nil && c.Database.StorageClass != "" && c.Database.StorageClass != CNPGStorageClass {
			return fmt.Errorf("deployment config: CNPG candidate requires storage class %s", CNPGStorageClass)
		}
		if _, err := quantity(Quantity(c.DatabaseStorageSize()), storageQuantity, map[string]uint64{"Gi": 1 << 30}); err != nil {
			return fmt.Errorf("deployment config: database storage_size must be a positive Gi quantity")
		}
	} else if c.Database != nil {
		return fmt.Errorf("deployment config: database options require %s", CNPGProfile)
	}
	for _, provider := range []struct {
		name, mode, size string
		config           *Infrastructure
	}{
		{"messaging", "clustered", c.MessagingStorageSize(), c.Messaging},
		{"blob_storage", "distributed", c.BlobStorageSize(), c.BlobStorage},
	} {
		if provider.config == nil {
			continue
		}
		if !c.UsesCNPG() || (provider.config.Mode != provider.mode && provider.config.Mode != "standalone") {
			return fmt.Errorf("deployment config: %s requires mode standalone or %s with %s", provider.name, provider.mode, CNPGProfile)
		}
		if _, err := quantity(Quantity(provider.size), storageQuantity, map[string]uint64{"Gi": 1 << 30}); err != nil {
			return fmt.Errorf("deployment config: %s storage_size must be a positive Gi quantity", provider.name)
		}
	}
	if c.Replicas("automation-runtime") > 1 && !c.UsesDistributedBlob() {
		return fmt.Errorf("deployment config: multiple automation runtime replicas require distributed blob storage")
	}
	if c.Replicas("channel-integration") > 1 && !c.UsesClusteredMessaging() {
		return fmt.Errorf("deployment config: multiple channel integration replicas require clustered messaging")
	}
	if c.Replicas("controlplane") > 1 && !(c.UsesClusteredMessaging() && c.UsesDistributedBlob()) {
		return fmt.Errorf("deployment config: multiple controlplane replicas require clustered messaging and distributed blob storage")
	}
	for name, workload := range c.Workloads {
		if strings.TrimSpace(name) == "" {
			return fmt.Errorf("deployment config: workload ID is required")
		}
		if workload.Replicas != nil {
			limit := 1
			if c.UsesCNPG() && scalableWorkload(name) {
				limit = clustertopology.MaxEmbeddedEtcdV1Servers
			}
			if *workload.Replicas < 1 || *workload.Replicas > limit {
				return fmt.Errorf("deployment config: workload %q supports 1 to %d replicas for the selected deployment profile", name, limit)
			}
		}
		if workload.Resources != nil {
			if err := workload.Resources.validate(); err != nil {
				return fmt.Errorf("deployment config: workload %q: %w", name, err)
			}
		}
	}
	return nil
}

// scalableWorkload is the currently qualified application HA set. Keep it in
// sync with the signed chart and installed-state schemas.
func scalableWorkload(name string) bool {
	switch name {
	case "controlplane", "ui-server", "auth-service", "application-identity", "provider-svc", "offering-svc", "geo-data-api", "channel-integration", "automation-runtime":
		return true
	default:
		return false
	}
}

func (c *Config) Replicas(name string) int {
	if c != nil && c.Workloads[name].Replicas != nil {
		return *c.Workloads[name].Replicas
	}
	if scalableWorkload(name) {
		return c.DefaultApplicationReplicas()
	}
	return 1
}

// DefaultApplicationReplicas is shared by the platform and managed Zonapps.
func (c *Config) DefaultApplicationReplicas() int {
	if c.UsesHAAvailability() {
		return RedundantReplicas(clustertopology.MaxEmbeddedEtcdV1Servers)
	}
	return 1
}

func (c *Config) ValidateReplicaCapacity(nodes int) error {
	if c == nil {
		return nil
	}
	if c.UsesHAAvailability() && (!clustertopology.QualifiedServerCount(nodes) || nodes < 3) {
		return fmt.Errorf("deployment config: HA availability requires a qualified inventory with quorum redundancy")
	}
	if c.IngressReplicas(nodes) > nodes {
		return fmt.Errorf("deployment config: ingress requests %d replicas but the inventory has %d servers", c.IngressReplicas(nodes), nodes)
	}
	if (c.UsesClusteredMessaging() || c.UsesDistributedBlob()) && (!clustertopology.QualifiedServerCount(nodes) || nodes < 3) {
		return fmt.Errorf("deployment config: clustered infrastructure requires a qualified inventory with quorum redundancy")
	}
	for name := range c.Workloads {
		if c.Replicas(name) > nodes {
			return fmt.Errorf("deployment config: workload %q requests %d replicas but the inventory has %d servers", name, c.Replicas(name), nodes)
		}
	}
	return nil
}

func (c *Config) UsesMultipleReplicas() bool {
	if c == nil {
		return false
	}
	if c.UsesHAAvailability() {
		return true
	}
	for name := range c.Workloads {
		if c.Replicas(name) > 1 {
			return true
		}
	}
	return false
}

var storageQuantity = regexp.MustCompile(`^([1-9][0-9]*)(Gi)$`)
var cpuQuantity = regexp.MustCompile(`^([1-9][0-9]*)(m)?$`)
var memoryQuantity = regexp.MustCompile(`^([1-9][0-9]*)(Ki|Mi|Gi)$`)

// validate supports explicit positive millicores/whole CPU cores and binary
// memory quantities. Requiring a request and limit for both resources avoids
// accepting an override whose safety depends on unknown chart-default values.
func (r Resources) validate() error {
	cpuRequest, err := quantity(r.Requests.CPU, cpuQuantity, map[string]uint64{"": 1000, "m": 1})
	if err != nil {
		return fmt.Errorf("CPU request: %w", err)
	}
	cpuLimit, err := quantity(r.Limits.CPU, cpuQuantity, map[string]uint64{"": 1000, "m": 1})
	if err != nil {
		return fmt.Errorf("CPU limit: %w", err)
	}
	memoryUnits := map[string]uint64{"Ki": 1, "Mi": 1024, "Gi": 1024 * 1024}
	memoryRequest, err := quantity(r.Requests.Memory, memoryQuantity, memoryUnits)
	if err != nil {
		return fmt.Errorf("memory request: %w", err)
	}
	memoryLimit, err := quantity(r.Limits.Memory, memoryQuantity, memoryUnits)
	if err != nil {
		return fmt.Errorf("memory limit: %w", err)
	}
	if cpuRequest > cpuLimit || memoryRequest > memoryLimit {
		return fmt.Errorf("resource requests must not exceed limits")
	}
	return nil
}

func quantity(raw Quantity, pattern *regexp.Regexp, units map[string]uint64) (uint64, error) {
	parts := pattern.FindStringSubmatch(string(raw))
	if len(parts) != 3 {
		return 0, fmt.Errorf("invalid positive resource quantity %q", raw)
	}
	number, err := strconv.ParseUint(parts[1], 10, 64)
	factor := units[parts[2]]
	if err != nil || factor == 0 || number > math.MaxUint64/factor {
		return 0, fmt.Errorf("resource quantity %q is out of range", raw)
	}
	return number * factor, nil
}

// ValidateInfrastructureTransition permits only additive provider migrations.
// Layout reversal or changing an already-allocated volume requires a separate
// data-placement operation.
func ValidateInfrastructureTransition(previous, target *Config) error {
	if (previous.UsesRetainedMessaging() && target.UsesRetainedMessaging() && previous.UsesClusteredMessaging() != target.UsesClusteredMessaging()) ||
		(previous.UsesRetainedBlob() && target.UsesRetainedBlob() && previous.UsesDistributedBlob() != target.UsesDistributedBlob()) {
		return fmt.Errorf("changing retained provider membership requires a verified logical recovery")
	}
	if (previous != nil && !previous.UsesRetainedMessaging() && target.UsesRetainedMessaging() && !target.UsesClusteredMessaging()) ||
		(previous != nil && !previous.UsesRetainedBlob() && target.UsesRetainedBlob() && !target.UsesDistributedBlob()) {
		return fmt.Errorf("changing provider storage layout requires a verified logical recovery")
	}
	if previous.InfrastructurePolicy() == target.InfrastructurePolicy() {
		return nil
	}
	if !previous.UsesCNPG() || !target.UsesCNPG() {
		return fmt.Errorf("infrastructure migration requires an existing CNPG installation")
	}
	return ValidateNodeInfrastructureTransition(previous.InfrastructurePolicy(), target.InfrastructurePolicy())
}

func ValidateNodeInfrastructureTransition(previous, target string) error {
	merged, err := MergePreparedInfrastructurePolicy(previous, target)
	if err != nil {
		return err
	}
	if merged != target {
		return fmt.Errorf("infrastructure migration cannot remove a retained volume (%s)", previous)
	}
	return nil
}

// MergePreparedInfrastructurePolicy records volumes independently of the live
// provider selection. A failed upgrade may have prepared extra empty volumes;
// a later request can reuse them, but cannot silently resize them.
func MergePreparedInfrastructurePolicy(prepared, requested string) (string, error) {
	volumes := map[string]string{}
	for _, policy := range []string{prepared, requested} {
		seen := map[string]bool{}
		for _, entry := range strings.Split(policy, ",") {
			if entry == "" && policy == "" {
				continue
			}
			name, size, ok := strings.Cut(entry, ":")
			if !ok || (name != "nats" && name != "blob") || size == "" || seen[name] {
				return "", fmt.Errorf("invalid prepared infrastructure policy %q", policy)
			}
			if _, err := quantity(Quantity(size), storageQuantity, map[string]uint64{"Gi": 1 << 30}); err != nil {
				return "", fmt.Errorf("invalid prepared infrastructure volume size %q", size)
			}
			seen[name] = true
			if previous, exists := volumes[name]; exists && previous != size {
				return "", fmt.Errorf("infrastructure migration cannot resize prepared volume %s:%s", name, previous)
			}
			volumes[name] = size
		}
	}
	var merged []string
	for _, name := range []string{"nats", "blob"} {
		if size, exists := volumes[name]; exists {
			merged = append(merged, name+":"+size)
		}
	}
	return strings.Join(merged, ","), nil
}
