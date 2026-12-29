// Package deploymentconfig contains the non-secret install-time workload policy.
package deploymentconfig

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"regexp"
	"strconv"
	"strings"
)

const DefaultProfile = "single-node-postgres-v1"
const CNPGProfile = "cnpg-postgres-v1"
const CNPGK3sVersion = "v1.36.8+k3s1"
const CNPGStorageClass = "zon-local-ha"

// Config is independent of product capabilities. A release supplies the chart
// defaults; the operator supplies only the overrides it intends to apply.
// A nil Config preserves the existing deployment contract.
type Config struct {
	Profile     string              `json:"profile,omitempty"`
	Environment string              `json:"environment,omitempty"`
	Database    *Database           `json:"database,omitempty"`
	Workloads   map[string]Workload `json:"workloads,omitempty"`
}

type Database struct {
	StorageClass string `json:"storage_class,omitempty"`
	StorageSize  string `json:"storage_size,omitempty"`
}

func (c *Config) UsesCNPG() bool {
	return c != nil && c.Profile == CNPGProfile
}

func (c *Config) DatabaseStorageSize() string {
	if c != nil && c.Database != nil && c.Database.StorageSize != "" {
		return c.Database.StorageSize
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
	if c.Environment != "" && c.Environment != "lan" && c.Environment != "aws" {
		return fmt.Errorf("deployment config: environment must be lan or aws")
	}
	if c.UsesCNPG() {
		if c.Environment != "" && c.Environment != "lan" {
			return fmt.Errorf("deployment config: CNPG candidate currently supports LAN storage")
		}
		if c.Database != nil && c.Database.StorageClass != "" && c.Database.StorageClass != CNPGStorageClass {
			return fmt.Errorf("deployment config: CNPG candidate requires storage class %s", CNPGStorageClass)
		}
		if _, err := quantity(Quantity(c.DatabaseStorageSize()), storageQuantity, map[string]uint64{"Gi": 1 << 30}); err != nil {
			return fmt.Errorf("deployment config: database storage_size must be a positive Gi quantity")
		}
	} else if c.Database != nil {
		return fmt.Errorf("deployment config: database options require %s", CNPGProfile)
	}
	for name, workload := range c.Workloads {
		if strings.TrimSpace(name) == "" {
			return fmt.Errorf("deployment config: workload ID is required")
		}
		// The existing product is still qualified for singleton application
		// workloads. Chart values carry the same guard until each workload's
		// shared-state and placement contract is qualified.
		if workload.Replicas != nil && *workload.Replicas != 1 {
			return fmt.Errorf("deployment config: workload %q currently supports one replica", name)
		}
		if workload.Resources != nil {
			if err := workload.Resources.validate(); err != nil {
				return fmt.Errorf("deployment config: workload %q: %w", name, err)
			}
		}
	}
	return nil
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
