package install

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/zoncaesaradmin/appliance-ctl/internal/cli"
	"github.com/zoncaesaradmin/appliance-ctl/internal/productconfig"
)

type brokerGroup struct {
	Leader   string `json:"leader"`
	Replicas []struct {
		Name    string `json:"name"`
		Current bool   `json:"current"`
		Offline bool   `json:"offline"`
	} `json:"replicas"`
}

type brokerAsset struct {
	Name      string        `json:"name"`
	Cluster   *brokerGroup  `json:"cluster"`
	Consumers []brokerAsset `json:"consumer_detail"`
}

// brokerReplicationCurrent is a read-only gate before another server can be
// restarted. The pinned Alpine broker contains BusyBox wget, letting zonctl
// read its monitor on loopback without opening the monitor to other workloads.
func brokerReplicationCurrent(ctx context.Context, run cli.Runner, kubeconfig string, replicas int) error {
	if replicas <= 1 {
		return nil
	}
	type assetKey struct{ Account, Stream, Consumer string }
	observed := map[assetKey]string{}
	expectedMembers := map[string]bool{}
	for i := 0; i < replicas; i++ {
		expectedMembers[fmt.Sprintf("message-broker-%d", i)] = true
	}
	leaders := map[assetKey]bool{}
	checkGroup := func(name string, key assetKey, g *brokerGroup, expected int) error {
		if g == nil || !expectedMembers[g.Leader] {
			return fmt.Errorf("JetStream group %v has no leader", key)
		}
		if prior, exists := observed[key]; exists && prior != g.Leader {
			return fmt.Errorf("JetStream group %v has inconsistent leader observations", key)
		}
		observed[key] = g.Leader
		if g.Leader != name {
			return nil
		}
		if leaders[key] {
			return fmt.Errorf("JetStream group %v has competing leader observations", key)
		}
		leaders[key] = true
		if expected > 0 && len(g.Replicas)+1 != expected {
			return fmt.Errorf("JetStream group %v has incomplete membership", key)
		}
		seen := map[string]bool{name: true}
		for _, peer := range g.Replicas {
			if !expectedMembers[peer.Name] || seen[peer.Name] || !peer.Current || peer.Offline {
				return fmt.Errorf("JetStream group %v replica %s is not current", key, peer.Name)
			}
			seen[peer.Name] = true
		}
		return nil
	}
	for i := 0; i < replicas; i++ {
		name := fmt.Sprintf("message-broker-%d", i)
		args := []string{"--kubeconfig", kubeconfig, "-n", productconfig.InfrastructureNamespace, "exec", name, "-c", "nats", "--", "wget", "-qO-"}
		if _, err := run(ctx, "kubectl", append(args, "http://127.0.0.1:8222/healthz")...); err != nil {
			return fmt.Errorf("JetStream full health on %s: %w", name, err)
		}
		output, err := run(ctx, "kubectl", append(args, "http://127.0.0.1:8222/jsz?accounts=true&streams=true&consumers=true")...)
		if err != nil {
			return err
		}
		var js struct {
			ID       string `json:"server_id"`
			Disabled bool   `json:"disabled"`
			Streams  int    `json:"streams"`
			Meta     *struct {
				brokerGroup
				Size int `json:"cluster_size"`
			} `json:"meta_cluster"`
			Accounts []struct {
				ID      string        `json:"id"`
				Streams []brokerAsset `json:"stream_detail"`
			} `json:"account_details"`
		}
		if err := json.Unmarshal([]byte(output), &js); err != nil {
			return fmt.Errorf("decode JetStream replication on %s: %w", name, err)
		}
		if js.ID == "" || js.Disabled || js.Meta == nil || js.Meta.Size != replicas {
			return fmt.Errorf("JetStream metadata membership on %s is incomplete", name)
		}
		if err := checkGroup(name, assetKey{}, &js.Meta.brokerGroup, replicas); err != nil {
			return err
		}
		streams := 0
		for _, account := range js.Accounts {
			for _, stream := range account.Streams {
				streams++
				if err := checkGroup(name, assetKey{Account: account.ID, Stream: stream.Name}, stream.Cluster, 0); err != nil {
					return err
				}
				for _, consumer := range stream.Consumers {
					if err := checkGroup(name, assetKey{account.ID, stream.Name, consumer.Name}, consumer.Cluster, 0); err != nil {
						return err
					}
				}
			}
		}
		if streams != js.Streams {
			return fmt.Errorf("JetStream stream inventory on %s is incomplete", name)
		}
	}
	for key := range observed {
		if !leaders[key] {
			return fmt.Errorf("JetStream group %v leader was not observed", key)
		}
	}
	return nil
}
