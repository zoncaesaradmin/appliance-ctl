package install

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"regexp"

	"github.com/zoncaesaradmin/appliance-ctl/internal/cli"
	"github.com/zoncaesaradmin/appliance-ctl/internal/clustertopology"
	"github.com/zoncaesaradmin/appliance-ctl/internal/deploymentconfig"
)

var vipImageReference = regexp.MustCompile(`^registry\.local/kube-vip@sha256:[0-9a-f]{64}$`)

// SelectLANIngress validates the signed image and local L2 placement before
// an enrolled node is prepared. No IP allocation occurs during preflight.
func SelectLANIngress(ctx context.Context, resolved *Resolved, config *deploymentconfig.Config, inventory clustertopology.Inventory, nodeName string) error {
	if config.LANIngressVIP() == "" {
		return nil
	}
	if len(inventory.Nodes) == 0 {
		return fmt.Errorf("LAN ingress VIP requires a verified server inventory")
	}
	if resolved.Compatibility.DeploymentTopology != clustertopology.EmbeddedEtcdV1 {
		return fmt.Errorf("LAN ingress VIP requires the signed embedded-etcd candidate")
	}
	for _, image := range resolved.OCIImages {
		if vipImageReference.MatchString(image.Name) {
			if resolved.LANVIPImageReference != "" {
				return fmt.Errorf("signed release contains multiple LAN VIP images")
			}
			resolved.LANVIPImageReference = image.Name
		}
	}
	if resolved.LANVIPImageReference == "" {
		return fmt.Errorf("LAN ingress VIP requires the signed kube-vip image")
	}
	vip, err := netip.ParseAddr(config.LANIngressVIP())
	if err != nil || !vip.Is4() {
		return fmt.Errorf("invalid LAN ingress VIP")
	}
	var nodeIP netip.Addr
	for _, node := range inventory.Nodes {
		if node.Address == vip.String() {
			return fmt.Errorf("LAN ingress VIP overlaps an enrolled server address")
		}
		if node.Name == nodeName {
			nodeIP = netip.MustParseAddr(node.Address)
		}
	}
	// Verify the interface on each host rather than assuming eth0 or a fixed
	// network. A named interface is optional for networks without a default
	// route or where the default route is on a different interface.
	interfaceName, err := interfaceForLANVIP(nodeIP, vip, config.LANIngressInterface())
	if err != nil {
		return err
	}
	if config.LANIngressInterface() == "" {
		output, err := cli.Exec(ctx, "ip", "-j", "-4", "route", "show", "default")
		if err != nil {
			return fmt.Errorf("LAN VIP: inspect default interface: %w", err)
		}
		var routes []struct{ Dev string }
		if err := json.Unmarshal([]byte(output), &routes); err != nil {
			return err
		}
		if len(routes) != 1 || routes[0].Dev != interfaceName {
			return fmt.Errorf("LAN VIP: specify ingress.lan_interface for this network (expected %s)", interfaceName)
		}
	}
	return nil
}

func interfaceForLANVIP(nodeIP, vip netip.Addr, requested string) (string, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return "", err
	}
	for _, iface := range interfaces {
		if requested != "" && iface.Name != requested {
			continue
		}
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			return "", err
		}
		for _, addr := range addrs {
			prefix, err := netip.ParsePrefix(addr.String())
			if err == nil && validLANVIPSubnet(prefix, nodeIP, vip) {
				return iface.Name, nil
			}
		}
	}
	return "", fmt.Errorf("LAN VIP %s is not a usable reserved address on the enrolled node's local subnet", vip)
}

func validLANVIPSubnet(prefix netip.Prefix, nodeIP, vip netip.Addr) bool {
	if !prefix.Addr().Is4() || !vip.Is4() || prefix.Addr() != nodeIP || prefix.Bits() >= 31 ||
		!prefix.Contains(vip) || vip == nodeIP || vip == prefix.Masked().Addr() {
		return false
	}
	ipBytes := vip.As4()
	networkBytes := prefix.Masked().Addr().As4()
	hostMask := ^uint32(0) >> prefix.Bits()
	return binary.BigEndian.Uint32(ipBytes[:]) != binary.BigEndian.Uint32(networkBytes[:])|hostMask
}
