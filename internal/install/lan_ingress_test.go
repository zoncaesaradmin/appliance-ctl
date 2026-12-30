package install

import (
	"net/netip"
	"testing"
)

func TestLANVIPUsableSubnet(t *testing.T) {
	for _, tc := range []struct {
		name, prefix, node, vip string
		want                    bool
	}{
		{"usable", "192.0.2.10/24", "192.0.2.10", "192.0.2.100", true},
		{"node", "192.0.2.10/24", "192.0.2.10", "192.0.2.10", false},
		{"network", "192.0.2.10/24", "192.0.2.10", "192.0.2.0", false},
		{"broadcast", "192.0.2.10/24", "192.0.2.10", "192.0.2.255", false},
		{"different subnet", "192.0.2.10/24", "192.0.2.10", "198.51.100.100", false},
		{"wrong interface", "192.0.2.11/24", "192.0.2.10", "192.0.2.100", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := validLANVIPSubnet(netip.MustParsePrefix(tc.prefix), netip.MustParseAddr(tc.node), netip.MustParseAddr(tc.vip))
			if got != tc.want {
				t.Fatalf("usable = %t, want %t", got, tc.want)
			}
		})
	}
}
