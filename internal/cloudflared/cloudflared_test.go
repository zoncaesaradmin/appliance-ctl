package cloudflared

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRenderUnitUsesPinnedTokenFile(t *testing.T) {
	unit := RenderUnit("/usr/local/lib/zon/bin/cloudflared", "/etc/zon/cloudflared/tunnel-token")
	for _, want := range []string{
		"ExecStart=/usr/local/lib/zon/bin/cloudflared tunnel --no-autoupdate run --token-file /etc/zon/cloudflared/tunnel-token",
		"Requires=zon-traefik-local-origin.service",
		"After=network-online.target zon-traefik-local-origin.service",
		"User=cloudflared",
		"ProtectSystem=strict",
	} {
		if !strings.Contains(unit, want) {
			t.Fatalf("unit missing %q:\n%s", want, unit)
		}
	}
}

func TestRenderOriginUnitUsesScopedLocalRedirect(t *testing.T) {
	unit, err := RenderOriginUnit("192-168-1-155")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Description=Zon appliance localhost origin redirect",
		"Requires=k3s.service",
		"Type=simple",
		"chain=ZON-CLOUDFLARED-ORIGIN",
		"post_chain=ZON-CLOUDFLARED-ORIGIN-POST",
		"-n kube-system get pods",
		"status.phase=Running,spec.nodeName=192-168-1-155",
		"-C OUTPUT -j \"$chain\"",
		"-C POSTROUTING -j \"$post_chain\"",
		"-d 127.0.0.1 --dport 80 -m owner --uid-owner cloudflared -j DNAT",
		"--to-destination \"$pod_ip:80\"",
		"-s 127.0.0.1 -d \"$pod_ip\" -p tcp --dport 80 -j MASQUERADE",
		"ExecStop=/bin/sh -c",
	} {
		if !strings.Contains(unit, want) {
			t.Fatalf("origin unit missing %q:\n%s", want, unit)
		}
	}
	if _, err := RenderOriginUnit("bad;node"); err == nil {
		t.Fatal("expected invalid node name to be rejected")
	}
	if strings.Contains(unit, "kubectl port-forward") {
		t.Fatalf("origin unit must not use a kubectl port-forward:\n%s", unit)
	}
}

func TestReadProtectedTokenRejectsWeakPermissionsAndInvalidValue(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte(strings.Repeat("a", 32)), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readProtectedToken(path); err == nil {
		t.Fatal("expected group/world-readable token to be rejected")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("not a tunnel token"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readProtectedToken(path); err == nil {
		t.Fatal("expected invalid token to be rejected")
	}
}
