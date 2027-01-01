package cloudflared

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestRenderUnitUsesPinnedTokenFile(t *testing.T) {
	unit := RenderUnit("/usr/local/lib/zon/bin/cloudflared", "/etc/zon/cloudflared/tunnel-token")
	for _, want := range []string{
		"ExecStart=/usr/local/lib/zon/bin/cloudflared tunnel --no-autoupdate --metrics 127.0.0.1:49312 run --token-file /etc/zon/cloudflared/tunnel-token",
		"Requires=zon-traefik-local-origin.service",
		"After=network-online.target zon-traefik-local-origin.service",
		"User=cloudflared",
		"ProtectSystem=strict",
		"ExecStartPre=/usr/bin/test -s /run/zon-cloudflared-origin/ready",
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
		"Wants=network-online.target k3s.service",
		"ExecStart=/usr/local/lib/zon/bin/zon-cloudflared-origin serve 192-168-1-155 zon-cloudflared.service",
		"ExecStop=/usr/local/lib/zon/bin/zon-cloudflared-origin cleanup",
		"Restart=always",
	} {
		if !strings.Contains(unit, want) {
			t.Fatalf("origin unit missing %q:\n%s", want, unit)
		}
	}
	for _, want := range []string{
		"chain=ZON-CLOUDFLARED-ORIGIN",
		"post_chain=ZON-CLOUDFLARED-ORIGIN-POST",
		"kubernetes.io/service-name=traefik",
		"systemctl is-active --quiet k3s.service",
		"--request-timeout=2s get --raw /readyz",
		`nodeName}{"|"}{.conditions.ready}`,
		"-d 127.0.0.1 --dport 80 -m owner --uid-owner cloudflared -j DNAT",
		"--to-destination $ip:$port",
		"-s 127.0.0.1 -d $ip -p tcp --dport $port -j MASQUERADE",
		"/usr/sbin/runuser -u cloudflared -- /usr/bin/timeout",
		"systemctl --no-block stop \"$connector\"",
		"systemctl --no-block start \"$connector\"",
	} {
		if !strings.Contains(originScript, want) {
			t.Fatalf("origin script missing %q", want)
		}
	}
	if _, err := RenderOriginUnit("bad;node"); err == nil {
		t.Fatal("expected invalid node name to be rejected")
	}
	if strings.Contains(unit, "kubectl port-forward") {
		t.Fatalf("origin unit must not use a kubectl port-forward:\n%s", unit)
	}
}

// Execute the installed shell logic with controlled discovery, transport and
// systemd responses. No host networking or services are changed.
func TestLocalOriginSurvivesPeerFailureAndRecovers(t *testing.T) {
	dir := t.TempDir()
	write := func(name, contents string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(contents), 0700); err != nil {
			t.Fatal(err)
		}
	}
	write("step", "1")
	write("kubectl", `#!/bin/sh
case "$*" in
    *"get --raw /readyz")
        case $(cat "$FIXTURE/step") in
            10|12|14) exit 1 ;; # local API loses datastore readiness
            *) printf 'ok\n'; exit 0 ;;
        esac ;;
esac
case $(cat "$FIXTURE/step") in
    3) exit 1 ;;  # temporary API outage, keep the healthy local route
    6|7|8) printf 'P|8000\nE|peer|true|false|10.44.2.5\nE|local|false|true|10.44.1.5\n' ;;
    9|10|11|12|13|14|15) printf 'P|8001\nE|local|true||10.44.1.9\n' ;;
    *) printf 'P|8000\nE|peer|true|false|10.44.2.5\nE|local|true|false|10.44.1.5\n' ;;
esac
`)
	write("iptables", `#!/bin/sh
case "$*" in
    *"-S OUTPUT"*) echo "-A OUTPUT -j ZON-CLOUDFLARED-ORIGIN" ;;
    *"-S POSTROUTING"*) echo "-A POSTROUTING -j ZON-CLOUDFLARED-ORIGIN-POST" ;;
esac
exit 0
`)
	write("iptables-restore", `#!/bin/sh
cat >> "$FIXTURE/nat"
`)
	write("runuser", `#!/bin/sh
[ "$(cat "$FIXTURE/step")" != 4 ]
`)
	write("systemctl", `#!/bin/sh
case "$1" in
    is-enabled) exit 0 ;;
    is-active)
        if [ "$*" = 'is-active --quiet k3s.service' ]; then
            [ "$(cat "$FIXTURE/step")" != 11 ]
        else
            test -f "$FIXTURE/active"
        fi ;;
    --no-block)
        printf '%s %s\n' "$2" "$(cat "$FIXTURE/step")" >> "$FIXTURE/actions"
        case "$2" in start) touch "$FIXTURE/active" ;; stop) rm -f "$FIXTURE/active" ;; esac ;;
esac
`)
	write("sleep", `#!/bin/sh
step=$(cat "$FIXTURE/step")
if [ "$step" -eq 15 ]; then exit 42; fi
printf '%s\n' "$((step+1))" > "$FIXTURE/step"
`)
	script := strings.NewReplacer(
		"/usr/sbin/iptables-restore", filepath.Join(dir, "iptables-restore"),
		"/usr/sbin/iptables", filepath.Join(dir, "iptables"),
		"/usr/local/bin/kubectl", filepath.Join(dir, "kubectl"),
		"/usr/sbin/runuser", filepath.Join(dir, "runuser"),
		"/run/zon-cloudflared-origin/ready", filepath.Join(dir, "ready"),
	).Replace(originScript)
	write("origin", script)
	cmd := exec.Command("sh", filepath.Join(dir, "origin"), "serve", "local", "fixture-connector")
	cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "FIXTURE="+dir)
	output, err := cmd.CombinedOutput()
	if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 42 {
		t.Fatalf("origin simulation failed: %v: %s", err, output)
	}
	read := func(name string) string {
		t.Helper()
		contents, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(contents)
	}
	if actions := read("actions"); actions != "start 1\nstop 8\nstart 9\nstop 12\nstart 13\n" {
		t.Fatalf("unexpected connector transitions: %q", actions)
	}
	nat := read("nat")
	if strings.Contains(nat, "10.44.2.5") || strings.Count(nat, "COMMIT") != 2 || !strings.Contains(nat, "10.44.1.5:8000") || !strings.Contains(nat, "10.44.1.9:8001") {
		t.Fatalf("unexpected NAT routes: %s", nat)
	}
	if got := read("ready"); got != "10.44.1.9:8001\n" {
		t.Fatalf("wrong ready endpoint: %q", got)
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
