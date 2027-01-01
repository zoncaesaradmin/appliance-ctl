// Package cloudflared installs the optional host-native Cloudflare Tunnel
// connector used by local LAN appliances. The connector is deliberately
// enabled only when the operator supplies a protected tunnel token.
package cloudflared

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/zoncaesaradmin/appliance-ctl/internal/hostagent"
	"github.com/zoncaesaradmin/appliance-ctl/internal/lifecycle"
)

const (
	serviceUser      = "cloudflared"
	originUnitName   = "zon-traefik-local-origin.service"
	originUnitPath   = "/etc/systemd/system/zon-traefik-local-origin.service"
	originScriptPath = "/usr/local/lib/zon/bin/zon-cloudflared-origin"
	unitTemplate     = `[Unit]
Description=Zon appliance Cloudflare Tunnel connector (release-owned; do not edit)
Requires=zon-traefik-local-origin.service
After=network-online.target zon-traefik-local-origin.service
Wants=network-online.target

[Service]
Type=simple
ExecStartPre=/usr/bin/test -s /run/zon-cloudflared-origin/ready
ExecStartPre=/usr/bin/timeout 3 /bin/bash -c 'exec 3<>/dev/tcp/127.0.0.1/80'
ExecStart=%s tunnel --no-autoupdate --metrics 127.0.0.1:49312 run --token-file %s
Restart=always
RestartSec=5s
User=cloudflared
Group=cloudflared
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadOnlyPaths=%s

[Install]
WantedBy=multi-user.target
`
	originUnitTemplate = `[Unit]
Description=Zon appliance localhost origin redirect for Cloudflare Tunnel (release-owned; do not edit)
Wants=network-online.target k3s.service
After=network-online.target k3s.service

[Service]
Type=simple
ExecStart=/usr/local/lib/zon/bin/zon-cloudflared-origin serve %s %s
ExecStop=/usr/local/lib/zon/bin/zon-cloudflared-origin cleanup
RuntimeDirectory=zon-cloudflared-origin
RuntimeDirectoryMode=0755
Restart=always
RestartSec=3s

[Install]
WantedBy=multi-user.target
`
	// The fixed loopback origin is scoped to the connector UID. Discover the
	// local Ready Traefik endpoint directly, bypassing the ServiceLB's
	// cluster-wide destination selection. Require the local server API to
	// remain ready so an isolated Traefik listener cannot advertise an
	// unusable origin. Debounce transient API or transport failures.
	originScript = `#!/bin/sh
set -eu

chain=ZON-CLOUDFLARED-ORIGIN
post_chain=ZON-CLOUDFLARED-ORIGIN-POST
iptables=/usr/sbin/iptables
iptables_restore=/usr/sbin/iptables-restore
kubectl=/usr/local/bin/kubectl
ready_file=/run/zon-cloudflared-origin/ready

cleanup() {
    rm -f "$ready_file" "$ready_file.tmp"
    while "$iptables" -w 5 -t nat -D OUTPUT -j "$chain" 2>/dev/null; do :; done
    while "$iptables" -w 5 -t nat -D POSTROUTING -j "$post_chain" 2>/dev/null; do :; done
    "$iptables" -w 5 -t nat -F "$chain" 2>/dev/null || true
    "$iptables" -w 5 -t nat -F "$post_chain" 2>/dev/null || true
    "$iptables" -w 5 -t nat -X "$chain" 2>/dev/null || true
    "$iptables" -w 5 -t nat -X "$post_chain" 2>/dev/null || true
}

if [ "$1" = cleanup ]; then
    cleanup
    exit 0
fi
node=$2
connector=$3
"$iptables" -w 5 -t nat -N "$chain" 2>/dev/null || true
"$iptables" -w 5 -t nat -N "$post_chain" 2>/dev/null || true

# The K3s kubeconfig addresses the local server, and /readyz includes its
# datastore readiness. A reachable Traefik socket alone cannot establish
# that this server still has a usable control plane during a partition.
local_api_ready() {
    systemctl is-active --quiet k3s.service || return 1
    health=$(KUBECONFIG=/etc/rancher/k3s/k3s.yaml "$kubectl" --request-timeout=2s get --raw /readyz) || return 1
    [ "$health" = ok ]
}

# EndpointSlice ports are resolved target ports. Only a ready, non-terminating
# IPv4 endpoint on this node may become the connector's origin.
local_endpoints() {
    entries=$(KUBECONFIG=/etc/rancher/k3s/k3s.yaml "$kubectl" --request-timeout=3s -n kube-system get endpointslices -l kubernetes.io/service-name=traefik -o 'jsonpath={range .items[?(@.addressType=="IPv4")]}{"P|"}{.ports[?(@.name=="web")].port}{"\n"}{range .endpoints[*]}{"E|"}{.nodeName}{"|"}{.conditions.ready}{"|"}{.conditions.terminating}{"|"}{.addresses[0]}{"\n"}{end}{end}') || return 1
    printf '%s\n' "$entries" | awk -F '|' -v node="$node" '
        $1 == "P" { port = $2; next }
        $1 == "E" && $2 == node && $3 == "true" && $4 != "true" && port ~ /^[0-9]+$/ && port > 0 && port <= 65535 {
            if (split($5, octet, /[.]/) != 4) next
            for (i = 1; i <= 4; i++) if (octet[i] !~ /^[0-9]+$/ || octet[i] > 255) next
            print $5 ":" port
        }'
}

# Replace only our two chains in one NAT table transaction. Preserve existing
# kube-proxy/CNI rules, and the connector UID and loopback source restrictions.
route_to() {
    ip=${1%:*}
    port=${1##*:}
    # Keep the UID-scoped jump ahead of CNI host-port rules even after
    # kube-proxy or ServiceLB reconciles them. Move existing jumps in the
    # same transaction as the endpoint update.
    output_delete=""
    post_delete=""
    if "$iptables" -w 5 -t nat -C OUTPUT -j "$chain" 2>/dev/null; then
        output_delete="-D OUTPUT -j $chain"
    fi
    if "$iptables" -w 5 -t nat -C POSTROUTING -j "$post_chain" 2>/dev/null; then
        post_delete="-D POSTROUTING -j $post_chain"
    fi
    "$iptables_restore" -w 5 --noflush <<EOF
*nat
-F $chain
-F $post_chain
-A $chain -p tcp -d 127.0.0.1 --dport 80 -m owner --uid-owner cloudflared -j DNAT --to-destination $ip:$port
-A $post_chain -s 127.0.0.1 -d $ip -p tcp --dport $port -j MASQUERADE
$output_delete
$post_delete
-I OUTPUT 1 -j $chain
-I POSTROUTING 1 -j $post_chain
COMMIT
EOF
}

route_is_current() {
    ip=${1%:*}
    port=${1##*:}
    [ "$("$iptables" -w 5 -t nat -S OUTPUT | awk '$1 == "-A" { print; exit }')" = "-A OUTPUT -j $chain" ] &&
        [ "$("$iptables" -w 5 -t nat -S POSTROUTING | awk '$1 == "-A" { print; exit }')" = "-A POSTROUTING -j $post_chain" ] &&
        "$iptables" -w 5 -t nat -C "$chain" -p tcp -d 127.0.0.1 --dport 80 -m owner --uid-owner cloudflared -j DNAT --to-destination "$ip:$port" 2>/dev/null &&
        "$iptables" -w 5 -t nat -C "$post_chain" -s 127.0.0.1 -d "$ip" -p tcp --dport "$port" -j MASQUERADE 2>/dev/null
}

last_target=""
failures=0
while :; do
    target=""
    if local_api_ready; then
        if candidates=$(local_endpoints); then
            # Keep the current endpoint through rollout when it is still ready.
            if [ -n "$last_target" ] && printf '%s\n' "$candidates" | grep -Fxq "$last_target"; then
                target=$last_target
            else
                target=$(printf '%s\n' "$candidates" | head -n 1)
            fi
            if [ -z "$target" ]; then last_target=""; fi
        else
            # Preserve a reachable route through a transient discovery failure
            # only while this server's API is still ready.
            target=$last_target
        fi
    fi
    if [ -n "$target" ]; then
        if [ "$target" != "$last_target" ] || ! route_is_current "$target"; then
            if route_to "$target"; then
                last_target=$target
            else
                target=""
            fi
        fi
    fi

    # Probe TCP transport through the scoped loopback bridge as cloudflared.
    # A request to / could instead block on an application/DB on another node.
    if [ -n "$target" ] && /usr/sbin/runuser -u cloudflared -- /usr/bin/timeout 3 /bin/bash -c 'exec 3<>/dev/tcp/127.0.0.1/80'; then
        printf '%s\n' "$target" > "$ready_file.tmp"
        mv -f "$ready_file.tmp" "$ready_file"
        failures=0
        if systemctl is-enabled --quiet "$connector" && ! systemctl is-active --quiet "$connector"; then
            systemctl --no-block start "$connector" || true
        fi
    else
        rm -f "$ready_file"
        failures=$((failures + 1))
        if [ "$failures" -ge 3 ] && [ "$(systemctl is-active "$connector" || true)" != inactive ]; then
            systemctl --no-block stop "$connector" || true
        fi
    fi
    sleep 3
done
`
)

var tokenPattern = regexp.MustCompile(`^[A-Za-z0-9._~+/=-]+$`)
var nodeNamePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)

type InstallSpec struct {
	NodeName         string
	SourceBinaryPath string
	BinaryDestPath   string
	UnitPath         string
	UnitName         string
	TokenSourcePath  string
	TokenDestPath    string
	DeferReadiness   bool
}

func RenderUnit(binaryPath, tokenPath string) string {
	return fmt.Sprintf(unitTemplate, binaryPath, tokenPath, tokenPath)
}

// RenderOriginUnit returns the host-native localhost bridge used by the local
// Cloudflare Tunnel. K3s ServiceLB owns the node's LAN address, but its
// host-port rules intercept 127.0.0.1:80 before a normal socket listener can
// receive it. This narrowly redirects only cloudflared's loopback request to
// a ready local Traefik endpoint, refreshing its IP and port across restarts and
// masquerading the loopback source in POSTROUTING for the pod network; the
// public tunnel configuration remains unchanged.
func RenderOriginUnit(nodeName string) (string, error) {
	if !nodeNamePattern.MatchString(nodeName) {
		return "", fmt.Errorf("cloudflared: a valid local Kubernetes node name is required")
	}
	// The connector uses the local ready Traefik endpoint. It waits when
	// the profile does not place ingress on this server.
	return fmt.Sprintf(originUnitTemplate, nodeName, "zon-cloudflared.service"), nil
}

// InstallOrUpdate installs the verified connector and protected token, then
// enables and restarts its systemd unit. The returned function restores the
// prior files and service state when a later install step fails.
func InstallOrUpdate(spec InstallSpec) (func() error, error) {
	if strings.TrimSpace(spec.SourceBinaryPath) == "" || strings.TrimSpace(spec.BinaryDestPath) == "" || strings.TrimSpace(spec.UnitPath) == "" || strings.TrimSpace(spec.UnitName) == "" || strings.TrimSpace(spec.TokenSourcePath) == "" || strings.TrimSpace(spec.TokenDestPath) == "" {
		return nil, fmt.Errorf("cloudflared: sourceBinaryPath, binaryDestPath, unitPath, unitName, tokenSourcePath, and tokenDestPath are required")
	}
	originUnit, err := RenderOriginUnit(spec.NodeName)
	if err != nil {
		return nil, err
	}
	token, err := readProtectedToken(spec.TokenSourcePath)
	if err != nil {
		return nil, err
	}
	if err := ensureServiceAccount(); err != nil {
		return nil, err
	}
	binaryPrev, err := backupFile(spec.BinaryDestPath)
	if err != nil {
		return nil, err
	}
	unitPrev, err := backupFile(spec.UnitPath)
	if err != nil {
		return nil, err
	}
	tokenPrev, err := backupFile(spec.TokenDestPath)
	if err != nil {
		return nil, err
	}
	originPrev, err := backupFile(originUnitPath)
	if err != nil {
		return nil, err
	}

	scriptPrev, err := backupFile(originScriptPath)
	if err != nil {
		return nil, err
	}

	// A normal application refresh should not recycle healthy connectors
	// when the signed binary, protected token and unit files are identical.
	if binaryPrev.exists && unitPrev.exists && originPrev.exists && scriptPrev.exists && tokenPrev.exists &&
		bytes.Equal(unitPrev.data, []byte(RenderUnit(spec.BinaryDestPath, spec.TokenDestPath))) &&
		bytes.Equal(originPrev.data, []byte(originUnit)) &&
		bytes.Equal(scriptPrev.data, []byte(originScript)) &&
		bytes.Equal(tokenPrev.data, []byte(token+"\n")) &&
		tokenPrev.mode.Perm() == 0o640 {
		source, err := os.ReadFile(spec.SourceBinaryPath)
		if err != nil {
			return nil, err
		}
		if bytes.Equal(binaryPrev.data, source) &&
			runSystemctl("is-enabled", "--quiet", spec.UnitName) == nil &&
			runSystemctl("is-enabled", "--quiet", originUnitName) == nil &&
			runSystemctl("is-active", "--quiet", originUnitName) == nil &&
			(spec.DeferReadiness || runSystemctl("is-active", "--quiet", spec.UnitName) == nil) {
			return func() error { return nil }, nil
		}
	}

	rollback := func() error {
		var errs []error
		if err := restoreFile(spec.BinaryDestPath, binaryPrev); err != nil {
			errs = append(errs, err)
		}
		if err := restoreFile(spec.UnitPath, unitPrev); err != nil {
			errs = append(errs, err)
		}
		if err := restoreFile(spec.TokenDestPath, tokenPrev); err != nil {
			errs = append(errs, err)
		}
		if err := restoreFile(originScriptPath, scriptPrev); err != nil {
			errs = append(errs, err)
		}
		if err := restoreFile(originUnitPath, originPrev); err != nil {
			errs = append(errs, err)
		}
		if err := runSystemctl("daemon-reload"); err != nil {
			errs = append(errs, err)
		}
		if originPrev.exists {
			if err := runSystemctl("enable", originUnitName); err != nil {
				errs = append(errs, err)
			}
			if err := runSystemctl("restart", originUnitName); err != nil {
				errs = append(errs, err)
			}
		} else if err := disableAndStop(originUnitName); err != nil {
			errs = append(errs, err)
		}
		if unitPrev.exists {
			if err := runSystemctl("enable", spec.UnitName); err != nil {
				errs = append(errs, err)
			}
			if err := runSystemctl("restart", spec.UnitName); err != nil {
				errs = append(errs, err)
			}
		} else if err := disableAndStop(spec.UnitName); err != nil {
			errs = append(errs, err)
		}
		return joinErrors(errs)
	}

	if err := hostagent.InstallBinary(spec.SourceBinaryPath, spec.BinaryDestPath); err != nil {
		return nil, err
	}
	// Replace the old port-forward unit with a narrow, release-owned NAT bridge.
	// The bridge preserves the operator's fixed Cloudflare origin of
	// http://127.0.0.1:80 while routing directly to a ready local Traefik endpoint.
	if err := lifecycle.WriteFileAtomic(originScriptPath, []byte(originScript), 0o755); err != nil {
		_ = rollback()
		return nil, fmt.Errorf("cloudflared: write local origin script: %w", err)
	}
	if err := lifecycle.WriteFileAtomic(originUnitPath, []byte(originUnit), 0o644); err != nil {
		_ = rollback()
		return nil, fmt.Errorf("cloudflared: write local origin unit: %w", err)
	}
	if err := lifecycle.WriteFileAtomic(spec.UnitPath, []byte(RenderUnit(spec.BinaryDestPath, spec.TokenDestPath)), 0o644); err != nil {
		_ = rollback()
		return nil, fmt.Errorf("cloudflared: write unit: %w", err)
	}
	// The token file is read by the unprivileged service account. WriteFileAtomic
	// creates missing directories as root, so repair the directory ownership
	// before writing the token rather than leaving the service unable to traverse
	// its own token path.
	tokenDir := filepath.Dir(spec.TokenDestPath)
	if err := prepareTokenDirectory(tokenDir); err != nil {
		_ = rollback()
		return nil, fmt.Errorf("cloudflared: prepare token directory: %w", err)
	}
	if err := lifecycle.WriteFileAtomic(spec.TokenDestPath, []byte(token+"\n"), 0o640); err != nil {
		_ = rollback()
		return nil, fmt.Errorf("cloudflared: write token: %w", err)
	}
	if err := os.Chown(spec.TokenDestPath, 0, serviceGroupID()); err != nil {
		_ = rollback()
		return nil, fmt.Errorf("cloudflared: protect token ownership: %w", err)
	}
	if err := runSystemctl("daemon-reload"); err != nil {
		_ = rollback()
		return nil, err
	}
	if err := runSystemctl("enable", originUnitName); err != nil {
		_ = rollback()
		return nil, err
	}
	if err := runSystemctl("restart", originUnitName); err != nil {
		_ = rollback()
		return nil, err
	}
	if err := waitForActive(originUnitName); err != nil {
		_ = rollback()
		return nil, err
	}
	if err := runSystemctl("enable", spec.UnitName); err != nil {
		_ = rollback()
		return nil, err
	}
	if err := runSystemctl("--no-block", "restart", spec.UnitName); err != nil {
		_ = rollback()
		return nil, err
	}
	if !spec.DeferReadiness {
		if err := waitForActive(spec.UnitName); err != nil {
			_ = rollback()
			return nil, err
		}
	}
	return rollback, nil
}

// Uninstall removes the release-owned connector service, binary, and token.
// It is used by uninstall/factory-reset; the Cloudflare account and tunnel
// itself remain operator-owned and are not changed.
func Uninstall(spec InstallSpec) error {
	var errs []error
	if err := disableAndStop(spec.UnitName); err != nil {
		errs = append(errs, err)
	}
	if err := disableAndStop(originUnitName); err != nil {
		errs = append(errs, err)
	}
	for _, path := range []string{spec.UnitPath, spec.BinaryDestPath, spec.TokenDestPath, originUnitPath, originScriptPath} {
		if path == "" {
			continue
		}
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			errs = append(errs, fmt.Errorf("cloudflared: remove %s: %w", path, err))
		}
	}
	if err := runSystemctl("daemon-reload"); err != nil {
		errs = append(errs, err)
	}
	return joinErrors(errs)
}

func readProtectedToken(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("cloudflared: stat token file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("cloudflared: token file is not regular")
	}
	if info.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("cloudflared: token file %s must not be group/world accessible", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("cloudflared: read token file: %w", err)
	}
	token := strings.TrimSpace(string(data))
	if len(token) < 32 || len(token) > 4096 || !tokenPattern.MatchString(token) {
		return "", fmt.Errorf("cloudflared: token file contains an invalid tunnel token")
	}
	return token, nil
}

func ensureServiceAccount() error {
	if _, err := user.Lookup(serviceUser); err == nil {
		return nil
	}
	if err := exec.Command("useradd", "--system", "--no-create-home", "--shell", "/usr/sbin/nologin", serviceUser).Run(); err != nil {
		if _, lookupErr := user.Lookup(serviceUser); lookupErr == nil {
			return nil
		}
		return fmt.Errorf("cloudflared: create service account: %w", err)
	}
	return nil
}

func serviceGroupID() int {
	g, err := user.LookupGroup(serviceUser)
	if err == nil {
		var gid int
		_, _ = fmt.Sscanf(g.Gid, "%d", &gid)
		return gid
	}
	u, lookupErr := user.Lookup(serviceUser)
	if lookupErr != nil {
		return 0
	}
	var gid int
	_, _ = fmt.Sscanf(u.Gid, "%d", &gid)
	return gid
}

func prepareTokenDirectory(path string) error {
	if err := os.MkdirAll(path, 0o750); err != nil {
		return err
	}
	if err := os.Chown(path, 0, serviceGroupID()); err != nil {
		return err
	}
	return os.Chmod(path, 0o750)
}

func waitForActive(unit string) error {
	// systemctl restart only waits for the start job to be accepted. A process
	// can still exit immediately afterwards (for example, on a token or
	// permission error), so installation must wait for the steady-state unit.
	deadline := time.Now().Add(60 * time.Second)
	var lastErr error
	for {
		if err := runSystemctl("is-active", "--quiet", unit); err == nil {
			return nil
		} else {
			lastErr = err
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("cloudflared: %s did not become active: %w", unit, lastErr)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

type fileBackup struct {
	exists bool
	mode   os.FileMode
	data   []byte
}

func backupFile(path string) (*fileBackup, error) {
	info, err := os.Stat(path)
	if os.IsNotExist(err) {
		return &fileBackup{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("cloudflared: stat %s: %w", path, err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("cloudflared: read %s: %w", path, err)
	}
	return &fileBackup{exists: true, mode: info.Mode(), data: data}, nil
}

func restoreFile(path string, backup *fileBackup) error {
	if backup == nil || !backup.exists {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	return os.WriteFile(path, backup.data, backup.mode)
}

func disableAndStop(unit string) error {
	var errs []error
	if err := runSystemctl("disable", unit); err != nil && !missingUnit(err) {
		errs = append(errs, err)
	}
	if err := runSystemctl("stop", unit); err != nil && !missingUnit(err) {
		errs = append(errs, err)
	}
	return joinErrors(errs)
}

func runSystemctl(args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "systemctl", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("cloudflared: systemctl %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func missingUnit(err error) bool {
	text := err.Error()
	return strings.Contains(text, "not loaded") || strings.Contains(text, "No such file") || strings.Contains(text, "does not exist")
}
func joinErrors(errs []error) error {
	var nonnil []error
	for _, err := range errs {
		if err != nil {
			nonnil = append(nonnil, err)
		}
	}
	if len(nonnil) == 0 {
		return nil
	}
	return fmt.Errorf("%v", nonnil)
}
