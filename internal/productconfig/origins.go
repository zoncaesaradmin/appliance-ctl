package productconfig

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// OriginConfig selects independent install-time audience and webhook origins.
// Empty public origin uses the appliance FQDN. Empty channel origin uses public;
// empty provider/operator origins derive audience labels for public DNS hosts.
type OriginConfig struct {
	PublicOrigin             string
	ProviderOrigin           string
	OperatorOrigin           string
	ChannelIntegrationOrigin string
}

// ResolvedOrigins keeps full origins (including ports) separate from ingress
// hostnames. ProviderHost and OperatorHost are empty on the public hostname so
// their root routes cannot capture console/customer traffic on a shared host.
type ResolvedOrigins struct {
	OriginConfig
	PublicHost             string
	CustomerHost           string
	ProviderHost           string
	OperatorHost           string
	ChannelIntegrationHost string
}

// ResolveOrigins is the install/upgrade authority for audience origin defaults.
// Explicit paths remain the LAN/IP entrypoints; DNS names select root audiences
// only when distinct. Host selection never grants API permissions.
func ResolveOrigins(input OriginConfig, identity ApplianceIdentity) (ResolvedOrigins, error) {
	public := strings.TrimSpace(input.PublicOrigin)
	if public == "" {
		public = "https://" + identity.FQDN
	}
	publicURL, err := parseOrigin(public, "public")
	if err != nil {
		return ResolvedOrigins{}, err
	}
	resolve := func(raw, label string) (*url.URL, error) {
		if strings.TrimSpace(raw) != "" {
			return parseOrigin(raw, label)
		}
		derived := *publicURL
		host := publicURL.Hostname()
		if audienceDNSHost(host, identity.FQDN) {
			first, suffix, _ := strings.Cut(host, ".")
			switch first {
			case "app", "provider", "operator":
				host = label + "." + suffix
			default:
				host = label + "." + host
			}
			derived.Host = originAuthority(host, publicURL.Port())
		}
		return &derived, nil
	}
	provider, err := resolve(input.ProviderOrigin, "provider")
	if err != nil {
		return ResolvedOrigins{}, err
	}
	operator, err := resolve(input.OperatorOrigin, "operator")
	if err != nil {
		return ResolvedOrigins{}, err
	}
	channel := publicURL
	if strings.TrimSpace(input.ChannelIntegrationOrigin) != "" {
		channel, err = parseOrigin(input.ChannelIntegrationOrigin, "channel integration")
		if err != nil {
			return ResolvedOrigins{}, err
		}
	}
	result := ResolvedOrigins{OriginConfig: OriginConfig{PublicOrigin: publicURL.String(), ProviderOrigin: provider.String(), OperatorOrigin: operator.String(), ChannelIntegrationOrigin: channel.String()}, PublicHost: publicURL.Hostname(), ChannelIntegrationHost: channel.Hostname()}
	if audienceDNSHost(result.PublicHost, identity.FQDN) {
		result.CustomerHost = result.PublicHost
	}
	if provider.Hostname() != result.PublicHost && audienceDNSHost(provider.Hostname(), identity.FQDN) {
		result.ProviderHost = provider.Hostname()
	}
	if operator.Hostname() != result.PublicHost && audienceDNSHost(operator.Hostname(), identity.FQDN) {
		result.OperatorHost = operator.Hostname()
	}
	if result.ProviderHost != "" && result.ProviderHost == result.OperatorHost {
		return ResolvedOrigins{}, fmt.Errorf("product config: distinct provider and operator entrypoints require different hostnames; use the public hostname for shared path access")
	}
	// Derivation may produce longer DNS names; apply the same validation to defaults.
	for label, origin := range map[string]string{"provider": result.ProviderOrigin, "operator": result.OperatorOrigin} {
		if _, err := parseOrigin(origin, label); err != nil {
			return ResolvedOrigins{}, err
		}
	}
	return result, nil
}

// TLSHosts lists the distinct origin hosts for a direct Traefik certificate.
// The TLS provider at an external edge is responsible for its public SANs.
func (o ResolvedOrigins) TLSHosts() []string {
	hosts := []string{}
	for _, origin := range []string{o.PublicOrigin, o.ProviderOrigin, o.OperatorOrigin, o.ChannelIntegrationOrigin} {
		parsed, _ := url.Parse(origin)
		if parsed == nil || parsed.Hostname() == "" {
			continue
		}
		host := parsed.Hostname()
		found := false
		for _, existing := range hosts {
			if host == existing {
				found = true
				break
			}
		}
		if !found {
			hosts = append(hosts, host)
		}
	}
	return hosts
}

func parseOrigin(value, label string) (*url.URL, error) {
	value = strings.TrimSpace(value)
	invalid := func() (*url.URL, error) {
		return nil, fmt.Errorf("product config: %s origin must be an absolute HTTPS URL with an optional valid port and no credentials, path, query or fragment", label)
	}
	u, err := url.Parse(value)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Opaque != "" || u.User != nil || (u.EscapedPath() != "" && u.EscapedPath() != "/") || strings.ContainsAny(value, "?#") {
		return invalid()
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" {
		return invalid()
	}
	if net.ParseIP(host) == nil {
		if len(host) > 253 {
			return invalid()
		}
		for _, part := range strings.Split(host, ".") {
			if len(part) > 63 || !dnsLabelRE.MatchString(part) {
				return invalid()
			}
		}
	}
	port := u.Port()
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return invalid()
		}
		port = strconv.Itoa(n)
		if n == 443 {
			port = ""
		}
	} else if strings.HasSuffix(u.Host, ":") {
		return invalid()
	}
	u.Host = originAuthority(host, port)
	u.Path = ""
	u.RawPath = ""
	return u, nil
}

func originAuthority(host, port string) string {
	if port != "" {
		return net.JoinHostPort(host, port)
	}
	if strings.Contains(host, ":") {
		return "[" + host + "]"
	}
	return host
}

func normalizeTLSTermination(value string) (string, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		value = "traefik"
	}
	if value != "traefik" && value != "cloudflare" {
		return "", fmt.Errorf("product config: tls termination must be traefik or cloudflare, got %q", value)
	}
	return value, nil
}

func audienceDNSHost(host, applianceFQDN string) bool {
	return net.ParseIP(host) == nil && host != "localhost" && !strings.HasSuffix(host, ".localhost") && host != strings.ToLower(applianceFQDN) && strings.Contains(host, ".")
}
