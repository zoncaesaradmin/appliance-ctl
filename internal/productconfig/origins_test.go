package productconfig_test

import (
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/zoncaesaradmin/appliance-ctl/internal/productconfig"
	"gopkg.in/yaml.v3"
)

func TestResolveOrigins(t *testing.T) {
	identity := productconfig.ApplianceIdentity{Name: "fixture", Zone: "custom.lan", FQDN: "fixture.custom.lan"}
	for _, tt := range []struct {
		name                                                                          string
		input                                                                         productconfig.OriginConfig
		public, provider, operator, channel, customerHost, providerHost, operatorHost string
	}{
		{name: "custom suffix and port", input: productconfig.OriginConfig{PublicOrigin: "https://app.customer.example:8443"}, public: "https://app.customer.example:8443", provider: "https://provider.customer.example:8443", operator: "https://operator.customer.example:8443", channel: "https://app.customer.example:8443", customerHost: "app.customer.example", providerHost: "provider.customer.example", operatorHost: "operator.customer.example"},
		{name: "unlabelled DNS origin", input: productconfig.OriginConfig{PublicOrigin: "https://portal.customer.example"}, public: "https://portal.customer.example", provider: "https://provider.portal.customer.example", operator: "https://operator.portal.customer.example", channel: "https://portal.customer.example", customerHost: "portal.customer.example", providerHost: "provider.portal.customer.example", operatorHost: "operator.portal.customer.example"},
		{name: "configured origins", input: productconfig.OriginConfig{PublicOrigin: "https://app.customer.example:8443", ProviderOrigin: "https://partners.other.test:9443/", OperatorOrigin: "https://staff.other.test", ChannelIntegrationOrigin: "https://events.other.test:443"}, public: "https://app.customer.example:8443", provider: "https://partners.other.test:9443", operator: "https://staff.other.test", channel: "https://events.other.test", customerHost: "app.customer.example", providerHost: "partners.other.test", operatorHost: "staff.other.test"},
		{name: "LAN default", public: "https://fixture.custom.lan", provider: "https://fixture.custom.lan", operator: "https://fixture.custom.lan", channel: "https://fixture.custom.lan"},
		{name: "LAN configured port", input: productconfig.OriginConfig{PublicOrigin: "https://fixture.custom.lan:8443"}, public: "https://fixture.custom.lan:8443", provider: "https://fixture.custom.lan:8443", operator: "https://fixture.custom.lan:8443", channel: "https://fixture.custom.lan:8443"},
		{name: "IPv4", input: productconfig.OriginConfig{PublicOrigin: "https://192.0.2.12:8443"}, public: "https://192.0.2.12:8443", provider: "https://192.0.2.12:8443", operator: "https://192.0.2.12:8443", channel: "https://192.0.2.12:8443"},
		{name: "IPv6", input: productconfig.OriginConfig{PublicOrigin: "https://[2001:db8::1]:8443"}, public: "https://[2001:db8::1]:8443", provider: "https://[2001:db8::1]:8443", operator: "https://[2001:db8::1]:8443", channel: "https://[2001:db8::1]:8443"},
		{name: "localhost", input: productconfig.OriginConfig{PublicOrigin: "https://localhost:8443"}, public: "https://localhost:8443", provider: "https://localhost:8443", operator: "https://localhost:8443", channel: "https://localhost:8443"},
		{name: "shared DNS host across ports", input: productconfig.OriginConfig{PublicOrigin: "https://app.customer.example", ProviderOrigin: "https://app.customer.example:8443", OperatorOrigin: "https://app.customer.example:9443"}, public: "https://app.customer.example", provider: "https://app.customer.example:8443", operator: "https://app.customer.example:9443", channel: "https://app.customer.example", customerHost: "app.customer.example"},
		{name: "normalized DNS", input: productconfig.OriginConfig{PublicOrigin: " HTTPS://APP.Customer.Example./ "}, public: "https://app.customer.example", provider: "https://provider.customer.example", operator: "https://operator.customer.example", channel: "https://app.customer.example", customerHost: "app.customer.example", providerHost: "provider.customer.example", operatorHost: "operator.customer.example"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := productconfig.ResolveOrigins(tt.input, identity)
			if err != nil {
				t.Fatal(err)
			}

			publicURL, _ := url.Parse(tt.public)
			channelURL, _ := url.Parse(tt.channel)
			want := productconfig.ResolvedOrigins{OriginConfig: productconfig.OriginConfig{PublicOrigin: tt.public, ProviderOrigin: tt.provider, OperatorOrigin: tt.operator, ChannelIntegrationOrigin: tt.channel}, PublicHost: publicURL.Hostname(), ChannelIntegrationHost: channelURL.Hostname(), CustomerHost: tt.customerHost, ProviderHost: tt.providerHost, OperatorHost: tt.operatorHost}

			if !reflect.DeepEqual(got, want) {
				t.Fatalf("origins=%+v want=%+v", got, want)
			}
		})
	}
}

func TestOriginsUseBrowserCanonicalPorts(t *testing.T) {
	for _, tc := range []struct{ name, port, want string }{
		{"default HTTPS port", ":443", ""},
		{"zero padded default", ":00443", ""},
		{"zero padded custom", ":08443", ":8443"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := completeValuesConfig()
			cfg.Origins = productconfig.OriginConfig{
				PublicOrigin:             "https://app.customer.example" + tc.port,
				ProviderOrigin:           "https://partners.other.test" + tc.port,
				OperatorOrigin:           "https://staff.other.test" + tc.port,
				ChannelIntegrationOrigin: "https://events.other.test" + tc.port,
			}
			data, err := productconfig.RenderValues([]byte("{}"), cfg)
			if err != nil {
				t.Fatal(err)
			}
			var values map[string]any
			if err := yaml.Unmarshal(data, &values); err != nil {
				t.Fatal(err)
			}
			if got := values["config"].(map[string]any)["canonicalOrigin"]; got != "https://app.customer.example"+tc.want {
				t.Fatalf("canonicalOrigin=%v", got)
			}
			services := values["applicationServices"].(map[string]any)
			for _, service := range []string{"identity", "auth"} {
				got := services[service].(map[string]any)
				for field, host := range map[string]string{"origin": "app.customer.example", "providerOrigin": "partners.other.test", "operatorOrigin": "staff.other.test"} {
					if got[field] != "https://"+host+tc.want {
						t.Fatalf("%s.%s=%v", service, field, got[field])
					}
				}
			}
		})
	}
}

func TestExplicitLANOriginsHaveNoAudienceRoot(t *testing.T) {
	identity := productconfig.ApplianceIdentity{FQDN: "fixture.appliance.internal"}
	for _, origin := range []string{"https://192.0.2.10:8443", "https://[2001:db8::1]:8443", "https://fixture.appliance.internal:8443"} {
		t.Run(origin, func(t *testing.T) {
			got, err := productconfig.ResolveOrigins(productconfig.OriginConfig{PublicOrigin: "https://app.example.test", ProviderOrigin: origin, OperatorOrigin: origin}, identity)
			if err != nil {
				t.Fatal(err)
			}
			if got.ProviderHost != "" || got.OperatorHost != "" || got.ProviderOrigin != origin || got.OperatorOrigin != origin {
				t.Fatalf("origins=%+v", got)
			}
		})
	}
}

func TestResolveOriginsRejectsInvalidInputs(t *testing.T) {
	for _, field := range []string{"PublicOrigin", "ProviderOrigin", "OperatorOrigin", "ChannelIntegrationOrigin"} {
		for _, value := range []string{"http://app.example.test", "https://user:password@app.example.test", "https://app.example.test/path", "https://app.example.test?", "https://app.example.test#", "https://app.example.test:0", "https://app.example.test:65536", "https://app.example.test:", "https://app.example.test:notaport", "https://bad_host.example.test", "https://app.example.test//", "https://app.example.test/%2f", "https://[fe80::1%25eth0]", "https://bad`host.example.test"} {
			t.Run(field+"/"+value, func(t *testing.T) {
				input := productconfig.OriginConfig{PublicOrigin: "https://app.example.test"}
				reflect.ValueOf(&input).Elem().FieldByName(field).SetString(value)
				_, err := productconfig.ResolveOrigins(input, productconfig.ApplianceIdentity{FQDN: "fixture.custom.lan"})
				if err == nil {
					t.Fatalf("accepted %s=%q", field, value)
				}
				if strings.Contains(err.Error(), "password") {
					t.Fatal("credential-bearing origin leaked into error")
				}
			})
		}
	}
	t.Run("colliding distinct audience hosts", func(t *testing.T) {
		if _, err := productconfig.ResolveOrigins(productconfig.OriginConfig{PublicOrigin: "https://app.example.test", ProviderOrigin: "https://shared.other.test", OperatorOrigin: "https://shared.other.test:9443"}, productconfig.ApplianceIdentity{FQDN: "fixture.custom.lan"}); err == nil {
			t.Fatal("accepted conflicting root audience routes")
		}
	})
}

func TestOriginsRenderConsistentAudienceValues(t *testing.T) {
	for _, edge := range []string{"traefik", "cloudflare"} {
		for _, shared := range []bool{false, true} {
			name := edge + "/distinct"
			if shared {
				name = edge + "/shared"
			}
			t.Run(name, func(t *testing.T) {
				cfg := completeValuesConfig()
				cfg.TLSTermination = edge
				cfg.Origins = productconfig.OriginConfig{PublicOrigin: "https://app.customer.example:8443"}
				provider, operator, providerHost, operatorHost := "https://provider.customer.example:8443", "https://operator.customer.example:8443", "provider.customer.example", "operator.customer.example"
				if shared {
					cfg.Origins.ProviderOrigin = cfg.Origins.PublicOrigin
					cfg.Origins.OperatorOrigin = cfg.Origins.PublicOrigin
					provider = cfg.Origins.PublicOrigin
					operator = provider
					providerHost = ""
					operatorHost = ""
				}
				data, err := productconfig.RenderValues([]byte("ui:\n  operatorHost: stale.example.test\napplicationServices:\n  providerSvc:\n    ingress:\n      host: stale.example.test\n"), cfg)
				if err != nil {
					t.Fatal(err)
				}
				var values map[string]any
				if err := yaml.Unmarshal(data, &values); err != nil {
					t.Fatal(err)
				}
				services := values["applicationServices"].(map[string]any)
				for _, name := range []string{"identity", "auth"} {
					audience := services[name].(map[string]any)
					if audience["origin"] != cfg.Origins.PublicOrigin || audience["providerOrigin"] != provider || audience["operatorOrigin"] != operator {
						t.Fatalf("%s origins=%v", name, audience)
					}
				}
				ingress := services["providerSvc"].(map[string]any)["ingress"].(map[string]any)
				if ingress["host"] != providerHost {
					t.Fatalf("provider host=%v want=%s", ingress["host"], providerHost)
				}
				ui := values["ui"].(map[string]any)
				if ui["operatorHost"] != operatorHost || ui["customerHost"] != "app.customer.example" {
					t.Fatalf("ui hosts=%v", ui)
				}
				points := ingress["entryPoints"].([]any)
				wantPoint := "websecure"
				if edge == "cloudflare" {
					wantPoint = "web"
				}
				if len(points) != 1 || points[0] != wantPoint || ingress["tls"].(map[string]any)["enabled"] != (edge == "traefik") {
					t.Fatalf("provider edge=%v", ingress)
				}
			})
		}
	}
}

func TestResolvedOriginsTLSHosts(t *testing.T) {
	got, err := productconfig.ResolveOrigins(productconfig.OriginConfig{PublicOrigin: "https://app.customer.example:8443", ChannelIntegrationOrigin: "https://channels.customer.example:9443"}, productconfig.ApplianceIdentity{FQDN: "fixture.custom.lan"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"app.customer.example", "provider.customer.example", "operator.customer.example", "channels.customer.example"}
	if !reflect.DeepEqual(got.TLSHosts(), want) {
		t.Fatalf("TLS hosts=%v want=%v", got.TLSHosts(), want)
	}
	shared, err := productconfig.ResolveOrigins(productconfig.OriginConfig{PublicOrigin: "https://192.0.2.1:8443"}, productconfig.ApplianceIdentity{FQDN: "fixture.custom.lan"})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(shared.TLSHosts(), []string{"192.0.2.1"}) {
		t.Fatalf("shared TLS hosts=%v", shared.TLSHosts())
	}
}

func TestLANOriginsClearStaleAudienceRootHosts(t *testing.T) {
	cfg := completeValuesConfig()
	cfg.Origins = productconfig.OriginConfig{}
	data, err := productconfig.RenderValues([]byte("ui:\n  customerHost: stale.example.test\n  operatorHost: stale.example.test\napplicationServices:\n  providerSvc:\n    ingress:\n      host: stale.example.test\n"), cfg)
	if err != nil {
		t.Fatal(err)
	}
	var values map[string]any
	if err := yaml.Unmarshal(data, &values); err != nil {
		t.Fatal(err)
	}
	ui := values["ui"].(map[string]any)
	provider := values["applicationServices"].(map[string]any)["providerSvc"].(map[string]any)["ingress"].(map[string]any)
	if ui["customerHost"] != "" || ui["operatorHost"] != "" || provider["host"] != "" {
		t.Fatalf("LAN origins retained root hosts: ui=%v provider=%v", ui, provider)
	}
}
