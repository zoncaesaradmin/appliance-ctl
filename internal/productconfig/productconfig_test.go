package productconfig_test

import (
	"github.com/zoncaesaradmin/appliance-ctl/internal/runtimeconfig"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zoncaesaradmin/appliance-ctl/internal/productconfig"
)

const (
	hostAgentImage          = "registry.local/appliance-host-agent@sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
	artifactServerImage     = "registry.local/artifact-server@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	corednsImage            = "registry.local/coredns@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	inferenceRuntimeImage   = "registry.local/inference-runtime@sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	inferenceManagerImage   = "registry.local/inference-manager@sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
	openWebUIImage          = "registry.local/open-webui@sha256:1111111111111111111111111111111111111111111111111111111111111111"
	openWebUIGatewayImage   = "registry.local/open-webui-gateway@sha256:2222222222222222222222222222222222222222222222222222222222222222"
	blobStorageImage        = "registry.local/blob-storage@sha256:abababababababababababababababababababababababababababababababab"
	channelIntegrationImage = "registry.local/channel-integration@sha256:abababababababababababababababababababababababababababababababab"
	authServiceImage        = "registry.local/auth-service@sha256:abababababababababababababababababababababababababababababababab"
)

func TestPrepareValuesFile_ArtifactCapabilityInjectsRegistryConfig(t *testing.T) {
	valuesPath := filepath.Join(t.TempDir(), "values.yaml")
	if err := os.WriteFile(valuesPath, []byte("config: {}\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	rendered, cleanup, err := productconfig.PrepareValuesFile(valuesPath, productconfig.ValuesConfig{
		Profile:        productconfig.ProfileStorage,
		ProfileCatalog: testProfileCatalog(),
		ApplianceName:  "registry1",
		DNSZone:        "appliance.internal",
		NodeIPv4:       "192.0.2.10",
		Images:         productconfig.ImageReferences{HostAgent: hostAgentImage, ArtifactServer: artifactServerImage, BlobStorage: blobStorageImage},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	data, err := os.ReadFile(rendered)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, want := range []string{
		"applianceProfile: storage",
		"canonicalOrigin: https://registry1.appliance.internal",
		"applianceName: registry1",
		"dnsZoneName: appliance.internal",
		"nodeIPv4: 192.0.2.10",
		"name: host-agent",
		"capability: host",
		"baseURL: http://host-agent.ace-apps.svc.cluster.local:8080",
		"name: ace-apps", // appsNamespace
		"externalPath: /api/v1/host/info",
		"externalPath: /api/v1/host/stats",
		"externalPath: /api/v1/host/health",
		"reference: " + hostAgentImage,
		"artifactServerBaseURL:",
		"kubernetes.io/metadata.name: artifacts",
		"app.kubernetes.io/name: appliance-registry",
		"endpoint: http://blob-storage.ace-infra.svc.cluster.local:9000",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("rendered values missing %q:\n%s", want, text)
		}
	}
}

func TestPrepareValuesFile_DNSCapabilityInjectsReadyURL(t *testing.T) {
	valuesPath := filepath.Join(t.TempDir(), "values.yaml")
	if err := os.WriteFile(valuesPath, []byte("config: {}\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	rendered, cleanup, err := productconfig.PrepareValuesFile(valuesPath, productconfig.ValuesConfig{
		Profile:        productconfig.ProfileLANDNS,
		ProfileCatalog: testProfileCatalog(),
		ApplianceName:  "dns1",
		DNSZone:        "appliance.internal",
		NodeIPv4:       "192.0.2.10",
		Images:         productconfig.ImageReferences{HostAgent: hostAgentImage, BlobStorage: blobStorageImage},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	data, err := os.ReadFile(rendered)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, want := range []string{
		"applianceProfile: landns",
		"applianceName: dns1",
		"dnsZoneName: appliance.internal",
		"canonicalOrigin: https://dns1.appliance.internal",
		"dnsReadyURL: " + productconfig.DefaultDNSReadyURL,
		"dnsZoneName: " + productconfig.DefaultLANDNSZone,
		"dnsAllowFakeZoneSync: false",
		"kubernetes.io/metadata.name: dns",
		"app.kubernetes.io/name: dns-server",
		"dnsReadyPort: 8181",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("rendered values missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "artifactServerBaseURL:") {
		t.Fatalf("landns must not inject artifactServerBaseURL:\n%s", text)
	}
	for _, forbidden := range []string{
		"dnsBootstrapHostname: appliance",
		"dnsBootstrapIPv4: 192.0.2.10",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("landns must not seed DNS A records from public_host (%q present):\n%s", forbidden, text)
		}
	}
}

func TestPrepareValuesFile_AutomationRuntimeFollowsCapability(t *testing.T) {
	valuesPath := filepath.Join(t.TempDir(), "values.yaml")
	if err := os.WriteFile(valuesPath, []byte("config: {}\nautomationRuntime: {}\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	catalog := productconfig.ProfileCatalog{
		"with-automations":    {Capabilities: []productconfig.Capability{productconfig.CapabilityBase, productconfig.CapabilityAutomations}},
		"without-automations": {Capabilities: []productconfig.Capability{productconfig.CapabilityBase}},
	}
	for profile, want := range map[string]string{
		"with-automations":    "enabled: true",
		"without-automations": "enabled: false",
	} {
		t.Run(profile, func(t *testing.T) {
			rendered, cleanup, err := productconfig.PrepareValuesFile(valuesPath, productconfig.ValuesConfig{
				Profile:        profile,
				ProfileCatalog: catalog,
				ApplianceName:  "appliance",
				DNSZone:        "appliance.internal",
				NodeIPv4:       "",
				Images:         productconfig.ImageReferences{HostAgent: "", BlobStorage: blobStorageImage},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer cleanup()
			data, err := os.ReadFile(rendered)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(data), want) {
				t.Fatalf("rendered values missing %q:\n%s", want, data)
			}
		})
	}
}

func TestPrepareValuesFile_RuntimeEnablesWebUIOnlyForInferencePackPair(t *testing.T) {
	valuesPath := filepath.Join(t.TempDir(), "values.yaml")
	if err := os.WriteFile(valuesPath, []byte("config: {}\ningress: {}\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	runtime := runtimeconfig.Selection{Package: "std-llm", InferenceEngine: "ollama", Architecture: "amd64"}
	rendered, cleanup, err := productconfig.PrepareValuesFile(valuesPath, productconfig.ValuesConfig{
		Profile:        productconfig.ProfileLANLLM,
		ProfileCatalog: testProfileCatalog(),
		ApplianceName:  "llm1",
		DNSZone:        "appliance.internal",
		NodeIPv4:       "",
		Runtime:        &runtime,
		WebUIEnabled:   true,
		Images:         productconfig.ImageReferences{HostAgent: "", BlobStorage: blobStorageImage},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	data, err := os.ReadFile(rendered)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if !strings.Contains(text, "webUIEnabled: true") {
		t.Fatalf("complete inference image pair must enable the control-plane and route flags:\n%s", text)
	}
	if !strings.Contains(text, "webUIHealthURL: "+productconfig.DefaultOpenWebUIHealthURL) {
		t.Fatalf("complete inference image pair must configure the session-bridge health gate:\n%s", text)
	}

	disabled, disabledCleanup, err := productconfig.PrepareValuesFile(valuesPath, productconfig.ValuesConfig{
		Profile:        productconfig.ProfileLANLLM,
		ProfileCatalog: testProfileCatalog(),
		ApplianceName:  "llm1",
		DNSZone:        "appliance.internal",
		NodeIPv4:       "",
		Runtime:        &runtime,
		WebUIEnabled:   false,
		Images:         productconfig.ImageReferences{HostAgent: "", BlobStorage: blobStorageImage},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer disabledCleanup()
	disabledData, err := os.ReadFile(disabled)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(disabledData), "webUIEnabled: true") {
		t.Fatalf("missing WebUI image pair must not expose the route:\n%s", disabledData)
	}
	if strings.Contains(string(disabledData), "webUIHealthURL:") {
		t.Fatalf("missing WebUI image pair must not configure a workspace health endpoint:\n%s", disabledData)
	}
}

func TestPrepareValuesFile_PublicOriginCloudflareUsesHTTPChannelRoute(t *testing.T) {
	valuesPath := filepath.Join(t.TempDir(), "values.yaml")
	if err := os.WriteFile(valuesPath, []byte("config: {}\nchannelIntegration:\n  ingress:\n    tlsSecretName: appliance-tls\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	catalog := productconfig.ProfileCatalog{
		"application-core": {Capabilities: []productconfig.Capability{productconfig.CapabilityBase, productconfig.CapabilityHost, productconfig.CapabilityAutomations, productconfig.CapabilityChannelIntegrations}},
	}
	runtime := runtimeconfig.Selection{}
	rendered, cleanup, err := productconfig.PrepareValuesFile(valuesPath, productconfig.ValuesConfig{
		Profile:        "application-core",
		ProfileCatalog: catalog,
		ApplianceName:  "big-machine",
		DNSZone:        "appliance.internal",
		NodeIPv4:       "",
		Runtime:        &runtime,
		WebUIEnabled:   false,
		Origins:        productconfig.OriginConfig{PublicOrigin: "https://local-app.example.test"},
		TLSTermination: "cloudflare",
		Images:         productconfig.ImageReferences{HostAgent: hostAgentImage, BlobStorage: blobStorageImage, ChannelIntegration: channelIntegrationImage},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	data, err := os.ReadFile(rendered)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, want := range []string{"canonicalOrigin: https://local-app.example.test", "host: local-app.example.test", "tlsTermination: cloudflare"} {
		if !strings.Contains(text, want) {
			t.Fatalf("rendered values missing %q:\n%s", want, text)
		}
	}
	if !strings.Contains(text, "- web\n") || !strings.Contains(text, "enabled: false") {
		t.Fatalf("Cloudflare channel route must use web without TLS:\n%s", text)
	}
}

func TestPrepareValuesFile_SeparateChannelOrigin(t *testing.T) {
	valuesPath := filepath.Join(t.TempDir(), "values.yaml")
	if err := os.WriteFile(valuesPath, []byte("config: {}\nchannelIntegration:\n  ingress:\n    tlsSecretName: appliance-tls\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	catalog := productconfig.ProfileCatalog{
		"application-core": {Capabilities: []productconfig.Capability{productconfig.CapabilityBase, productconfig.CapabilityHost, productconfig.CapabilityAutomations, productconfig.CapabilityChannelIntegrations}},
	}
	runtime := runtimeconfig.Selection{}
	rendered, cleanup, err := productconfig.PrepareValuesFile(valuesPath, productconfig.ValuesConfig{
		Profile:        "application-core",
		ProfileCatalog: catalog,
		ApplianceName:  "big-machine",
		DNSZone:        "appliance.internal",
		NodeIPv4:       "",
		Runtime:        &runtime,
		WebUIEnabled:   false,
		Origins:        productconfig.OriginConfig{PublicOrigin: "https://app.example.test", ChannelIntegrationOrigin: "https://channels.example.test"},
		TLSTermination: "cloudflare",
		Images:         productconfig.ImageReferences{HostAgent: hostAgentImage, BlobStorage: blobStorageImage, ChannelIntegration: channelIntegrationImage},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	data, err := os.ReadFile(rendered)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, want := range []string{"canonicalOrigin: https://app.example.test", "host: channels.example.test", "tlsTermination: cloudflare"} {
		if !strings.Contains(text, want) {
			t.Fatalf("rendered values missing %q:\n%s", want, text)
		}
	}
}

func TestPrepareValuesFile_RuntimeAuthDeliveryDefaultsToEventAndAllowsLocalOverride(t *testing.T) {
	valuesPath := filepath.Join(t.TempDir(), "values.yaml")
	if err := os.WriteFile(valuesPath, []byte("config: {}\napplicationServices:\n  auth: {}\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	catalog := productconfig.ProfileCatalog{
		"auth-only": {Capabilities: []productconfig.Capability{productconfig.CapabilityBase, productconfig.CapabilityApplicationAuth}},
	}
	runtime := runtimeconfig.Selection{}
	for _, test := range []struct {
		name string
		mode string
		want string
	}{
		{name: "production default", want: "deliveryMode: event"},
		{name: "local test override", mode: "local", want: "deliveryMode: local"},
	} {
		t.Run(test.name, func(t *testing.T) {
			rendered, cleanup, err := productconfig.PrepareValuesFile(valuesPath, productconfig.ValuesConfig{
				Profile:                    "auth-only",
				ProfileCatalog:             catalog,
				ApplianceName:              "auth",
				DNSZone:                    "appliance.internal",
				NodeIPv4:                   "",
				Runtime:                    &runtime,
				WebUIEnabled:               false,
				Origins:                    productconfig.OriginConfig{PublicOrigin: "https://auth.example.com", ChannelIntegrationOrigin: ""},
				TLSTermination:             "traefik",
				AuthServiceOTPDeliveryMode: test.mode,
				Images:                     productconfig.ImageReferences{HostAgent: "", BlobStorage: blobStorageImage, AuthService: authServiceImage},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer cleanup()
			data, err := os.ReadFile(rendered)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(data), test.want) {
				t.Fatalf("rendered values missing %q:\n%s", test.want, data)
			}
		})
	}

	_, cleanup, err := productconfig.PrepareValuesFile(valuesPath, productconfig.ValuesConfig{
		Profile:                    "auth-only",
		ProfileCatalog:             catalog,
		ApplianceName:              "auth",
		DNSZone:                    "appliance.internal",
		NodeIPv4:                   "",
		Runtime:                    &runtime,
		WebUIEnabled:               false,
		Origins:                    productconfig.OriginConfig{PublicOrigin: "https://auth.example.com", ChannelIntegrationOrigin: ""},
		TLSTermination:             "traefik",
		AuthServiceOTPDeliveryMode: "sms",
		Images:                     productconfig.ImageReferences{HostAgent: "", BlobStorage: blobStorageImage, AuthService: authServiceImage},
	})
	if err == nil {
		cleanup()
		t.Fatal("invalid Auth Service OTP delivery mode should fail")
	}
}

func TestInjectTLSSecretNames(t *testing.T) {
	dir := t.TempDir()
	controlPath := filepath.Join(dir, "control.yaml")
	if err := os.WriteFile(controlPath, []byte("ingress:\n  enabled: true\nchannelIntegration:\n  ingress:\n    enabled: true\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := productconfig.InjectTLSSecretName(controlPath, "capp-tls"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(controlPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if !strings.Contains(text, "tlsSecretName: capp-tls") || strings.Count(text, "tlsSecretName: capp-tls") != 2 {
		t.Fatalf("control-plane values must configure both ingress routes:\n%s", text)
	}

	registryPath := filepath.Join(dir, "registry.yaml")
	if err := os.WriteFile(registryPath, []byte("ingress:\n  enabled: true\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := productconfig.InjectRegistryTLSSecretName(registryPath, "capp-tls"); err != nil {
		t.Fatal(err)
	}
	registryData, err := os.ReadFile(registryPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(registryData), "tlsSecretName: capp-tls") {
		t.Fatalf("registry values must configure ingress TLS Secret:\n%s", registryData)
	}
}

func TestInjectTLSSecretNameRejectsInvalidName(t *testing.T) {
	path := filepath.Join(t.TempDir(), "values.yaml")
	if err := os.WriteFile(path, []byte("{}\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := productconfig.InjectTLSSecretName(path, "CAPP_TLS"); err == nil {
		t.Fatal("expected invalid TLS Secret name to fail")
	}
}

func TestInjectGeoSnapshotConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "values.yaml")
	if err := os.WriteFile(path, []byte("{}\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := productconfig.InjectGeoSnapshotConfig(path, productconfig.GeoSnapshotConfig{
		Enabled: true, Endpoint: "https://s3.example.com/", Bucket: "/zones/", Region: "ap-south-1", Prefix: "/geo/zones/", CredentialsSecret: "geo-snapshot-credentials",
	}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, want := range []string{"enabled: true", "endpoint: https://s3.example.com", "bucket: zones", "region: ap-south-1", "prefix: geo/zones", "credentialsSecretName: geo-snapshot-credentials"} {
		if !strings.Contains(text, want) {
			t.Fatalf("Geo snapshot values missing %q:\n%s", want, text)
		}
	}
}

func TestInjectGeoSnapshotConfigDisabledIsNoOp(t *testing.T) {
	path := filepath.Join(t.TempDir(), "values.yaml")
	original := "{}\n"
	if err := os.WriteFile(path, []byte(original), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := productconfig.InjectGeoSnapshotConfig(path, productconfig.GeoSnapshotConfig{CredentialsSecret: "geo-snapshot-credentials"}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != original {
		t.Fatalf("disabled Geo snapshot config changed values: %s", data)
	}
}

func TestPrepareDNSValuesFile_DigestPinAndLocalZone(t *testing.T) {
	path, cleanup, err := productconfig.PrepareDNSValuesFile(t.TempDir(), corednsImage, "appliance.internal", "192.0.2.10", "1.1.1.1")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, want := range []string{
		"digest: sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
		"hostNetwork: true",
		"hostname: \"\"",
		"ipv4: 192.0.2.10",
		"name: appliance.internal",
		"hostPath: /data/zon/logs/dns",
		"- 1.1.1.1",
		"create: false",
		"name: dns",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("rendered dns values missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "hostname: appliance") {
		t.Fatalf("dns values must not seed a product hostname:\n%s", text)
	}
}

func TestPrepareRegistryValuesFile_DigestPinAndPersistence(t *testing.T) {
	path, cleanup, err := productconfig.PrepareRegistryValuesFile(t.TempDir(), artifactServerImage, "registry1.appliance.internal")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if !strings.Contains(text, "digest: sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb") ||
		!strings.Contains(text, "repository: registry.local/artifact-server") ||
		!strings.Contains(text, "accessMode: ReadWriteOnce") ||
		!strings.Contains(text, productconfig.DefaultRegistryPublicKeySecret) ||
		!strings.Contains(text, "kubernetes.io/metadata.name: ace-control") ||
		!strings.Contains(text, "app.kubernetes.io/name: controlplane") ||
		!strings.Contains(text, "hostPath: /data/zon/logs/artifactserver") {
		t.Fatalf("unexpected registry values:\n%s", text)
	}
	for _, forbidden := range []string{"fileserver", "registry.local/fileserver", "/data/zon/logs/fileserver", "/data/zon/files"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("registry values unexpectedly contain removed fileserver surface %q:\n%s", forbidden, text)
		}
	}
}
func TestPrepareRegistryValuesFile_UsesApplianceFQDN(t *testing.T) {
	path, cleanup, err := productconfig.PrepareRegistryValuesFile(t.TempDir(), artifactServerImage, "registry1.appliance.internal")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if !strings.Contains(text, "realm: https://registry1.appliance.internal/api/v1/registry/token") {
		t.Fatalf("rendered registry values missing realm override:\n%s", text)
	}
	if strings.Contains(text, "host: appliance.internal.example.com") {
		t.Fatalf("registry ingress host should remain empty by default so /v2 matches appliance IP access too:\n%s", text)
	}
}

func TestPrepareInferenceValuesFile_DigestPinOnly(t *testing.T) {
	restore := productconfig.OverrideHostNVIDIACheckForTest(func() bool { return false })
	defer restore()
	path, cleanup, err := productconfig.PrepareInferenceValuesFile(t.TempDir(), inferenceRuntimeImage, inferenceManagerImage, openWebUIImage, openWebUIGatewayImage, runtimeconfig.Selection{Package: "std-llm", InferenceEngine: "ollama", Architecture: "amd64"})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if !strings.Contains(text, "repository: registry.local/inference-runtime") ||
		!strings.Contains(text, "digest: sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee") ||
		!strings.Contains(text, "repository: registry.local/inference-manager") ||
		!strings.Contains(text, "digest: sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff") ||
		!strings.Contains(text, "enabled: true") ||
		!strings.Contains(text, "repository: registry.local/open-webui") ||
		!strings.Contains(text, "digest: sha256:1111111111111111111111111111111111111111111111111111111111111111") ||
		!strings.Contains(text, "repository: registry.local/open-webui-gateway") ||
		!strings.Contains(text, "digest: sha256:2222222222222222222222222222222222222222222222222222222222222222") ||
		!strings.Contains(text, "name: inference") ||
		!strings.Contains(text, "create: false") || !strings.Contains(text, "engine: ollama") ||
		!strings.Contains(text, "registryName: "+productconfig.DefaultInferenceRoutingRegistry) ||
		!strings.Contains(text, "gpu:\n    driverCapabilities: all\n    enabled: false") {
		t.Fatalf("unexpected inference values:\n%s", text)
	}
	for _, forbidden := range []string{
		"hostPath:",
		"/data/zon/logs/inference",
		"/data/zon/inference/models",
		"persistence:",
		"mode:",
		"supportedModes:",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("inference values unexpectedly contain %q:\n%s", forbidden, text)
		}
	}
}

func TestPrepareNodeInferenceValuesFileBindsNamesAndPlacement(t *testing.T) {
	restore := productconfig.OverrideHostNVIDIACheckForTest(func() bool { return false })
	defer restore()
	path, cleanup, err := productconfig.PrepareNodeInferenceValuesFile(t.TempDir(), inferenceRuntimeImage, inferenceManagerImage, runtimeconfig.Selection{Package: "std-llm", InferenceEngine: "ollama", Architecture: "amd64"}, "gpu-worker-1", "uid-gpu-worker-1")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"fullnameOverride: inference-node-gpu-worker-1", "nodeName: gpu-worker-1", "nodeUID: uid-gpu-worker-1", "requireInferenceNode: true", "serviceName: inference-engine-gpu-worker-1", "claimName: models-gpu-worker-1", "registryName: " + productconfig.DefaultInferenceRoutingRegistry, "enabled: false"} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("node inference values missing %q:\n%s", want, raw)
		}
	}
}

func TestPrepareNodeInferenceValuesFileUsesValidatedRemoteGPU(t *testing.T) {
	restore := productconfig.OverrideHostNVIDIACheckForTest(func() bool { return false })
	defer restore()
	_, cleanup, err := productconfig.PrepareNodeInferenceValuesFile(t.TempDir(), inferenceRuntimeImage, inferenceManagerImage, runtimeconfig.Selection{Package: "acc-llm", InferenceEngine: "vllm", Architecture: "amd64"}, "gpu-worker-1", "uid-gpu-worker-1")
	defer cleanup()
	if err != nil {
		t.Fatalf("remote accelerated worker incorrectly used control-plane GPU probe: %v", err)
	}
}

func TestInferenceNodeResourceSuffixBoundsDerivedNames(t *testing.T) {
	node := "node-with-a-name-that-is-long-enough-to-require-a-resource-hash"
	restore := productconfig.OverrideHostNVIDIACheckForTest(func() bool { return false })
	defer restore()
	path, cleanup, err := productconfig.PrepareNodeInferenceValuesFile(t.TempDir(), inferenceRuntimeImage, inferenceManagerImage, runtimeconfig.Selection{Package: "std-llm", InferenceEngine: "ollama", Architecture: "amd64"}, node, "uid-long-node")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "serviceName: inference-engine-") && len(strings.TrimSpace(strings.TrimPrefix(trimmed, "serviceName: "))) > 63 {
			t.Fatalf("engine service name is too long: %q", trimmed)
		}
	}
}

func TestInferenceNodeReleaseNameMatchesNodeValues(t *testing.T) {
	name, err := productconfig.InferenceNodeReleaseName("gpu-worker-1")
	if err != nil || name != "inference-node-gpu-worker-1" {
		t.Fatalf("release name = %q, err=%v", name, err)
	}
}

func TestProductNamespacesForImagePullPreflightExcludesChartOwnedGeo(t *testing.T) {
	got := productconfig.ProductNamespacesForImagePullPreflight("ace-control")
	for _, namespace := range got {
		if namespace == productconfig.GeoNamespace {
			t.Fatalf("preflight namespaces must not include chart-owned Geo namespace: %v", got)
		}
	}
	if len(got) != len(productconfig.ProductNamespaces("ace-control"))-1 {
		t.Fatalf("preflight namespaces = %v; want all product namespaces except Geo", got)
	}
}

func TestPrepareInferenceValuesFile_AcceleratedRequiresGPU(t *testing.T) {
	restore := productconfig.OverrideHostNVIDIACheckForTest(func() bool { return false })
	defer restore()
	_, cleanup, err := productconfig.PrepareInferenceValuesFile(t.TempDir(), inferenceRuntimeImage, inferenceManagerImage, openWebUIImage, openWebUIGatewayImage, runtimeconfig.Selection{
		Package: "acc-llm", InferenceEngine: "vllm", Architecture: "arm64",
	})
	cleanup()
	if err == nil || !strings.Contains(err.Error(), "requires a usable GPU") {
		t.Fatalf("accelerated pack without GPU error=%v", err)
	}
}

func TestHostNVIDIAAvailable_UsesOverride(t *testing.T) {
	restore := productconfig.OverrideHostNVIDIACheckForTest(func() bool { return true })
	defer restore()
	if !productconfig.HostNVIDIAAvailable() {
		t.Fatal("expected override true")
	}
	restore2 := productconfig.OverrideHostNVIDIACheckForTest(func() bool { return false })
	defer restore2()
	if productconfig.HostNVIDIAAvailable() {
		t.Fatal("expected override false")
	}
}

func TestPrepareInferenceValuesFile_AcceleratedEnablesGPU(t *testing.T) {
	restore := productconfig.OverrideHostNVIDIACheckForTest(func() bool { return true })
	defer restore()
	path, cleanup, err := productconfig.PrepareInferenceValuesFile(t.TempDir(), inferenceRuntimeImage, inferenceManagerImage, openWebUIImage, openWebUIGatewayImage, runtimeconfig.Selection{
		Package: "acc-llm", InferenceEngine: "vllm", Architecture: "amd64",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if !strings.Contains(text, "engine: vllm") || !strings.Contains(text, "gpu:\n    driverCapabilities: all\n    enabled: true") {
		t.Fatalf("accelerated values must enable GPU:\n%s", text)
	}
	for _, forbidden := range []string{"mode:", "supportedModes:"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("inference values unexpectedly contain %q:\n%s", forbidden, text)
		}
	}
}

func TestResolveApplianceIdentity(t *testing.T) {
	identity, err := productconfig.ResolveApplianceIdentity("Registry1", "")
	if err != nil {
		t.Fatalf("ResolveApplianceIdentity: %v", err)
	}
	if identity.Name != "registry1" || identity.Zone != productconfig.DefaultLANDNSZone || identity.FQDN != "registry1.appliance.internal" {
		t.Fatalf("identity = %+v", identity)
	}
	if _, err := productconfig.ResolveApplianceIdentity("bad.name", "appliance.internal"); err == nil {
		t.Fatal("expected multi-label appliance name to fail")
	}
	if _, err := productconfig.ResolveApplianceIdentity("dns1", "appliance.local"); err == nil {
		t.Fatal("expected .local zone to fail")
	}
}

func TestSelectApplianceProfile_DefaultsToCore(t *testing.T) {
	profile := productconfig.SelectApplianceProfile("", "")
	if profile != productconfig.ProfileCore {
		t.Fatalf("profile = %q, want %q", profile, productconfig.ProfileCore)
	}
}

func TestResolveApplianceProfileWithCatalog_DefaultsToCore(t *testing.T) {
	profile, err := productconfig.ResolveApplianceProfileWithCatalog("", "", testProfileCatalog())
	if err != nil {
		t.Fatalf("ResolveApplianceProfileWithCatalog returned error: %v", err)
	}
	if profile != productconfig.ProfileCore {
		t.Fatalf("profile = %q, want %q", profile, productconfig.ProfileCore)
	}
}

func TestResolveApplianceProfileWithCatalog_PreservesCurrentWhenRequestedEmpty(t *testing.T) {
	profile, err := productconfig.ResolveApplianceProfileWithCatalog("", productconfig.ProfileStorage, testProfileCatalog())
	if err != nil {
		t.Fatalf("ResolveApplianceProfileWithCatalog returned error: %v", err)
	}
	if profile != productconfig.ProfileStorage {
		t.Fatalf("profile = %q, want %q", profile, productconfig.ProfileStorage)
	}
}

func TestResolveApplianceProfileWithCatalog_AcceptsLANDNSProfiles(t *testing.T) {
	catalog := testProfileCatalog()
	for _, requested := range []string{"landns", "storage-landns"} {
		t.Run(requested, func(t *testing.T) {
			profile, err := productconfig.ResolveApplianceProfileWithCatalog(requested, "", catalog)
			if err != nil {
				t.Fatalf("ResolveApplianceProfileWithCatalog(%q) returned error: %v", requested, err)
			}
			if profile != requested {
				t.Fatalf("profile = %q, want %q", profile, requested)
			}
			if !productconfig.HasCapabilityInCatalog(profile, productconfig.CapabilityDNS, catalog) {
				t.Fatal("expected dns capability")
			}
		})
	}
}

func TestResolveApplianceProfileWithCatalogUsesProvidedCatalog(t *testing.T) {
	catalog := productconfig.ProfileCatalog{
		"custom": {Capabilities: []productconfig.Capability{productconfig.CapabilityBase, productconfig.CapabilityHost}},
	}
	profile, err := productconfig.ResolveApplianceProfileWithCatalog("custom", "", catalog)
	if err != nil {
		t.Fatalf("ResolveApplianceProfileWithCatalog(custom): %v", err)
	}
	if profile != "custom" {
		t.Fatalf("profile = %q, want custom", profile)
	}
	if !productconfig.HasCapabilityInCatalog(profile, productconfig.CapabilityHost, catalog) {
		t.Fatal("custom profile should enable host")
	}
}

func TestResolveApplianceProfileWithCatalog_RejectsUnknownProfile(t *testing.T) {
	if _, err := productconfig.ResolveApplianceProfileWithCatalog("unknown", "", testProfileCatalog()); err == nil {
		t.Fatal("expected unknown profile to fail validation")
	}
}

func TestPrepareValuesFile_UsesMetadataProfileCatalog(t *testing.T) {
	dir := t.TempDir()
	valuesPath := filepath.Join(dir, "values.yaml")
	if err := os.WriteFile(valuesPath, []byte("config:\n  applianceProfile: core\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	catalog := productconfig.ProfileCatalog{
		"custom": {Capabilities: []productconfig.Capability{productconfig.CapabilityBase, productconfig.CapabilityHost}},
	}

	preparedPath, cleanup, err := productconfig.PrepareValuesFile(valuesPath, productconfig.ValuesConfig{
		Profile:        "custom",
		ProfileCatalog: catalog,
		ApplianceName:  "testapp",
		DNSZone:        productconfig.DefaultLANDNSZone,
		NodeIPv4:       "",
		Images:         productconfig.ImageReferences{HostAgent: hostAgentImage, BlobStorage: blobStorageImage},
	})
	defer cleanup()
	if err != nil {
		t.Fatalf("PrepareValuesFile returned error: %v", err)
	}
	prepared, err := os.ReadFile(preparedPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(prepared)
	if !strings.Contains(text, "applianceProfile: custom") {
		t.Fatalf("prepared values missing custom profile override: %s", text)
	}
	if strings.Contains(text, "applianceCatalog:") {
		t.Fatalf("prepared values must not inject applianceCatalog: %s", text)
	}
}

func TestPrepareValuesFile_PlaintextHTTPProjectsCapability(t *testing.T) {
	dir := t.TempDir()
	valuesPath := filepath.Join(dir, "values.yaml")
	if err := os.WriteFile(valuesPath, []byte("config: {}\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	catalog := productconfig.ProfileCatalog{
		"lan-kiosk": {Capabilities: []productconfig.Capability{productconfig.CapabilityBase, productconfig.CapabilityPlaintextHTTP}},
	}

	preparedPath, cleanup, err := productconfig.PrepareValuesFile(valuesPath, productconfig.ValuesConfig{
		Profile:        "lan-kiosk",
		ProfileCatalog: catalog,
		ApplianceName:  "testapp",
		DNSZone:        productconfig.DefaultLANDNSZone,
		NodeIPv4:       "",
		Images:         productconfig.ImageReferences{HostAgent: "", BlobStorage: blobStorageImage},
	})
	defer cleanup()
	if err != nil {
		t.Fatalf("PrepareValuesFile returned error: %v", err)
	}
	prepared, err := os.ReadFile(preparedPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(prepared), "- plaintext-http") {
		t.Fatalf("plaintext-http capability must be projected into chart values:\n%s", prepared)
	}
}

func TestInferenceValuesRejectUnsupportedRuntime(t *testing.T) {
	for _, runtime := range []runtimeconfig.Selection{{}, {Package: "std-llm", InferenceEngine: "vllm", Architecture: "amd64"}, {Package: "acc-llm", InferenceEngine: "ollama", Architecture: "arm64"}} {
		_, cleanup, err := productconfig.PrepareInferenceValuesFile(t.TempDir(), inferenceRuntimeImage, inferenceManagerImage, openWebUIImage, openWebUIGatewayImage, runtime)
		cleanup()
		if err == nil {
			t.Fatalf("unsupported runtime accepted: %+v", runtime)
		}
	}
}

func TestInjectPlacementNodeName(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "values.yaml")
	if err := os.WriteFile(path, []byte("config: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := productconfig.InjectPlacementNodeName(path, "192-168-1-151"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "nodeName: 192-168-1-151") {
		t.Fatalf("placement missing from values:\n%s", data)
	}
	overlay, cleanup, err := productconfig.PreparePlacementValuesFile(dir, "prime-1")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	overlayData, err := os.ReadFile(overlay)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(overlayData), "nodeName: prime-1") {
		t.Fatalf("placement overlay missing:\n%s", overlayData)
	}
}
