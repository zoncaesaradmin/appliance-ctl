package rolloutsets

const (
	AceInfraReleaseName   = "appliance-ace-infra"
	AceAppCoreReleaseName = "appliance-ace-app-core"
	AceAppsReleaseName    = "appliance-ace-apps"
	DNSSupportReleaseName = "appliance-dns-support"
)

func AceSystemOverlay() map[string]any {
	return rolloutOverlay(false, true, false, false, false, false)
}

func AceInfraOverlay() map[string]any {
	overlay := rolloutOverlay(true, false, false, false, false, false)
	overlay["infraNamespace"] = map[string]any{"create": false, "name": "ace-infra"}
	return overlay
}

func AceAppCoreOverlay() map[string]any {
	overlay := rolloutOverlay(false, false, true, false, false, false)
	overlay["appCoreNamespace"] = map[string]any{"create": false, "name": "ace-core"}
	return overlay
}

func AceAppsOverlay(geoEnabled bool) map[string]any {
	return rolloutOverlay(false, false, false, true, false, geoEnabled)
}

func DNSSupportOverlay() map[string]any {
	return rolloutOverlay(false, false, false, false, true, false)
}

func rolloutOverlay(aceInfra, aceSystem, aceAppCore, aceApps, dnsSupport, geoEnabled bool) map[string]any {
	return map[string]any{
		// Geo is owned by the dedicated ace-apps rollout. Keep this explicit in
		// every slice so a stale chart default cannot make ace-control (or any
		// other release) claim the ace-app-geo Namespace.
		"geo": map[string]any{"enabled": geoEnabled},
		"rollout": map[string]any{
			"aceInfra":   map[string]any{"enabled": aceInfra},
			"aceSystem":  map[string]any{"enabled": aceSystem},
			"aceAppCore": map[string]any{"enabled": aceAppCore},
			"aceApps":    map[string]any{"enabled": aceApps},
			"dnsSupport": map[string]any{"enabled": dnsSupport},
		},
	}
}
