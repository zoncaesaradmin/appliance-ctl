# Product values and audience origins

Product image selection remains driven by the verified signed bundle and profile
metadata. `install.Resolved.ProductImageReferences` projects those exact references
into `productconfig.ImageReferences`; it does not select or rewrite artifacts.
`productconfig.ValuesConfig` names the images, runtime, profile/modules, origins,
TLS termination and auth delivery settings. `RenderValues` is pure;
`PrepareValuesFile` validates first, then reads the signed base document and writes
a temporary file with mode `0600`. All lifecycle callers use this typed path.

## Install-time forwarding

Release configuration forwards these optional settings to `zonctl install`,
`zonctl upgrade` and `zonctl cluster-finalize`:

| Release setting | CLI flag | Install and upgrade option |
| --- | --- | --- |
| `install.public_origin` | `--public-origin` | `PublicOrigin` |
| `install.provider_origin` | `--provider-origin` | `ProviderOrigin` |
| `install.operator_origin` | `--operator-origin` | `OperatorOrigin` |
| `install.channel_integration_origin` | `--channel-integration-origin` | `ChannelIntegrationOrigin` |

The typed values input is `ValuesConfig.Origins`, of type `OriginConfig`, with the
same four exported string fields. Origins use HTTPS, accept explicit ports, and
must not contain credentials, a path, a query or a fragment. A root trailing slash
is normalized away. DNS names are normalized to lowercase. Application-facing
capabilities retain the existing requirement for an explicit `--public-origin`.
Upgrade/refresh callers must supply the intended origins again, as they do today
for the public origin; installed-state and signed-manifest schemas are unchanged.

## Defaults and routing

The customer origin remains `public_origin`; when no public origin is supplied,
values-only tooling uses `https://<appliance-name>.<dns-zone>`.

| Public origin | Default provider origin | Default operator origin |
| --- | --- | --- |
| `https://app.customer.example:8443` | `https://provider.customer.example:8443` | `https://operator.customer.example:8443` |
| `https://portal.customer.example` | `https://provider.portal.customer.example` | `https://operator.portal.customer.example` |
| `https://192.0.2.10:8443` | Same public origin | Same public origin |
| Appliance LAN FQDN or localhost | Same public origin | Same public origin |

For public DNS, a leading `app`, `provider` or `operator` label is replaced with
the destination audience label. Otherwise the audience label is prepended. An
explicit provider/operator origin overrides derivation. Channel integration
origin defaults to the customer origin independently of the other audiences.

The installer writes the full origins, including ports, to:

- `config.canonicalOrigin` (customer);
- `applicationServices.identity.origin`, `.providerOrigin`, `.operatorOrigin`;
- `applicationServices.auth.origin`, `.providerOrigin`, `.operatorOrigin`.

Root routing uses port-free `ui.customerHost`, `ui.operatorHost`, and
`applicationServices.providerSvc.ingress.host`. LAN/IP/localhost root host fields
are empty. Provider/operator host fields are also empty when they equal the
public hostname, even if their ports differ, so they cannot capture shared-host
root traffic. Provider and operator cannot claim the same distinct DNS hostname.

Explicit `/app/login`, `/provider/login`, `/operator/login`, console paths and
profile fallbacks remain available. Host selection does not grant API access or
change accounts, staff membership, bootstrap credentials or session audiences.

## TLS and parent integration

With direct Traefik termination, generated ingress certificates include the
resolved customer/provider/operator/channel hostnames in addition to existing LAN
and management SANs. These application hostnames are not added to the K3s API
server's identity or host DNS aliases. Operator-supplied certificates remain the
operator's responsibility and must cover the public hosts they serve.

With Cloudflare termination, the edge owns public TLS/SANs. The local appliance
certificate retains its LAN identity; public routes use the existing Cloudflare
HTTP entrypoint policy. Explicit ports describe the externally reachable origin;
operators must provide matching edge forwarding/listeners.

The parent code changes must align chart defaults/schema, ingress/ForwardAuth,
auth environment, UI root routing and PWA metadata with these values. Release
must forward both optional audience flags through install, upgrade, cluster
finalize and public-helper flows, validate origins including ports, and derive
verification assertions from configuration. No target hostname enters product
bundle assembly, and signed wire formats remain unchanged.
