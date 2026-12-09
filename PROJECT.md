# Zon Appliance / Zonited Project Context

`appliance-ctl` is the lifecycle repository in a three-repository product:

- `appliance-code`: product services, UI, APIs, OpenAPI, catalogs and charts.
- `appliance-ctl`: `zonctl`, signed-bundle validation and target lifecycle.
- `appliance-release`: build, publish, signed bundle assembly and verification.

The product handoff is:

```text
appliance-code → release-input → appliance-release signed bundle → zonctl install
```

## Product decisions to preserve

- The bootstrap appliance administrator is a console administrator, not an
  operator user.
- Fresh initialization creates `default-operator-account`; bootstrap operator
  credentials create a human operator user linked to that account. Multiple
  operator staff users share the account. General appliance users remain
  supported separately.
- Provider/offering/application business logic belongs in `appliance-code`.
  `zonctl` consumes signed product inputs and must not invent provider,
  operator, offering or water-can domain behavior.
- Provider profile completion needs no approval. Provider offering requests are
  auto-approved/enabled by default for now. Platform business tools are
  independent of operator offering availability.
- Console, operator, provider and customer authentication audiences remain
  separate. Hostname/path routing is not authorization.

## Lifecycle contract

`zonctl` owns Ubuntu host checks, K3s ownership, embedded-etcd staging/finalize,
Helm deployment, signed image preload/tagging, secrets, TLS, storage, health,
backup/restore, upgrade, rollback, reset and diagnostics. It must remain
manifest-driven and fail closed on invalid or unverified artifacts.

The supported production package is a signed offline bundle. Runtime and target
installation must not need public internet access. The normal deployment loop
does not run local API tests or coverage; `--verify-local` is the explicit opt-in
for that separate suite.

## Cross-repository change checklist

When changing packaging, install, images, charts, lifecycle configuration or a
shared API contract, check the complete path:

```text
product source → release-input → signed bundle → zonctl verification/preload
→ Helm values → running service → API/UI verification
```

Run `make verify` in every edited repository, inspect the complete diff, and
confirm producer/consumer tests and documentation are updated together.
