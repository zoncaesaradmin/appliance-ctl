# Appliance CLI Invariants

These rules apply to all implementation and documentation in this repository.

## Project Context

This repository is one part of the Zon Appliance / Zonited platform. Read
`PROJECT.md` before making cross-repository changes. The three repositories are
one product: `appliance-code` supplies product services/UI/contracts/charts,
`appliance-ctl` supplies `zonctl` and target lifecycle, and `appliance-release`
builds, signs and verifies the offline delivery bundle.

Preserve these current product decisions:

- The bootstrap appliance administrator is a console administrator. It is not
  an operator user. Fresh initialization creates the persisted
  `default-operator-account`; bootstrap operator credentials create a human
  operator user linked to it. Multiple operator staff users share that account,
  while ordinary appliance users remain supported separately.
- Provider and offering domains are application-level concerns. `zonctl` must
  consume their signed product inputs and lifecycle configuration without
  inventing provider, operator, offering or water-can business logic.
- Provider profile completion does not require approval. Provider offering
  participation is auto-approved/enabled by default for the current product
  stage. Platform business tools are independent of operator offerings.
- Preserve separate console, operator, provider and customer audiences and
  their authentication boundaries. Hostname/path routing is not authorization.
- Any packaging/install/lifecycle change must be checked across the complete
  producer-to-consumer path: product source → release-input → signed bundle →
  `zonctl` validation/preload → Helm values → running service → API/UI checks.

The normal deployment loop does not run local API tests or coverage. Those are
explicitly requested with `--verify-local`; installed health and API smoke
checks remain part of deployment verification.

## Workload Identity And Storage Security

- Run K3s rootful for the initial appliance baseline, but require appliance application containers to run as non-root.
- Assign fixed numeric UID/GID values for every component and keep them stable across releases; never rely only on Linux usernames in installer logic, diagnostics, evidence, or docs.
- Use pod-level `runAsUser`, `runAsGroup`, `runAsNonRoot`, `fsGroup`, and `fsGroupChangePolicy: OnRootMismatch` for application and workflow pods rendered or validated by this CLI.
- Use distinct per-component UIDs/GIDs and a separate shared filesystem GID for writable storage shared across components or workflow pods. The shared GID must not be the same number as a service UID.
- Use setgid directories and group-writable modes such as `2770` for shared writable storage; never use `chmod 777` as the normal solution.
- Give each service its own PVC unless the storage is genuinely shared. Treat every writable host mount or `hostPath` as a security-sensitive product interface that must be documented, ownership-checked, and preserved or wiped only by explicit lifecycle policy.
- Builder workspace source trees live under `/data/zon/workspaces` and must survive factory reset by default; wipe them only when an explicit workspace-wipe lifecycle option such as `zonctl factory-reset --wipe-workspaces` is implemented, documented, and invoked.
- Runtime service logs live under the appliance data path `/data/zon/logs/<service>/`, not under the system log tree.
- Runtime service log directories are an operator-facing inspection interface: keep them service-owner writable, but host-user readable/traversable, normally mode `2755`. Do not treat them like private shared writable workspace storage.
- Keep application container root filesystems read-only and mount only explicit writable paths.
- Use root init containers only as documented, narrow ownership-preparation or migration mechanisms.
- Validate normal workloads against Pod Security Admission, preferably the Restricted profile. Any required exception, such as a documented host-visible workspace or host log path, must be explicit.
- Installer, verification, support bundles, and health diagnostics must include storage ownership and writeability checks for appliance-owned writable paths, including service log directories and builder workspace storage.
- Test fresh install, upgrade, rollback, backup restore, and machine migration paths when changing UID/GID, storage, PVC, hostPath, or ownership behavior.

## Local Verification Discipline

- Any time you edit this repository, run `make verify` in this repository before considering the work complete.
- Apply this even for small code, schema, test, Makefile, or documentation changes unless the user explicitly tells you not to run verification.
- If `make verify` fails, fixing that failure becomes the first follow-up task before any further feature work or close-out.
- Do not treat the task as done while `make verify` is failing. Either fix the failure or report the exact blocker and the failing log/location.

## End-To-End Fix Discipline

- Full dependency map, OCI contract, change→check matrix, and done-gate: `.cursor/rules/appliance-cross-repo-e2e.mdc` (always applied).
- Before closing any bug fix that touches packaging, install, image preload, charts, workflows, or cross-repo contracts, walk the full operator path: export → release-input → signed bundle → zonctl preload/import/tag → Helm values/config → control-plane → workflow/workload image resolve → observable success.
- A change is incomplete if it only updates one side of a producer/consumer pair (for example packaging writes `registry.local/<name>:bundled` while zonctl still requires annotation == digest pin). Update every dependent check, test, docs/example, and sibling repo in the same fix set.
- Do not treat “make verify passed in one repo” as sufficient when the release flow spans `appliance-release`, `appliance-ctl`, and `appliance-code`; verify each edited repo and explicitly re-check the shared contract.
- Do not hand off another long release-flow run while a known cross-repo contract mismatch remains.

