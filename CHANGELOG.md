# Changelog

All notable changes to `sshgw` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.7.1] - 2026-12-16

### Fixed & Hardened
- **Data-plane proxy & auto-wake hardening** ([#35](https://github.com/scclabs/sshgw/pull/35)):
  - Enforced strict post-auth auto-wake singleflight coalescing, bearer token file hot-reloading (`--auto-wake-token-file`), sanitized client stderr progress messages without leaking upstream URLs, and safe cancellation on client disconnect.
  - Hardened audit batch writer, `mmap` reload lifecycle, file watchers (`watch_linux.go` / `watch_darwin.go`), upstream connection pool cleanup, and `SnapshotClient` Ed25519 verification.
  - Tightened binary shard encoding/validation (`SSHGWBIN v1` + LZ4 envelope) and added regression coverage across `pkg/sshgateway`, `internal/proxy`, and `internal/controller`.
- **Control-plane incremental planning & packaging** ([#35](https://github.com/scclabs/sshgw/pull/35)):
  - Fixed gateway incremental shard planning, cache/index invalidation, watch predicates, `SnapshotServer` persistence/auth, and Helm chart NetworkPolicy/RBAC/ServiceMonitor templates.
  - Aligned multi-arch Docker release pipeline (`Dockerfile`, `.ko.yaml`, `.github/workflows/release.yml`) to bundle both `/manager` and standalone zero-k8s `/sshgw-proxy` binaries.

### Added
- **Automated full-stack & live-cluster E2E test suites** ([#36](https://github.com/scclabs/sshgw/pull/36)):
  - Added full-stack control-plane + real `sshgw-proxy` OS subprocess E2E suite (`test/fullstack/`, wired into `make test` and `make test-e2e-fullstack`) covering positive SSH routing/PTY/audit/drain, cross-namespace `SSHReferenceGrant`, 3-layer CIDR enforcement, auto-wake coalescing & token rotation, `Hyperscale` signed snapshots, 3-phase `sshgw-identity` rotation, CRD CEL & security rejections, username conflicts & live session revocation, dependency timeouts/disconnects, controller/proxy restarts & tamper self-healing, and zero-orphan cleanup.
  - Added non-destructive live-cluster E2E suite (`test/e2e/cluster_e2e_test.go`, `//go:build cluster_e2e`, `make test-e2e-cluster`) running in isolated ephemeral namespaces while preserving `make test-e2e`'s strict Kind-only guard.
  - Eliminated envtest deployment/shard convergence races in `internal/controller` and `test/fullstack`.

### Release Artifacts
- Container Image (`linux/amd64`, `linux/arm64`): `ghcr.io/scclabs/sshgw:0.7.1`
- Helm Chart (OCI): `oci://ghcr.io/scclabs/charts/sshgw:0.7.1`

## [0.7.0] - 2026-12-10

### Added
- Surface instance status messages on SSH auto-wake via stderr ([#34](https://github.com/scclabs/sshgw/pull/34)).
- Support on-demand scale-to-zero auto-wake for annotated `SSHRoute` resources ([#33](https://github.com/scclabs/sshgw/pull/33)).

### Fixed
- Harden identity key ConfigMap projection, `SnapshotServer`, TSV hardware-key check, and post-auth wake ([#32](https://github.com/scclabs/sshgw/pull/32)).

## [0.6.4] - 2026-12-08

### Changed
- Bump release version to `0.6.4` across Helm chart, default gateway image, documentation, and tests ([#31](https://github.com/scclabs/sshgw/pull/31)).

[0.7.1]: https://github.com/scclabs/sshgw/compare/v0.7.0...v0.7.1
[0.7.0]: https://github.com/scclabs/sshgw/compare/v0.6.4...v0.7.0
[0.6.4]: https://github.com/scclabs/sshgw/compare/v0.6.3...v0.6.4
