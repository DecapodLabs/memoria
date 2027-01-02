# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.7.0](https://github.com/DecapodLabs/memoria/compare/v0.6.2...v0.7.0) - 2027-01-02

### Fixed

- *(deps)* upgrade dactyl-db to v0.31.0

### Other

- Fix #359 batched Git reads, #360 correlated portfolios & strict scope, #317 remember known_at, and #311 overflow supersession
- Merge origin/main (2bdd9ee #356) and reconcile living specs and governance ([#339](https://github.com/DecapodLabs/memoria/pull/339))
- Qualify optional loopback local model-assisted retrieval ([#356](https://github.com/DecapodLabs/memoria/pull/356)) ([#357](https://github.com/DecapodLabs/memoria/pull/357))
- Implement DL-RES-007 context-preserving composition and embedded Git store (#339, #348-#351, #354, #355)
- Merge pull request #363 from DecapodLabs/agent/agy-mem359/arch_01mbaymc4h1mfr29-followups-359-360-317-311-316

## [0.6.2](https://github.com/DecapodLabs/memoria/compare/v0.6.1...v0.6.2) - 2027-01-01

### Added

- *(lifecycle-delivery)* keep unaccepted corrections eligible on dropped preview ([#326](https://github.com/DecapodLabs/memoria/pull/326))

### Other

- Add M8ven Score badge to README

## [0.6.1](https://github.com/DecapodLabs/memoria/compare/v0.6.0...v0.6.1) - 2026-12-31

### Fixed

- *(views,qual)* enforce #305 checked first-item byte budgets and #288 pinned-fixture outcome resolution ([#329](https://github.com/DecapodLabs/memoria/pull/329))
- *(git_transport)* inject GIT_TERMINAL_PROMPT=0 and GCM_INTERACTIVE=never unconditionally ([#320](https://github.com/DecapodLabs/memoria/pull/320))
- *(memoria)* close #308 dimensional grounding, IBC schedule, and stale-derivation convergence gaps

### Other

- Use the existing operations result type and reject unconsumed view arguments
- Require a matching accepted tip for single-decision CLI and MCP reads ([#321](https://github.com/DecapodLabs/memoria/pull/321))
- Stream the durable capture receipt before private synchronization on Memoria 0.6 ([#60](https://github.com/DecapodLabs/memoria/pull/60))
- release v0.6.0
- Update optional instruction in README
- Modify README for private fork instructions
- merge origin/main (c332be6) and refresh 0.207.0 spec projections ([#320](https://github.com/DecapodLabs/memoria/pull/320))
- merge origin/main (c4cc79d) and refresh spec projections ([#320](https://github.com/DecapodLabs/memoria/pull/320))
- merge origin/main (9d885d9) and refresh spec projections ([#320](https://github.com/DecapodLabs/memoria/pull/320))
- *(memoria)* merge origin/main (9d885d9) and refresh 0.206.2 spec manifest
- Reuse trigram buckets per query and report frozen retrieval limits ([#323](https://github.com/DecapodLabs/memoria/pull/323))

## [0.6.0](https://github.com/DecapodLabs/memoria/compare/v0.5.6...v0.6.0) - 2026-12-30

### Added

- *(memoria)* qualify #308 convergence, #287 scorer audit, and linked lifecycle fixes

### Other

- Update optional instruction in README
- Modify README for private fork instructions

- Preserve scoped readback and bind consolidated evidence to the accepted source revision (#308 #251 #60)

## [0.5.6](https://github.com/DecapodLabs/memoria/compare/v0.5.5...v0.5.6) - 2026-12-29

### Added

- *(lifecycle)* add read-only lifecycle preview, citation corrections, shared origins, and recovery qualification (#298, #251, #252, #299, #288, #243, #244)

### Fixed

- *(config)* preserve #78 retention-preview compatibility under synthetic past now_unix without altering accepted tests

## [0.5.5](https://github.com/DecapodLabs/memoria/compare/v0.5.4...v0.5.5) - 2026-12-28

### Fixed

- *(core)* reject partial Glacier migrations before publication ([#294](https://github.com/DecapodLabs/memoria/pull/294))

### Other

- Preserve the standalone dependency contract for publication IDs ([#260](https://github.com/DecapodLabs/memoria/pull/260))
- Integrate current main and reconcile reviewed obligations ([#268](https://github.com/DecapodLabs/memoria/pull/268))
- Integrate current main and reconcile reviewed obligations ([#260](https://github.com/DecapodLabs/memoria/pull/260))
- Keep source locations while reducing Cargo test linker input ([#268](https://github.com/DecapodLabs/memoria/pull/268))
- Verify revision-bound knowledge, fenced publication and checkout recovery (#260, #279)
- Isolate concurrent test stores using exclusive directory creation ([#260](https://github.com/DecapodLabs/memoria/pull/260))

## [0.5.4](https://github.com/DecapodLabs/memoria/compare/v0.5.3...v0.5.4) - 2026-12-27

### Fixed

- *(deps)* upgrade dactyl-db to v0.30.3 ([#289](https://github.com/DecapodLabs/memoria/pull/289))

### Other

- update Cargo.lock dependencies

## [0.5.3](https://github.com/DecapodLabs/memoria/compare/v0.5.2...v0.5.3) - 2026-12-27

### Fixed

- *(deps)* upgrade dactyl-db to v0.30.2

### Other

- update Cargo.lock dependencies

## [0.5.2](https://github.com/DecapodLabs/memoria/compare/v0.5.1...v0.5.2) - 2026-12-27

### Added

- *(transport)* harden bare-sidecar staged control-ref sync, .local host convention & blank private provisioning ([#273](https://github.com/DecapodLabs/memoria/pull/273))

## [0.5.1](https://github.com/DecapodLabs/memoria/compare/v0.5.0...v0.5.1) - 2026-12-26

### Fixed

- *(deps)* upgrade dactyl-db to v0.30.1 ([#278](https://github.com/DecapodLabs/memoria/pull/278))
- *(ci,release)* complete dactyl -> memoria -> decapod release cascade

## [0.5.0](https://github.com/DecapodLabs/memoria/compare/v0.4.0...v0.5.0) - 2026-12-26

### Added

- *(handoff)* deliver #170 bounded role-scoped handoff, #243 limit-1 control, reliance recovery & qualification ([#258](https://github.com/DecapodLabs/memoria/pull/258))
- *(qual)* label superseded recall matches, add MCP context-pack, scope uncertainty, and 1 MiB cloud chunk cap (#243 #170 #167 #244)
- *(qual)* enforce retrieval lifecycle boundaries, anti-contamination lineage, index identity, and strict MCP parity (#243 #182 #99 #122)
- *(cloud)* add memoria.git-object-store.v1 Git-over-Object-Store sync, CLI, and remote helper

### Fixed

- *(ci,relevance)* install decapod on release-only PRs ([#256](https://github.com/DecapodLabs/memoria/pull/256)), close #137 PRISM incremental controls, and qualify #167 tamper matrix
- *(cli)* drain bounded stdin before host-authority fail-closed check in librarian-mediated
- *(views)* emit explicit unknown_derivation for absent DerivationKind and verify dead-session cross-client correction ([#170](https://github.com/DecapodLabs/memoria/pull/170))

### Other

- *(merge)* sync origin/main b4828d0c (#254 + #255) into #243/#170/#167/#244 convergence
- *(merge)* sync origin/main 4fe9149d (#247 + #248) into memoria.git-object-store.v1
- *(merge)* sync origin/main 4fe9149d (#247 + #248) into #243/#170/#167/#244 convergence
- *(merge)* sync origin/main 44b0fb3 ([#245](https://github.com/DecapodLabs/memoria/pull/245)) into #243/#244 lifecycle and MCP convergence
- *(merge)* sync origin/main 44b0fb3 ([#245](https://github.com/DecapodLabs/memoria/pull/245)) into memoria.git-object-store.v1
- *(merge)* sync origin/main a038069a ([#254](https://github.com/DecapodLabs/memoria/pull/254)) into memoria.git-object-store.v1

## [0.4.0](https://github.com/DecapodLabs/memoria/compare/v0.3.0...v0.4.0) - 2026-12-26

### Added

- *(glacier,prism,exchange,docs)* lossless Glacier v2 migration & provenance, canonical PRISM Git persistence, opt-in per-reader cursor, and docs reconciliation (#179 #167 #132 #134 #136 #137 #169 #60 #244) ([#248](https://github.com/DecapodLabs/memoria/pull/248))
- *(ibc)* Inter-Bot Communications (IBC) discovery, replies, exact-revision acks & isolation ([#169](https://github.com/DecapodLabs/memoria/pull/169)) ([#247](https://github.com/DecapodLabs/memoria/pull/247))
- *(171)* preserve Request struct compat, bind policy/principal/dest approval, qualify source vs assertion withdrawal
- *(memoria)* versioned scoped edits, owner preference gate, and exact assertion withdrawal ([#171](https://github.com/DecapodLabs/memoria/pull/171))
- *(memoria)* add memoria-cloud-dactyl-e2e required proof lane and additive cloud-dactyl CLI feature ([#240](https://github.com/DecapodLabs/memoria/pull/240))
- *(memoria)* wire optional dactyl-db =0.30.0 data_handler and live DPoP DactylCloudTransport ([#240](https://github.com/DecapodLabs/memoria/pull/240))
- *(recall,docs)* verifiable admission/writer identity evidence ([#167](https://github.com/DecapodLabs/memoria/pull/167)) and reproducible two-agent walkthrough ([#173](https://github.com/DecapodLabs/memoria/pull/173))
- *(memoria)* unified S3-style object store, Decapod state machine, and [repo].backend cloud routing ([#240](https://github.com/DecapodLabs/memoria/pull/240))

### Fixed

- *(cli)* drain stdin before fail-closed env check in librarian-mediated ([#171](https://github.com/DecapodLabs/memoria/pull/171))
- *(ops)* derive Default on request structs and update cloud E2E tests ([#171](https://github.com/DecapodLabs/memoria/pull/171))

### Other

- Merge remote-tracking branch 'origin/main' into agent/antigravity-memoria-state-240/feat_01mapaa7kca0r8rt-s3-cloud-backend
