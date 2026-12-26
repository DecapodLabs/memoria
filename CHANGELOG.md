# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
