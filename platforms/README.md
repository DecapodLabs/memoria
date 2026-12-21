# Memoria Native Share Platform Coverage (#120)

All portable capture envelope logic (`memoria.share.envelope.v1`), pre-persistence #84 redaction, durable atomic queue (`<git-common-dir>/memoria/share-queue/`), and Git 256-byte datagram commit logic live in `crates/memoria-core/src/share_intake.rs`. OS-specific share-sheet / Quick Action glue lives strictly outside `crates/memoria-core` (`platforms/`).

## Platform Coverage Matrix & Honest Device Verification Status

| Platform | Target / Artifact | Input Types | Status | Honest Verification Status |
|---|---|---|---|---|
| **macOS** | `platforms/macos/ShareToMemoria/memoria-share-macos.swift` (Quick Action / Services helper) & `ShareExtension/ShareViewController.swift` + `Info.plist` (`com.apple.share-services`) | URL, selected text, non-executable documents | **Implemented** | `memoria-share-macos.swift` compiled with Apple `swiftc` and verified end-to-end on macOS arm64 host invoking `memoria share-enqueue` against a real local Git repository. App Extension bundle (`ShareViewController.swift`) requires an Xcode-signed host app container for interactive macOS System Settings registration; not yet notarized/signed. |
| **iOS / iPadOS** | Planned `UIActivityViewController` / Share Extension targeting `memoria.share.envelope.v1` | URL, selected text, documents | **Planned** | **Not verified on a physical iOS device.** Requires an Xcode iOS host app + App Group container to share the durable queue directory with the main app. |
| **Android** | Planned `ACTION_SEND` Intent receiver targeting `memoria.share.envelope.v1` | URL, selected text, documents | **Planned** | **Not verified on a physical Android device.** |
| **CLI / Cross-Platform** | `memoria share-enqueue`, `memoria share-queue`, `memoria share-drain` | URL, selected text, documents (JSON stdin) | **Implemented** | Verified offline by automated Rust integration tests (`tests/share_reading_cited.rs`). |

## Security & Privacy Boundaries

- Destinations default to **Private Memoria (`is_private: true`)**; remembered authorized destinations are never silently switched if authorization is revoked.
- Diagnostics emitted by `memoria share-enqueue`, `memoria share-queue`, and `memoria share-drain` omit credentials, private URLs, raw notes, and document bodies.
- Shared content is always marked `untrusted_data: true`, scanned for prompt-injection patterns, and never executed or auto-disclosed.
