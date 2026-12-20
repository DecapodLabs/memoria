# Distribution and private instances

Target workflow: [issue #4](https://github.com/DecapodLabs/memoria/issues/4). The public template is not yet qualified for private generation.

Create an independent **private** repository from the public template, not a public fork. A provider-neutral local bootstrap path is also required. Private data never belongs in the public upstream, its CI logs or its issue tracker.

The distribution tree must include initialized, portable Decapod configuration and living specifications, but no development authority, machine-specific paths, credentials, runtime state, workspaces, or personal data. The agent checks readiness and initializes its local runtime state using Decapod when necessary. Users do not need to know storage paths or invoke routine setup commands.

Before release, demonstrate independent private generation, first capture, lookup in a fresh session, governed merge, correction and recovery from a clean clone. Verify the visibility and ownership of the intended remote before allowing private data publication. Installation, upgrades and rollback must preserve custody and existing knowledge.

See [architecture](architecture.md) and [release qualification](https://github.com/DecapodLabs/memoria/issues/41).
