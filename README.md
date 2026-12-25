# meshvpn-core

Deterministic control plane of MeshVPN: authority chain, op log, credentials, sync, bundles, the path-selection kernel, the node contract, the deterministic simulator, meshctl and meshd.

### Operator state backups

Protect the meshctl state directory with an encrypted backup before key rotation or recovery: `meshctl --state-dir STATE --passphrase-file PASSPHRASE_FILE backup --out BACKUP`. Store the backup and passphrase separately. Restore into a new directory with `meshctl --state-dir NEW_STATE --passphrase-file PASSPHRASE_FILE restore --in BACKUP`; restore authenticates the archive and verifies the workspace and saved keys before installing it. A backup contains the local operator keys, configuration, and oplog. The restore destination must not already exist.

### Offline network secret rotation

Use this procedure for authority compromise or suspicious decommission (ADR-0004,
ADR-0030, CONTROL_PLANE §4.8). Back up the owner workspace first and use an active
admin key with `users:secrets`.
Check that `meshctl --state-dir STATE --offline status` matches the deployed generation.
Older workspaces start at zero even if a different generation was previously exported
with `--secret-gen`. An explicit export override never advances the workspace.

```sh
meshctl --state-dir STATE --passphrase-file PASSPHRASE_FILE authority secrets rotate --grace-sec 3600
meshctl --state-dir STATE --passphrase-file PASSPHRASE_FILE authority secrets export --out NEW_FILE
```

Rotation advances the local generation once and starts grace immediately. The example
allows one hour. Omitting `--grace-sec` cuts over immediately. Only the preceding
generation can overlap. AWG switches immediately even during grace. Devices that miss
the refresh window need a new device bundle. Refresh third-party subscription URLs too.

The v0 oplog has no `RotateSecret` operation. Securely install the exported 0600 file
on each remaining authority and restart it. For a compromised authority, revoke its
issuer and node separately and exclude it from distribution. Retry `export` with a
fresh filename if needed. Repeating `rotate` advances the generation again.

Back up the updated workspace. After grace, export and install again to remove previous
credential and subscription secrets from disk. The previous external subscription key
is included while local sources or seat profiles still reference it. Replace affected
sources and profiles before the next rotation. Authorities can read only two generations.

This repository is a component of [MeshVPN](https://github.com/Petrenko-Daniil/meshvpn) and is
checked out there as the `core/` submodule. It is built and tested from the umbrella
repository (Go workspace, shared Makefile and CI):

```sh
git clone --recursive https://github.com/Petrenko-Daniil/meshvpn.git
cd meshvpn && make check
```

Rules for contributors and coding agents, the decision process and the commit format are
defined in the umbrella repository: [AGENTS.md](https://github.com/Petrenko-Daniil/meshvpn/blob/main/AGENTS.md),
[CONTRIBUTING.md](https://github.com/Petrenko-Daniil/meshvpn/blob/main/CONTRIBUTING.md).
Issues and decisions are tracked in the umbrella repository.

Status: pre-alpha, under active development.
