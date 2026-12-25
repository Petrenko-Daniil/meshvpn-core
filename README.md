# meshvpn-core

Deterministic control plane of MeshVPN: authority chain, op log, credentials, sync, bundles, the path-selection kernel, the node contract, the deterministic simulator, meshctl and meshd.

### Operator state backups

Protect the meshctl state directory with an encrypted backup before key rotation or recovery: `meshctl --state-dir STATE --passphrase-file PASSPHRASE_FILE backup --out BACKUP`. Store the backup and passphrase separately. Restore into a new directory with `meshctl --state-dir NEW_STATE --passphrase-file PASSPHRASE_FILE restore --in BACKUP`; restore authenticates the archive and verifies the workspace and saved keys before installing it. A backup contains the local operator keys, configuration, and oplog. The restore destination must not already exist.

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
