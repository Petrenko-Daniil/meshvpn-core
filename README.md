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

To remove a compromised or decommissioned device, rotate with `--grace-sec 0`. During a
grace window the previous generation is still accepted, so the removed device would keep
working until the window ends. For
Shadowsocks-2022 (SS-2022) inbounds, grace does not give an overlap: an inbound holds one
identity PSK (`iPSK`, ADR-0019) derived from the current generation only, so clients
with subscriptions from the previous generation fail until they refresh them, even
during `--grace-sec`. Plan the refresh of SS-2022 subscriptions before you rotate.

Rotation refuses to run while the previous generation is still in its grace window,
so a retry after a failed export cannot drop a generation that was never exported.
Pass `--force` only if you accept that. Then export the current generation first.

The v0 oplog has no `RotateSecret` operation. Securely install the exported 0600 file
on each remaining authority and restart it. For a compromised authority, revoke its
issuer and node separately and exclude it from distribution. Retry `export` with a
fresh filename if needed. Repeating `rotate` advances the generation again.

Use `--secret-gen N` to set the target generation explicitly; N must be greater than the
current one. After restoring an old backup, or if a generation was exported earlier by
other means, pass `--secret-gen` higher than any generation ever deployed. Reusing a
generation reuses its keys. Grace then covers generation N−1 only, which may never have
been deployed.

Back up the updated workspace. After grace, export and install again to remove previous
credential and subscription secrets from disk.

For any exported generation `g > 0`, including an explicit `--secret-gen` override,
`export` keeps exactly the preceding external subscription key (`g-1`) in
`prev_extsub_secret_hex`. Another admin may have added a sealed source or seat profile
that only an authority has seen. Retaining this key does not extend device credential
or subscription URL grace.

Before the next rotation, sync with all authorities and replace any sources or seat
profiles that still need `g-1`. Authorities cannot read older generations. To omit the
previous external key from a fresh export, use the following command only after syncing
and verifying that no such references remain. It prints a warning and affects only
this file.

```sh
meshctl --state-dir STATE --passphrase-file PASSPHRASE_FILE authority secrets export --out NEW_FILE --drop-prev-extsub
```

Post-rotation runbook: deliver the exported `0600` `secrets_file` to every remaining
authority and restart `meshd` (`SIGHUP` does not reload secrets); in `meshd`'s config,
remove `authority.secret_gen` (so it reads the generation from `secrets_file`) or update it
to match, otherwise `meshd` refuses to start with a conflict error. Keep clocks synchronized
across the admin machine, authorities, and nodes so grace deadlines match and ops pass
skew checks. `meshctl` currently has no command to re-encrypt an existing external
subscription resource in place (`meshctl res` supports only `import`, `list`, `assign`,
`release`, and `status`), so import a replacement with `meshctl res import` under the
current generation (while new `meshctl res assign` leases already seal `profile_sealed`
under the current generation).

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
