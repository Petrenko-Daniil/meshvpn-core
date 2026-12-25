// Package meshctl provides the public entrypoints of the meshctl admin CLI
// for in-process callers across module boundaries.
package meshctl

import (
	internal "meshvpn.local/core/internal/meshctl"
)

type (
	// App holds injectable dependencies for meshctl CLI execution and testing.
	App = internal.App

	// Exporter compiles offline bundles and third-party subscriptions.
	Exporter = internal.Exporter

	// CompileExporter implements Exporter using core/compile and core/bundle.
	CompileExporter = internal.CompileExporter

	// SecretRotation is the local issuer generation and grace window.
	SecretRotation = internal.SecretRotation

	// BundleExportRequest carries the inputs needed to build and sign a NetworkBundle.
	BundleExportRequest = internal.BundleExportRequest

	// SubExportRequest carries the inputs needed to render a third-party subscription.
	SubExportRequest = internal.SubExportRequest

	// OwnerSecrets holds the offline owner (root) key material and master_secret.
	OwnerSecrets = internal.OwnerSecrets

	// Workspace holds the opened meshctl state directory and local replica store.
	Workspace = internal.Workspace
)

var (
	// Run executes meshctl with args and default OS dependencies, returning an exit code.
	Run = internal.Run

	// OpenWorkspace loads an existing meshctl workspace from dir.
	OpenWorkspace = internal.OpenWorkspace

	// LoadOwnerSecrets reads and decrypts <dir>/owner.key.
	LoadOwnerSecrets = internal.LoadOwnerSecrets

	// ResolvePassphrase reads a passphrase from file or MESHCTL_PASSPHRASE.
	ResolvePassphrase = internal.ResolvePassphrase
)
