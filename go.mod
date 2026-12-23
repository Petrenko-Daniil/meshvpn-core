module meshvpn.local/core

go 1.27.5

require (
	filippo.io/edwards25519 v1.0.0
	github.com/fxamacker/cbor/v2 v2.10.0
	github.com/hdevalence/ed25519consensus v0.2.0
	golang.org/x/crypto v0.61.0
	meshvpn.local/spec v0.0.0
	pgregory.net/rapid v1.3.0
)

require (
	github.com/x448/float16 v0.8.4 // indirect
	golang.org/x/sys v0.51.0 // indirect
)

// Local workspace module; replaced by the real module path when repositories are split (ADR-0013).
replace meshvpn.local/spec => ../spec
