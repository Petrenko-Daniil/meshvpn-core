module meshvpn.local/core

go 1.26.0

require (
	filippo.io/edwards25519 v1.0.0
	github.com/fxamacker/cbor/v2 v2.10.0
	github.com/hdevalence/ed25519consensus v0.2.0
	github.com/x448/float16 v0.8.4
	golang.org/x/crypto v0.61.0
	pgregory.net/rapid v1.3.0
)

require meshvpn.local/spec v0.0.0

// Local workspace module; replaced by the real module path when repositories are split (ADR-0013).
replace meshvpn.local/spec => ../spec
