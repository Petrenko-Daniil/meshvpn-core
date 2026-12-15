//go:build deps

// Package deps pins the third-party modules core is allowed to use, so that
// `go mod tidy` keeps them while packages are still being written. Adding a
// dependency requires a reason in the commit body (AGENTS.md §4).
package deps

import (
	_ "github.com/fxamacker/cbor/v2"
	_ "github.com/hdevalence/ed25519consensus"
	_ "golang.org/x/crypto/blake2b"
	_ "golang.org/x/crypto/hkdf"
	_ "golang.org/x/crypto/nacl/box"
	_ "pgregory.net/rapid"
)
