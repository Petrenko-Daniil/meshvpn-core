// Package crypto holds the control-plane cryptographic primitives fixed by
// docs/CONTROL_PLANE.md §2:
//
//   - Ed25519 signatures. Signing uses crypto/ed25519; verification uses
//     github.com/hdevalence/ed25519consensus (ZIP 215 rules), so every node
//     reaches the same validity verdict for every (key, message, signature).
//   - BLAKE2b-256 hashing (unkeyed BLAKE2b with a 32-byte digest).
//   - HKDF-SHA256 key derivation (RFC 5869).
//   - Sealed box: anonymous public-key encryption to a recipient's X25519
//     key with XChaCha20-Poly1305; see SealAnonymous for the exact layout.
//
// Randomness is always injected as an io.Reader so callers in deterministic
// code (and the simulator) control it.
package crypto
