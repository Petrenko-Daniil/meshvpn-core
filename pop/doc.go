// Package pop implements device GetBundle proof of possession (ADR-0036,
// spec/proto/authority/README.md §4.4, §4.4a, §5.4.1).
//
// An authority issues a short-lived single-use challenge sealing a 32-byte
// random nonce to the device's X25519 box_key (sealed box v2, purpose
// "pop-challenge", generation = ExpiresAt). The device opens the box with its
// private key and computes an HMAC-SHA256 proof binding the challenge and the
// full GetBundleRequest parameters.
//
// This package is deterministic: time and randomness are always injected via
// env.Clock and io.Reader.
package pop
