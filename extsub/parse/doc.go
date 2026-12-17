// Package parse is the pure, I/O-free allowlist parser for third-party VPN
// subscriptions (spec/extsub/README.md §5, ADR-0032 §13).
//
// [Parse] turns a payload (plain or base64 URI list, sing-box JSON, Xray
// JSON, WireGuard/AmneziaWG .conf; optionally gzip-compressed) into
// normalized [Endpoint] values under hard limits. One bad entry never fails
// the document: it is reported in [Result.Errors] with a stable code.
// [ReadUserInfo] and [RefreshInterval] read the provider response
// headers, and [ValidateSourceURL] checks a subscription URL syntactically.
//
// The package never touches the network, DNS, the filesystem, the clock or
// randomness; equal inputs give equal outputs. Resolved addresses must still
// be checked by the SSRF-safe dialer of the fetcher.
//
// Contract and fixtures: spec/vectors/extsub/parse/README.md.
package parse
