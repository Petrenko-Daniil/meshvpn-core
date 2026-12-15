// Package importer implements a strict, deterministic, I/O-free allowlist
// parser for third-party VPN subscriptions.
//
// The parser accepts raw subscription bytes plus caller-supplied options
// (such as an optional HTTP Content-Type hint and security policy toggles)
// and translates supported inputs into a deduplicated, deterministically
// ordered slice of normalized [Endpoint] values alongside per-entry
// [Rejected] diagnostics.
//
// Supported input formats:
//   - Plain newline-delimited URI lists
//   - Base64-encoded (standard or URL-safe, padded or unpadded) URI lists
//   - sing-box JSON profiles (outbounds subset; non-proxy sections ignored)
//   - Xray JSON profiles (outbounds subset; non-proxy sections ignored)
//   - WireGuard and AmneziaWG .conf files ([Interface] / [Peer])
//
// Clash/mihomo YAML subscriptions are explicitly out of scope and return
// [ErrUnsupportedFormat].
//
// Supported protocols:
//   - vless (reality, tls, none; tcp, ws, grpc, httpupgrade, xhttp, h2)
//   - vmess (base64 JSON URI and sing-box/Xray JSON; AEAD alterId=0 only)
//   - trojan (tls, reality; tcp, ws, grpc, httpupgrade, xhttp, h2)
//   - shadowsocks (SIP002 and legacy URIs, JSON; AEAD and 2022-blake3 ciphers)
//   - hysteria2 / hy2 (tls, pinSHA256, SPKI pins, optional salamander obfs)
//   - tuic (v5)
//   - wireguard and awg (URI and .conf, including AWG v1.0 and v1.5/v2 params)
//   - socks5 and http (only when [Options.AllowPlainProxies] is true)
//
// Determinism and safety: this package never touches wall-clock time,
// network sockets, DNS, the filesystem, or randomness. Resource caps,
// SSRF/private-address filtering, TLS downgrade rejection, and strict
// parameter allowlisting are enforced on all inputs.
package importer
