package importer

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"meshvpn.local/core/crypto"
)

var (
	prefixThisNetwork = netip.MustParsePrefix("0.0.0.0/8")
	prefixCGNAT       = netip.MustParsePrefix("100.64.0.0/10")
	prefixReservedV4  = netip.MustParsePrefix("240.0.0.0/4")
	prefixBroadcast   = netip.MustParsePrefix("255.255.255.255/32")
)

// validateServer validates and canonicalizes a server hostname or IP literal.
func validateServer(raw string, opts Options) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("missing server host")
	}
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		s = s[1 : len(s)-1]
	}
	if s == "" || len(s) > 253 {
		return "", fmt.Errorf("invalid server host length")
	}
	for i := range len(s) {
		c := s[i]
		if c <= 0x20 || c >= 0x7f || c == '%' || c == '/' || c == '\\' || c == '?' || c == '#' || c == '@' {
			return "", fmt.Errorf("invalid character in server host")
		}
	}

	if addr, err := netip.ParseAddr(s); err == nil {
		if addr.Zone() != "" {
			return "", fmt.Errorf("IPv6 zone IDs are not allowed")
		}
		addr = addr.Unmap()
		if err := checkAddrAllowed(addr, opts); err != nil {
			return "", err
		}
		return addr.String(), nil
	}

	// Reject anything with colons that wasn't a valid IPv6 literal.
	if strings.ContainsRune(s, ':') {
		return "", fmt.Errorf("invalid IPv6 address")
	}

	host := strings.ToLower(strings.TrimSuffix(s, "."))
	if host == "" {
		return "", fmt.Errorf("empty server hostname")
	}
	labels := strings.Split(host, ".")
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return "", fmt.Errorf("invalid hostname label")
		}
		if lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return "", fmt.Errorf("hostname label cannot start or end with hyphen")
		}
		for i := range len(lbl) {
			c := lbl[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return "", fmt.Errorf("invalid character in hostname")
			}
		}
	}

	// Reject all-numeric TLDs (prevents decimal/octal/shorthand IPv4 smuggling
	// such as 127.1, 0177.0.0.1, or 2130706433).
	last := labels[len(labels)-1]
	if isAllDigits(last) {
		return "", fmt.Errorf("numeric top-level domain is not allowed")
	}
	// Reject hex-literal IPv4 smuggling like 0x7f000001.
	if len(labels) == 1 && strings.HasPrefix(last, "0x") {
		return "", fmt.Errorf("hex IP literal is not allowed")
	}

	if !opts.AllowPrivateAddresses {
		if host == "localhost" || strings.HasSuffix(host, ".localhost") ||
			strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
			return "", fmt.Errorf("local hostname %q is not allowed", host)
		}
		if len(labels) < 2 {
			return "", fmt.Errorf("single-label hostname %q is not allowed", host)
		}
	}
	return host, nil
}

func checkAddrAllowed(addr netip.Addr, opts Options) error {
	for _, p := range opts.ForbiddenPrefixes {
		if p.Contains(addr) {
			return fmt.Errorf("server address %s is in forbidden prefix %s", addr, p)
		}
	}
	if opts.AllowPrivateAddresses {
		return nil
	}
	switch {
	case addr.IsLoopback():
		return fmt.Errorf("loopback server address %s is not allowed", addr)
	case addr.IsPrivate():
		return fmt.Errorf("private server address %s is not allowed", addr)
	case addr.IsLinkLocalUnicast(), addr.IsLinkLocalMulticast():
		return fmt.Errorf("link-local server address %s is not allowed", addr)
	case addr.IsMulticast():
		return fmt.Errorf("multicast server address %s is not allowed", addr)
	case addr.IsUnspecified():
		return fmt.Errorf("unspecified server address %s is not allowed", addr)
	case prefixThisNetwork.Contains(addr):
		return fmt.Errorf("reserved server address %s is not allowed", addr)
	case prefixCGNAT.Contains(addr):
		return fmt.Errorf("CGNAT server address %s is not allowed", addr)
	case prefixBroadcast.Contains(addr), prefixReservedV4.Contains(addr):
		return fmt.Errorf("reserved server address %s is not allowed", addr)
	}
	return nil
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// validateSNI validates an optional TLS/Reality SNI hostname or IP.
func validateSNI(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	if len(s) > 253 {
		return "", fmt.Errorf("SNI exceeds maximum length")
	}
	for i := range len(s) {
		c := s[i]
		if c <= 0x20 || c >= 0x7f || c == '/' || c == '\\' || c == '?' || c == '#' || c == '@' || c == '%' {
			return "", fmt.Errorf("invalid character in SNI")
		}
	}
	if addr, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")); err == nil {
		if addr.Zone() != "" {
			return "", fmt.Errorf("IPv6 zone not allowed in SNI")
		}
		return addr.Unmap().String(), nil
	}
	s = strings.ToLower(strings.TrimSuffix(s, "."))
	labels := strings.Split(s, ".")
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 || lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return "", fmt.Errorf("invalid SNI hostname")
		}
		for i := range len(lbl) {
			c := lbl[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
				return "", fmt.Errorf("invalid character in SNI")
			}
		}
	}
	return s, nil
}

// parsePort parses a decimal TCP/UDP port strictly in 1..65535.
func parsePort(s string) (uint16, error) {
	s = strings.TrimSpace(s)
	if s == "" || !isAllDigits(s) {
		return 0, fmt.Errorf("invalid port %q", s)
	}
	v, err := strconv.ParseUint(s, 10, 16)
	if err != nil || v == 0 || v > 65535 {
		return 0, fmt.Errorf("port %q out of range 1..65535", s)
	}
	return uint16(v), nil
}

func validatePortInt(p int) (uint16, error) {
	if p < 1 || p > 65535 {
		return 0, fmt.Errorf("port %d out of range 1..65535", p)
	}
	return uint16(p), nil //nolint:gosec // G115: range checked above
}

// splitHostPort splits "host:port" or "[ipv6]:port" without importing net.
func splitHostPort(hostport string) (string, uint16, error) {
	s := strings.TrimSpace(hostport)
	if s == "" {
		return "", 0, fmt.Errorf("missing host:port")
	}
	var host, portStr string
	if strings.HasPrefix(s, "[") {
		end := strings.IndexByte(s, ']')
		if end < 0 || end+1 >= len(s) || s[end+1] != ':' {
			return "", 0, fmt.Errorf("invalid bracketed IPv6 host:port")
		}
		host = s[1:end]
		portStr = s[end+2:]
	} else {
		colon := strings.LastIndexByte(s, ':')
		if colon < 0 {
			return "", 0, fmt.Errorf("missing port in host:port")
		}
		if strings.IndexByte(s[:colon], ':') >= 0 {
			return "", 0, fmt.Errorf("unbracketed IPv6 address in host:port")
		}
		host = s[:colon]
		portStr = s[colon+1:]
	}
	port, err := parsePort(portStr)
	if err != nil {
		return "", 0, err
	}
	if host == "" {
		return "", 0, fmt.Errorf("empty host in host:port")
	}
	return host, port, nil
}

// validateUUID validates a standard 8-4-4-4-12 UUID and returns lowercase form.
func validateUUID(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if len(s) != 36 {
		return "", fmt.Errorf("invalid UUID length")
	}
	if s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return "", fmt.Errorf("invalid UUID format")
	}
	var b strings.Builder
	b.Grow(36)
	for i := range len(s) {
		c := s[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			b.WriteByte('-')
			continue
		}
		switch {
		case c >= '0' && c <= '9':
			b.WriteByte(c)
		case c >= 'a' && c <= 'f':
			b.WriteByte(c)
		case c >= 'A' && c <= 'F':
			b.WriteByte(c + ('a' - 'A'))
		default:
			return "", fmt.Errorf("invalid hex character in UUID")
		}
	}
	return b.String(), nil
}

// decodeBase64Flexible decodes std or URL-safe, padded or unpadded base64
// after enforcing a decoded size cap before allocating.
func decodeBase64Flexible(raw []byte, maxDecoded int) ([]byte, error) {
	clean := make([]byte, 0, len(raw))
	seenPad := false
	padCount := 0
	for _, b := range raw {
		switch {
		case b == '\r' || b == '\n' || b == ' ' || b == '\t':
			continue
		case b == '=':
			seenPad = true
			padCount++
			if padCount > 2 {
				return nil, fmt.Errorf("invalid base64 padding")
			}
		case seenPad:
			return nil, fmt.Errorf("unexpected character after base64 padding")
		case (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9'):
			clean = append(clean, b)
		case b == '+' || b == '/':
			clean = append(clean, b)
		case b == '-':
			clean = append(clean, '+')
		case b == '_':
			clean = append(clean, '/')
		default:
			return nil, fmt.Errorf("invalid base64 character")
		}
	}
	if len(clean) == 0 {
		return nil, fmt.Errorf("empty base64 input")
	}
	if len(clean)%4 == 1 {
		return nil, fmt.Errorf("invalid base64 length")
	}
	if padCount > 0 && (len(clean)+padCount)%4 != 0 {
		return nil, fmt.Errorf("misaligned base64 padding")
	}
	est := (len(clean)/4)*3 + ((len(clean)%4)*3)/4
	if maxDecoded > 0 && est > maxDecoded {
		return nil, ErrDecodedTooLarge
	}
	out := make([]byte, base64.RawStdEncoding.DecodedLen(len(clean)))
	n, err := base64.RawStdEncoding.Decode(out, clean)
	if err != nil {
		return nil, fmt.Errorf("invalid base64 encoding: %w", err)
	}
	out = out[:n]
	if maxDecoded > 0 && len(out) > maxDecoded {
		return nil, ErrDecodedTooLarge
	}
	return out, nil
}

// decodeKey32 decodes a 32-byte key from std/URL padded/unpadded base64.
func decodeKey32(raw string) ([]byte, error) {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 64 {
		return nil, fmt.Errorf("invalid 32-byte base64 key length")
	}
	b, err := decodeBase64Flexible([]byte(s), 64)
	if err != nil {
		return nil, fmt.Errorf("invalid base64 key: %w", err)
	}
	if len(b) != 32 {
		return nil, fmt.Errorf("key must decode to 32 bytes, got %d", len(b))
	}
	return b, nil
}

// normalizeWGKey validates a 32-byte WireGuard key and encodes it as canonical
// standard base64 (44 chars with trailing '=').
func normalizeWGKey(raw string) (string, error) {
	b, err := decodeKey32(raw)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

// normalizeRealityPBK validates a 32-byte Reality public key and encodes it as
// canonical RawURL base64 (43 chars, matching core/compile).
func normalizeRealityPBK(raw string) (string, error) {
	b, err := decodeKey32(raw)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// normalizeRealitySID validates a Reality short ID (0..16 hex chars, even
// length) and returns lowercase hex.
func normalizeRealitySID(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	if len(s) > 16 || len(s)%2 != 0 {
		return "", fmt.Errorf("reality short_id must be even-length hex up to 16 chars")
	}
	if _, err := hex.DecodeString(s); err != nil {
		return "", fmt.Errorf("invalid reality short_id hex")
	}
	return strings.ToLower(s), nil
}

// normalizePinSHA256 parses a 32-byte SHA-256 certificate pin given as hex,
// colon-separated hex (optionally prefixed with "sha256/"), or base64, and
// returns canonical 64-char lowercase hex.
func normalizePinSHA256(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	if strings.HasPrefix(strings.ToLower(s), "sha256/") {
		s = s[7:]
	}
	noColon := strings.ReplaceAll(s, ":", "")
	if len(noColon) == 64 {
		b, err := hex.DecodeString(noColon)
		if err == nil && len(b) == 32 {
			return hex.EncodeToString(b), nil
		}
	}
	b, err := decodeBase64Flexible([]byte(s), 64)
	if err == nil && len(b) == 32 {
		return hex.EncodeToString(b), nil
	}
	return "", fmt.Errorf("invalid SHA-256 pin")
}

// normalizeSPKIPin validates a 32-byte SPKI SHA-256 pin (base64 or hex) and
// returns canonical standard base64 (matching sing-box and core/compile).
func normalizeSPKIPin(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("empty SPKI pin")
	}
	if b, err := decodeBase64Flexible([]byte(s), 64); err == nil && len(b) == 32 {
		return base64.StdEncoding.EncodeToString(b), nil
	}
	noColon := strings.ReplaceAll(s, ":", "")
	if len(noColon) == 64 {
		if b, err := hex.DecodeString(noColon); err == nil && len(b) == 32 {
			return base64.StdEncoding.EncodeToString(b), nil
		}
	}
	return "", fmt.Errorf("invalid SPKI SHA-256 pin")
}

// validateFingerprint validates an optional uTLS fingerprint token.
func validateFingerprint(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return "", nil
	}
	if len(s) > 32 {
		return "", fmt.Errorf("uTLS fingerprint too long")
	}
	for i := range len(s) {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' && c != '-' && c != '.' {
			return "", fmt.Errorf("invalid character in uTLS fingerprint")
		}
	}
	return s, nil
}

// parseALPN splits a comma-separated ALPN string into canonical non-empty tokens.
func parseALPN(raw string) ([]string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, nil
	}
	parts := strings.Split(s, ",")
	return validateALPNList(parts)
}

func validateALPNList(parts []string) ([]string, error) {
	if len(parts) == 0 {
		return nil, nil
	}
	if len(parts) > 16 {
		return nil, fmt.Errorf("too many ALPN entries")
	}
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		tok := strings.TrimSpace(p)
		if tok == "" {
			continue
		}
		if len(tok) > 32 {
			return nil, fmt.Errorf("ALPN token too long")
		}
		for i := range len(tok) {
			c := tok[i]
			if c <= 0x20 || c >= 0x7f {
				return nil, fmt.Errorf("invalid character in ALPN")
			}
		}
		if !slices.Contains(out, tok) {
			out = append(out, tok)
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

// parseBoolStrict parses common URI/config boolean values.
func parseBoolStrict(raw string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "0", "false", "no":
		return false, nil
	case "1", "true", "yes":
		return true, nil
	default:
		return false, fmt.Errorf("invalid boolean value %q", raw)
	}
}

// validatePortRangeSpec validates a Hysteria2 port-hopping specification such as
// "443,10000-20000" or "20000-30000".
func validatePortRangeSpec(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	if len(s) > 256 {
		return "", fmt.Errorf("port range specification too long")
	}
	parts := strings.Split(s, ",")
	if len(parts) > 32 {
		return "", fmt.Errorf("too many port ranges")
	}
	norm := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			return "", fmt.Errorf("empty port range element")
		}
		if loStr, hiStr, ok := strings.Cut(part, "-"); ok {
			lo, err := parsePort(loStr)
			if err != nil {
				return "", fmt.Errorf("invalid range start: %w", err)
			}
			hi, err := parsePort(hiStr)
			if err != nil {
				return "", fmt.Errorf("invalid range end: %w", err)
			}
			if lo > hi {
				return "", fmt.Errorf("port range %d-%d inverted", lo, hi)
			}
			norm = append(norm, strconv.Itoa(int(lo))+"-"+strconv.Itoa(int(hi)))
		} else {
			p, err := parsePort(part)
			if err != nil {
				return "", err
			}
			norm = append(norm, strconv.Itoa(int(p)))
		}
	}
	return strings.Join(norm, ","), nil
}

// parseMbps parses a Hysteria2 bandwidth hint ("100", "100 Mbps", "100mbps").
func parseMbps(raw string) (uint32, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, nil
	}
	lower := strings.ToLower(s)
	lower = strings.TrimSpace(strings.TrimSuffix(lower, "mbps"))
	if !isAllDigits(lower) {
		return 0, fmt.Errorf("invalid mbps value %q", raw)
	}
	v, err := strconv.ParseUint(lower, 10, 32)
	if err != nil || v > 1000000 {
		return 0, fmt.Errorf("mbps value %q out of range", raw)
	}
	return uint32(v), nil
}

// validateCleanText rejects control characters and caps length for strings
// like path, host header, serviceName, spiderX, and raw AWG params.
func validateCleanText(raw string, maxLen int) (string, error) {
	if len(raw) > maxLen {
		return "", fmt.Errorf("value exceeds max length %d", maxLen)
	}
	if !utf8.ValidString(raw) {
		return "", fmt.Errorf("invalid UTF-8")
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) {
			return "", fmt.Errorf("control character not allowed")
		}
	}
	return raw, nil
}

// sanitizeName strips ANSI escapes, control/bidi characters, and truncates to
// maxRunes printable UTF-8 runes.
func sanitizeName(raw string, maxRunes int) string {
	if raw == "" || maxRunes <= 0 {
		return ""
	}
	// Strip ANSI CSI (ESC [ ... final) and OSC (ESC ] ... BEL/ST) sequences.
	stripped := stripANSI(raw)
	var b strings.Builder
	b.Grow(min(len(stripped), maxRunes*4))
	runes := 0
	prevSpace := false
	for _, r := range stripped {
		if r == utf8.RuneError {
			continue
		}
		if isBidiControl(r) {
			continue
		}
		if r == '\t' || r == '\n' || r == '\r' || r == ' ' {
			if b.Len() > 0 && !prevSpace {
				if runes >= maxRunes {
					break
				}
				b.WriteByte(' ')
				runes++
				prevSpace = true
			}
			continue
		}
		if unicode.IsControl(r) {
			continue
		}
		if runes >= maxRunes {
			break
		}
		b.WriteRune(r)
		runes++
		prevSpace = false
	}
	return strings.TrimSpace(b.String())
}

func stripANSI(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	i := 0
	for i < len(s) {
		if s[i] != 0x1b {
			b.WriteByte(s[i])
			i++
			continue
		}
		// ESC found.
		if i+1 >= len(s) {
			break
		}
		switch s[i+1] {
		case '[': // CSI: ESC [ params intermediates final(0x40..0x7E)
			j := i + 2
			for j < len(s) && (s[j] < 0x40 || s[j] > 0x7e) {
				j++
			}
			if j < len(s) {
				j++
			}
			i = j
		case ']': // OSC: terminated by BEL (0x07) or ST (ESC \)
			j := i + 2
			for j < len(s) {
				if s[j] == 0x07 {
					j++
					break
				}
				if s[j] == 0x1b && j+1 < len(s) && s[j+1] == '\\' {
					j += 2
					break
				}
				j++
			}
			i = j
		default:
			i += 2
		}
	}
	return b.String()
}

func isBidiControl(r rune) bool {
	switch {
	case r >= 0x202a && r <= 0x202e:
		return true
	case r >= 0x2066 && r <= 0x2069:
		return true
	case r == 0x200e || r == 0x200f || r == 0x061c:
		return true
	default:
		return false
	}
}

// parseCIDRList parses comma-separated IP prefixes (promoting bare IP literals
// to /32 or /128) for WireGuard/AWG tunnel addresses.
func parseCIDRList(raw string) ([]netip.Prefix, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, nil
	}
	parts := strings.Split(s, ",")
	if len(parts) > 16 {
		return nil, fmt.Errorf("too many WireGuard addresses")
	}
	out := make([]netip.Prefix, 0, len(parts))
	for _, p := range parts {
		tok := strings.TrimSpace(p)
		if tok == "" {
			continue
		}
		pfx, err := parseSingleCIDR(tok)
		if err != nil {
			return nil, err
		}
		out = append(out, pfx)
	}
	return out, nil
}

func parseSingleCIDR(tok string) (netip.Prefix, error) {
	if strings.ContainsRune(tok, '/') {
		pfx, err := netip.ParsePrefix(tok)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("invalid CIDR %q", tok)
		}
		if pfx.Addr().Zone() != "" {
			return netip.Prefix{}, fmt.Errorf("zone ID not allowed in CIDR %q", tok)
		}
		return netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()), nil
	}
	addr, err := netip.ParseAddr(tok)
	if err != nil || addr.Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("invalid address %q", tok)
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

// validateMTU validates an optional WireGuard/AWG MTU in 576..9000.
func validateMTU(v uint64) (uint16, error) {
	if v < 576 || v > 9000 {
		return 0, fmt.Errorf("MTU %d out of range 576..9000", v)
	}
	return uint16(v), nil //nolint:gosec // G115: range checked above
}

// parseReserved parses a WireGuard 3-byte reserved field from "a,b,c" or base64.
func parseReserved(raw string) ([3]uint8, error) {
	var out [3]uint8
	s := strings.TrimSpace(raw)
	if s == "" {
		return out, fmt.Errorf("empty reserved value")
	}
	if strings.ContainsRune(s, ',') {
		parts := strings.Split(s, ",")
		if len(parts) != 3 {
			return out, fmt.Errorf("reserved must have 3 bytes")
		}
		for i, p := range parts {
			p = strings.TrimSpace(p)
			if !isAllDigits(p) {
				return out, fmt.Errorf("invalid reserved byte %q", p)
			}
			v, err := strconv.ParseUint(p, 10, 8)
			if err != nil {
				return out, fmt.Errorf("reserved byte out of range: %w", err)
			}
			out[i] = uint8(v)
		}
		return out, nil
	}
	b, err := decodeBase64Flexible([]byte(s), 16)
	if err != nil || len(b) != 3 {
		return out, fmt.Errorf("reserved must decode to 3 bytes")
	}
	copy(out[:], b)
	return out, nil
}

// computeRef computes the deterministic 16-byte BLAKE2b-256 endpoint identity
// prefix used for deduplication and canonical sorting.
func computeRef(ep *Endpoint) [16]byte {
	const labelPrefix = "meshvpn/v1/"
	lp := func(dst []byte, s string) []byte {
		b := []byte(s)
		dst = binary.BigEndian.AppendUint32(dst, uint32(len(b))) //nolint:gosec // G115: bounded strings
		return append(dst, b...)
	}
	lpBytes := func(dst, b []byte) []byte {
		dst = binary.BigEndian.AppendUint32(dst, uint32(len(b))) //nolint:gosec // G115: bounded bytes
		return append(dst, b...)
	}

	// Build canonical credential + framing hash so endpoints differing in
	// credentials, security, transport framing, or WG/AWG parameters never
	// collide, while identical endpoints from different formats (e.g. URI vs
	// sing-box JSON) produce the exact same Ref.
	var credBuf []byte
	credBuf = lp(credBuf, labelPrefix+"ext-cred")
	credBuf = lp(credBuf, ep.Credentials.UUID)
	credBuf = lp(credBuf, ep.Credentials.Password)
	credBuf = lp(credBuf, ep.Credentials.Username)
	credBuf = lp(credBuf, ep.Credentials.Method)
	credBuf = lp(credBuf, ep.Credentials.PrivateKey)
	credBuf = lp(credBuf, ep.Credentials.PublicKey)
	credBuf = lp(credBuf, ep.Credentials.PresharedKey)
	credBuf = lp(credBuf, ep.Security.Type)
	credBuf = lp(credBuf, ep.Security.PublicKey)
	credBuf = lp(credBuf, ep.Security.PinSHA256)
	for _, spki := range ep.Security.SPKISHA256 {
		credBuf = lp(credBuf, spki)
	}
	credBuf = lp(credBuf, ep.Transport.Host)
	credBuf = lp(credBuf, ep.Transport.ServiceName)
	credBuf = lp(credBuf, ep.Transport.Mode)
	credBuf = lp(credBuf, ep.Transport.HeaderType)
	credBuf = lp(credBuf, ep.Transport.Flow)
	credBuf = lp(credBuf, ep.Transport.Obfs)
	credBuf = lp(credBuf, ep.Transport.ObfsPass)
	if ep.WireGuard != nil {
		wg := ep.WireGuard
		for _, a := range wg.Addresses {
			credBuf = lp(credBuf, a.String())
		}
		credBuf = binary.BigEndian.AppendUint16(credBuf, wg.MTU)
		if wg.HasReserved {
			credBuf = append(credBuf, 1, wg.Reserved[0], wg.Reserved[1], wg.Reserved[2])
		}
		if wg.HasAWG {
			credBuf = append(credBuf, 1)
			credBuf = binary.BigEndian.AppendUint16(credBuf, wg.Jc)
			credBuf = binary.BigEndian.AppendUint16(credBuf, wg.Jmin)
			credBuf = binary.BigEndian.AppendUint16(credBuf, wg.Jmax)
			credBuf = binary.BigEndian.AppendUint16(credBuf, wg.S1)
			credBuf = binary.BigEndian.AppendUint16(credBuf, wg.S2)
			credBuf = binary.BigEndian.AppendUint32(credBuf, wg.H1)
			credBuf = binary.BigEndian.AppendUint32(credBuf, wg.H2)
			credBuf = binary.BigEndian.AppendUint32(credBuf, wg.H3)
			credBuf = binary.BigEndian.AppendUint32(credBuf, wg.H4)
			if len(wg.RawAWGParams) > 0 {
				keys := make([]string, 0, len(wg.RawAWGParams))
				for k := range wg.RawAWGParams {
					keys = append(keys, k)
				}
				slices.Sort(keys)
				for _, k := range keys {
					credBuf = lp(credBuf, k)
					credBuf = lp(credBuf, wg.RawAWGParams[k])
				}
			}
		}
	}
	credHash := crypto.Sum(credBuf)

	pathOrSID := ep.Transport.Path
	if ep.Security.Type == "reality" && ep.Security.ShortID != "" {
		if pathOrSID != "" {
			pathOrSID = pathOrSID + "|" + ep.Security.ShortID
		} else {
			pathOrSID = ep.Security.ShortID
		}
	}

	var buf []byte
	buf = lp(buf, labelPrefix+"ext-endpoint")
	buf = lp(buf, string(ep.Protocol))
	buf = lp(buf, ep.Server)
	buf = binary.BigEndian.AppendUint64(buf, uint64(ep.Port))
	buf = lp(buf, ep.Transport.Type)
	buf = lp(buf, ep.Security.SNI)
	buf = lp(buf, pathOrSID)
	buf = lpBytes(buf, credHash[:])

	digest := crypto.Sum(buf)
	var ref [16]byte
	copy(ref[:], digest[:16])
	return ref
}
