package parse

import (
	"encoding/base64"
	"encoding/hex"
	"net/netip"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// fixedForbidden are the §5.3 ranges rejected at parse time.
var fixedForbidden = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"), // reserved, includes 255.255.255.255
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("64:ff9b:1::/48"), // local-use NAT64 (RFC 8215)
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

var (
	prefixV4Compat = netip.MustParsePrefix("::/96")
	prefixNAT64WK  = netip.MustParsePrefix("64:ff9b::/96")
	prefix6to4     = netip.MustParsePrefix("2002::/16")
	prefixTeredo   = netip.MustParsePrefix("2001:0000::/32")
)

// addrForbidden reports whether a literal address is in a forbidden range.
func addrForbidden(a netip.Addr, extra []netip.Prefix) bool {
	if a.Zone() != "" {
		return true
	}
	a = a.Unmap()
	for _, p := range fixedForbidden {
		if p.Contains(a) {
			return true
		}
	}
	for _, p := range extra {
		if p.Contains(a) {
			return true
		}
	}
	if a.Is6() {
		b := a.As16()
		switch {
		case prefixV4Compat.Contains(a), prefixNAT64WK.Contains(a):
			return addrForbidden(netip.AddrFrom4([4]byte(b[12:16])), extra)
		case prefix6to4.Contains(a):
			return addrForbidden(netip.AddrFrom4([4]byte(b[2:6])), extra)
		case prefixTeredo.Contains(a):
			srv := netip.AddrFrom4([4]byte(b[4:8]))
			cli := netip.AddrFrom4([4]byte{^b[12], ^b[13], ^b[14], ^b[15]})
			return addrForbidden(srv, extra) || addrForbidden(cli, extra)
		}
	}
	return false
}

// hostKind classifies a host string: an IP literal, a DNS name or invalid.
// The returned string is the canonical form.
func checkHost(raw string, forbidden []netip.Prefix) (string, error) {
	h := raw
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
		if !strings.Contains(h, ":") {
			return "", fail(CodeBadHost, "bracketed non-IPv6 host")
		}
	}
	if h == "" {
		return "", fail(CodeBadHost, "empty host")
	}
	if strings.Contains(h, ":") || strings.Contains(h, "%") {
		a, err := netip.ParseAddr(h)
		if err != nil {
			return "", fail(CodeBadHost, "bad IP literal")
		}
		if a.Zone() != "" || addrForbidden(a, forbidden) {
			return "", fail(CodeForbiddenAddress, "forbidden address %s", a)
		}
		return a.String(), nil
	}
	if a, err := netip.ParseAddr(h); err == nil {
		if addrForbidden(a, forbidden) {
			return "", fail(CodeForbiddenAddress, "forbidden address %s", a)
		}
		return a.String(), nil
	}
	name, err := canonicalDNSName(h)
	if err != nil {
		return "", err
	}
	if name == "localhost" || strings.HasSuffix(name, ".localhost") {
		return "", fail(CodeForbiddenAddress, "localhost")
	}
	return name, nil
}

// canonicalDNSName validates an ASCII DNS name and lowercases it.
func canonicalDNSName(h string) (string, error) {
	h = strings.ToLower(strings.TrimSuffix(h, "."))
	if h == "" || len(h) > 253 {
		return "", fail(CodeBadHost, "bad host length")
	}
	labels := strings.Split(h, ".")
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return "", fail(CodeBadHost, "bad DNS label %q", l)
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			ok := c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_'
			if !ok {
				return "", fail(CodeBadHost, "bad character in host")
			}
		}
	}
	last := labels[len(labels)-1]
	if last[0] >= '0' && last[0] <= '9' {
		return "", fail(CodeBadHost, "numeric top-level label")
	}
	return h, nil
}

func parsePort(s string) (uint16, error) {
	if s == "" || len(s) > 5 {
		return 0, fail(CodeBadPort, "bad port %q", s)
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fail(CodeBadPort, "bad port %q", s)
		}
	}
	n, _ := strconv.Atoi(s)
	if n < 1 || n > 65535 {
		return 0, fail(CodeBadPort, "port %d out of range", n)
	}
	return uint16(n), nil
}

func portFromInt(n int64) (uint16, error) {
	if n < 1 || n > 65535 {
		return 0, fail(CodeBadPort, "port %d out of range", n)
	}
	return uint16(n), nil
}

// splitHostPort splits "host:port" or "[v6]:port". An empty port is
// returned as "".
func splitHostPort(s string) (host, port string, err error) {
	if strings.HasPrefix(s, "[") {
		end := strings.IndexByte(s, ']')
		if end < 0 {
			return "", "", fail(CodeBadHost, "unterminated IPv6 literal")
		}
		host = s[:end+1]
		rest := s[end+1:]
		if rest == "" {
			return host, "", nil
		}
		if rest[0] != ':' {
			return "", "", fail(CodeBadHost, "garbage after IPv6 literal")
		}
		return host, rest[1:], nil
	}
	i := strings.LastIndexByte(s, ':')
	if i < 0 {
		return s, "", nil
	}
	if strings.Count(s, ":") > 1 {
		return "", "", fail(CodeBadHost, "unbracketed IPv6 literal")
	}
	return s[:i], s[i+1:], nil
}

func canonicalUUID(s string) (string, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return "", fail(CodeBadCredentials, "not a UUID")
	}
	for i := 0; i < 36; i++ {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			continue
		}
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return "", fail(CodeBadCredentials, "not a UUID")
		}
	}
	return s, nil
}

// decodeB64Any decodes std or url-safe base64, padded or not.
func decodeB64Any(s string) ([]byte, bool) {
	s = strings.TrimRight(s, "=")
	if strings.ContainsAny(s, "-_") {
		b, err := base64.RawURLEncoding.DecodeString(s)
		return b, err == nil
	}
	b, err := base64.RawStdEncoding.DecodeString(s)
	return b, err == nil
}

// wgKey normalizes a 32-byte WireGuard key to padded std base64.
func wgKey(s string) (string, error) {
	b, ok := decodeB64Any(strings.TrimSpace(s))
	if !ok || len(b) != 32 {
		return "", fail(CodeBadKey, "key is not 32 bytes of base64")
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

func realityKey(s string) (string, error) {
	b, ok := decodeB64Any(strings.TrimSpace(s))
	if !ok || len(b) != 32 {
		return "", fail(CodeBadKey, "reality public key is not 32 bytes")
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func shortID(s string) (string, error) {
	s = strings.ToLower(s)
	if len(s) > 16 || len(s)%2 != 0 {
		return "", fail(CodeBadParam, "bad short id")
	}
	if _, err := hex.DecodeString(s); err != nil {
		return "", fail(CodeBadParam, "bad short id")
	}
	return s, nil
}

func pinSHA256(s string) (string, error) {
	h := strings.ToLower(strings.ReplaceAll(s, ":", ""))
	if len(h) != 64 {
		return "", fail(CodeBadParam, "bad pinSHA256")
	}
	if _, err := hex.DecodeString(h); err != nil {
		return "", fail(CodeBadParam, "bad pinSHA256")
	}
	return h, nil
}

func splitALPN(s string) ([]string, error) {
	var out []string
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if len(p) > 255 || !printableASCII(p) {
			return nil, fail(CodeBadParam, "bad ALPN")
		}
		out = append(out, p)
	}
	return out, nil
}

func printableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

var fingerprints = map[string]bool{
	"chrome": true, "firefox": true, "safari": true, "ios": true, "android": true,
	"edge": true, "360": true, "qq": true, "random": true, "randomized": true,
	"randomizednoalpn": true, "unsafe": true,
}

func fingerprint(s string) (string, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" || s == "none" {
		return "", nil
	}
	if !fingerprints[s] {
		return "", fail(CodeBadParam, "unknown fingerprint %q", s)
	}
	return s, nil
}

func sni(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", nil
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return a.String(), nil
	}
	name, err := canonicalDNSName(s)
	if err != nil {
		return "", fail(CodeBadParam, "bad sni")
	}
	return name, nil
}

// cleanText checks free-form parameter text (paths, passwords, hosts).
func cleanText(s string) error {
	if len(s) > 1024 || !printableText(s) {
		return fail(CodeBadParam, "bad text value")
	}
	return nil
}

// printableText reports whether s is UTF-8 without control characters.
func printableText(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func parseBool(s string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes":
		return true, true
	case "0", "false", "no", "":
		return false, true
	}
	return false, false
}

// sanitizeLabel strips ANSI escapes, control and bidi characters, trims and
// truncates to max runes.
func sanitizeLabel(s string, maxRunes int) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "")
	}
	var b strings.Builder
	rs := []rune(s)
	for i := 0; i < len(rs); i++ {
		r := rs[i]
		if r == 0x1b { // ESC: drop CSI / OSC / two-byte sequences
			if i+1 < len(rs) && rs[i+1] == '[' {
				i += 2
				for i < len(rs) && (rs[i] < 0x40 || rs[i] > 0x7e) {
					i++
				}
			} else if i+1 < len(rs) && rs[i+1] == ']' {
				i += 2
				for i < len(rs) && rs[i] != 0x07 && rs[i] != 0x1b {
					i++
				}
			} else {
				i++
			}
			continue
		}
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) || isBidi(r) || r == utf8.RuneError {
			continue
		}
		if !unicode.IsPrint(r) && r != ' ' {
			continue
		}
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	if utf8.RuneCountInString(out) > maxRunes {
		out = strings.TrimSpace(string([]rune(out)[:maxRunes]))
	}
	return out
}

func isBidi(r rune) bool {
	return r == 0x061c || r == 0x200e || r == 0x200f || (r >= 0x202a && r <= 0x202e) ||
		(r >= 0x2066 && r <= 0x2069)
}

// parseCIDR accepts "a.b.c.d/n" or a bare address (→ host prefix).
func parseCIDR(s string) (string, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return "", fail(CodeBadParam, "bad address %q", s)
		}
		return p.String(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return "", fail(CodeBadParam, "bad address %q", s)
	}
	return netip.PrefixFrom(a, a.BitLen()).String(), nil
}

func parseUint(s string, limit uint64) (uint64, bool) {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 20 {
		return 0, false
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil || n > limit {
		return 0, false
	}
	return n, true
}
