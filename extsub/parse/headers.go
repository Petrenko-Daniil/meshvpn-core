package parse

import (
	"errors"
	"net/netip"
	"net/url"
	"strings"
)

// UserInfo is the parsed subscription-userinfo response header. A nil field
// was absent or invalid.
type UserInfo struct {
	Upload   *uint64 `json:"upload,omitempty"`
	Download *uint64 `json:"download,omitempty"`
	Total    *uint64 `json:"total,omitempty"`
	Expire   *uint64 `json:"expire,omitempty"` // Unix seconds; 0 is kept as sent
}

const maxInt63 = 1<<63 - 1

// ReadUserInfo parses "upload=N; download=N; total=N; expire=N". Keys are
// case-insensitive, unknown keys are ignored, invalid values drop only that
// field and the first valid occurrence of a key wins.
func ReadUserInfo(h string) UserInfo {
	var ui UserInfo
	for _, part := range strings.Split(h, ";") {
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		var dst **uint64
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "upload":
			dst = &ui.Upload
		case "download":
			dst = &ui.Download
		case "total":
			dst = &ui.Total
		case "expire":
			dst = &ui.Expire
		default:
			continue
		}
		if *dst != nil {
			continue
		}
		if n, ok := parseUint(v, maxInt63); ok {
			*dst = &n
		}
	}
	return ui
}

// Refresh bounds for profile-update-interval (ADR-0032 §13).
const (
	MinRefreshSec = 15 * 60
	MaxRefreshSec = 24 * 60 * 60
)

// RefreshInterval converts profile-update-interval (positive integer
// hours) to seconds clamped to [MinRefreshSec, MaxRefreshSec].
func RefreshInterval(h string) (uint32, error) {
	n, ok := parseUint(h, maxInt63)
	if !ok || n == 0 {
		return 0, docErr(ErrBadHeader, "profile-update-interval %q", h)
	}
	if n > MaxRefreshSec/3600 {
		return MaxRefreshSec, nil
	}
	sec := uint32(n * 3600)
	return max(sec, MinRefreshSec), nil
}

// ValidateSourceURL checks a subscription URL without DNS or dialing: scheme
// https (or http with [WarnPlainHTTP]), no userinfo, a valid host that is not
// a forbidden IP literal or localhost, and a valid port. The dialer must
// still check resolved addresses.
func ValidateSourceURL(raw string, forbidden []netip.Prefix) (uint32, error) {
	for _, r := range raw {
		if r <= 0x20 || r == 0x7f {
			return 0, docErr(ErrBadURL, "control character or space")
		}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return 0, docErr(ErrBadURL, "unparsable")
	}
	var warn uint32
	switch u.Scheme {
	case "https":
	case "http":
		warn |= WarnPlainHTTP
	default:
		return 0, docErr(ErrBadScheme, "scheme %q", u.Scheme)
	}
	if u.User != nil || strings.Contains(u.Host, "@") {
		return 0, docErr(ErrUserinfo, "userinfo is not allowed")
	}
	if u.Opaque != "" {
		return 0, docErr(ErrBadURL, "opaque URL")
	}
	host := u.Hostname()
	if host == "" {
		return 0, docErr(ErrBadURL, "empty host")
	}
	if port := u.Port(); port != "" {
		if _, err := parsePort(port); err != nil {
			return 0, docErr(ErrBadURL, "port %q", port)
		}
	} else if strings.HasSuffix(u.Host, ":") {
		return 0, docErr(ErrBadURL, "empty port")
	}
	if strings.Contains(host, ":") || strings.Contains(host, "%") {
		host = "[" + host + "]"
	}
	if _, err := checkHost(host, forbidden); err != nil {
		var e *itemErr
		if errors.As(err, &e) && e.code == CodeForbiddenAddress {
			return 0, docErr(ErrForbiddenAddress, "%s", e.detail)
		}
		return 0, docErr(ErrBadURL, "bad host")
	}
	return warn, nil
}
