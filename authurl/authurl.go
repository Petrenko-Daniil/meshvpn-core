// Package authurl handles authority URLs and their secret base paths
// (spec/proto/authority/README.md §2.6, ADR-0043): validity of the URLs of an
// AuthorityList, request URL construction, classification of request paths and
// redaction. It is pure: no network, clock or randomness.
package authurl

import (
	"crypto/subtle"
	"errors"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// MaxURLLen is the largest URL of an AuthorityList entry, in bytes.
const MaxURLLen = 256

// MinBasePathLen is the shortest non-empty configured base path.
const MinBasePathLen = 23

var (
	urlForm = regexp.MustCompile(`^https://(?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(?::([1-9][0-9]{0,4}))?((?:/[A-Za-z0-9._~-]+)*)$`)
	pathRe  = regexp.MustCompile(`^(?:/[A-Za-z0-9._~-]+)+$`)
)

// Valid reports whether s is a valid URL of an AuthorityList entry
// (spec/oplog/README.md §5.5).
func Valid(s string) bool {
	if len(s) > MaxURLLen {
		return false
	}
	m := urlForm.FindStringSubmatch(s)
	if m == nil {
		return false
	}
	if m[1] != "" {
		if n, err := strconv.Atoi(m[1]); err != nil || n > 65535 {
			return false
		}
	}
	return !hasDotSegment(m[2])
}

// ValidBasePath reports whether p may be configured as a secret base path.
// The empty string (the root, for migration) is not covered.
func ValidBasePath(p string) bool {
	return len(p) >= MinBasePathLen && pathRe.MatchString(p) && !hasDotSegment(p)
}

func hasDotSegment(path string) bool {
	for _, seg := range strings.Split(path, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

// ErrBadURL is returned by Join for a URL without the https scheme or a host.
// It carries no part of the URL, whose path is secret.
var ErrBadURL = errors.New("authurl: not an https URL with a host")

// Join appends endpoint ("/v1/...") to the authority URL base, keeping its
// scheme, host, port and base path. Trailing slashes of the base path,
// userinfo, query and fragment are dropped.
func Join(base, endpoint string) (string, error) {
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return "", ErrBadURL
	}
	return "https://" + u.Host + strings.TrimRight(u.EscapedPath(), "/") + endpoint, nil
}

// Redact reduces an authority URL to scheme://host:port for logs, error
// messages and status output.
func Redact(s string) string {
	u, err := url.Parse(s)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "[redacted]"
	}
	return u.Scheme + "://" + u.Host
}

// Listener is the kind of listener that received a request.
type Listener uint8

// Listeners.
const (
	// ListenerMain serves the API and subscriptions.
	ListenerMain Listener = iota + 1
	// ListenerSubscription is the public subscription listener.
	ListenerSubscription
)

// Class is the class of a request path.
type Class uint8

// Classes. The zero value is ClassSite, so an unset class gives away nothing.
const (
	ClassSite Class = iota
	ClassAPI
	ClassSubscription
)

// Classify classifies a request path as received (not percent-decoded and not
// cleaned; for net/http use URL.EscapedPath) against the accepted API and
// subscription base paths. For ClassAPI and ClassSubscription endpoint is the
// path below the base path ("/v1/..."). The secret part is compared in
// constant time and every configured path is compared.
func Classify(l Listener, path string, apiPaths, subPaths []string) (class Class, endpoint string) {
	if l == ListenerMain {
		for _, base := range apiPaths {
			rest, ok := below(path, base)
			if ok && strings.HasPrefix(rest, "/v1/") && class == ClassSite {
				class, endpoint = ClassAPI, rest
			}
		}
	}
	if l != ListenerMain && l != ListenerSubscription {
		return class, endpoint
	}
	for _, base := range subPaths {
		rest, ok := below(path, base)
		if ok && isSubscription(rest) && class == ClassSite {
			class, endpoint = ClassSubscription, rest
		}
	}
	return class, endpoint
}

// below returns the part of path after the prefix base, comparing the prefix
// in constant time.
func below(path, base string) (string, bool) {
	if len(path) < len(base) {
		return "", false
	}
	if subtle.ConstantTimeCompare([]byte(path[:len(base)]), []byte(base)) != 1 {
		return "", false
	}
	return path[len(base):], true
}

func isSubscription(rest string) bool {
	if rest == "/v1/sub" {
		return true
	}
	token, ok := strings.CutPrefix(rest, "/v1/sub/")
	return ok && !strings.Contains(token, "/") && token != "." && token != ".."
}
