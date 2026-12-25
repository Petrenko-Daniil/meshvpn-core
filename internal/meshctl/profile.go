package meshctl

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"

	"meshvpn.local/core/compile"
)

// Profile parameter validation for `meshctl profile add`.
//
// The canonical keys are the ClientView transport parameters of
// spec/bundle/README.md §4.2.2 that a TransportProfile supplies; core/compile
// projects them into every entry point of the profile. Keys the table takes from
// the Node record (Reality pbk/sid, Hysteria2 pin/spki, AWG pbk and the AWG
// obfuscation parameters) are rejected here with the `meshctl node add` flag that
// sets them: a value in the profile would reach clients while servers use the
// node's value.

// paramKind is the CBOR scalar type of a profile parameter.
type paramKind int

const (
	kindText paramKind = iota + 1
	kindUint
	kindBytes
)

func (k paramKind) String() string {
	switch k {
	case kindText:
		return "text"
	case kindUint:
		return "an unsigned integer"
	case kindBytes:
		return "bytes (hex:...)"
	}
	return "unknown"
}

// profileParam is one row of a protocol's parameter table.
type profileParam struct {
	kind     paramKind
	required bool
	oneOf    []string // allowed text values; nil means any
	check    func(v any) error
}

// nodeOwnedParams are table keys whose value comes from the Node record, with
// the flag that sets them.
var nodeOwnedParams = map[string]map[string]string{
	"vless": {
		"pbk": "meshctl node add --reality-key",
		"sid": "meshctl node add --reality-short-id",
	},
	"hysteria2": {
		"pin":  "meshctl node add --hy2-cert-sha256",
		"spki": "meshctl node add --hy2-pubkey",
	},
	"awg": {
		"pbk": "meshctl node add --awg-key",
	},
}

// awgObfsParams are the AWG v1.0 obfuscation keys (spec/bundle/README.md
// §4.2.2): core/compile and meshd take them from Node.awg.obfs only.
var awgObfsParams = []string{"jc", "jmin", "jmax", "s1", "s2", "h1", "h2", "h3", "h4"}

// awgIgnoredParams are AWG v1.5/v2.0 keys ignored in v0-draft.
var awgIgnoredParams = []string{"s3", "s4", "i1", "i2", "i3", "i4", "i5"}

// legacyParamAliases are the client/pathconf fallback names; profiles use the
// canonical key.
var legacyParamAliases = map[string]string{
	"server_name": "sni",
	"transport":   "network",
	"fingerprint": "fp",
	"public_key":  "pbk",
	"short_id":    "sid",
}

func profileParamTable(protocol string, params map[string]any) (map[string]profileParam, error) {
	switch protocol {
	case "vless":
		if s, _ := params["network"].(string); s == "xhttp" {
			return map[string]profileParam{
				"network":  {kind: kindText, required: true, oneOf: []string{"xhttp"}},
				"security": {kind: kindText, required: true, check: xhttpSecurity},
				"sni":      {kind: kindText, required: true, check: checkHostname},
				"path":     {kind: kindText, check: checkHTTPPath},
				"mode":     {kind: kindText, required: true, oneOf: []string{"stream-up", "packet-up"}},
				"fp":       {kind: kindText, check: checkRealityFP},
				"dest":     {kind: kindText, check: checkHostPort},
			}, nil
		}
		return map[string]profileParam{
			"network":  {kind: kindText, oneOf: []string{"xhttp"}},
			"security": {kind: kindText, required: true, oneOf: []string{"reality"}},
			"sni":      {kind: kindText, required: true, check: checkHostname},
			"flow":     {kind: kindText, oneOf: []string{"xtls-rprx-vision"}},
			"fp":       {kind: kindText, check: checkRealityFP},
			"dest":     {kind: kindText, check: checkHostPort},
		}, nil
	case "hysteria2":
		return map[string]profileParam{
			"sni":  {kind: kindText, check: checkHostname},
			"obfs": {kind: kindText, oneOf: []string{"", "salamander"}},
		}, nil
	case "awg":
		return map[string]profileParam{
			"mtu": {kind: kindUint, check: checkMTU},
			"dns": {kind: kindText, check: checkDNSList},
		}, nil
	case "trojan":
		return map[string]profileParam{
			"sni":  {kind: kindText, check: checkHostname},
			"fp":   {kind: kindText},
			"pin":  {kind: kindBytes, check: bytesLen(32, 32)},
			"spki": {kind: kindBytes, check: bytesLen(1, 256)},
		}, nil
	case "vmess", "naive", "ss2022":
		return nil, fmt.Errorf("protocol %q has no transport parameter table in spec/bundle/README.md §4.2.2 and is not served by core/compile (use vless, hysteria2, awg or trojan)", protocol)
	}
	return nil, fmt.Errorf("unknown protocol %q (expected vless, hysteria2, awg or trojan)", protocol)
}

// ValidateProfileParams checks TransportProfile parameters against the
// canonical table of spec/bundle/README.md §4.2.2 for protocol.
func ValidateProfileParams(protocol string, params map[string]any) error {
	table, err := profileParamTable(protocol, params)
	if err != nil {
		return err
	}
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		v := params[k]
		row, ok := table[k]
		if !ok {
			return unknownParamError(protocol, k, table)
		}
		if err := checkKind(k, row.kind, v); err != nil {
			return err
		}
		if row.oneOf != nil {
			if s := v.(string); !slices.Contains(row.oneOf, s) {
				return fmt.Errorf("param %q = %q: expected one of %s", k, s, quoteList(row.oneOf))
			}
		}
		if row.check != nil {
			if err := row.check(v); err != nil {
				return fmt.Errorf("param %q: %w", k, err)
			}
		}
	}
	var missing []string
	for k, row := range table {
		if _, ok := params[k]; row.required && !ok {
			missing = append(missing, k)
		}
	}
	if len(missing) > 0 {
		slices.Sort(missing)
		return fmt.Errorf("%s profile is missing required param(s) %s", protocol, strings.Join(missing, ", "))
	}
	return nil
}

func unknownParamError(protocol, k string, table map[string]profileParam) error {
	lk := strings.ToLower(k)
	if protocol == "awg" && slices.Contains(awgObfsParams, lk) {
		return fmt.Errorf("param %q: AWG obfuscation parameters (%s) belong to the node, not the profile: core/compile and meshd read them from Node.awg.obfs only (spec/bundle/README.md §4.2.2); set them with 'meshctl node add --awg-key ... --awg-obfs %s=VALUE'",
			k, strings.Join(awgObfsParams, ", "), lk)
	}
	if protocol == "awg" && slices.Contains(awgIgnoredParams, lk) {
		return fmt.Errorf("param %q: AWG v1.5/v2.0 parameters are not supported in v0-draft (spec/bundle/README.md §4.2.2)", k)
	}
	if flag, ok := nodeOwnedParams[protocol][k]; ok {
		return fmt.Errorf("param %q comes from the node record, not the profile; set it with '%s'", k, flag)
	}
	if protocol == "hysteria2" && k == "obfs_password" {
		return errors.New(`param "obfs_password": the Salamander password is node-local (meshd key hy2/obfs) and not delivered from profiles (spec/bundle/README.md §4.2.2 status note); set only obfs=salamander`)
	}
	if canon, ok := legacyParamAliases[k]; ok {
		if _, inTable := table[canon]; inTable {
			return fmt.Errorf("param %q is a legacy alias; use %q", k, canon)
		}
		if flag, owned := nodeOwnedParams[protocol][canon]; owned {
			return fmt.Errorf("param %q comes from the node record, not the profile; set it with '%s'", k, flag)
		}
	}
	allowed := make([]string, 0, len(table))
	for name := range table {
		allowed = append(allowed, name)
	}
	slices.Sort(allowed)
	return fmt.Errorf("unknown %s profile param %q (allowed: %s; spec/bundle/README.md §4.2.2)", protocol, k, strings.Join(allowed, ", "))
}

func checkKind(k string, want paramKind, v any) error {
	var got paramKind
	switch v.(type) {
	case string:
		got = kindText
	case uint64:
		got = kindUint
	case []byte:
		got = kindBytes
	}
	if got == want {
		return nil
	}
	hint := ""
	if want == kindText && got == kindUint {
		hint = " (prefix with str: to keep a numeric value as text)"
	}
	return fmt.Errorf("param %q must be %s, got %T%s", k, want, v, hint)
}

func quoteList(vs []string) string {
	q := make([]string, len(vs))
	for i, v := range vs {
		q[i] = fmt.Sprintf("%q", v)
	}
	return strings.Join(q, ", ")
}

func xhttpSecurity(v any) error {
	switch v.(string) {
	case "reality":
		return nil
	case "tls":
		return errors.New(`"tls" is not served by core/compile yet; use "reality"`)
	}
	return fmt.Errorf("expected %q", "reality")
}

func checkHostname(v any) error {
	s := v.(string)
	if s == "" || len(s) > 253 || strings.ContainsAny(s, " /:\t") {
		return fmt.Errorf("%q is not a DNS hostname", s)
	}
	return nil
}

// checkRealityFP accepts only uTLS fingerprints verified with REALITY against
// the pinned Xray (compile.ValidRealityFingerprint).
func checkRealityFP(v any) error {
	if s := v.(string); !compile.ValidRealityFingerprint(s) {
		return fmt.Errorf("%q is not verified with REALITY; use one of chrome, chrome_155, chrome_psk, chrome_psk_shuffle, chrome_padding_psk_shuffle, chrome_pq, chrome_pq_psk, firefox, safari, random, randomized, or leave it empty", s)
	}
	return nil
}

func checkHTTPPath(v any) error {
	if s := v.(string); !strings.HasPrefix(s, "/") {
		return fmt.Errorf("%q must start with /", s)
	}
	return nil
}

func checkHostPort(v any) error {
	if _, _, err := net.SplitHostPort(v.(string)); err != nil {
		return fmt.Errorf("expected host:port: %w", err)
	}
	return nil
}

func checkMTU(v any) error {
	if u := v.(uint64); u < 1280 || u > 1500 {
		return fmt.Errorf("%d out of range 1280..1500", u)
	}
	return nil
}

func checkDNSList(v any) error {
	for _, part := range strings.Split(v.(string), ",") {
		a, err := netip.ParseAddr(strings.TrimSpace(part))
		if err != nil || a.Zone() != "" {
			return fmt.Errorf("%q is not a comma-separated list of IP literals", v)
		}
	}
	return nil
}

func bytesLen(minLen, maxLen int) func(any) error {
	return func(v any) error {
		if n := len(v.([]byte)); n < minLen || n > maxLen {
			return fmt.Errorf("length %d out of range %d..%d bytes", n, minLen, maxLen)
		}
		return nil
	}
}
