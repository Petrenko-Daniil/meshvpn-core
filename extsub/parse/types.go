package parse

import (
	"fmt"
	"net/netip"
)

// Default hard limits (spec/extsub/README.md §5.1).
const (
	DefaultMaxBodyBytes    = 2 << 20
	DefaultMaxDecodedBytes = 4 << 20
	DefaultMaxLineBytes    = 4096
	DefaultMaxEntries      = 2048
	DefaultMaxEndpoints    = 256
	DefaultMaxDepth        = 16
	DefaultMaxLabelRunes   = 64
)

// Warning bits of [Result.Warnings] and [ValidateSourceURL].
const (
	WarnPlainHTTP   uint32 = 1 << 0 // source URL uses http://
	WarnInsecureTLS uint32 = 1 << 1 // an accepted endpoint has TLS verification disabled
	WarnTruncated   uint32 = 1 << 2 // endpoints over MaxEndpoints were dropped
	WarnUnsupported uint32 = 1 << 3 // some endpoints are not run by the engine
)

// Document-level error codes.
const (
	ErrResponseTooLarge = "err_response_too_large"
	ErrDecodedTooLarge  = "err_decoded_too_large"
	ErrNestingDepth     = "err_nesting_depth"
	ErrTooManyEntries   = "err_too_many_entries"
	ErrUnknownFormat    = "err_unknown_format"
	ErrInvalidJSON      = "err_invalid_json"
	ErrRemoteInclude    = "err_remote_include"
	ErrBadHeader        = "err_bad_header"
	ErrBadURL           = "err_bad_url"
	ErrBadScheme        = "err_bad_scheme"
	ErrUserinfo         = "err_userinfo"
	ErrForbiddenAddress = "err_forbidden_address"
)

// Per-entry error codes (see spec/vectors/extsub/parse/README.md §1.2).
const (
	CodeLineTooLong          = "line_too_long"
	CodeInvalidUTF8          = "invalid_utf8"
	CodeNotURI               = "not_uri"
	CodeUnsupportedProtocol  = "unsupported_protocol"
	CodeMalformedURI         = "malformed_uri"
	CodeBadHost              = "bad_host"
	CodeBadPort              = "bad_port"
	CodeForbiddenAddress     = "forbidden_address"
	CodeBadCredentials       = "bad_credentials"
	CodeBadKey               = "bad_key"
	CodeBadParam             = "bad_param"
	CodeNoTLS                = "no_tls"
	CodeUnsupportedSecurity  = "unsupported_security"
	CodeUnsupportedTransport = "unsupported_transport"
	CodeInsecureTLS          = "insecure_tls"
	CodeWeakCipher           = "weak_cipher"
	CodeSIP003Plugin         = "sip003_plugin"
	CodeVMessAlterID         = "vmess_alterid"
	CodeChaining             = "chaining"
	CodeFilePath             = "file_path"
	CodeNestingDepth         = "nesting_depth"
)

// Error is a document-level failure; Code is one of the Err* constants.
type Error struct {
	Code   string
	Detail string
}

func (e *Error) Error() string {
	if e.Detail == "" {
		return "extsub/parse: " + e.Code
	}
	return "extsub/parse: " + e.Code + ": " + e.Detail
}

func docErr(code, format string, args ...any) *Error {
	return &Error{Code: code, Detail: fmt.Sprintf(format, args...)}
}

// Format is the detected container format.
type Format string

// Formats.
const (
	FormatEmpty         Format = "empty"
	FormatURIList       Format = "uri_list"
	FormatBase64URIList Format = "base64_uri_list"
	FormatSingBoxJSON   Format = "singbox_json"
	FormatXrayJSON      Format = "xray_json"
	FormatWGConf        Format = "wg_conf"
)

// Protocol is a normalized protocol name.
type Protocol string

// Protocols recognised by the parser.
const (
	ProtoVLESS       Protocol = "vless"
	ProtoVMess       Protocol = "vmess"
	ProtoTrojan      Protocol = "trojan"
	ProtoShadowsocks Protocol = "shadowsocks"
	ProtoHysteria2   Protocol = "hysteria2"
	ProtoTUIC        Protocol = "tuic"
	ProtoWireGuard   Protocol = "wireguard"
	ProtoAWG         Protocol = "awg"
)

// Limits are the hard limits; a zero field means the default.
type Limits struct {
	MaxBodyBytes    int `json:"max_body_bytes,omitempty"`
	MaxDecodedBytes int `json:"max_decoded_bytes,omitempty"`
	MaxLineBytes    int `json:"max_line_bytes,omitempty"`
	MaxEntries      int `json:"max_entries,omitempty"`
	MaxEndpoints    int `json:"max_endpoints,omitempty"`
	MaxDepth        int `json:"max_depth,omitempty"`
	MaxLabelRunes   int `json:"max_label_runes,omitempty"`
}

func orDefault(v, d int) int {
	if v > 0 {
		return v
	}
	return d
}

func (l Limits) withDefaults() Limits {
	return Limits{
		MaxBodyBytes:    orDefault(l.MaxBodyBytes, DefaultMaxBodyBytes),
		MaxDecodedBytes: orDefault(l.MaxDecodedBytes, DefaultMaxDecodedBytes),
		MaxLineBytes:    orDefault(l.MaxLineBytes, DefaultMaxLineBytes),
		MaxEntries:      orDefault(l.MaxEntries, DefaultMaxEntries),
		MaxEndpoints:    orDefault(l.MaxEndpoints, DefaultMaxEndpoints),
		MaxDepth:        orDefault(l.MaxDepth, DefaultMaxDepth),
		MaxLabelRunes:   orDefault(l.MaxLabelRunes, DefaultMaxLabelRunes),
	}
}

// Options configures [Parse]. The zero value is the strict default.
type Options struct {
	// AllowInsecureTLS mirrors Resource.allow_insecure_tls.
	AllowInsecureTLS bool
	// ForbiddenPrefixes are rejected in addition to the fixed ranges
	// (typically the network overlay_prefix).
	ForbiddenPrefixes []netip.Prefix
	// EngineProtocols lists the protocols the engine runs. Nil means all.
	EngineProtocols []Protocol
	// Limits overrides the hard limits.
	Limits Limits
}

// Result is the output of [Parse].
type Result struct {
	Format      Format      `json:"format"`
	Endpoints   []Endpoint  `json:"endpoints"`
	Unsupported []Endpoint  `json:"unsupported,omitempty"`
	Errors      []ItemError `json:"errors,omitempty"`
	Truncated   int         `json:"truncated,omitempty"`
	Warnings    uint32      `json:"warnings,omitempty"`
}

// ItemError reports one rejected entry.
type ItemError struct {
	Kind   string `json:"kind"`  // "line", "outbound", "peer"
	Index  int    `json:"index"` // 1-based line, 0-based outbound or peer
	Code   string `json:"code"`
	Name   string `json:"name,omitempty"`
	Detail string `json:"-"`
}

// Endpoint is a normalized external endpoint.
type Endpoint struct {
	Protocol  Protocol          `json:"protocol"`
	Server    string            `json:"server"`
	Port      uint16            `json:"port"`
	Name      string            `json:"name,omitempty"`
	UUID      string            `json:"uuid,omitempty"`
	Password  string            `json:"password,omitempty"`
	Method    string            `json:"method,omitempty"`
	Flow      string            `json:"flow,omitempty"`
	Transport *Transport        `json:"transport,omitempty"`
	TLS       *TLS              `json:"tls,omitempty"`
	Hysteria2 *Hysteria2        `json:"hysteria2,omitempty"`
	TUIC      *TUIC             `json:"tuic,omitempty"`
	WireGuard *WireGuard        `json:"wireguard,omitempty"`
	Extra     map[string]string `json:"extra,omitempty"`
}

// Transport is the stream transport of VLESS, VMess and Trojan.
type Transport struct {
	Type        string `json:"type"`
	Host        string `json:"host,omitempty"`
	Path        string `json:"path,omitempty"`
	ServiceName string `json:"service_name,omitempty"`
	Mode        string `json:"mode,omitempty"`
	HeaderType  string `json:"header_type,omitempty"`
}

// TLS holds TLS / Reality parameters.
type TLS struct {
	Security    string   `json:"security"` // "tls" or "reality"
	SNI         string   `json:"sni,omitempty"`
	ALPN        []string `json:"alpn,omitempty"`
	Fingerprint string   `json:"fingerprint,omitempty"`
	PublicKey   string   `json:"public_key,omitempty"`
	ShortID     string   `json:"short_id,omitempty"`
	SpiderX     string   `json:"spider_x,omitempty"`
	PinSHA256   []string `json:"pin_sha256,omitempty"`
	Insecure    bool     `json:"insecure,omitempty"`
}

// Hysteria2 holds Hysteria2-specific parameters.
type Hysteria2 struct {
	Obfs         string `json:"obfs,omitempty"`
	ObfsPassword string `json:"obfs_password,omitempty"`
	Ports        string `json:"ports,omitempty"`
}

// TUIC holds TUIC v5 parameters.
type TUIC struct {
	CongestionControl string `json:"congestion_control,omitempty"`
	UDPRelayMode      string `json:"udp_relay_mode,omitempty"`
}

// WireGuard holds WireGuard and AmneziaWG parameters.
type WireGuard struct {
	PrivateKey   string   `json:"private_key"`
	PublicKey    string   `json:"public_key"`
	PresharedKey string   `json:"preshared_key,omitempty"`
	Addresses    []string `json:"addresses,omitempty"`
	MTU          uint16   `json:"mtu,omitempty"`
	Reserved     []int    `json:"reserved,omitempty"`
	Keepalive    uint16   `json:"keepalive,omitempty"`
	Jc           uint16   `json:"jc,omitempty"`
	Jmin         uint16   `json:"jmin,omitempty"`
	Jmax         uint16   `json:"jmax,omitempty"`
	S1           uint16   `json:"s1,omitempty"`
	S2           uint16   `json:"s2,omitempty"`
	H1           string   `json:"h1,omitempty"`
	H2           string   `json:"h2,omitempty"`
	H3           string   `json:"h3,omitempty"`
	H4           string   `json:"h4,omitempty"`
	I1           string   `json:"i1,omitempty"`
	I2           string   `json:"i2,omitempty"`
	I3           string   `json:"i3,omitempty"`
	I4           string   `json:"i4,omitempty"`
	I5           string   `json:"i5,omitempty"`
}

// hasAWG reports whether any AmneziaWG parameter is set.
func (w *WireGuard) hasAWG() bool {
	return w.Jc != 0 || w.Jmin != 0 || w.Jmax != 0 || w.S1 != 0 || w.S2 != 0 ||
		w.H1 != "" || w.H2 != "" || w.H3 != "" || w.H4 != "" ||
		w.I1 != "" || w.I2 != "" || w.I3 != "" || w.I4 != "" || w.I5 != ""
}

// itemErr is the internal per-entry error carrying a code.
type itemErr struct {
	code   string
	detail string
}

func (e *itemErr) Error() string { return e.code + ": " + e.detail }

func fail(code, format string, args ...any) error {
	return &itemErr{code: code, detail: fmt.Sprintf(format, args...)}
}
