package importer

import (
	"errors"
	"net/netip"
)

// Default hard resource limits enforced by [Parse].
const (
	DefaultMaxRawBytes     = 2 << 20 // 2 MiB raw input
	DefaultMaxDecodedBytes = 4 << 20 // 4 MiB after base64 decoding
	DefaultMaxLineBytes    = 4096    // max bytes per URI or .conf line
	DefaultMaxRawEntries   = 2048    // max raw candidate entries before dedup
	DefaultMaxEndpoints    = 256     // max retained endpoints after dedup
	DefaultMaxNestingDepth = 16      // max JSON container nesting depth
	DefaultMaxLabelRunes   = 64      // max runes in sanitized endpoint name
)

// Sentinel errors returned by [Parse] for document-level failures.
// Per-entry validation failures are reported in [Result.Rejected] instead.
var (
	ErrInputTooLarge     = errors.New("importer: raw input exceeds size limit")
	ErrDecodedTooLarge   = errors.New("importer: decoded payload exceeds size limit")
	ErrNestingDepth      = errors.New("importer: JSON nesting depth exceeds limit")
	ErrTooManyEntries    = errors.New("importer: raw entry count exceeds limit")
	ErrUnsupportedFormat = errors.New("importer: unsupported subscription format")
	ErrRemoteInclude     = errors.New("importer: remote includes are forbidden")
	ErrInvalidJSON       = errors.New("importer: invalid JSON document")
)

// Format identifies the detected container format of a subscription payload.
type Format string

const (
	// FormatEmpty indicates an empty or whitespace-only payload.
	FormatEmpty Format = "empty"
	// FormatURIList indicates a plain newline-delimited list of proxy URIs.
	FormatURIList Format = "uri-list"
	// FormatBase64URIList indicates a base64-encoded list of proxy URIs.
	FormatBase64URIList Format = "base64-uri-list"
	// FormatSingBox indicates a sing-box JSON configuration (outbounds subset).
	FormatSingBox Format = "sing-box"
	// FormatXray indicates an Xray JSON configuration (outbounds subset).
	FormatXray Format = "xray"
	// FormatWGConf indicates a WireGuard or AmneziaWG INI .conf file.
	FormatWGConf Format = "wg-conf"
)

// Protocol identifies the normalized proxy or VPN protocol of an [Endpoint].
type Protocol string

// Supported normalized protocol identifiers.
const (
	ProtoVLESS       Protocol = "vless"
	ProtoVMess       Protocol = "vmess"
	ProtoTrojan      Protocol = "trojan"
	ProtoShadowsocks Protocol = "shadowsocks"
	ProtoHysteria2   Protocol = "hysteria2"
	ProtoTUIC        Protocol = "tuic"
	ProtoWireGuard   Protocol = "wireguard"
	ProtoAWG         Protocol = "awg"
	ProtoSOCKS5      Protocol = "socks5"
	ProtoHTTP        Protocol = "http"
)

// Options configures strictness policy and resource limits for [Parse].
// The zero value applies the strictest defaults.
type Options struct {
	// ContentType is an optional MIME-type hint (e.g. "application/json",
	// "text/plain", "application/yaml"). Parameters such as "; charset=utf-8"
	// are ignored.
	ContentType string

	// AllowInsecure permits endpoints that request TLS verification bypass
	// (allowInsecure=1, insecure=true, skip-cert-verify). By default such
	// endpoints are rejected.
	AllowInsecure bool

	// AllowPrivateAddresses permits loopback, RFC 1918 private, link-local,
	// CGNAT, ULA, multicast, unspecified, reserved literal IP addresses, and
	// local/single-label hostnames (e.g. "localhost"). By default they are
	// rejected to mitigate SSRF.
	AllowPrivateAddresses bool

	// AllowPlainProxies permits socks/socks5 and http/https proxy schemes
	// and JSON outbounds. By default they are rejected.
	AllowPlainProxies bool

	// ForbiddenPrefixes specifies additional literal IP prefixes to reject
	// (for example, a MeshVPN network's overlay prefix).
	ForbiddenPrefixes []netip.Prefix

	// Resource cap overrides. Zero values use the corresponding Default* cap.
	MaxRawBytes     int
	MaxDecodedBytes int
	MaxLineBytes    int
	MaxRawEntries   int
	MaxEndpoints    int
	MaxNestingDepth int
	MaxLabelRunes   int
}

func (o Options) maxRawBytes() int {
	if o.MaxRawBytes > 0 {
		return o.MaxRawBytes
	}
	return DefaultMaxRawBytes
}

func (o Options) maxDecodedBytes() int {
	if o.MaxDecodedBytes > 0 {
		return o.MaxDecodedBytes
	}
	return DefaultMaxDecodedBytes
}

func (o Options) maxLineBytes() int {
	if o.MaxLineBytes > 0 {
		return o.MaxLineBytes
	}
	return DefaultMaxLineBytes
}

func (o Options) maxRawEntries() int {
	if o.MaxRawEntries > 0 {
		return o.MaxRawEntries
	}
	return DefaultMaxRawEntries
}

func (o Options) maxEndpoints() int {
	if o.MaxEndpoints > 0 {
		return o.MaxEndpoints
	}
	return DefaultMaxEndpoints
}

func (o Options) maxNestingDepth() int {
	if o.MaxNestingDepth > 0 {
		return o.MaxNestingDepth
	}
	return DefaultMaxNestingDepth
}

func (o Options) maxLabelRunes() int {
	if o.MaxLabelRunes > 0 {
		return o.MaxLabelRunes
	}
	return DefaultMaxLabelRunes
}

// Result is the output of [Parse].
type Result struct {
	// Format is the detected subscription container format.
	Format Format
	// Endpoints contains validated, normalized, deduplicated endpoints sorted
	// deterministically by Ref ascending, capped at MaxEndpoints.
	Endpoints []Endpoint
	// Rejected lists individual entries (lines, JSON outbounds, or WG peers)
	// that failed strict validation.
	Rejected []Rejected
	// Truncated is the number of valid deduplicated endpoints dropped because
	// the deduplicated count exceeded MaxEndpoints.
	Truncated int
}

// Rejected records one entry that was skipped by the strict parser.
type Rejected struct {
	// Index is the 1-based line number for URI lists / .conf files, or the
	// 0-based outbound/peer index for JSON profiles.
	Index int
	// Kind describes what Index refers to ("line", "outbound", "peer").
	Kind string
	// Name is the sanitized remark or tag if available before rejection.
	Name string
	// Reason explains why the entry was rejected.
	Reason string
}

// Endpoint is a normalized, validated external VPN endpoint.
type Endpoint struct {
	// Ref is a deterministic 16-byte BLAKE2b-256 identity prefix computed
	// over the canonical endpoint fields (excluding Name), used for dedup and
	// canonical ordering.
	Ref [16]byte

	Name        string           // sanitized remark or tag (<= MaxLabelRunes)
	Protocol    Protocol         // canonical protocol name
	Server      string           // canonical lowercase domain or IP literal
	Port        uint16           // 1..65535
	Credentials Credentials      // normalized protocol credentials
	Transport   Transport        // normalized transport & protocol framing
	Security    Security         // normalized TLS / Reality / pin settings
	WireGuard   *WireGuardParams // non-nil only for wireguard / awg
}

// Credentials holds normalized authentication material for an [Endpoint].
type Credentials struct {
	UUID         string // VLESS, VMess, TUIC (canonical lowercase 8-4-4-4-12)
	Password     string // Trojan, Shadowsocks, Hysteria2, TUIC, SOCKS5, HTTP
	Username     string // SOCKS5, HTTP
	Method       string // Shadowsocks or VMess cipher (canonical lowercase)
	PrivateKey   string // WireGuard / AWG client private key (std base64, 32 B)
	PublicKey    string // WireGuard / AWG server public key (std base64, 32 B)
	PresharedKey string // WireGuard / AWG optional PSK (std base64, 32 B)
}

// Transport holds normalized framing and protocol-specific transport options.
type Transport struct {
	Type        string            // "tcp", "ws", "grpc", "httpupgrade", "xhttp", "h2", "quic", "udp"
	Host        string            // HTTP Host header / gRPC authority
	Path        string            // HTTP / WS / HTTPUpgrade / XHTTP / H2 path
	ServiceName string            // gRPC service name
	Mode        string            // XHTTP mode or gRPC mode
	HeaderType  string            // TCP header type ("none", "http")
	Headers     map[string]string // allowlisted HTTP headers (nil when empty)
	Flow        string            // VLESS flow (e.g. "xtls-rprx-vision")
	Encryption  string            // VLESS encryption (e.g. "none")
	Obfs        string            // Hysteria2 obfs type (e.g. "salamander")
	ObfsPass    string            // Hysteria2 obfs password
	Ports       string            // Hysteria2 port-hopping range spec
	UpMbps      uint32            // Hysteria2 upload bandwidth hint (Mbps)
	DownMbps    uint32            // Hysteria2 download bandwidth hint (Mbps)
	Congestion  string            // TUIC congestion control ("bbr", "cubic", "new_reno")
	UDPRelay    string            // TUIC UDP relay mode ("native", "quic")
	ZeroRTT     bool              // TUIC zero-RTT handshake
}

// Security holds normalized TLS, Reality, and certificate-pinning parameters.
type Security struct {
	Type        string   // "none", "tls", "reality"
	SNI         string   // canonical lowercase SNI hostname
	ALPN        []string // ALPN protocol identifiers
	Fingerprint string   // uTLS fingerprint (canonical lowercase)
	PublicKey   string   // Reality public key (raw URL base64, 32 B)
	ShortID     string   // Reality short ID (lowercase hex, 0..16 chars)
	SpiderX     string   // Reality spiderX path hint
	PinSHA256   string   // Leaf certificate SHA-256 pin (lowercase 64-char hex)
	SPKISHA256  []string // SPKI SHA-256 pins (std base64, 32 B each)
	Insecure    bool     // true when allowInsecure/insecure was explicitly requested
}

// WireGuardParams holds normalized WireGuard and AmneziaWG parameters.
type WireGuardParams struct {
	Addresses           []netip.Prefix    // client tunnel interface addresses
	MTU                 uint16            // optional MTU (0 if unset)
	Reserved            [3]uint8          // optional 3-byte reserved header
	HasReserved         bool              // true if Reserved was explicitly set
	PersistentKeepalive uint16            // optional keepalive interval in seconds
	HasAWG              bool              // true if AmneziaWG parameters are present
	Jc                  uint16            // AWG junk packet count
	Jmin                uint16            // AWG junk packet min size
	Jmax                uint16            // AWG junk packet max size
	S1                  uint16            // AWG init packet junk prefix size
	S2                  uint16            // AWG response packet junk prefix size
	H1                  uint32            // AWG init packet magic header
	H2                  uint32            // AWG response packet magic header
	H3                  uint32            // AWG under-load packet magic header
	H4                  uint32            // AWG transport packet magic header
	RawAWGParams        map[string]string // AWG v1.5/v2 raw params (I1-I5, S3, S4)
}
