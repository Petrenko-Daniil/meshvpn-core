package importer

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"
)

// Parse parses raw third-party subscription bytes under the strict allowlist
// rules and resource limits specified in opts.
//
// Parse is pure and deterministic: equal inputs produce identical [Result]
// values, and no network, filesystem, randomness, or wall-clock I/O is
// performed.
func Parse(raw []byte, opts Options) (*Result, error) {
	if len(raw) > opts.maxRawBytes() {
		return nil, fmt.Errorf("%w (%d > %d bytes)", ErrInputTooLarge, len(raw), opts.maxRawBytes())
	}

	// Strip UTF-8 BOM if present.
	body := bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf})
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return &Result{Format: FormatEmpty}, nil
	}

	mime := normalizeContentType(opts.ContentType)
	if isYAMLMime(mime) {
		return nil, fmt.Errorf("%w: clash/mihomo YAML is not supported", ErrUnsupportedFormat)
	}
	if mime == "text/html" || mime == "application/xhtml+xml" {
		return nil, fmt.Errorf("%w: HTML content is not supported", ErrUnsupportedFormat)
	}

	// Detect HTML / Clash YAML from content even when Content-Type is generic.
	if looksLikeHTML(trimmed) {
		return nil, fmt.Errorf("%w: HTML content is not supported", ErrUnsupportedFormat)
	}
	if looksLikeClashYAML(trimmed) {
		return nil, fmt.Errorf("%w: clash/mihomo YAML is not supported", ErrUnsupportedFormat)
	}

	// WireGuard / AmneziaWG .conf INI file (must be checked before JSON
	// because "[Interface]" starts with '[').
	if looksLikeWGConf(trimmed) {
		return parseWGConf(body, opts)
	}

	// JSON (sing-box or Xray outbounds).
	if trimmed[0] == '{' || trimmed[0] == '[' || mime == "application/json" {
		return parseJSONDocument(trimmed, opts)
	}

	// Plain URI list if any non-comment line contains "://".
	if containsURIScheme(trimmed) {
		return parseURIList(body, FormatURIList, opts)
	}

	// Base64-encoded URI list (std or URL-safe, padded or unpadded).
	decoded, err := decodeBase64Flexible(trimmed, opts.maxDecodedBytes())
	if err != nil {
		if errors.Is(err, ErrDecodedTooLarge) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: unrecognized payload", ErrUnsupportedFormat)
	}
	decodedTrimmed := bytes.TrimSpace(bytes.TrimPrefix(decoded, []byte{0xef, 0xbb, 0xbf}))
	if len(decodedTrimmed) == 0 {
		return &Result{Format: FormatBase64URIList}, nil
	}
	if !utf8.Valid(decodedTrimmed) || bytes.IndexByte(decodedTrimmed, 0) >= 0 {
		return nil, fmt.Errorf("%w: base64 payload is not valid UTF-8 text", ErrUnsupportedFormat)
	}
	if looksLikeHTML(decodedTrimmed) {
		return nil, fmt.Errorf("%w: base64-encoded HTML is not supported", ErrUnsupportedFormat)
	}
	if looksLikeClashYAML(decodedTrimmed) {
		return nil, fmt.Errorf("%w: clash/mihomo YAML is not supported", ErrUnsupportedFormat)
	}
	if !containsURIScheme(decodedTrimmed) {
		return nil, fmt.Errorf("%w: base64 payload contains no proxy URIs", ErrUnsupportedFormat)
	}
	return parseURIList(decoded, FormatBase64URIList, opts)
}

func normalizeContentType(ct string) string {
	media, _, _ := strings.Cut(ct, ";")
	return strings.ToLower(strings.TrimSpace(media))
}

func isYAMLMime(mime string) bool {
	switch mime {
	case "application/yaml", "application/x-yaml", "text/yaml", "text/x-yaml", "text/vnd.yaml":
		return true
	default:
		return false
	}
}

func looksLikeHTML(b []byte) bool {
	if len(b) < 5 || b[0] != '<' {
		return false
	}
	head := strings.ToLower(string(b[:min(len(b), 64)]))
	return strings.HasPrefix(head, "<!doctype") ||
		strings.HasPrefix(head, "<html") ||
		strings.HasPrefix(head, "<head") ||
		strings.HasPrefix(head, "<body") ||
		strings.HasPrefix(head, "<?xml")
}

// looksLikeClashYAML checks for top-level Clash/mihomo YAML keys or YAML
// document separators so Clash configs are rejected clearly even when served
// as text/plain.
func looksLikeClashYAML(b []byte) bool {
	clashKeys := []string{
		"proxies:",
		"proxy-groups:",
		"proxy-providers:",
		"rule-providers:",
		"mixed-port:",
		"redir-port:",
		"tproxy-port:",
		"allow-lan:",
		"external-controller:",
		"rules:",
	}
	lines := bytes.Split(b, []byte{'\n'})
	checked := 0
	for _, rawLine := range lines {
		line := strings.TrimRight(string(rawLine), "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if checked == 0 && (trimmed == "---" || strings.HasPrefix(trimmed, "--- ")) {
			return true
		}
		// Only inspect unindented top-level YAML keys.
		if len(line) > 0 && line[0] != ' ' && line[0] != '\t' && !strings.Contains(line, "://") {
			lower := strings.ToLower(line)
			for _, key := range clashKeys {
				if strings.HasPrefix(lower, key) {
					return true
				}
			}
		}
		checked++
		if checked >= 64 {
			break
		}
	}
	return false
}

func looksLikeWGConf(b []byte) bool {
	for rawLine := range bytes.SplitSeq(b, []byte{'\n'}) {
		line := strings.TrimSpace(string(rawLine))
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.EqualFold(line, "[Interface]") {
			return true
		}
		// If the first meaningful line is not [Interface], still scan briefly
		// in case a malformed .conf starts with [Peer].
		if strings.EqualFold(line, "[Peer]") {
			return true
		}
		return false
	}
	return false
}

func containsURIScheme(b []byte) bool {
	for rawLine := range bytes.SplitSeq(b, []byte{'\n'}) {
		line := strings.TrimSpace(string(rawLine))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if idx := strings.Index(line, "://"); idx > 0 {
			scheme := line[:idx]
			validScheme := true
			for i := range len(scheme) {
				c := scheme[i]
				if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '+' && c != '-' && c != '.' {
					validScheme = false
					break
				}
			}
			if validScheme {
				return true
			}
		}
	}
	return false
}

func parseURIList(body []byte, format Format, opts Options) (*Result, error) {
	maxLine := opts.maxLineBytes()
	maxEntries := opts.maxRawEntries()

	var (
		candidates []Endpoint
		rejected   []Rejected
		rawCount   int
	)

	lineNum := 0
	for rawLine := range bytes.SplitSeq(body, []byte{'\n'}) {
		lineNum++
		line := bytes.TrimRight(rawLine, "\r")
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 || trimmed[0] == '#' {
			continue
		}
		rawCount++
		if rawCount > maxEntries {
			return nil, fmt.Errorf("%w (%d > %d)", ErrTooManyEntries, rawCount, maxEntries)
		}
		if len(trimmed) > maxLine {
			rejected = append(rejected, Rejected{
				Index:  lineNum,
				Kind:   "line",
				Reason: fmt.Sprintf("line length %d exceeds limit %d", len(trimmed), maxLine),
			})
			continue
		}
		if !utf8.Valid(trimmed) {
			rejected = append(rejected, Rejected{
				Index:  lineNum,
				Kind:   "line",
				Reason: "invalid UTF-8",
			})
			continue
		}
		ep, name, err := parseURI(string(trimmed), opts)
		if err != nil {
			rejected = append(rejected, Rejected{
				Index:  lineNum,
				Kind:   "line",
				Name:   name,
				Reason: err.Error(),
			})
			continue
		}
		candidates = append(candidates, ep)
	}

	return finalizeResult(format, candidates, rejected, opts), nil
}

// finalizeResult deduplicates endpoints by Ref (choosing the lexicographically
// smallest non-empty Name so output is permutation-invariant), sorts by Ref
// ascending, and caps retained endpoints at MaxEndpoints.
func finalizeResult(format Format, candidates []Endpoint, rejected []Rejected, opts Options) *Result {
	byRef := make(map[[16]byte]Endpoint, len(candidates))
	for _, ep := range candidates {
		if prev, exists := byRef[ep.Ref]; exists {
			// Deterministic, order-independent Name selection.
			if ep.Name != "" && (prev.Name == "" || ep.Name < prev.Name) {
				prev.Name = ep.Name
				byRef[ep.Ref] = prev
			}
			continue
		}
		byRef[ep.Ref] = ep
	}

	endpoints := make([]Endpoint, 0, len(byRef))
	for _, ep := range byRef {
		endpoints = append(endpoints, ep)
	}
	slices.SortFunc(endpoints, func(a, b Endpoint) int {
		return bytes.Compare(a.Ref[:], b.Ref[:])
	})

	truncated := 0
	maxEP := opts.maxEndpoints()
	if len(endpoints) > maxEP {
		truncated = len(endpoints) - maxEP
		endpoints = endpoints[:maxEP]
	}

	return &Result{
		Format:    format,
		Endpoints: endpoints,
		Rejected:  rejected,
		Truncated: truncated,
	}
}
