package parse

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"unicode/utf8"
)

// Parse turns a subscription payload into normalized endpoints.
//
// Parse is pure: no network, filesystem, clock or randomness. Equal inputs
// give equal results. Document-level failures are returned as *[Error];
// failures of single entries are reported in [Result.Errors].
func Parse(body []byte, opts Options) (*Result, error) {
	p := &parser{opts: opts, lim: opts.Limits.withDefaults()}
	return p.run(body)
}

type parser struct {
	opts    Options
	lim     Limits
	entries int
	res     Result
}

func (p *parser) run(body []byte) (*Result, error) {
	if len(body) > p.lim.MaxBodyBytes {
		return nil, docErr(ErrResponseTooLarge, "%d bytes", len(body))
	}
	if len(body) >= 2 && body[0] == 0x1f && body[1] == 0x8b {
		var err error
		if body, err = p.gunzip(body); err != nil {
			return nil, err
		}
	}
	body = bytes.TrimPrefix(body, []byte("\xef\xbb\xbf"))
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		p.res.Format = FormatEmpty
		return p.finish(), nil
	}
	var err error
	switch {
	case looksLikeWGConf(trimmed):
		p.res.Format = FormatWGConf
		err = p.parseWGConf(body)
	case trimmed[0] == '{' || trimmed[0] == '[':
		err = p.parseJSON(trimmed)
	case hasSchemeLine(trimmed):
		p.res.Format = FormatURIList
		err = p.parseURIList(body)
	default:
		var dec []byte
		if dec, err = p.decodeBase64(trimmed); err == nil {
			p.res.Format = FormatBase64URIList
			err = p.parseURIList(dec)
		}
	}
	if err != nil {
		return nil, err
	}
	return p.finish(), nil
}

func (p *parser) gunzip(body []byte) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		return nil, docErr(ErrUnknownFormat, "bad gzip header")
	}
	out, err := io.ReadAll(io.LimitReader(zr, int64(p.lim.MaxDecodedBytes)+1))
	if err != nil {
		return nil, docErr(ErrUnknownFormat, "bad gzip stream")
	}
	if len(out) > p.lim.MaxDecodedBytes {
		return nil, docErr(ErrDecodedTooLarge, "gzip payload")
	}
	return out, nil
}

func (p *parser) decodeBase64(trimmed []byte) ([]byte, error) {
	compact := make([]byte, 0, len(trimmed))
	for _, c := range trimmed {
		if c != ' ' && c != '\t' && c != '\r' && c != '\n' && c != '\f' && c != '\v' {
			compact = append(compact, c)
		}
	}
	s := strings.TrimRight(string(compact), "=")
	if base64.RawStdEncoding.DecodedLen(len(s)) > p.lim.MaxDecodedBytes {
		return nil, docErr(ErrDecodedTooLarge, "base64 payload")
	}
	enc := base64.RawStdEncoding
	if strings.ContainsAny(s, "-_") {
		enc = base64.RawURLEncoding
	}
	dec, err := enc.DecodeString(s)
	if err != nil {
		return nil, docErr(ErrUnknownFormat, "neither a URI list nor base64")
	}
	dec = bytes.TrimPrefix(dec, []byte("\xef\xbb\xbf"))
	if !utf8.Valid(dec) || bytes.IndexByte(dec, 0) >= 0 || !hasSchemeLine(dec) {
		return nil, docErr(ErrUnknownFormat, "base64 payload is not a URI list")
	}
	return dec, nil
}

func looksLikeWGConf(b []byte) bool {
	for line := range bytes.SplitSeq(b, []byte{'\n'}) {
		l := strings.TrimSpace(string(line))
		if l == "" || l[0] == '#' || l[0] == ';' {
			continue
		}
		return strings.EqualFold(l, "[Interface]") || strings.EqualFold(l, "[Peer]")
	}
	return false
}

// schemeOf returns the lowercase scheme of "<scheme>://..." or "".
func schemeOf(line string) string {
	i := strings.Index(line, "://")
	if i <= 0 || i > 32 {
		return ""
	}
	s := line[:i]
	for j := 0; j < len(s); j++ {
		c := s[j]
		alpha := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
		other := j > 0 && (c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.')
		if !alpha && !other {
			return ""
		}
	}
	return strings.ToLower(s)
}

func hasSchemeLine(b []byte) bool {
	for line := range bytes.SplitSeq(b, []byte{'\n'}) {
		if schemeOf(string(bytes.TrimSpace(line))) != "" {
			return true
		}
	}
	return false
}

// countEntry enforces MaxEntries.
func (p *parser) countEntry() error {
	p.entries++
	if p.entries > p.lim.MaxEntries {
		return docErr(ErrTooManyEntries, "more than %d entries", p.lim.MaxEntries)
	}
	return nil
}

func (p *parser) addErr(kind string, index int, name string, err error) {
	ie := ItemError{Kind: kind, Index: index, Name: name}
	var e *itemErr
	if errors.As(err, &e) {
		ie.Code, ie.Detail = e.code, e.detail
	} else {
		ie.Code, ie.Detail = CodeMalformedURI, err.Error()
	}
	p.res.Errors = append(p.res.Errors, ie)
}

func (p *parser) parseURIList(text []byte) error {
	lineNo := 0
	for raw := range bytes.SplitSeq(text, []byte{'\n'}) {
		lineNo++
		line := bytes.TrimSpace(raw)
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		if err := p.countEntry(); err != nil {
			return err
		}
		if len(line) > p.lim.MaxLineBytes {
			p.addErr("line", lineNo, "", fail(CodeLineTooLong, "%d bytes", len(line)))
			continue
		}
		if !utf8.Valid(line) {
			p.addErr("line", lineNo, "", fail(CodeInvalidUTF8, "line"))
			continue
		}
		ep, name, err := p.parseURI(string(line))
		if err != nil {
			p.addErr("line", lineNo, name, err)
			continue
		}
		p.res.Endpoints = append(p.res.Endpoints, ep)
	}
	return nil
}

// finish deduplicates, splits unsupported, truncates and sets warnings.
func (p *parser) finish() *Result {
	r := &p.res
	seen := make(map[string]bool, len(r.Endpoints))
	var kept, unsupported []Endpoint
	for _, ep := range r.Endpoints {
		key := identity(ep)
		if seen[key] {
			continue
		}
		seen[key] = true
		if p.opts.EngineProtocols != nil && !slices.Contains(p.opts.EngineProtocols, ep.Protocol) {
			unsupported = append(unsupported, ep)
			continue
		}
		kept = append(kept, ep)
	}
	if len(kept) > p.lim.MaxEndpoints {
		r.Truncated = len(kept) - p.lim.MaxEndpoints
		kept = kept[:p.lim.MaxEndpoints]
		r.Warnings |= WarnTruncated
	}
	if kept == nil {
		kept = []Endpoint{}
	}
	r.Endpoints, r.Unsupported = kept, unsupported
	if len(unsupported) > 0 {
		r.Warnings |= WarnUnsupported
	}
	for _, ep := range append(slices.Clone(kept), unsupported...) {
		if ep.TLS != nil && ep.TLS.Insecure {
			r.Warnings |= WarnInsecureTLS
		}
	}
	return r
}

// identity is the canonical form of an endpoint without its label.
func identity(ep Endpoint) string {
	ep.Name = ""
	b, err := json.Marshal(ep) //nolint:gosec // in-memory dedup key, never stored or logged
	if err != nil {
		panic(err) // plain data, cannot fail
	}
	return string(b)
}
