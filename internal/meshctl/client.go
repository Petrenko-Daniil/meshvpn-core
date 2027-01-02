package meshctl

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"time"

	"meshvpn.local/core/authurl"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/sync"
)

const (
	// MaxClockSkewMs is the maximum allowed clock skew (2 minutes) between
	// meshctl and an authority before refusing to sign (CONTROL_PLANE.md §4.5).
	MaxClockSkewMs int64 = 120_000

	contentTypeCBOR = "application/cbor"
)

// RemoteError represents a CBOR ErrorResponse returned by an authority.
type RemoteError struct {
	HTTPStatus int
	Code       string
	Message    string
	Detail     string
}

func (e *RemoteError) Error() string {
	msg := fmt.Sprintf("authority HTTP %d (%s)", e.HTTPStatus, e.Code)
	if e.Detail != "" {
		msg += ": " + e.Detail
	} else if e.Message != "" {
		msg += ": " + e.Message
	}
	return msg
}

// Retryable reports whether the error warrants failover to another authority.
func (e *RemoteError) Retryable() bool {
	return e.HTTPStatus == http.StatusTooManyRequests || e.HTTPStatus >= 500
}

// ClientConfig configures an AuthorityClient.
type ClientConfig struct {
	ClientKey          *crypto.PrivateKey
	KnownAuthorityKeys map[[32]byte]bool
	RequestTimeout     time.Duration
	SyncOpsTimeout     time.Duration
	RootCAs            *x509.CertPool // optional WebPKI / test CA pool
}

// AuthorityClient speaks the ADR-0031 HTTPS/CBOR protocol to authorities.
type AuthorityClient struct {
	cfg        ClientConfig
	clientCert *tls.Certificate
}

// NewAuthorityClient constructs an AuthorityClient. If cfg.ClientKey is set,
// it builds an in-memory self-signed Ed25519 X.509 certificate for mTLS.
func NewAuthorityClient(cfg ClientConfig) (*AuthorityClient, error) {
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = time.Duration(sync.DefaultRequestTimeoutMs) * time.Millisecond
	}
	if cfg.SyncOpsTimeout <= 0 {
		cfg.SyncOpsTimeout = time.Duration(sync.DefaultSyncOpsTimeoutMs) * time.Millisecond
	}
	c := &AuthorityClient{cfg: cfg}
	if cfg.ClientKey != nil {
		cert, err := BuildEd25519Cert(*cfg.ClientKey)
		if err != nil {
			return nil, fmt.Errorf("build mTLS client certificate: %w", err)
		}
		c.clientCert = &cert
	}
	return c, nil
}

// BuildEd25519Cert creates a self-signed X.509 certificate whose SPKI is the
// Ed25519 public key of priv, suitable for ADR-0031 §2.2–§2.3 mTLS.
func BuildEd25519Cert(priv crypto.PrivateKey) (tls.Certificate, error) {
	seed := priv.Seed()
	if len(seed) != crypto.SeedSize {
		return tls.Certificate{}, errors.New("empty private key")
	}
	stdPriv := ed25519.NewKeyFromSeed(seed)
	stdPub := stdPriv.Public().(ed25519.PublicKey)

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, stdPub, stdPriv)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  stdPriv,
		Leaf:        leaf,
	}, nil
}

func (c *AuthorityClient) httpClientFor(ep AuthorityEndpoint, timeout time.Duration) (*http.Client, error) {
	tlsCfg, err := c.tlsConfigFor(ep)
	if err != nil {
		return nil, err
	}
	tr := &http.Transport{
		TLSClientConfig:   tlsCfg,
		ForceAttemptHTTP2: true,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
	}, nil
}

func (c *AuthorityClient) tlsConfigFor(ep AuthorityEndpoint) (*tls.Config, error) {
	var wantSignKey []byte
	if ep.SignKey != "" {
		b, err := hex.DecodeString(ep.SignKey)
		if err != nil || len(b) != crypto.PublicKeySize {
			return nil, fmt.Errorf("invalid authority sign_key pin %q", ep.SignKey)
		}
		wantSignKey = b
	}
	var wantNodeID []byte
	if ep.NodeID != "" {
		b, err := hex.DecodeString(ep.NodeID)
		if err != nil || len(b) != crypto.HashSize {
			return nil, fmt.Errorf("invalid authority node_id pin %q", ep.NodeID)
		}
		wantNodeID = b
	}

	var certs []tls.Certificate
	if c.clientCert != nil {
		certs = []tls.Certificate{*c.clientCert}
	}

	if c.cfg.RootCAs != nil && len(wantSignKey) == 0 && len(wantNodeID) == 0 && len(c.cfg.KnownAuthorityKeys) == 0 {
		return &tls.Config{
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS13,
			Certificates: certs,
			RootCAs:      c.cfg.RootCAs,
		}, nil
	}

	known := c.cfg.KnownAuthorityKeys
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		Certificates:       certs,
		InsecureSkipVerify: true, //nolint:gosec // G402: VerifyConnection enforces TLS 1.3 + Ed25519 SPKI pinning per ADR-0031 §2.2
		VerifyConnection: func(cs tls.ConnectionState) error {
			if cs.Version != tls.VersionTLS13 {
				return fmt.Errorf("tls: expected TLS 1.3, got 0x%04x", cs.Version)
			}
			if len(cs.PeerCertificates) == 0 {
				return errors.New("tls: authority presented no certificate")
			}
			pub, ok := cs.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
			if !ok || len(pub) != ed25519.PublicKeySize {
				return errors.New("tls: authority certificate is not Ed25519")
			}
			if len(wantSignKey) == 32 {
				if !bytes.Equal(pub, wantSignKey) {
					return errors.New("tls: authority Ed25519 key does not match pinned sign_key")
				}
				return nil
			}
			if len(wantNodeID) == 32 {
				nid, err := creds.NodeID(pub)
				if err != nil || !bytes.Equal(nid, wantNodeID) {
					return errors.New("tls: authority Ed25519 key does not match pinned node_id")
				}
				return nil
			}
			if len(known) > 0 {
				if known[[32]byte(pub)] {
					return nil
				}
				return errors.New("tls: authority Ed25519 key is not an active authority Node.sign_key")
			}
			return errors.New("tls: authority has no pinned sign_key, node_id, or known authority key")
		},
	}, nil
}

// Health calls GET /v1/health on ep.
func (c *AuthorityClient) Health(ctx context.Context, ep AuthorityEndpoint) (*sync.HealthResponse, error) {
	raw, status, err := c.doGet(ctx, ep, sync.PathHealth, c.cfg.RequestTimeout, 64<<10)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, decodeRemoteCBORError(status, raw)
	}
	return sync.DecodeHealthResponse(raw)
}

// SyncDigest calls POST /v1/sync/digest on ep.
func (c *AuthorityClient) SyncDigest(ctx context.Context, ep AuthorityEndpoint, req *sync.SyncDigestRequest) (*sync.SyncDigestResponse, error) {
	body, err := req.Encode()
	if err != nil {
		return nil, err
	}
	raw, status, err := c.doPost(ctx, ep, sync.PathSyncDigest, body, c.cfg.RequestTimeout, sync.MaxSyncDigestResponseBytes)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, decodeRemoteCBORError(status, raw)
	}
	return sync.DecodeSyncDigestResponse(raw)
}

// SyncOps calls POST /v1/sync/ops on ep.
func (c *AuthorityClient) SyncOps(ctx context.Context, ep AuthorityEndpoint, req *sync.SyncOpsRequest) (*sync.SyncOpsResponse, error) {
	body, err := req.Encode()
	if err != nil {
		return nil, err
	}
	raw, status, err := c.doPost(ctx, ep, sync.PathSyncOps, body, c.cfg.SyncOpsTimeout, sync.MaxSyncOpsResponseBytes)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, decodeRemoteCBORError(status, raw)
	}
	return sync.DecodeSyncOpsResponse(raw)
}

// SubmitOp calls POST /v1/ops on ep. Both HTTP 200 and HTTP 422 return a decoded
// SubmitOpResponse (with Status=rejected on 422).
func (c *AuthorityClient) SubmitOp(ctx context.Context, ep AuthorityEndpoint, req *sync.SubmitOpRequest) (*sync.SubmitOpResponse, error) {
	body, err := req.Encode()
	if err != nil {
		return nil, err
	}
	raw, status, err := c.doPost(ctx, ep, sync.PathSubmitOp, body, c.cfg.RequestTimeout, 64<<10)
	if err != nil {
		return nil, err
	}
	if status == http.StatusOK || status == http.StatusUnprocessableEntity {
		return sync.DecodeSubmitOpResponse(raw)
	}
	return nil, decodeRemoteCBORError(status, raw)
}

func (c *AuthorityClient) doGet(ctx context.Context, ep AuthorityEndpoint, path string, timeout time.Duration, maxResp int64) ([]byte, int, error) {
	return c.doHTTP(ctx, ep, http.MethodGet, path, nil, timeout, maxResp)
}

func (c *AuthorityClient) doPost(ctx context.Context, ep AuthorityEndpoint, path string, body []byte, timeout time.Duration, maxResp int64) ([]byte, int, error) {
	return c.doHTTP(ctx, ep, http.MethodPost, path, body, timeout, maxResp)
}

func redactURLError(err error) error {
	if err == nil {
		return nil
	}
	var ue *url.Error
	if !errors.As(err, &ue) {
		return err
	}
	return &url.Error{
		Op:  ue.Op,
		URL: authurl.Redact(ue.URL),
		Err: ue.Err,
	}
}

func (c *AuthorityClient) doHTTP(ctx context.Context, ep AuthorityEndpoint, method, path string, body []byte, timeout time.Duration, maxResp int64) ([]byte, int, error) {
	redacted := authurl.Redact(ep.URL)
	fullURL, err := authurl.Join(ep.URL, path)
	if err != nil {
		return nil, 0, fmt.Errorf("authority %s: %w", redacted, err)
	}
	hc, err := c.httpClientFor(ep, timeout)
	if err != nil {
		return nil, 0, err
	}
	defer hc.CloseIdleConnections()

	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, fullURL, bodyReader)
	if err != nil {
		return nil, 0, redactURLError(err)
	}
	req.Header.Set("Accept", contentTypeCBOR)
	if body != nil {
		req.Header.Set("Content-Type", contentTypeCBOR)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, 0, redactURLError(err)
	}
	defer func() { _ = resp.Body.Close() }()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResp+1))
	if err != nil {
		return nil, resp.StatusCode, redactURLError(err)
	}
	if int64(len(raw)) > maxResp {
		return nil, resp.StatusCode, fmt.Errorf("response from %s%s exceeds %d byte limit", redacted, path, maxResp)
	}
	return raw, resp.StatusCode, nil
}

func decodeRemoteCBORError(status int, raw []byte) error {
	if len(raw) == 0 {
		return &RemoteError{HTTPStatus: status, Code: sync.CodeUnavailable}
	}
	er, err := sync.DecodeErrorResponse(raw)
	if err != nil {
		return &RemoteError{
			HTTPStatus: status,
			Code:       sync.CodeBadCBOR,
			Detail:     err.Error(),
		}
	}
	return &RemoteError{
		HTTPStatus: status,
		Code:       er.Code,
		Message:    er.Message,
		Detail:     er.Detail,
	}
}

func isRetryableError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) {
		return false
	}
	var re *RemoteError
	if errors.As(err, &re) {
		return re.Retryable()
	}
	// Network, TLS, DNS, EOF, or timeout errors trigger failover.
	return true
}

// SubmitOutcome reports the authority that accepted a SubmitOp call.
type SubmitOutcome struct {
	AuthorityURL string
	Response     *sync.SubmitOpResponse
}

// AuthorityStatus captures one authority's Health result.
type AuthorityStatus struct {
	URL         string `json:"url"`
	OK          bool   `json:"ok"`
	Error       string `json:"error,omitempty"`
	AuthorityID string `json:"authority_id,omitempty"`
	NetworkID   string `json:"network_id,omitempty"`
	TimeHLC     uint64 `json:"time_hlc,omitempty"`
	SkewMs      int64  `json:"skew_ms,omitempty"`
	ChainHead   string `json:"chain_head,omitempty"`
	OpsDigest   string `json:"ops_digest,omitempty"`
	ProtoMin    uint16 `json:"proto_min,omitempty"`
	ProtoMax    uint16 `json:"proto_max,omitempty"`
}

// QueryHealthAll queries GET /v1/health on every authority in endpoints.
func (c *AuthorityClient) QueryHealthAll(ctx context.Context, endpoints []AuthorityEndpoint, localNowMs int64) []AuthorityStatus {
	out := make([]AuthorityStatus, len(endpoints))
	for i, ep := range endpoints {
		st := AuthorityStatus{URL: authurl.Redact(ep.URL)}
		h, err := c.Health(ctx, ep)
		if err != nil {
			st.Error = redactURLError(err).Error()
			out[i] = st
			continue
		}
		st.OK = h.OK
		if len(h.AuthorityID) == 32 {
			st.AuthorityID = hex.EncodeToString(h.AuthorityID)
		}
		if len(h.NetworkID) == 32 {
			st.NetworkID = hex.EncodeToString(h.NetworkID)
		}
		st.TimeHLC = h.TimeHLC
		if h.TimeHLC != 0 {
			remoteMs := int64(h.TimeHLC >> 16)
			st.SkewMs = remoteMs - localNowMs
		}
		if len(h.ChainHead) == 32 {
			st.ChainHead = hex.EncodeToString(h.ChainHead)
		}
		if len(h.OpsDigest) == 32 {
			st.OpsDigest = hex.EncodeToString(h.OpsDigest)
		}
		st.ProtoMin = h.ProtoMin
		st.ProtoMax = h.ProtoMax
		out[i] = st
	}
	return out
}

// PreflightAuthor checks a live authority (with failover) for clock skew <= 2 min
// and whether the authority already has a higher Seq for (kid, curInc).
func (c *AuthorityClient) PreflightAuthor(
	ctx context.Context,
	endpoints []AuthorityEndpoint,
	netID chain.Hash,
	kid chain.KeyID,
	curInc uint64,
	localSeq uint64,
	localNowMs int64,
) (authorityAhead bool, err error) {
	if len(endpoints) == 0 {
		return false, nil
	}
	var errs []string
	for _, ep := range endpoints {
		redacted := authurl.Redact(ep.URL)
		h, hErr := c.Health(ctx, ep)
		if hErr != nil {
			if !isRetryableError(hErr) {
				return false, hErr
			}
			errs = append(errs, fmt.Sprintf("%s: %v", redacted, redactURLError(hErr)))
			continue
		}
		if h.TimeHLC != 0 {
			remoteMs := int64(h.TimeHLC >> 16)
			skew := remoteMs - localNowMs
			if skew < 0 {
				skew = -skew
			}
			if skew > MaxClockSkewMs {
				return false, fmt.Errorf("clock skew vs %s is %d ms (exceeds %d ms limit)", redacted, skew, MaxClockSkewMs)
			}
		}
		var cursor []byte
		for {
			dig, dErr := c.SyncDigest(ctx, ep, &sync.SyncDigestRequest{
				Version:   sync.ProtocolVersion,
				NetworkID: bytes.Clone(netID[:]),
				Mode:      sync.DigestSummary,
				Cursor:    cursor,
				Limit:     sync.MaxSyncDigestAuthorsLimit,
			})
			if dErr != nil {
				if isRetryableError(dErr) {
					errs = append(errs, fmt.Sprintf("%s: %v", redacted, redactURLError(dErr)))
					break
				}
				return false, dErr
			}
			for _, af := range dig.Authors {
				if bytes.Equal(af.Key, kid[:]) && af.Incarnation == curInc && af.MaxSeq > localSeq {
					return true, nil
				}
			}
			if len(dig.NextCursor) == 0 {
				return false, nil
			}
			cursor = dig.NextCursor
		}
	}
	return false, fmt.Errorf("all authorities failed preflight: %s", strings.Join(errs, "; "))
}

// SubmitWithFailover submits rawOp to the first live authority in endpoints,
// attaching any AUMs along Genesis..localHead that the target authority is missing.
func (c *AuthorityClient) SubmitWithFailover(
	ctx context.Context,
	w *Workspace,
	endpoints []AuthorityEndpoint,
	netID chain.Hash,
	localHead chain.Hash,
	rawOp []byte,
) (*SubmitOutcome, error) {
	if len(endpoints) == 0 {
		return nil, errors.New("no authorities configured")
	}
	var errs []string
	for _, ep := range endpoints {
		redacted := authurl.Redact(ep.URL)
		var remoteHead chain.Hash
		if h, hErr := c.Health(ctx, ep); hErr == nil && len(h.ChainHead) == 32 {
			remoteHead = chain.Hash(h.ChainHead)
		} else if hErr != nil {
			if !isRetryableError(hErr) {
				return nil, hErr
			}
			errs = append(errs, fmt.Sprintf("%s: %v", redacted, redactURLError(hErr)))
			continue
		}
		aums, err := w.MissingAUMsForHead(localHead, remoteHead)
		if err != nil {
			return nil, err
		}
		if len(aums) > sync.MaxSubmitOpAUMs {
			return nil, fmt.Errorf("authority %s requires %d missing AUMs, exceeding SubmitOp limit %d", redacted, len(aums), sync.MaxSubmitOpAUMs)
		}
		resp, err := c.SubmitOp(ctx, ep, &sync.SubmitOpRequest{
			Version:   sync.ProtocolVersion,
			NetworkID: bytes.Clone(netID[:]),
			Op:        rawOp,
			AUMs:      aums,
		})
		if err != nil {
			if isRetryableError(err) {
				errs = append(errs, fmt.Sprintf("%s: %v", redacted, redactURLError(err)))
				continue
			}
			return nil, err
		}
		if resp.Status == sync.SubmitRejected {
			return nil, fmt.Errorf("authority %s rejected op: %s", redacted, resp.Reason)
		}
		return &SubmitOutcome{
			AuthorityURL: redacted,
			Response:     resp,
		}, nil
	}
	return nil, fmt.Errorf("all authorities failed: %s", strings.Join(errs, "; "))
}
