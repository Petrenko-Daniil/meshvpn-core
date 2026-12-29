package meshctl

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"

	"meshvpn.local/core/authurl"
	"meshvpn.local/core/cbor"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
)

// Device enrollment invite v1 (spec/proto/authority/README.md §5.6). meshctl
// only encodes invites; client/enroll parses them.

// InviteVersion is the device invite schema version.
const InviteVersion = 1

// bundleTokenSize is the raw bundle_token length (spec/proto/authority/README.md §5.4).
const bundleTokenSize = 24

// InviteURIPrefix introduces the base64url form of an invite.
const InviteURIPrefix = "meshvpn-invite:"

// InviteAuthority is one authority endpoint of an invite with its TLS pin.
type InviteAuthority struct {
	URL    string `json:"url"`
	PinKey string `json:"pin_key,omitempty"` // 64 hex: Ed25519 Node.sign_key
	PinID  string `json:"pin_id,omitempty"`  // 64 hex: node_id
	WebPKI bool   `json:"webpki,omitempty"`
}

// Invite is a device enrollment invite. BundleToken is a bearer secret.
type Invite struct {
	Version     int               `json:"version"`
	NetworkID   string            `json:"network_id"`
	DeviceID    string            `json:"device_id"`
	BundleToken string            `json:"bundle_token"`
	Authorities []InviteAuthority `json:"authorities"`
}

// String redacts BundleToken.
func (inv *Invite) String() string {
	if inv == nil {
		return "Invite(nil)"
	}
	return fmt.Sprintf("Invite{network=%s device=%s authorities=%d bundle_token=[REDACTED]}",
		inv.NetworkID, inv.DeviceID, len(inv.Authorities))
}

// GoString redacts BundleToken.
func (inv *Invite) GoString() string { return inv.String() }

func hexLenOK(s string, minLen, maxLen int) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) >= minLen && len(b) <= maxLen
}

// validate applies the checks of spec/proto/authority/README.md §5.6 steps 3-8
// to the encoder input; error messages never contain the token.
func (inv *Invite) validate() error {
	if inv.Version != InviteVersion {
		return fmt.Errorf("invite: version %d, want %d", inv.Version, InviteVersion)
	}
	if !hexLenOK(inv.NetworkID, 32, 32) {
		return errors.New("invite: network_id must be 32 bytes of hex")
	}
	if !hexLenOK(inv.DeviceID, 1, 64) {
		return errors.New("invite: device_id must be 1..64 bytes of hex")
	}
	if tok, err := base64.RawURLEncoding.Strict().DecodeString(inv.BundleToken); err != nil || len(tok) != bundleTokenSize {
		return errors.New("invite: bundle_token must be 24 bytes of unpadded base64url")
	}
	if len(inv.Authorities) == 0 {
		return errors.New("invite: no authorities")
	}
	for _, a := range inv.Authorities {
		u, err := url.Parse(a.URL)
		redacted := authurl.Redact(a.URL)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return fmt.Errorf("invite: authority url %q must be https with a host", redacted)
		}
		if a.PinKey != "" && !hexLenOK(a.PinKey, 32, 32) {
			return fmt.Errorf("invite: authority %s: pin_key must be 32 bytes of hex", redacted)
		}
		if a.PinID != "" && !hexLenOK(a.PinID, 32, 32) {
			return fmt.Errorf("invite: authority %s: pin_id must be 32 bytes of hex", redacted)
		}
		if a.PinKey == "" && a.PinID == "" && !a.WebPKI {
			return fmt.Errorf("invite: authority %s has no pin_key, pin_id or webpki", redacted)
		}
	}
	return nil
}

// EncodeInviteJSON serializes inv as compact UTF-8 JSON with optional empty
// authority fields omitted (spec/proto/authority/README.md §5.6).
func EncodeInviteJSON(inv *Invite) ([]byte, error) {
	if err := inv.validate(); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(inv); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte{'\n'}), nil
}

// EncodeInviteURI encodes inv as "meshvpn-invite:<base64url_nopad(json)>".
func EncodeInviteURI(inv *Invite) (string, error) {
	raw, err := EncodeInviteJSON(inv)
	if err != nil {
		return "", err
	}
	return InviteURIPrefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

// InviteAuthorities converts configured authority endpoints into invite
// authorities. An endpoint without a pin is refused unless webPKI is set.
func InviteAuthorities(eps []AuthorityEndpoint, webPKI bool) ([]InviteAuthority, error) {
	if len(eps) == 0 {
		return nil, errors.New("no authorities configured (run 'meshctl authority add --url URL --sign-key HEX' or pass --authority 'URL|signkey=HEX')")
	}
	out := make([]InviteAuthority, 0, len(eps))
	for _, ep := range eps {
		a := InviteAuthority{URL: ep.URL, PinKey: ep.SignKey, PinID: ep.NodeID, WebPKI: ep.WebPKI}
		if a.PinKey == "" && a.PinID == "" && !a.WebPKI {
			if !webPKI {
				redacted := authurl.Redact(ep.URL)
				return nil, fmt.Errorf("authority %s has no pinned sign_key or node_id; pin it with 'meshctl authority add --url %s --sign-key HEX' (use sign_key from 'meshd init-keys'), override once with --authority '%s|signkey=HEX', or pass --webpki only if the listener uses a CA-trusted TLS certificate", redacted, redacted, redacted)
			}
			a.WebPKI = true
		}
		out = append(out, a)
	}
	return out, nil
}

// InviteAuthoritiesFromList converts entries from a published AuthorityList
// into invite authorities, preserving each URL's full path and TLS pin/webpki.
func InviteAuthoritiesFromList(entries []oplog.AuthorityEntry) []InviteAuthority {
	var out []InviteAuthority
	for _, en := range entries {
		pinKey := hex.EncodeToString(en.SignKey)
		pinID := hex.EncodeToString(en.NodeID)
		for _, u := range en.URLs {
			a := InviteAuthority{URL: u.URL}
			if u.WebPKI {
				a.WebPKI = true
			} else {
				a.PinKey = pinKey
				a.PinID = pinID
			}
			out = append(out, a)
		}
	}
	return out
}

// DeviceInviteInput carries what BuildDeviceInvite needs.
type DeviceInviteInput struct {
	NetworkID   []byte
	DeviceID    []byte
	State       *oplog.State
	SubSecret   []byte // sub_secret[g]
	Authorities []InviteAuthority
}

// BuildDeviceInvite checks that the device can fetch bundles (present, not
// revoked, has a box_key, owned by an active user) and returns its invite with
// the bundle_token of spec/proto/authority/README.md §5.4. It also returns the
// device's user_id.
func BuildDeviceInvite(in DeviceInviteInput) (*Invite, []byte, error) {
	if in.State == nil {
		return nil, nil, errors.New("nil state")
	}
	ek := oplog.EntityKey{Type: oplog.EntityDevice, ID: string(in.DeviceID)}
	if in.State.Revoked[ek] {
		return nil, nil, fmt.Errorf("device %x is revoked", in.DeviceID)
	}
	fields, ok := in.State.Entities[ek]
	if !ok {
		return nil, nil, fmt.Errorf("device %x not found in local state", in.DeviceID)
	}
	var userID, boxKey []byte
	if raw, has := fields[oplog.DeviceUser]; has {
		if err := cbor.Unmarshal(raw, &userID); err != nil {
			return nil, nil, fmt.Errorf("decode device user: %w", err)
		}
	}
	if raw, has := fields[oplog.DeviceBoxKey]; has {
		if err := cbor.Unmarshal(raw, &boxKey); err != nil {
			return nil, nil, fmt.Errorf("decode device box_key: %w", err)
		}
	}
	if len(boxKey) != crypto.BoxKeySize {
		return nil, nil, fmt.Errorf("device %x has no box_key (manual device): it cannot receive sealed bundles; use 'meshctl sub export' for it", in.DeviceID)
	}
	if len(userID) != creds.UserIDSize {
		return nil, nil, fmt.Errorf("device %x: user_id must be %d bytes for a bundle_token, got %d", in.DeviceID, creds.UserIDSize, len(userID))
	}
	uk := oplog.EntityKey{Type: oplog.EntityUser, ID: string(userID)}
	ufields, ok := in.State.Entities[uk]
	if !ok || in.State.Revoked[uk] {
		return nil, nil, fmt.Errorf("device %x: user %x not found", in.DeviceID, userID)
	}
	if fields[oplog.DeviceSlot] == nil || fields[oplog.DeviceSlotGen] == nil || ufields[oplog.UserCredGen] == nil {
		return nil, nil, errors.New("incomplete user or device credentials")
	}
	if raw, has := ufields[oplog.UserStatus]; has {
		var status uint64
		if err := cbor.Unmarshal(raw, &status); err != nil {
			return nil, nil, fmt.Errorf("decode user status: %w", err)
		}
		if status != UserStatusActive {
			return nil, nil, fmt.Errorf("user %x is not active: the authority rejects its bundle_token", userID)
		}
	} else {
		return nil, nil, fmt.Errorf("user %x has no active status", userID)
	}
	_, token, err := sync.BundleToken(in.SubSecret, userID, in.DeviceID)
	if err != nil {
		return nil, nil, fmt.Errorf("bundle_token: %w", err)
	}
	inv := &Invite{
		Version:     InviteVersion,
		NetworkID:   hex.EncodeToString(in.NetworkID),
		DeviceID:    hex.EncodeToString(in.DeviceID),
		BundleToken: token,
		Authorities: in.Authorities,
	}
	if err := inv.validate(); err != nil {
		return nil, nil, err
	}
	return inv, userID, nil
}
