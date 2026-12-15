package meshctl

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/oplog"
)

// ErrNotImplemented is returned when core/compile is not yet wired.
var ErrNotImplemented = errors.New("not implemented yet: core/compile is not available")

// SupportedSubscriptionFormats lists the valid format values for GetSubscription / sub export
// per spec/proto/authority/README.md §4.5.
var SupportedSubscriptionFormats = []string{"links", "xray", "singbox", "clash", "awg"}

// BundleExportRequest carries the inputs needed by core/compile to build and sign
// an offline NetworkBundle (ADR-0027, spec/bundle/README.md).
type BundleExportRequest struct {
	NetworkID   chain.Hash
	Audience    bundle.Audience
	ChainAUMs   [][]byte
	ChainHead   chain.Hash
	OpSet       *oplog.Set
	State       *oplog.State
	MasterKey   []byte
	Signer      crypto.PrivateKey
	Seq         uint64
	CreatedHLC  uint64
	NotAfterHLC uint64
	Bucket      []byte
}

// SubExportRequest carries the inputs needed by core/compile to render a
// third-party subscription payload (spec/proto/authority/README.md §4.5).
type SubExportRequest struct {
	NetworkID  chain.Hash
	UserID     []byte
	DeviceID   []byte
	Format     string
	State      *oplog.State
	MasterKey  []byte
	NowUnixSec uint64
}

// Exporter compiles offline bundles and third-party subscriptions.
// It defines the boundary between meshctl and core/compile.
type Exporter interface {
	ExportBundle(ctx context.Context, req BundleExportRequest) ([]byte, error)
	ExportSubscription(ctx context.Context, req SubExportRequest) ([]byte, error)
}

// UnimplementedExporter validates request shape and returns ErrNotImplemented
// until core/compile is wired in.
type UnimplementedExporter struct{}

// ExportBundle returns ErrNotImplemented.
func (UnimplementedExporter) ExportBundle(_ context.Context, req BundleExportRequest) ([]byte, error) {
	if req.Audience.Kind != bundle.AudienceDevice && req.Audience.Kind != bundle.AudienceNode {
		return nil, fmt.Errorf("bundle export: invalid audience kind %d", req.Audience.Kind)
	}
	if len(req.Audience.ID) < 1 || len(req.Audience.ID) > 64 {
		return nil, fmt.Errorf("bundle export: audience id length %d must be 1..64 bytes", len(req.Audience.ID))
	}
	return nil, fmt.Errorf("bundle export: %w", ErrNotImplemented)
}

// ExportSubscription returns ErrNotImplemented.
func (UnimplementedExporter) ExportSubscription(_ context.Context, req SubExportRequest) ([]byte, error) {
	if len(req.UserID) != 16 {
		return nil, fmt.Errorf("sub export: user_id must be 16 bytes, got %d", len(req.UserID))
	}
	if len(req.DeviceID) > 32 {
		return nil, fmt.Errorf("sub export: device_id length %d exceeds 32 bytes", len(req.DeviceID))
	}
	if !slices.Contains(SupportedSubscriptionFormats, req.Format) {
		return nil, fmt.Errorf("sub export: unsupported format %q (supported: %v)", req.Format, SupportedSubscriptionFormats)
	}
	return nil, fmt.Errorf("sub export: %w", ErrNotImplemented)
}
