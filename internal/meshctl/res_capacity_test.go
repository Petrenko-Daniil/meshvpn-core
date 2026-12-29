package meshctl

import (
	"bytes"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"meshvpn.local/core/extsub"
	"meshvpn.local/core/oplog"
)

func TestPlanSeatAssignUnknownCapacity(t *testing.T) {
	id := bytes.Repeat([]byte{1}, extsub.ResourceIDSize)
	kind, err := cbor.Marshal(ResourceKindExtSub)
	if err != nil {
		t.Fatal(err)
	}
	st := &oplog.State{Entities: map[oplog.EntityKey]map[uint64]cbor.RawMessage{
		{Type: oplog.EntityResource, ID: string(id)}: {oplog.ResourceKind: kind},
	}}
	// capacity_mode unknown defaults to 4 seats: seat 4 would be shed.
	_, err = PlanSeatAssign(nil, st, nil, id, 4, 0)
	if err == nil || !strings.Contains(err.Error(), "exceeds resource capacity 4") {
		t.Fatalf("seat 4: %v", err)
	}
}
