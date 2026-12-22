package env_test

import (
	"testing"

	"meshvpn.local/core/env"
)

func TestBatchZeroValueIsEmpty(t *testing.T) {
	var b env.Batch
	if b.Len() != 0 {
		t.Fatalf("zero Batch Len = %d, want 0", b.Len())
	}
	if b.Ops != nil {
		t.Fatalf("zero Batch Ops = %v, want nil", b.Ops)
	}
	b.Reset() // must not panic on the zero value
	if b.Len() != 0 {
		t.Fatalf("Len after Reset on zero Batch = %d, want 0", b.Len())
	}
}

func TestBatchPutCopiesValue(t *testing.T) {
	var b env.Batch
	buf := []byte("original")
	b.Put("k", buf)

	// The contract says the caller may reuse its buffer after the call.
	copy(buf, "mutated!")

	if got := string(b.Ops[0].Val); got != "original" {
		t.Fatalf("stored value changed with caller buffer: got %q", got)
	}
	if b.Ops[0].Key != "k" || b.Ops[0].Delete {
		t.Fatalf("unexpected op: %+v", b.Ops[0])
	}
}

func TestBatchPutNilValue(t *testing.T) {
	var b env.Batch
	b.Put("k", nil)
	if b.Len() != 1 {
		t.Fatalf("Len = %d, want 1", b.Len())
	}
	if len(b.Ops[0].Val) != 0 {
		t.Fatalf("Val len = %d, want 0", len(b.Ops[0].Val))
	}
	if b.Ops[0].Delete {
		t.Fatal("Put op marked as Delete")
	}
}

func TestBatchDeleteHasNoValue(t *testing.T) {
	var b env.Batch
	b.Put("a", []byte("x"))
	b.Delete("a")

	op := b.Ops[1]
	if op.Key != "a" || !op.Delete {
		t.Fatalf("Delete op = %+v", op)
	}
	if op.Val != nil {
		t.Fatalf("Delete op carries value %q, want nil", op.Val)
	}
}

func TestBatchKeepsOrder(t *testing.T) {
	var b env.Batch
	b.Put("1", []byte("a"))
	b.Delete("2")
	b.Put("3", []byte("c"))
	want := []struct {
		key string
		del bool
	}{{"1", false}, {"2", true}, {"3", false}}
	if b.Len() != len(want) {
		t.Fatalf("Len = %d, want %d", b.Len(), len(want))
	}
	for i, w := range want {
		if b.Ops[i].Key != w.key || b.Ops[i].Delete != w.del {
			t.Fatalf("op %d = %+v, want key %q delete %v", i, b.Ops[i], w.key, w.del)
		}
	}
}

func TestBatchResetEmptiesAndIsReusable(t *testing.T) {
	var b env.Batch
	b.Put("a", []byte("1"))
	b.Put("b", []byte("2"))
	b.Reset()
	if b.Len() != 0 {
		t.Fatalf("Len after Reset = %d, want 0", b.Len())
	}
	b.Delete("c")
	if b.Len() != 1 || b.Ops[0].Key != "c" || !b.Ops[0].Delete {
		t.Fatalf("batch not reusable after Reset: %+v", b.Ops)
	}
}

// A Reset batch must not leak stale operations into a later Put: the
// reused backing array is overwritten by the new operations only.
func TestBatchResetDoesNotLeakStaleOps(t *testing.T) {
	var b env.Batch
	b.Put("old-1", []byte("x"))
	b.Put("old-2", []byte("y"))
	b.Reset()
	b.Put("new", []byte("z"))
	if b.Len() != 1 {
		t.Fatalf("Len = %d, want 1", b.Len())
	}
	if b.Ops[0].Key != "new" || string(b.Ops[0].Val) != "z" {
		t.Fatalf("op after Reset = %+v", b.Ops[0])
	}
}
