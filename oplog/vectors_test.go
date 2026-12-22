package oplog

import (
	"encoding/hex"
	"errors"
	"io/fs"
	"testing"

	"meshvpn.local/core/chain"
	"meshvpn.local/core/hlc"
	"meshvpn.local/spec/vectors"
)

func TestVectorsEncoding(t *testing.T) {
	vectors.MustLoad(t, "oplog/encoding").Run(t, func(t *testing.T, c vectors.Case) {
		var raw vectors.Hex
		c.MustInput(t, "op", &raw)
		var want string
		c.MustExpect(t, "result", &want)
		op, err := Decode(raw)
		if got := Code(err); err != nil || want != StatusOK {
			if got != want {
				t.Fatalf("result %q, want %q (err %v)", got, want, err)
			}
			return
		}
		var unsigned, opHash, sigMsg, author vectors.Hex
		c.MustExpect(t, "unsigned", &unsigned)
		c.MustExpect(t, "op_hash", &opHash)
		c.MustExpect(t, "sig_msg", &sigMsg)
		c.MustExpect(t, "author_key", &author)
		u, err := op.Unsigned()
		if err != nil {
			t.Fatal(err)
		}
		h, _ := op.Hash()
		enc, _ := op.Encode()
		check := func(name string, got, want []byte) {
			if hex.EncodeToString(got) != hex.EncodeToString(want) {
				t.Errorf("%s = %x, want %x", name, got, want)
			}
		}
		check("unsigned", u, unsigned)
		check("op_hash", h[:], opHash)
		check("sig_msg", SigMsg(h), sigMsg)
		check("author", op.Author.Key, author)
		check("re-encoded", enc, raw)
	})
}

type logInput struct {
	aums   []vectors.Hex
	ops    []vectors.Hex
	now    uint64
	orders [][]int
}

func loadChain(t *testing.T, aums []vectors.Hex) *chain.Chain {
	t.Helper()
	c := chain.New()
	for i, a := range aums {
		if out, err := c.Add(a); err != nil || out != chain.Accepted {
			t.Fatalf("aum %d: %v %v", i, out, err)
		}
	}
	return c
}

// evaluate builds a set from raw copies in the given order and returns the
// per-copy statuses, the encoded state and the encoded seat projection.
func evaluate(t *testing.T, c *chain.Chain, raws []vectors.Hex, now uint64) ([]string, []byte, []byte) {
	t.Helper()
	s := NewSet()
	decoded := make([]*Op, len(raws))
	codes := make([]string, len(raws))
	for i, r := range raws {
		if _, err := s.Add(r); err != nil {
			codes[i] = Code(err)
			continue
		}
		decoded[i], _ = Decode(r)
	}
	e := NewEvaluator(c, s, hlc.FromUint64(now))
	for i, op := range decoded {
		if op != nil {
			codes[i] = e.Status(op)
		}
	}
	st, err := e.State().Encode()
	if err != nil {
		t.Fatal(err)
	}
	proj, err := e.Seats().Encode()
	if err != nil {
		t.Fatal(err)
	}
	return codes, st, proj
}

// loadOrSkip loads a suite and skips the test while its file does not exist
// yet (suites generated in parallel with the implementation).
func loadOrSkip(t *testing.T, name string) *vectors.Suite {
	t.Helper()
	s, err := vectors.Load(name)
	if errors.Is(err, fs.ErrNotExist) {
		t.Skipf("suite %s not generated yet: %v", name, err)
	}
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func runLogSuite(t *testing.T, name string) { runLog(t, vectors.MustLoad(t, name), false) }

// runLog runs a validate-format suite; with seats it also checks
// expect.projection and expect.projection_digest (README §8).
func runLog(t *testing.T, suite *vectors.Suite, seats bool) {
	suite.Run(t, func(t *testing.T, c vectors.Case) {
		var in logInput
		c.MustInput(t, "aums", &in.aums)
		c.MustInput(t, "ops", &in.ops)
		c.MustInput(t, "now", &in.now)
		if c.HasInput("orders") {
			c.MustInput(t, "orders", &in.orders)
		}
		var wantStatuses []string
		var wantState, wantDigest vectors.Hex
		c.MustExpect(t, "statuses", &wantStatuses)
		c.MustExpect(t, "state", &wantState)
		c.MustExpect(t, "digest", &wantDigest)

		var wantProj, wantProjDigest vectors.Hex
		if seats {
			c.MustExpect(t, "projection", &wantProj)
			c.MustExpect(t, "projection_digest", &wantProjDigest)
		}

		ch := loadChain(t, in.aums)
		statuses, st, proj := evaluate(t, ch, in.ops, in.now)
		if len(statuses) != len(wantStatuses) {
			t.Fatalf("statuses %v, want %v", statuses, wantStatuses)
		}
		for i := range statuses {
			if statuses[i] != wantStatuses[i] {
				t.Errorf("op %d: status %q, want %q", i, statuses[i], wantStatuses[i])
			}
		}
		if hex.EncodeToString(st) != wantState.String() {
			t.Fatalf("state\n got %x\nwant %s", st, wantState)
		}
		if seats && hex.EncodeToString(proj) != wantProj.String() {
			t.Fatalf("projection\n got %x\nwant %s", proj, wantProj)
		}
		s := NewSet()
		for _, r := range in.ops {
			_, _ = s.Add(r)
		}
		ev := NewEvaluator(ch, s, hlc.FromUint64(in.now))
		d, err := ev.State().Digest()
		if err != nil || hex.EncodeToString(d[:]) != wantDigest.String() {
			t.Fatalf("digest %x, want %s (%v)", d, wantDigest, err)
		}
		if seats {
			pd, err := ev.Seats().Digest()
			if err != nil || hex.EncodeToString(pd[:]) != wantProjDigest.String() {
				t.Fatalf("projection digest %x, want %s (%v)", pd, wantProjDigest, err)
			}
		}
		for _, o := range in.orders {
			raws := make([]vectors.Hex, len(o))
			for i, j := range o {
				raws[i] = in.ops[j]
			}
			_, alt, altProj := evaluate(t, ch, raws, in.now)
			if hex.EncodeToString(alt) != wantState.String() {
				t.Fatalf("order %v gives another state", o)
			}
			if seats && hex.EncodeToString(altProj) != wantProj.String() {
				t.Fatalf("order %v gives another projection", o)
			}
		}
	})
}

func TestVectorsValidate(t *testing.T) { runLogSuite(t, "oplog/validate") }

func TestVectorsMerge(t *testing.T) { runLogSuite(t, "oplog/merge") }

func TestVectorsResources(t *testing.T) { runLog(t, loadOrSkip(t, "oplog/resources"), false) }

func TestVectorsSeats(t *testing.T) { runLog(t, loadOrSkip(t, "oplog/seats"), true) }

func TestVectorsSeatLimits(t *testing.T) { runLog(t, loadOrSkip(t, "oplog/seat_limits"), true) }
