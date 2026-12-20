package pop

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	gosync "sync"
	"sync/atomic"
	"testing"

	"meshvpn.local/core/crypto"
	"meshvpn.local/core/env"
)

type fakeClock struct {
	now atomic.Int64
}

func (c *fakeClock) Now() int64 { return c.now.Load() }
func (c *fakeClock) AfterFunc(int64, func()) env.Timer {
	return noopTimer{}
}

type noopTimer struct{}

func (noopTimer) Stop() bool { return false }

// detRand is a deterministic stream reader backed by SHA-256 counter mode.
type detRand struct {
	seed [32]byte
	ctr  uint64
	buf  []byte
}

func newDetRand(tag string) *detRand {
	return &detRand{seed: sha256.Sum256([]byte(tag))}
}

func (r *detRand) Read(p []byte) (int, error) {
	n := 0
	for n < len(p) {
		if len(r.buf) == 0 {
			var in [40]byte
			copy(in[:32], r.seed[:])
			binary.BigEndian.PutUint64(in[32:], r.ctr)
			r.ctr++
			h := sha256.Sum256(in[:])
			r.buf = h[:]
		}
		copied := copy(p[n:], r.buf)
		r.buf = r.buf[copied:]
		n += copied
	}
	return n, nil
}

func mustDeviceKey(t *testing.T, r io.Reader) (crypto.BoxPrivateKey, crypto.BoxPublicKey) {
	t.Helper()
	sk, pk, err := crypto.GenerateBoxKey(r)
	if err != nil {
		t.Fatalf("GenerateBoxKey: %v", err)
	}
	return sk, pk
}

func testRequest(netID, devID []byte) RequestBinding {
	return RequestBinding{
		NetworkID:    netID,
		AudienceKind: 1,
		AudienceID:   devID,
		KnownSeq:     5,
		KnownOpCount: 3,
	}
}

func TestStoreIssueAndVerifyFlow(t *testing.T) {
	clk := &fakeClock{}
	clk.now.Store(1_800_000_000_000)
	rng := newDetRand("flow")

	st, err := NewStore(StoreConfig{Clock: clk, Rand: rng})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	netID := bytes.Repeat([]byte{0x11}, 32)
	devID := bytes.Repeat([]byte{0x22}, 16)
	sk, pk := mustDeviceKey(t, rng)

	ch, err := st.Issue(netID, devID, pk)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if len(ch.Box) != ChallengeBoxSize {
		t.Fatalf("Box len = %d, want %d", len(ch.Box), ChallengeBoxSize)
	}
	if ch.ExpiresAt != 1_800_000_060 {
		t.Fatalf("ExpiresAt = %d, want 1800000060", ch.ExpiresAt)
	}
	if st.Len() != 1 || st.DeviceLen(devID) != 1 {
		t.Fatalf("store counts = (%d, %d), want (1, 1)", st.Len(), st.DeviceLen(devID))
	}

	req := testRequest(netID, devID)
	proof, err := BuildProof(sk[:], ch.Box, ch.ChallengeID[:], ch.ExpiresAt, req)
	if err != nil {
		t.Fatalf("BuildProof: %v", err)
	}

	// Exact expiry second is still valid.
	clk.now.Store(1_800_000_060_999)
	if err := st.Verify(ch.ChallengeID[:], proof[:], req); err != nil {
		t.Fatalf("Verify at expiry boundary: %v", err)
	}
	if st.Len() != 0 || st.DeviceLen(devID) != 0 {
		t.Fatalf("store not empty after verify: (%d, %d)", st.Len(), st.DeviceLen(devID))
	}

	// Replay is refused as pop_invalid.
	if err := st.Verify(ch.ChallengeID[:], proof[:], req); !errors.Is(err, ErrPopInvalid) {
		t.Fatalf("replay err = %v, want ErrPopInvalid", err)
	}
}

func TestStoreSingleUseOnFailureAndExpiry(t *testing.T) {
	clk := &fakeClock{}
	clk.now.Store(1_800_000_000_000)
	rng := newDetRand("single-use")

	st, err := NewStore(StoreConfig{Clock: clk, Rand: rng, TTLSeconds: 30})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	netID := bytes.Repeat([]byte{0x11}, 32)
	netID2 := bytes.Repeat([]byte{0x99}, 32)
	devID := bytes.Repeat([]byte{0x22}, 16)
	devID2 := bytes.Repeat([]byte{0x33}, 16)
	sk, pk := mustDeviceKey(t, rng)

	// Failed verification must burn the challenge so a subsequent valid proof fails.
	ch, err := st.Issue(netID, devID, pk)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	req := testRequest(netID, devID)
	goodProof, err := BuildProof(sk[:], ch.Box, ch.ChallengeID[:], ch.ExpiresAt, req)
	if err != nil {
		t.Fatalf("BuildProof: %v", err)
	}
	badProof := goodProof
	badProof[0] ^= 0x01
	if err := st.Verify(ch.ChallengeID[:], badProof[:], req); !errors.Is(err, ErrPopInvalid) {
		t.Fatalf("bad proof err = %v, want ErrPopInvalid", err)
	}
	if err := st.Verify(ch.ChallengeID[:], goodProof[:], req); !errors.Is(err, ErrPopInvalid) {
		t.Fatalf("retry after failed attempt err = %v, want ErrPopInvalid", err)
	}

	// Expired challenge fails with pop_expired and is consumed.
	ch2, err := st.Issue(netID, devID, pk)
	if err != nil {
		t.Fatalf("Issue ch2: %v", err)
	}
	proof2, err := BuildProof(sk[:], ch2.Box, ch2.ChallengeID[:], ch2.ExpiresAt, req)
	if err != nil {
		t.Fatalf("BuildProof ch2: %v", err)
	}
	clk.now.Add(31_000)
	if err := st.Verify(ch2.ChallengeID[:], proof2[:], req); !errors.Is(err, ErrPopExpired) {
		t.Fatalf("expired err = %v, want ErrPopExpired", err)
	}
	if err := st.Verify(ch2.ChallengeID[:], proof2[:], req); !errors.Is(err, ErrPopInvalid) {
		t.Fatalf("replay of expired err = %v, want ErrPopInvalid", err)
	}

	// Cross-network and cross-device verification are refused.
	ch3, err := st.Issue(netID, devID, pk)
	if err != nil {
		t.Fatalf("Issue ch3: %v", err)
	}
	reqWrongNet := testRequest(netID2, devID)
	if err := st.Verify(ch3.ChallengeID[:], proof2[:], reqWrongNet); !errors.Is(err, ErrPopInvalid) {
		t.Fatalf("wrong network err = %v, want ErrPopInvalid", err)
	}

	ch4, err := st.Issue(netID, devID, pk)
	if err != nil {
		t.Fatalf("Issue ch4: %v", err)
	}
	reqWrongDev := testRequest(netID, devID2)
	if err := st.Verify(ch4.ChallengeID[:], proof2[:], reqWrongDev); !errors.Is(err, ErrPopInvalid) {
		t.Fatalf("wrong device err = %v, want ErrPopInvalid", err)
	}
}

func TestStorePerDeviceAndGlobalBounds(t *testing.T) {
	clk := &fakeClock{}
	clk.now.Store(1_800_000_000_000)
	rng := newDetRand("bounds")

	st, err := NewStore(StoreConfig{
		Clock:        clk,
		Rand:         rng,
		TTLSeconds:   60,
		MaxPerDevice: 4,
		MaxEntries:   10,
	})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	netID := bytes.Repeat([]byte{0x11}, 32)
	honestDev := bytes.Repeat([]byte{0xaa}, 16)
	noisyDev := bytes.Repeat([]byte{0xbb}, 16)
	honestSK, honestPK := mustDeviceKey(t, rng)
	_, noisyPK := mustDeviceKey(t, rng)

	// Honest device gets one challenge.
	honestCh, err := st.Issue(netID, honestDev, honestPK)
	if err != nil {
		t.Fatalf("Issue honest: %v", err)
	}

	// Noisy device floods 50 challenges: capped at 4 and cannot evict honestDev.
	var noisyIDs [][ChallengeIDSize]byte
	for range 50 {
		ch, err := st.Issue(netID, noisyDev, noisyPK)
		if err != nil {
			t.Fatalf("Issue noisy: %v", err)
		}
		noisyIDs = append(noisyIDs, ch.ChallengeID)
	}
	if st.DeviceLen(noisyDev) != 4 {
		t.Fatalf("noisy DeviceLen = %d, want 4", st.DeviceLen(noisyDev))
	}
	if st.DeviceLen(honestDev) != 1 || st.Len() != 5 {
		t.Fatalf("store counts = (honest=%d, total=%d), want (1, 5)", st.DeviceLen(honestDev), st.Len())
	}

	// Earliest noisy challenge was evicted; honest challenge still verifies.
	if _, ok := st.Consume(noisyIDs[0][:]); ok {
		t.Fatal("oldest noisy challenge should have been evicted")
	}
	req := testRequest(netID, honestDev)
	honestProof, err := BuildProof(honestSK[:], honestCh.Box, honestCh.ChallengeID[:], honestCh.ExpiresAt, req)
	if err != nil {
		t.Fatalf("BuildProof honest: %v", err)
	}
	if err := st.Verify(honestCh.ChallengeID[:], honestProof[:], req); err != nil {
		t.Fatalf("honest challenge should survive noisy single-device flood: %v", err)
	}

	// Fill past MaxEntries across distinct devices: store stays bounded at 10.
	for i := range 20 {
		dev := make([]byte, 16)
		binary.BigEndian.PutUint64(dev, uint64(i+1))
		if _, err := st.Issue(netID, dev, noisyPK); err != nil {
			t.Fatalf("Issue dev %d: %v", i, err)
		}
	}
	if st.Len() != 10 {
		t.Fatalf("global Len = %d, want 10", st.Len())
	}

	// Advancing past TTL causes expired entries to be purged on Issue/PurgeExpired.
	clk.now.Store(1_800_000_061_000)
	if purged := st.PurgeExpired(); purged != 10 {
		t.Fatalf("PurgeExpired = %d, want 10", purged)
	}
	if st.Len() != 0 {
		t.Fatalf("Len after purge = %d, want 0", st.Len())
	}
}

func TestStoreLowOrderKeyDoesNotAllocate(t *testing.T) {
	clk := &fakeClock{}
	clk.now.Store(1_800_000_000_000)
	st, err := NewStore(StoreConfig{Clock: clk, Rand: newDetRand("low-order")})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	netID := bytes.Repeat([]byte{0x11}, 32)
	devID := bytes.Repeat([]byte{0x22}, 16)
	var zeroPK crypto.BoxPublicKey
	if _, err := st.Issue(netID, devID, zeroPK); !errors.Is(err, crypto.ErrBoxLowOrder) {
		t.Fatalf("Issue zero key err = %v, want crypto.ErrBoxLowOrder", err)
	}
	if st.Len() != 0 {
		t.Fatalf("store allocated on failed seal: Len = %d", st.Len())
	}
}

func TestStoreConfigValidation(t *testing.T) {
	clk := &fakeClock{}
	rng := newDetRand("cfg")
	cases := []StoreConfig{
		{Clock: nil, Rand: rng},
		{Clock: clk, Rand: nil},
		{Clock: clk, Rand: rng, TTLSeconds: MaxTTLSeconds + 1},
		{Clock: clk, Rand: rng, MaxPerDevice: DefaultMaxPerDevice + 1},
		{Clock: clk, Rand: rng, MaxPerDevice: -1},
		{Clock: clk, Rand: rng, MaxEntries: -1},
	}
	for i, cfg := range cases {
		if _, err := NewStore(cfg); !errors.Is(err, ErrBadValue) {
			t.Errorf("case %d: err = %v, want ErrBadValue", i, err)
		}
	}
}

func TestStoreConcurrentSingleUse(t *testing.T) {
	clk := &fakeClock{}
	clk.now.Store(1_800_000_000_000)
	rng := newDetRand("race")
	st, err := NewStore(StoreConfig{Clock: clk, Rand: rng, MaxEntries: 128})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	netID := bytes.Repeat([]byte{0x11}, 32)
	devID := bytes.Repeat([]byte{0x22}, 16)
	sk, pk := mustDeviceKey(t, rng)

	ch, err := st.Issue(netID, devID, pk)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	req := testRequest(netID, devID)
	proof, err := BuildProof(sk[:], ch.Box, ch.ChallengeID[:], ch.ExpiresAt, req)
	if err != nil {
		t.Fatalf("BuildProof: %v", err)
	}

	// 16 goroutines race to verify the exact same challenge: exactly one wins.
	var wins atomic.Int32
	var wg gosync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := st.Verify(ch.ChallengeID[:], proof[:], req); err == nil {
				wins.Add(1)
			}
		}()
	}
	// Concurrent issuers on other devices at the same time.
	for idx := byte(1); idx <= 8; idx++ {
		wg.Add(1)
		go func(idByte byte) {
			defer wg.Done()
			d := make([]byte, 16)
			d[0] = idByte
			for range 20 {
				_, _ = st.Issue(netID, d, pk)
			}
		}(idx)
	}
	wg.Wait()

	if got := wins.Load(); got != 1 {
		t.Fatalf("concurrent Verify wins = %d, want exactly 1", got)
	}
	if st.Len() > 128 {
		t.Fatalf("Len = %d exceeds MaxEntries 128", st.Len())
	}
}
