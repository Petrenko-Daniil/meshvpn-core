package pop

import (
	"bytes"
	"container/list"
	"io"
	gosync "sync"

	"meshvpn.local/core/crypto"
	"meshvpn.local/core/env"
)

// Default challenge store bounds from spec/proto/authority/README.md §4.4a.
const (
	DefaultMaxPerDevice = 8
	DefaultMaxEntries   = 65536
)

// StoreConfig configures an authority's bounded in-memory PoP challenge store.
type StoreConfig struct {
	Clock        env.Clock // required: authority clock in Unix milliseconds
	Rand         io.Reader // required: CSPRNG in production, deterministic in tests
	TTLSeconds   uint64    // 0 -> DefaultTTLSeconds (60); must be <= MaxTTLSeconds (120)
	MaxPerDevice int       // 0 -> DefaultMaxPerDevice (8); must be <= DefaultMaxPerDevice
	MaxEntries   int       // 0 -> DefaultMaxEntries (65536)
}

// IssuedChallenge is the result of Store.Issue returned to the client.
type IssuedChallenge struct {
	ChallengeID [ChallengeIDSize]byte
	Box         []byte // 80 bytes
	ExpiresAt   uint64
}

type storedChallenge struct {
	id         [ChallengeIDSize]byte
	deviceKey  string
	entry      Entry
	globalElem *list.Element
	deviceElem *list.Element
}

// Store is a bounded, expiring, single-use, concurrency-safe in-memory store
// of pending GetBundle PoP challenges.
//
// Per-device capacity is strictly capped (<= 8 by default, evicting that
// device's oldest entry first) so a single authenticated device cannot grow
// global occupancy or evict honest devices' challenges. Total occupancy is
// capped at MaxEntries, purging expired entries before any LRU/FIFO eviction.
type Store struct {
	clock        env.Clock
	ttlSec       uint64
	maxPerDevice int
	maxEntries   int

	randMu gosync.Mutex
	rand   io.Reader

	mu       gosync.Mutex
	byID     map[[ChallengeIDSize]byte]*storedChallenge
	order    *list.List // front = oldest, back = newest
	byDevice map[string]*list.List
}

// NewStore validates cfg and creates a pending-challenge Store.
func NewStore(cfg StoreConfig) (*Store, error) {
	if cfg.Clock == nil || cfg.Rand == nil {
		return nil, fail(CodeBadValue, "clock and rand are required")
	}
	ttl := cfg.TTLSeconds
	if ttl == 0 {
		ttl = DefaultTTLSeconds
	}
	if ttl > MaxTTLSeconds {
		return nil, fail(CodeBadValue, "challenge TTL exceeds 120s")
	}
	maxDev := cfg.MaxPerDevice
	if maxDev == 0 {
		maxDev = DefaultMaxPerDevice
	}
	if maxDev < 0 || maxDev > DefaultMaxPerDevice {
		return nil, fail(CodeBadValue, "max_per_device must be in 1..8")
	}
	maxAll := cfg.MaxEntries
	if maxAll == 0 {
		maxAll = DefaultMaxEntries
	}
	if maxAll < 0 {
		return nil, fail(CodeBadValue, "max_entries must be positive")
	}
	return &Store{
		clock:        cfg.Clock,
		rand:         cfg.Rand,
		ttlSec:       ttl,
		maxPerDevice: maxDev,
		maxEntries:   maxAll,
		byID:         make(map[[ChallengeIDSize]byte]*storedChallenge),
		order:        list.New(),
		byDevice:     make(map[string]*list.List),
	}, nil
}

// Issue creates, seals, and stores a fresh single-use PoP challenge for
// (networkID, deviceID) sealed to devicePK. On any sealing error nothing is
// stored.
func (s *Store) Issue(networkID, deviceID []byte, devicePK crypto.BoxPublicKey) (*IssuedChallenge, error) {
	if len(networkID) != crypto.HashSize || len(deviceID) < 1 || len(deviceID) > 64 {
		return nil, fail(CodeBadLength, "invalid network_id or device_id length")
	}
	nowSec, err := s.nowUnixSec()
	if err != nil {
		return nil, err
	}
	if nowSec > MaxInt63-s.ttlSec {
		return nil, fail(CodeBadValue, "expires_at overflows 2^63-1")
	}
	expiresAt := nowSec + s.ttlSec
	if expiresAt < 1 {
		return nil, fail(CodeBadValue, "expires_at must be >= 1")
	}

	// Read all needed randomness up front under randMu so crypto work runs
	// outside s.mu while remaining concurrency-safe for deterministic readers.
	var (
		cid   [ChallengeIDSize]byte
		nonce [NonceSize]byte
		esk   [crypto.BoxKeySize]byte
	)
	defer clear(esk[:])
	defer clear(nonce[:])

	if err := s.readRandom(cid[:], nonce[:], esk[:]); err != nil {
		return nil, err
	}

	box, err := SealChallenge(bytes.NewReader(esk[:]), devicePK, networkID, deviceID, expiresAt, nonce[:])
	if err != nil {
		return nil, err
	}

	devKey := string(deviceID)
	sc := &storedChallenge{
		deviceKey: devKey,
		entry: Entry{
			NetworkID: bytes.Clone(networkID),
			DeviceID:  bytes.Clone(deviceID),
			Nonce:     nonce,
			ExpiresAt: expiresAt,
		},
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	// Guard against the negligible chance of ChallengeID collision without
	// overwriting an existing challenge.
	const maxCollisionRetries = 4
	for attempt := 0; ; attempt++ {
		if _, exists := s.byID[cid]; !exists {
			break
		}
		if attempt >= maxCollisionRetries {
			clear(sc.entry.Nonce[:])
			return nil, fail(CodeBadValue, "challenge id collision")
		}
		if err := s.readRandom(cid[:]); err != nil {
			clear(sc.entry.Nonce[:])
			return nil, err
		}
	}
	sc.id = cid

	// First purge expired challenges globally and for this device.
	s.purgeExpiredLocked(nowSec)
	devList := s.byDevice[devKey]
	if devList != nil {
		s.purgeDeviceExpiredLocked(devList, nowSec)
		for devList.Len() >= s.maxPerDevice {
			oldest := devList.Front().Value.(*storedChallenge)
			s.removeLocked(oldest)
		}
	}

	// Enforce global cap by evicting the oldest entries if still full.
	for len(s.byID) >= s.maxEntries {
		front := s.order.Front()
		if front == nil {
			break
		}
		s.removeLocked(front.Value.(*storedChallenge))
	}

	devList = s.byDevice[devKey]
	if devList == nil {
		devList = list.New()
		s.byDevice[devKey] = devList
	}
	sc.globalElem = s.order.PushBack(sc)
	sc.deviceElem = devList.PushBack(sc)
	s.byID[cid] = sc

	return &IssuedChallenge{
		ChallengeID: cid,
		Box:         box,
		ExpiresAt:   expiresAt,
	}, nil
}

// Consume atomically looks up and removes challengeID from the store. The
// caller owns the returned Entry and should clear Entry.Nonce after use.
func (s *Store) Consume(challengeID []byte) (*Entry, bool) {
	if len(challengeID) != ChallengeIDSize {
		return nil, false
	}
	var cid [ChallengeIDSize]byte
	copy(cid[:], challengeID)

	s.mu.Lock()
	defer s.mu.Unlock()

	sc, ok := s.byID[cid]
	if !ok {
		return nil, false
	}
	out := Entry{
		NetworkID: bytes.Clone(sc.entry.NetworkID),
		DeviceID:  bytes.Clone(sc.entry.DeviceID),
		Nonce:     sc.entry.Nonce,
		ExpiresAt: sc.entry.ExpiresAt,
	}
	s.removeLocked(sc)
	return &out, true
}

// Verify atomically consumes challengeID and checks expiry, network/device
// binding, and proof in constant time per §4.4 steps 2..6.
func (s *Store) Verify(challengeID, proof []byte, req RequestBinding) error {
	entry, ok := s.Consume(challengeID)
	if !ok {
		return ErrPopInvalid
	}
	defer clear(entry.Nonce[:])

	nowSec, err := s.nowUnixSec()
	if err != nil {
		return err
	}
	return VerifyEntry(entry, nowSec, challengeID, proof, req)
}

// Len returns the number of currently stored pending challenges.
func (s *Store) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.byID)
}

// DeviceLen returns the number of currently stored pending challenges for
// deviceID.
func (s *Store) DeviceLen(deviceID []byte) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if dl := s.byDevice[string(deviceID)]; dl != nil {
		return dl.Len()
	}
	return 0
}

// PurgeExpired removes all challenges whose ExpiresAt < now.
func (s *Store) PurgeExpired() int {
	nowSec, err := s.nowUnixSec()
	if err != nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	before := len(s.byID)
	s.purgeExpiredLocked(nowSec)
	return before - len(s.byID)
}

func (s *Store) nowUnixSec() (uint64, error) {
	ms := s.clock.Now()
	if ms < 0 {
		return 0, fail(CodeBadValue, "negative clock time")
	}
	return uint64(ms / 1000), nil
}

func (s *Store) readRandom(bufs ...[]byte) error {
	s.randMu.Lock()
	defer s.randMu.Unlock()
	for _, b := range bufs {
		if _, err := io.ReadFull(s.rand, b); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) purgeExpiredLocked(nowSec uint64) {
	for front := s.order.Front(); front != nil; {
		next := front.Next()
		sc := front.Value.(*storedChallenge)
		if nowSec > sc.entry.ExpiresAt {
			s.removeLocked(sc)
			front = next
		} else {
			// Fixed TTL per store keeps s.order monotonic in ExpiresAt.
			break
		}
	}
}

func (s *Store) purgeDeviceExpiredLocked(devList *list.List, nowSec uint64) {
	for elem := devList.Front(); elem != nil; {
		next := elem.Next()
		sc := elem.Value.(*storedChallenge)
		if nowSec > sc.entry.ExpiresAt {
			s.removeLocked(sc)
		}
		elem = next
	}
}

func (s *Store) removeLocked(sc *storedChallenge) {
	delete(s.byID, sc.id)
	if sc.globalElem != nil {
		s.order.Remove(sc.globalElem)
		sc.globalElem = nil
	}
	if dl := s.byDevice[sc.deviceKey]; dl != nil {
		if sc.deviceElem != nil {
			dl.Remove(sc.deviceElem)
			sc.deviceElem = nil
		}
		if dl.Len() == 0 {
			delete(s.byDevice, sc.deviceKey)
		}
	}
	clear(sc.entry.Nonce[:])
}
