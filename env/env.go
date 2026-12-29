// Package env defines the narrow I/O interfaces that deterministic
// control-plane code (chain, oplog, sync, ...) depends on instead of the
// wall clock, the network, the filesystem and global randomness.
//
// Production code gets real implementations; tests get the deterministic
// simulator in meshvpn.local/core/sim (ADR-0002, verification layer 3).
//
// Contract for code written against these interfaces:
//   - All callbacks (timers, message handlers) are invoked one at a time on
//     the node's single logical thread. Code must not start goroutines or
//     block; it reacts to callbacks and returns.
//   - Byte slices passed in or returned are owned by the receiver: callers
//     may reuse their buffers after the call returns.
package env

// NodeID identifies a node on the network.
type NodeID string

// Clock is a node's view of time. It may drift from other nodes' clocks
// and may jump (e.g. after an NTP step), but it never goes backwards
// within one process lifetime unless the environment explicitly models a
// clock step.
type Clock interface {
	// Now returns local time as Unix milliseconds.
	Now() int64
	// AfterFunc calls f once after delay milliseconds of local time
	// (delay < 0 is treated as 0). f runs on the node's logical thread.
	//
	// The deadline is fixed when AfterFunc is called: the local delay is
	// converted to an absolute point on the environment's own (global /
	// monotonic) timeline using the clock rate at that moment. A later
	// clock step or drift change moves Now but does not move timers that
	// are already pending, just as a monotonic-clock timer in a real OS
	// ignores NTP steps of the wall clock. Code that needs "fire at local
	// wall time T" must re-check Now when the timer fires.
	AfterFunc(delay int64, f func()) Timer
}

// Timer is a pending AfterFunc call.
type Timer interface {
	// Stop prevents the call if it has not happened yet and reports
	// whether it did so.
	Stop() bool
}

// Handler receives a message sent by another node.
type Handler func(from NodeID, msg []byte)

// Network is an unreliable datagram network: messages may be lost,
// delayed, reordered or duplicated, and the receiver may be unreachable.
// Reliability, if needed, is the caller's job (retries, anti-entropy).
type Network interface {
	// Self returns this node's ID.
	Self() NodeID
	// Send queues msg for delivery to node to. It never blocks and never
	// reports delivery failure.
	Send(to NodeID, msg []byte)
	// Handle sets the handler for incoming messages, replacing any
	// previous one. Messages arriving while no handler is set are dropped.
	Handle(h Handler)
}

// Storage is a node-local key-value store with explicit durability.
//
// Writes (Put, Delete, Apply) are visible to subsequent reads immediately
// but are durable only after Sync returns nil. On crash, any subset of
// the write units made since the last successful Sync may be lost, where
// a unit is one Put, one Delete or one whole Apply batch: a batch is
// never torn, it survives completely or not at all.
type Storage interface {
	// Get returns a copy of the value stored under key.
	Get(key string) (val []byte, ok bool)
	// Put stores a copy of val under key.
	Put(key string, val []byte)
	// Delete removes key.
	Delete(key string)
	// Keys returns all keys with the given prefix in ascending order.
	Keys(prefix string) []string
	// Apply performs all operations of b, in order, as one atomic unit:
	// readers see either none of them (before the call) or all of them
	// (after it), and a crash before the next successful Sync loses
	// either the whole batch or nothing of it. Like Put, Apply is not
	// durable by itself; call Sync to make it so. An empty batch is a
	// no-op. Apply returns an error only if the store is unusable (for
	// example, used through an Env of a crashed node); then nothing of
	// the batch was applied.
	Apply(b *Batch) error
	// Sync makes all previous writes durable.
	Sync() error
}

// PrefixScanner is an optional interface implemented by Storage backends that
// iterate all entries matching a key prefix in ascending key order using a
// single scan (avoiding N+1 Keys + Get calls). Callers must treat val as valid
// only during fn and copy it if retained. Scanning stops on the first non-nil
// error returned by fn, which ScanPrefix returns.
type PrefixScanner interface {
	ScanPrefix(prefix string, fn func(key string, val []byte) error) error
}

// Op is one operation of a Batch.
type Op struct {
	Key    string
	Val    []byte // ignored when Delete is set
	Delete bool
}

// Batch is an ordered list of writes applied atomically by
// Storage.Apply. The zero value is an empty batch. Put copies val, so the
// caller may reuse its buffer.
type Batch struct {
	Ops []Op
}

// Put appends a write of val under key.
func (b *Batch) Put(key string, val []byte) {
	b.Ops = append(b.Ops, Op{Key: key, Val: append([]byte{}, val...)})
}

// Delete appends a removal of key.
func (b *Batch) Delete(key string) {
	b.Ops = append(b.Ops, Op{Key: key, Delete: true})
}

// Len returns the number of operations in the batch.
func (b *Batch) Len() int { return len(b.Ops) }

// Reset empties the batch for reuse.
func (b *Batch) Reset() { b.Ops = b.Ops[:0] }

// Rand is a node's source of randomness. In simulation it is seeded from
// the scenario seed; in production it must be cryptographically secure
// when used for anything security-relevant.
type Rand interface {
	// Uint64 returns a uniformly distributed 64-bit value.
	Uint64() uint64
	// IntN returns a uniformly distributed value in [0, n). It panics if
	// n <= 0.
	IntN(n int) int
	// Read fills p with random bytes and always returns len(p), nil. It
	// makes Rand an io.Reader for code that takes one. In simulation the
	// bytes are deterministic; in production Read must be crypto/rand.
	//
	// Since Go 1.26 many stdlib crypto functions ignore a caller-supplied
	// reader (e.g. ecdh.Curve.GenerateKey); ed25519.GenerateKey still
	// honours it. For deterministic keys, read seed bytes from Rand and
	// derive the key explicitly (ed25519.NewKeyFromSeed,
	// ecdh.Curve.NewPrivateKey).
	Read(p []byte) (n int, err error)
}

// Env bundles everything a node may touch.
type Env struct {
	Clock   Clock
	Network Network
	Storage Storage
	Rand    Rand
}
