package oplog

import (
	"errors"
	"fmt"
	"testing"

	"meshvpn.local/core/env"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/sim"
)

const (
	simPublisher   env.NodeID = "publisher"
	simHonest      env.NodeID = "auth-honest"
	simPartitioned env.NodeID = "auth-partitioned"
	simHostile     env.NodeID = "auth-hostile"
	simDevice      env.NodeID = "device"

	simStoredKey = "authority-list"
)

// listNode adapts functions to sim.Node.
type listNode func(e env.Env)

func (n listNode) Start(e env.Env) { n(e) }

// runAuthorityListScenario publishes a sequence of lists while one authority
// is partitioned from the publisher and another is hostile. A device that
// crashes now and then asks a random authority for its list.
func runAuthorityListScenario(t *testing.T, f *listFixture, seed uint64) error {
	s := sim.New(seed)
	s.Net = sim.NetConfig{MinDelay: 1, MaxDelay: 2000, Loss: 0.1, Dup: 0.1}

	var published [][]byte
	greatest := map[Hash]int{} // genuine lists in publication order
	for i := range 6 {
		signer := f.owner
		if i%2 == 1 {
			signer = f.second
		}
		raw := f.listOp(t, signer, sim.Epoch+int64(i)*60_000, fmt.Sprintf("https://192.0.2.%d", i+1))
		l, err := ParseAuthorityList(raw)
		if err != nil {
			return err
		}
		published = append(published, raw)
		greatest[l.Hash] = i
	}
	// What the hostile authority may hand out besides genuine old lists.
	forged := [][]byte{
		f.listOp(t, f.issuer, sim.Epoch+3_000_000, "https://198.51.100.66"), // issuer key
		f.listOp(t, f.owner, sim.Epoch+9_000_000, "https://198.51.100.67"),  // future
		{0xa1, 0x01, 0x01},
	}

	sent := 0
	s.AddNode(simPublisher, func(env.NodeID) sim.Node {
		return listNode(func(e env.Env) {
			var tick func()
			tick = func() {
				if sent < len(published) && e.Rand.IntN(4) == 0 {
					sent++
				}
				for _, raw := range published[:sent] {
					e.Network.Send(simHonest, raw)
					e.Network.Send(simPartitioned, raw)
				}
				e.Clock.AfterFunc(5_000, tick)
			}
			tick()
		})
	})

	authority := func(env.NodeID) sim.Node {
		return listNode(func(e env.Env) {
			set := NewSet() // in memory: the publisher repeats everything
			e.Network.Handle(func(from env.NodeID, msg []byte) {
				if from == simPublisher {
					_, _ = set.Add(msg)
					return
				}
				now := hlc.New(e.Clock.Now(), 0)
				if l, ok := NewEvaluator(f.before, set, now).AuthorityList(); ok {
					e.Network.Send(from, l.Raw)
				}
			})
		})
	}
	s.AddNode(simHonest, authority)
	s.AddNode(simPartitioned, authority)
	s.AddNode(simHostile, func(env.NodeID) sim.Node {
		return listNode(func(e env.Env) {
			e.Network.Handle(func(from env.NodeID, _ []byte) {
				if e.Rand.IntN(2) == 0 {
					e.Network.Send(from, forged[e.Rand.IntN(len(forged))])
				} else if sent > 0 {
					e.Network.Send(from, published[e.Rand.IntN(sent)]) // rollback
				}
			})
		})
	})

	var violation error
	highest := -1 // newest genuine list the device has ever stored
	s.AddNode(simDevice, func(env.NodeID) sim.Node {
		return listNode(func(e env.Env) {
			e.Network.Handle(func(_ env.NodeID, msg []byte) {
				stored, _ := e.Storage.Get(simStoredKey)
				l, result, err := AcceptAuthorityList(f.before, msg, stored, hlc.New(e.Clock.Now(), 0))
				if err != nil || result != ListAccepted {
					return
				}
				i, genuine := greatest[l.Hash]
				switch {
				case !genuine:
					violation = errors.New("device accepted a forged list")
				case i <= highest:
					violation = fmt.Errorf("device rolled back from list %d to %d", highest, i)
				}
				highest = i
				e.Storage.Put(simStoredKey, l.Raw)
				if err := e.Storage.Sync(); err != nil {
					violation = err
				}
			})
			var poll func()
			poll = func() {
				to := []env.NodeID{simHonest, simPartitioned, simHostile}[e.Rand.IntN(3)]
				e.Network.Send(to, []byte("get"))
				e.Clock.AfterFunc(3_000, poll)
			}
			poll()
		})
	})
	s.SetInvariant(func(*sim.Sim) error { return violation })

	// The partitioned authority gets the first lists and then keeps them.
	s.RunFor(40_000)
	s.Block(simPublisher, simPartitioned)
	for range 10 {
		s.RunFor(60_000)
		if s.Rand().IntN(3) == 0 {
			s.Crash(simDevice, 0)
			s.RunFor(5_000)
			s.Restart(simDevice)
		}
	}
	if err := s.Err(); err != nil {
		return err
	}
	// The partition heals; the hostile authority stays.
	s.Heal()
	s.RunFor(900_000)
	if err := s.Err(); err != nil {
		return err
	}
	if highest != len(published)-1 {
		return fmt.Errorf("device holds list %d, the newest is %d (published %d)", highest, len(published)-1, sent)
	}
	return nil
}

func TestSimAuthorityListPartitionedAndHostile(t *testing.T) {
	f := newListFixture(t)
	seeds := uint64(200)
	if testing.Short() {
		seeds = 20
	}
	sim.RunSeeds(t, seeds, func(seed uint64, _ bool) error { return runAuthorityListScenario(t, f, seed) })
}
