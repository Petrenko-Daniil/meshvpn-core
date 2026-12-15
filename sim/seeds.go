package sim

import (
	"fmt"
	"os"
	"runtime"
	"strconv"
	"sync"
	"testing"
)

// Environment variables that control seed sweeps:
//
//	SIM_SEED=123    run only this seed (replay a failure), with trace tail
//	SIM_SEEDS=N     number of seeds to sweep (default: the test's own)
//	SIM_SEED_BASE=B first seed of the sweep (default 1)
//
// Example: SIM_SEED=123 go test ./sim -run Echo
const (
	EnvSeed     = "SIM_SEED"
	EnvSeeds    = "SIM_SEEDS"
	EnvSeedBase = "SIM_SEED_BASE"
)

// Scenario runs one simulation for a seed and returns an error if an
// invariant was violated. replay is true when the seed was requested via
// SIM_SEED: the scenario should then keep and print a trace tail.
type Scenario func(seed uint64, replay bool) error

// Failure describes the first failing seed of a sweep.
type Failure struct {
	Seed uint64
	Err  error
}

func (f *Failure) Error() string {
	return fmt.Sprintf("seed %d failed: %v\nreplay with: %s=%d go test ./sim -run <TestName> -v", f.Seed, f.Err, EnvSeed, f.Seed)
}

// Sweep runs scenario for seeds base, base+1, ..., base+n-1 and returns
// the failure with the lowest seed, or nil. Each simulation is
// single-threaded; independent seeds run in parallel on up to workers
// goroutines (0 = GOMAXPROCS). The result does not depend on workers.
func Sweep(base, n uint64, workers int, scenario Scenario) *Failure {
	if workers <= 0 {
		workers = runtime.GOMAXPROCS(0)
	}
	var (
		mu    sync.Mutex
		first *Failure
		next  uint64
		wg    sync.WaitGroup
	)
	for range workers {
		wg.Go(func() {
			for {
				mu.Lock()
				if next >= n || (first != nil && base+next > first.Seed) {
					mu.Unlock()
					return
				}
				seed := base + next
				next++
				mu.Unlock()
				if err := scenario(seed, false); err != nil {
					mu.Lock()
					if first == nil || seed < first.Seed {
						first = &Failure{Seed: seed, Err: err}
					}
					mu.Unlock()
				}
			}
		})
	}
	wg.Wait()
	return first
}

// RunSeeds is the test entry point for a scenario. With SIM_SEED set it
// replays exactly that seed; otherwise it sweeps SIM_SEEDS (default n)
// seeds starting at SIM_SEED_BASE (default 1). A failure reports the
// seed and the command to replay it.
func RunSeeds(t testing.TB, n uint64, scenario Scenario) {
	t.Helper()
	if v := os.Getenv(EnvSeed); v != "" {
		seed, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			t.Fatalf("bad %s=%q: %v", EnvSeed, v, err)
		}
		if err := scenario(seed, true); err != nil {
			t.Fatalf("seed %d failed: %v", seed, err)
		}
		return
	}
	base := envUint(t, EnvSeedBase, 1)
	n = envUint(t, EnvSeeds, n)
	if f := Sweep(base, n, 0, scenario); f != nil {
		t.Fatalf("%s=%d: %v\nreplay with: %s=%d go test ./sim -run '^%s$' -v",
			EnvSeed, f.Seed, f.Err, EnvSeed, f.Seed, t.Name())
	}
}

func envUint(t testing.TB, name string, def uint64) uint64 {
	t.Helper()
	v := os.Getenv(name)
	if v == "" {
		return def
	}
	x, err := strconv.ParseUint(v, 10, 64)
	if err != nil {
		t.Fatalf("bad %s=%q: %v", name, v, err)
	}
	return x
}
