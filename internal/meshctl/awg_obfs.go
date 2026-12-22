package meshctl

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"math/big"
)

// AWG v1.0 obfuscation ranges (spec/bundle/README.md §4.2.2, enforced by
// client/pathconf). Generated values stay inside them with margin.
const (
	awgJcMin, awgJcMax     = 4, 12
	awgJminMin, awgJminMax = 8, 128
	awgJmaxMax             = 1280
	awgPadMin, awgPadMax   = 15, 150
	awgHMin, awgHMax       = 5, 1<<31 - 1
)

// randInRange returns a uniform value in [lo, hi] drawn from r.
func randInRange(r io.Reader, lo, hi uint64) (uint64, error) {
	n, err := rand.Int(r, new(big.Int).SetUint64(hi-lo+1))
	if err != nil {
		return 0, fmt.Errorf("random: %w", err)
	}
	return lo + n.Uint64(), nil
}

func containsU64(xs []uint64, v uint64) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}

// generateAWGObfs draws a complete, valid AmneziaWG v1.0 obfuscation set
// (all nine keys). A nil reader means crypto/rand. Plain WireGuard framing
// is the all-zero set and is never produced here: callers that want it opt
// out explicitly.
func generateAWGObfs(r io.Reader) (map[string]any, error) {
	if r == nil {
		r = rand.Reader
	}
	jc, err := randInRange(r, awgJcMin, awgJcMax)
	if err != nil {
		return nil, err
	}
	jmin, err := randInRange(r, awgJminMin, awgJminMax)
	if err != nil {
		return nil, err
	}
	jmax, err := randInRange(r, jmin, awgJmaxMax)
	if err != nil {
		return nil, err
	}
	s1, err := randInRange(r, awgPadMin, awgPadMax)
	if err != nil {
		return nil, err
	}
	var s2 uint64
	for {
		s2, err = randInRange(r, awgPadMin, awgPadMax)
		if err != nil {
			return nil, err
		}
		if s2 != s1+56 {
			break
		}
	}
	var hs [4]uint64
	for i := range hs {
		for {
			hs[i], err = randInRange(r, awgHMin, awgHMax)
			if err != nil {
				return nil, err
			}
			if !containsU64(hs[:i], hs[i]) {
				break
			}
		}
	}
	return map[string]any{
		"jc":   jc,
		"jmin": jmin,
		"jmax": jmax,
		"s1":   s1,
		"s2":   s2,
		"h1":   hs[0],
		"h2":   hs[1],
		"h3":   hs[2],
		"h4":   hs[3],
	}, nil
}

// awgObfsForNodeAdd decides Node.awg.obfs for "meshctl node add":
//   - explicit --awg-obfs values are used as given (r is not consulted);
//   - --awg-no-obfs selects plain WireGuard framing (nil);
//   - otherwise a fresh valid set is generated, because an AWG node
//     without obfuscation is indistinguishable from plain WireGuard.
func awgObfsForNodeAdd(explicit []string, noObfs bool, r io.Reader) (map[string]any, error) {
	if noObfs && len(explicit) > 0 {
		return nil, errors.New("--awg-no-obfs conflicts with --awg-obfs")
	}
	if noObfs {
		return nil, nil
	}
	if len(explicit) == 0 {
		return generateAWGObfs(r)
	}
	obfs := map[string]any{}
	for _, kv := range explicit {
		k, v, err := parseParamKV(kv)
		if err != nil {
			return nil, fmt.Errorf("awg-obfs: %w", err)
		}
		obfs[k] = v
	}
	return obfs, nil
}
