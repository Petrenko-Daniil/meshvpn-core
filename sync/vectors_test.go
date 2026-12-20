package sync

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"strconv"
	"testing"

	"meshvpn.local/core/cbor"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/oplog"
	"meshvpn.local/spec/vectors"
)

func TestVectorsEncoding(t *testing.T) {
	vectors.MustLoad(t, "authority/encoding").Run(t, func(t *testing.T, c vectors.Case) {
		var recordName string
		var raw vectors.Hex
		c.MustInput(t, "record", &recordName)
		c.MustInput(t, "cbor", &raw)

		decoded, encFn, err := decodeByName(recordName, raw)
		if wantCode, isErr := c.ExpectError(); isErr {
			if err == nil {
				t.Fatalf("%s: expected error %q, got nil", recordName, wantCode)
			}
			if got := Code(err); got != wantCode {
				t.Fatalf("%s: got error code %q (%v), want %q", recordName, got, err, wantCode)
			}
			return
		}
		if err != nil {
			t.Fatalf("%s: unexpected decode error: %v", recordName, err)
		}

		// Verify canonical round-trip byte equality.
		reencoded, err := encFn()
		if err != nil {
			t.Fatalf("%s: re-encode failed: %v", recordName, err)
		}
		if !bytes.Equal(reencoded, raw) {
			t.Fatalf("%s: round-trip mismatch:\n got  %x\n want %x", recordName, reencoded, raw)
		}

		// Verify every decoded field against expect.decoded.
		var want map[string]any
		c.MustExpect(t, "decoded", &want)
		got := describeDecoded(t, decoded)
		if !reflect.DeepEqual(got, want) {
			gb, _ := json.Marshal(got)
			wb, _ := json.Marshal(want)
			t.Fatalf("%s: decoded mismatch:\n got  %s\n want %s", recordName, gb, wb)
		}
	})
}

func decodeByName(name string, raw []byte) (any, func() ([]byte, error), error) {
	switch name {
	case "SubmitOpRequest":
		v, err := DecodeSubmitOpRequest(raw)
		return v, func() ([]byte, error) { return v.Encode() }, err
	case "SubmitOpResponse":
		v, err := DecodeSubmitOpResponse(raw)
		return v, func() ([]byte, error) { return v.Encode() }, err
	case "SyncDigestRequest":
		v, err := DecodeSyncDigestRequest(raw)
		return v, func() ([]byte, error) { return v.Encode() }, err
	case "SyncDigestResponse":
		v, err := DecodeSyncDigestResponse(raw)
		return v, func() ([]byte, error) { return v.Encode() }, err
	case "SyncOpsRequest":
		v, err := DecodeSyncOpsRequest(raw)
		return v, func() ([]byte, error) { return v.Encode() }, err
	case "SyncOpsResponse":
		v, err := DecodeSyncOpsResponse(raw)
		return v, func() ([]byte, error) { return v.Encode() }, err
	case "GetBundleRequest":
		v, err := DecodeGetBundleRequest(raw)
		return v, func() ([]byte, error) { return v.Encode() }, err
	case "GetBundleResponse":
		v, err := DecodeGetBundleResponse(raw)
		return v, func() ([]byte, error) { return v.Encode() }, err
	case "GetBundleChallengeRequest":
		v, err := DecodeGetBundleChallengeRequest(raw)
		return v, func() ([]byte, error) { return v.Encode() }, err
	case "GetBundleChallengeResponse":
		v, err := DecodeGetBundleChallengeResponse(raw)
		return v, func() ([]byte, error) { return v.Encode() }, err
	case "HealthResponse":
		v, err := DecodeHealthResponse(raw)
		return v, func() ([]byte, error) { return v.Encode() }, err
	case "ErrorResponse":
		v, err := DecodeErrorResponse(raw)
		return v, func() ([]byte, error) { return v.Encode() }, err
	default:
		return nil, nil, nil
	}
}

func describeDecoded(t *testing.T, v any) map[string]any {
	t.Helper()
	out := map[string]any{}
	addUnknown := func(u cbor.Unknown) {
		if len(u) == 0 {
			return
		}
		m := map[string]any{}
		for k, raw := range u {
			m[strconv.FormatUint(k, 10)] = hex.EncodeToString(raw)
		}
		out["unknown"] = m
	}
	hx := func(b []byte) string { return hex.EncodeToString(b) }
	hxList := func(xs [][]byte) []any {
		res := make([]any, len(xs))
		for i, x := range xs {
			res[i] = hx(x)
		}
		return res
	}
	num := func(n uint64) json.Number { return json.Number(strconv.FormatUint(n, 10)) }

	switch r := v.(type) {
	case *SubmitOpRequest:
		out["version"] = num(uint64(r.Version))
		out["network_id"] = hx(r.NetworkID)
		out["op"] = hx(r.Op)
		if len(r.AUMs) > 0 {
			out["aums"] = hxList(r.AUMs)
		}
		addUnknown(r.Unknown)
	case *SubmitOpResponse:
		out["version"] = num(uint64(r.Version))
		out["status"] = num(uint64(r.Status))
		out["op_hash"] = hx(r.OpHash)
		if r.Reason != "" {
			out["reason"] = r.Reason
		}
		addUnknown(r.Unknown)
	case *SyncDigestRequest:
		out["version"] = num(uint64(r.Version))
		out["network_id"] = hx(r.NetworkID)
		out["mode"] = num(uint64(r.Mode))
		if len(r.Prefix) > 0 {
			out["prefix"] = hx(r.Prefix)
		}
		if len(r.Cursor) > 0 {
			out["cursor"] = hx(r.Cursor)
		}
		if r.Limit > 0 {
			out["limit"] = num(uint64(r.Limit))
		}
		addUnknown(r.Unknown)
	case *SyncDigestResponse:
		out["version"] = num(uint64(r.Version))
		out["network_id"] = hx(r.NetworkID)
		out["chain_head"] = hx(r.ChainHead)
		out["chain_tree_digest"] = hx(r.ChainTreeDigest)
		out["ops_digest"] = hx(r.OpsDigest)
		out["op_count"] = num(r.OpCount)
		if len(r.StateDigest) > 0 {
			out["state_digest"] = hx(r.StateDigest)
		}
		if len(r.Authors) > 0 {
			arr := make([]any, len(r.Authors))
			for i, a := range r.Authors {
				m := map[string]any{
					"key":            hx(a.Key),
					"incarnation":    num(a.Incarnation),
					"contiguous_seq": num(a.ContiguousSeq),
					"max_seq":        num(a.MaxSeq),
					"max_hlc":        num(a.MaxHLC),
					"frontier_hash":  hx(a.FrontierHash),
				}
				arr[i] = m
			}
			out["authors"] = arr
		}
		if len(r.Buckets) > 0 {
			arr := make([]any, len(r.Buckets))
			for i, b := range r.Buckets {
				arr[i] = map[string]any{
					"prefix": hx(b.Prefix),
					"count":  num(b.Count),
					"hash":   hx(b.Hash),
				}
			}
			out["buckets"] = arr
		}
		if len(r.Hashes) > 0 {
			arr := make([]any, len(r.Hashes))
			for i, h := range r.Hashes {
				arr[i] = map[string]any{
					"op_hash":     hx(h.OpHash),
					"copies_hash": hx(h.CopiesHash),
				}
			}
			out["hashes"] = arr
		}
		if len(r.ChainEntries) > 0 {
			arr := make([]any, len(r.ChainEntries))
			for i, ce := range r.ChainEntries {
				arr[i] = map[string]any{
					"aum_hash":  hx(ce.AUMHash),
					"sigs_hash": hx(ce.SigsHash),
				}
			}
			out["chain_entries"] = arr
		}
		if len(r.NextCursor) > 0 {
			out["next_cursor"] = hx(r.NextCursor)
		}
		addUnknown(r.Unknown)
	case *SyncOpsRequest:
		out["version"] = num(uint64(r.Version))
		out["network_id"] = hx(r.NetworkID)
		if len(r.AUMIDs) > 0 {
			out["aum_ids"] = hxList(r.AUMIDs)
		}
		if len(r.OpIDs) > 0 {
			out["op_ids"] = hxList(r.OpIDs)
		}
		if len(r.Ranges) > 0 {
			arr := make([]any, len(r.Ranges))
			for i, ar := range r.Ranges {
				arr[i] = map[string]any{
					"key":         hx(ar.Key),
					"incarnation": num(ar.Incarnation),
					"after_seq":   num(ar.AfterSeq),
				}
			}
			out["ranges"] = arr
		}
		if r.MaxOps > 0 {
			out["max_ops"] = num(uint64(r.MaxOps))
		}
		if r.MaxBytes > 0 {
			out["max_bytes"] = num(uint64(r.MaxBytes))
		}
		if len(r.Cursor) > 0 {
			out["cursor"] = hx(r.Cursor)
		}
		addUnknown(r.Unknown)
	case *SyncOpsResponse:
		out["version"] = num(uint64(r.Version))
		out["network_id"] = hx(r.NetworkID)
		if len(r.AUMs) > 0 {
			out["aums"] = hxList(r.AUMs)
		}
		if len(r.Ops) > 0 {
			out["ops"] = hxList(r.Ops)
		}
		if len(r.MissingIDs) > 0 {
			out["missing_ids"] = hxList(r.MissingIDs)
		}
		if len(r.NextCursor) > 0 {
			out["next_cursor"] = hx(r.NextCursor)
		}
		addUnknown(r.Unknown)
	case *GetBundleRequest:
		out["version"] = num(uint64(r.Version))
		out["network_id"] = hx(r.NetworkID)
		out["audience"] = map[string]any{
			"kind": num(uint64(r.Audience.Kind)),
			"id":   hx(r.Audience.ID),
		}
		if r.KnownSeq > 0 {
			out["known_seq"] = num(r.KnownSeq)
		}
		if len(r.KnownBundleHash) > 0 {
			out["known_bundle_hash"] = hx(r.KnownBundleHash)
		}
		if len(r.KnownChainHead) > 0 {
			out["known_chain_head"] = hx(r.KnownChainHead)
		}
		if len(r.KnownOpsDigest) > 0 {
			out["known_ops_digest"] = hx(r.KnownOpsDigest)
		}
		if r.KnownOpCount > 0 {
			out["known_op_count"] = num(r.KnownOpCount)
		}
		if r.Pop != nil {
			out["pop"] = map[string]any{
				"challenge_id": hx(r.Pop.ChallengeID),
				"proof":        hx(r.Pop.Proof),
			}
		}
		addUnknown(r.Unknown)
	case *GetBundleResponse:
		out["version"] = num(uint64(r.Version))
		out["status"] = num(uint64(r.Status))
		out["chain_head"] = hx(r.ChainHead)
		out["ops_digest"] = hx(r.OpsDigest)
		if len(r.Bundle) > 0 {
			out["bundle"] = hx(r.Bundle)
		}
		if r.Seq > 0 {
			out["seq"] = num(r.Seq)
		}
		addUnknown(r.Unknown)
	case *GetBundleChallengeRequest:
		out["version"] = num(uint64(r.Version))
		out["network_id"] = hx(r.NetworkID)
		out["device_id"] = hx(r.DeviceID)
		addUnknown(r.Unknown)
	case *GetBundleChallengeResponse:
		out["version"] = num(uint64(r.Version))
		out["challenge_id"] = hx(r.ChallengeID)
		out["box"] = hx(r.Box)
		out["expires_at"] = num(r.ExpiresAt)
		addUnknown(r.Unknown)
	case *HealthResponse:
		out["version"] = num(uint64(r.Version))
		out["ok"] = r.OK
		if len(r.NetworkID) > 0 {
			out["network_id"] = hx(r.NetworkID)
		}
		if len(r.AuthorityID) > 0 {
			out["authority_id"] = hx(r.AuthorityID)
		}
		if r.TimeHLC > 0 {
			out["time_hlc"] = num(r.TimeHLC)
		}
		if len(r.ChainHead) > 0 {
			out["chain_head"] = hx(r.ChainHead)
		}
		if len(r.OpsDigest) > 0 {
			out["ops_digest"] = hx(r.OpsDigest)
		}
		if r.ProtoMin > 0 {
			out["proto_min"] = num(uint64(r.ProtoMin))
		}
		if r.ProtoMax > 0 {
			out["proto_max"] = num(uint64(r.ProtoMax))
		}
		addUnknown(r.Unknown)
	case *ErrorResponse:
		out["version"] = num(uint64(r.Version))
		out["code"] = r.Code
		if r.Message != "" {
			out["message"] = r.Message
		}
		if r.Detail != "" {
			out["detail"] = r.Detail
		}
		addUnknown(r.Unknown)
	default:
		t.Fatalf("unexpected type %T", v)
	}
	return out
}

func TestVectorsDigest(t *testing.T) {
	vectors.MustLoad(t, "authority/digest").Run(t, func(t *testing.T, c vectors.Case) {
		var kind string
		c.MustInput(t, "kind", &kind)

		switch kind {
		case "chain_tree_digest":
			var entries []struct {
				AUMHash  vectors.Hex `json:"aum_hash"`
				SigsHash vectors.Hex `json:"sigs_hash"`
			}
			c.MustInput(t, "entries", &entries)
			in := make([]ChainDigestEntry, len(entries))
			for i, e := range entries {
				in[i] = ChainDigestEntry{AUMHash: e.AUMHash, SigsHash: e.SigsHash}
			}
			got, err := ChainTreeDigest(in)
			checkDigestOrErr(t, c, got, err)

		case "copies_hash":
			var rawSigs []vectors.Hex
			c.MustInput(t, "sigs", &rawSigs)
			sigs := make([][]byte, len(rawSigs))
			for i, s := range rawSigs {
				sigs[i] = s
			}
			got, err := CopiesHash(sigs)
			checkDigestOrErr(t, c, got, err)

		case "ops_digest":
			var ops []opCopiesJSON
			c.MustInput(t, "ops", &ops)
			in, err := toOpCopies(ops)
			var entries []OpDigestEntry
			var got crypto.Hash
			if err == nil {
				entries, err = MergeOpCopies(in)
			}
			if err == nil {
				got, err = OpsDigest(entries)
			}
			checkDigestOrErr(t, c, got, err)
			if _, isErr := c.ExpectError(); !isErr {
				var wantCH map[string]string
				c.MustExpect(t, "copies_hashes", &wantCH)
				gotCH := make(map[string]string, len(entries))
				for _, e := range entries {
					gotCH[hex.EncodeToString(e.OpHash)] = hex.EncodeToString(e.CopiesHash)
				}
				if !reflect.DeepEqual(gotCH, wantCH) {
					t.Fatalf("copies_hashes = %v, want %v", gotCH, wantCH)
				}
			}

		case "bucket_hash":
			var prefix vectors.Hex
			var ops []opCopiesJSON
			c.MustInput(t, "prefix", &prefix)
			c.MustInput(t, "ops", &ops)
			in, err := toOpCopies(ops)
			var entries []OpDigestEntry
			if err == nil {
				entries, err = MergeOpCopies(in)
			}
			if err != nil {
				checkDigestOrErr(t, c, crypto.Hash{}, err)
				return
			}
			cnt, got, err := BucketHash(prefix, entries)
			if wantCode, isErr := c.ExpectError(); isErr {
				if gotCode := Code(err); gotCode != wantCode {
					t.Fatalf("got error %q (%v), want %q", gotCode, err, wantCode)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			var wantCount uint64
			var wantDigest vectors.Hex
			c.MustExpect(t, "count", &wantCount)
			c.MustExpect(t, "digest", &wantDigest)
			if cnt != wantCount {
				t.Fatalf("count = %d, want %d", cnt, wantCount)
			}
			if !bytes.Equal(got[:], wantDigest) {
				t.Fatalf("digest = %x, want %s", got, wantDigest)
			}

		case "frontier_hash":
			var key vectors.Hex
			var inc uint64
			var ops []struct {
				Seq    uint64      `json:"seq"`
				OpHash vectors.Hex `json:"op_hash"`
				HLC    uint64      `json:"hlc"`
			}
			c.MustInput(t, "key", &key)
			c.MustInput(t, "incarnation", &inc)
			c.MustInput(t, "ops", &ops)
			in := make([]FrontierOp, len(ops))
			var err error
			for i, o := range ops {
				if len(o.OpHash) != crypto.HashSize {
					err = ErrBadLength
					break
				}
				in[i] = FrontierOp{Seq: o.Seq, OpHash: oplog.Hash(o.OpHash), HLC: o.HLC}
			}
			var af AuthorFrontier
			if err == nil {
				af, err = FrontierHash(key, inc, in)
			}
			if wantCode, isErr := c.ExpectError(); isErr {
				if gotCode := Code(err); gotCode != wantCode {
					t.Fatalf("got error %q (%v), want %q", gotCode, err, wantCode)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			var wantContig, wantMaxSeq, wantMaxHLC uint64
			var wantDigest vectors.Hex
			c.MustExpect(t, "contiguous_seq", &wantContig)
			c.MustExpect(t, "max_seq", &wantMaxSeq)
			c.MustExpect(t, "max_hlc", &wantMaxHLC)
			c.MustExpect(t, "digest", &wantDigest)
			if af.ContiguousSeq != wantContig || af.MaxSeq != wantMaxSeq || af.MaxHLC != wantMaxHLC {
				t.Fatalf("frontier = (%d, %d, %d), want (%d, %d, %d)",
					af.ContiguousSeq, af.MaxSeq, af.MaxHLC, wantContig, wantMaxSeq, wantMaxHLC)
			}
			if !bytes.Equal(af.FrontierHash, wantDigest) {
				t.Fatalf("digest = %x, want %s", af.FrontierHash, wantDigest)
			}

		case "bundle_token", "sub_token":
			var sec, uid, did vectors.Hex
			c.MustInput(t, "sub_secret", &sec)
			c.MustInput(t, "user_id", &uid)
			c.MustInput(t, "device_id", &did)
			var raw []byte
			var tok string
			var err error
			if kind == "bundle_token" {
				raw, tok, err = BundleToken(sec, uid, did)
			} else {
				raw, tok, err = SubToken(sec, uid, did)
			}
			if wantCode, isErr := c.ExpectError(); isErr {
				if gotCode := Code(err); gotCode != wantCode {
					t.Fatalf("got error %q (%v), want %q", gotCode, err, wantCode)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			var wantRaw vectors.Hex
			var wantTok string
			c.MustExpect(t, "raw", &wantRaw)
			c.MustExpect(t, "token", &wantTok)
			if !bytes.Equal(raw, wantRaw) {
				t.Fatalf("raw = %x, want %s", raw, wantRaw)
			}
			if tok != wantTok {
				t.Fatalf("token = %q, want %q", tok, wantTok)
			}

		default:
			t.Fatalf("unknown digest kind %q", kind)
		}
	})
}

type opCopiesJSON struct {
	OpHash vectors.Hex   `json:"op_hash"`
	Sigs   []vectors.Hex `json:"sigs"`
}

func toOpCopies(ops []opCopiesJSON) ([]OpCopies, error) {
	out := make([]OpCopies, len(ops))
	for i, o := range ops {
		if len(o.OpHash) != crypto.HashSize {
			return nil, ErrBadLength
		}
		sigs := make([][]byte, len(o.Sigs))
		for j, s := range o.Sigs {
			sigs[j] = s
		}
		out[i] = OpCopies{OpHash: oplog.Hash(o.OpHash), Sigs: sigs}
	}
	return out, nil
}

func checkDigestOrErr(t *testing.T, c vectors.Case, got crypto.Hash, err error) {
	t.Helper()
	if wantCode, isErr := c.ExpectError(); isErr {
		if gotCode := Code(err); gotCode != wantCode {
			t.Fatalf("got error %q (%v), want %q", gotCode, err, wantCode)
		}
		return
	}
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	var want vectors.Hex
	c.MustExpect(t, "digest", &want)
	if !bytes.Equal(got[:], want) {
		t.Fatalf("digest = %x, want %s", got, want)
	}
}
