package cbor

import (
	"bytes"
	"encoding/binary"
	"unicode/utf8"
)

// MaxDepth is the deepest nesting of arrays and maps accepted.
const MaxDepth = 32

// Validate checks that b is exactly one data item in the canonical profile
// used for signed records:
//
//   - well-formed, nothing after the item;
//   - every integer, length and count uses the shortest head (RFC 8949 §4.2.1);
//   - definite lengths only;
//   - map keys strictly increasing in bytewise lexicographic order of their
//     encodings (this also rules out duplicates);
//   - no floating-point values, no tags, simple values only false/true/null;
//   - map keys are integers, byte strings or text strings;
//   - negative integers are >= -2^63 (fit in int64);
//   - text strings are valid UTF-8; nesting depth at most MaxDepth.
//
// Every byte string accepted by Validate decodes and re-encodes to itself.
func Validate(b []byte) error {
	v := validator{b: b}
	if err := v.item(0); err != nil {
		return err
	}
	if v.pos != len(b) {
		return v.fail(CodeTrailingBytes, v.pos, "data after the first item")
	}
	return nil
}

type validator struct {
	b   []byte
	pos int
}

func (v *validator) fail(code string, off int, detail string) error {
	return &Error{Code: code, Offset: off, Detail: detail}
}

// head reads an initial byte and its argument.
func (v *validator) head() (major, ai byte, arg uint64, err error) {
	start := v.pos
	if v.pos >= len(v.b) {
		return 0, 0, 0, v.fail(CodeTruncated, start, "missing initial byte")
	}
	ib := v.b[v.pos]
	v.pos++
	major, ai = ib>>5, ib&0x1f
	switch {
	case ai < 24:
		return major, ai, uint64(ai), nil
	case ai == 31:
		if major >= 2 && major <= 5 {
			return 0, 0, 0, v.fail(CodeIndefiniteLength, start, "indefinite-length item")
		}
		return 0, 0, 0, v.fail(CodeMalformed, start, "break or invalid additional information 31")
	case ai > 27:
		return 0, 0, 0, v.fail(CodeMalformed, start, "reserved additional information")
	}
	n := 1 << (ai - 24)
	if len(v.b)-v.pos < n {
		return 0, 0, 0, v.fail(CodeTruncated, start, "head argument cut short")
	}
	p := v.b[v.pos : v.pos+n]
	v.pos += n
	switch n {
	case 1:
		arg = uint64(p[0])
	case 2:
		arg = uint64(binary.BigEndian.Uint16(p))
	case 4:
		arg = uint64(binary.BigEndian.Uint32(p))
	default:
		arg = binary.BigEndian.Uint64(p)
	}
	if major == 7 {
		return major, ai, arg, nil
	}
	var minimum uint64
	switch n {
	case 1:
		minimum = 24
	case 2:
		minimum = 1 << 8
	case 4:
		minimum = 1 << 16
	default:
		minimum = 1 << 32
	}
	if arg < minimum {
		return 0, 0, 0, v.fail(CodeNonMinimal, start, "argument not in shortest form")
	}
	return major, ai, arg, nil
}

func (v *validator) item(depth int) error {
	start := v.pos
	major, ai, arg, err := v.head()
	if err != nil {
		return err
	}
	remaining := uint64(len(v.b) - v.pos) //nolint:gosec // pos <= len(b), never negative
	switch major {
	case 0:
		return nil
	case 1:
		if arg >= 1<<63 {
			return v.fail(CodeIntRange, start, "negative integer below -2^63")
		}
		return nil
	case 2, 3:
		if arg > remaining {
			return v.fail(CodeTruncated, start, "string longer than input")
		}
		n := int(arg) //nolint:gosec // arg <= remaining, checked above
		s := v.b[v.pos : v.pos+n]
		v.pos += n
		if major == 3 && !utf8.Valid(s) {
			return v.fail(CodeInvalidUTF8, start, "text string is not valid UTF-8")
		}
		return nil
	case 4, 5:
		if depth >= MaxDepth {
			return v.fail(CodeNesting, start, "nesting too deep")
		}
		// Every item takes at least one byte; this bounds the loop.
		per := uint64(1)
		if major == 5 {
			per = 2
		}
		if arg > remaining/per {
			return v.fail(CodeTruncated, start, "more elements than input bytes")
		}
		if major == 4 {
			for i := uint64(0); i < arg; i++ {
				if err := v.item(depth + 1); err != nil {
					return err
				}
			}
			return nil
		}
		var prev []byte
		for i := uint64(0); i < arg; i++ {
			ks := v.pos
			if ks < len(v.b) && v.b[ks]>>5 > 3 {
				return v.fail(CodeKeyType, ks, "map keys must be integers, byte strings or text strings")
			}
			if err := v.item(depth + 1); err != nil {
				return err
			}
			key := v.b[ks:v.pos]
			if i > 0 {
				switch c := bytes.Compare(prev, key); {
				case c == 0:
					return v.fail(CodeDuplicateKey, ks, "duplicate map key")
				case c > 0:
					return v.fail(CodeKeyOrder, ks, "map keys not in bytewise order")
				}
			}
			prev = key
			if err := v.item(depth + 1); err != nil {
				return err
			}
		}
		return nil
	case 6:
		return v.fail(CodeTag, start, "tags are not allowed")
	}
	// major 7
	switch {
	case ai >= 25 && ai <= 27:
		return v.fail(CodeFloat, start, "floating-point values are not allowed")
	case ai == 24 && arg < 32:
		return v.fail(CodeMalformed, start, "simple value in two-byte form below 32")
	case ai == 24:
		return v.fail(CodeSimpleValue, start, "only false, true and null are allowed")
	case arg >= 20 && arg <= 22:
		return nil
	}
	return v.fail(CodeSimpleValue, start, "only false, true and null are allowed")
}
