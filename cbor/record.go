package cbor

import (
	"reflect"
	"strconv"
	"strings"
	"sync"
)

type recordInfo struct {
	unknownIdx int
	known      map[uint64]bool
}

var recordInfos sync.Map // reflect.Type → *recordInfo (nil if not a record)

// recordInfoOf returns key information for struct type t, or nil if t has no
// field of type Unknown. It panics on a record struct whose fields are not
// all tagged with integer keys ("N,keyasint") or "-": such a type is a
// programming error that tests catch immediately.
func recordInfoOf(t reflect.Type) *recordInfo {
	if v, ok := recordInfos.Load(t); ok {
		ri, _ := v.(*recordInfo)
		return ri
	}
	ri := buildRecordInfo(t)
	recordInfos.Store(t, ri)
	return ri
}

func buildRecordInfo(t reflect.Type) *recordInfo {
	ri := &recordInfo{unknownIdx: -1, known: map[uint64]bool{}}
	for i := range t.NumField() {
		f := t.Field(i)
		if f.Type == unknownType {
			ri.unknownIdx = i
			continue
		}
		if !f.IsExported() {
			continue
		}
		tag := f.Tag.Get("cbor")
		if tag == "-" {
			continue
		}
		parts := strings.Split(tag, ",")
		key, err := strconv.ParseUint(parts[0], 10, 64)
		hasKeyAsInt := false
		for _, p := range parts[1:] {
			if p == "keyasint" {
				hasKeyAsInt = true
			}
		}
		if err != nil || !hasKeyAsInt {
			ri.known = nil // mark invalid; checked below
			if ri.unknownIdx >= 0 || hasUnknownField(t) {
				panic("cbor: record " + t.String() + ": field " + f.Name + " needs a `cbor:\"N,keyasint\"` tag")
			}
			return nil
		}
		ri.known[key] = true
	}
	if ri.unknownIdx < 0 {
		return nil
	}
	return ri
}

func hasUnknownField(t reflect.Type) bool {
	for i := range t.NumField() {
		if t.Field(i).Type == unknownType {
			return true
		}
	}
	return false
}
