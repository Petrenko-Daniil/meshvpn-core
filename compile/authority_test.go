package compile

import (
	"bytes"
	"testing"
)

// TestAuthorityListInView: the signed op reaches the ClientView unchanged, and
// the view stays without the field when there is no list.
func TestAuthorityListInView(t *testing.T) {
	f := newFixture(t)
	st := f.state(t, f.ops)
	in := fixtureView()
	for _, list := range [][]byte{nil, []byte("signed op")} {
		in.AuthorityList = list
		view, _, err := DeviceBundle(st, f.sec, devA, in, tNow)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(view.AuthorityList, list) {
			t.Fatalf("view list = %q, want %q", view.AuthorityList, list)
		}
	}
}
