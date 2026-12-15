package version

import (
	"strings"
	"testing"
)

func TestStringContainsComponentAndVersion(t *testing.T) {
	got := String("meshd")
	for _, want := range []string{"meshd", Version, Commit} {
		if !strings.Contains(got, want) {
			t.Fatalf("String() = %q, want it to contain %q", got, want)
		}
	}
}
