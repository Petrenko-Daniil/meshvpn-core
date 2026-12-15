package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"meshvpn.local/core/internal/meshctl"
)

func TestMainRun(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := meshctl.Run([]string{"--version"}, strings.NewReader(""), &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), "meshctl") {
		t.Fatalf("version code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	stateDir := filepath.Join(t.TempDir(), "state")
	code = meshctl.Run([]string{"--state-dir", stateDir, "init", "--name", "cli-test", "--no-passphrase"}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("init code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "network_id:") {
		t.Fatalf("unexpected init output: %q", out.String())
	}
}
