package node_test

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

func TestRedaction(t *testing.T) {
	t.Parallel()
	d := validDesiredNode()
	secrets := []string{"hy2-a", "hy2-b", uuid(1), uuid(2), uuid(3), wgKey(9)}

	var logs bytes.Buffer
	for _, h := range []slog.Handler{slog.NewTextHandler(&logs, nil), slog.NewJSONHandler(&logs, nil)} {
		l := slog.New(h)
		l.Info("apply", "desired", d)
		for _, in := range d.Inbounds {
			for _, u := range in.Users {
				for _, c := range u.Creds {
					l.Info("cred", "cred", c)
				}
			}
		}
	}
	outputs := map[string]string{
		"slog":   logs.String(),
		"%v":     fmt.Sprintf("%v", d),
		"%+v":    fmt.Sprintf("%+v", d),
		"%#v":    fmt.Sprintf("%#v", d),
		"user%v": fmt.Sprintf("%v %+v", d.Inbounds[2].Users, d.Inbounds[3].Users),
		"cred#v": fmt.Sprintf("%#v %s", d.Inbounds[0].Users[0].Creds[0], d.Inbounds[3].Users[1].Creds[0]),
	}
	for name, out := range outputs {
		for _, s := range secrets {
			if strings.Contains(out, s) {
				t.Errorf("%s output leaks secret %q: %s", name, s, out)
			}
		}
	}
	if !strings.Contains(outputs["cred#v"], "[redacted]") || !strings.Contains(outputs["cred#v"], wgKey(2)) {
		t.Errorf("credential output should redact secrets but keep the public key: %s", outputs["cred#v"])
	}
	if !strings.Contains(outputs["%v"], d.NodeID) || !strings.Contains(outputs["%v"], "in-hy2(hysteria2 udp/443 users=1 creds=2)") {
		t.Errorf("DesiredNode summary is missing fields: %s", outputs["%v"])
	}
}
