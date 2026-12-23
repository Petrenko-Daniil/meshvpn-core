package authurl

import (
	"testing"

	"meshvpn.local/spec/vectors"
)

func TestVectorsURL(t *testing.T) {
	vectors.MustLoad(t, "authority/url").Run(t, func(t *testing.T, c vectors.Case) {
		var kind string
		c.MustInput(t, "kind", &kind)
		switch kind {
		case "join":
			var base, endpoint, want string
			c.MustInput(t, "base", &base)
			c.MustInput(t, "endpoint", &endpoint)
			c.MustExpect(t, "url", &want)
			if got, err := Join(base, endpoint); err != nil || got != want {
				t.Fatalf("Join = %q, %v; want %q", got, err, want)
			}
		case "validate":
			var u string
			var want bool
			c.MustInput(t, "url", &u)
			c.MustExpect(t, "valid", &want)
			if got := Valid(u); got != want {
				t.Fatalf("Valid(%q) = %v, want %v", u, got, want)
			}
		case "route":
			var api, sub []string
			var listener, path, wantClass, wantEndpoint string
			c.MustInput(t, "api_paths", &api)
			c.MustInput(t, "sub_paths", &sub)
			c.MustInput(t, "listener", &listener)
			c.MustInput(t, "path", &path)
			c.MustExpect(t, "class", &wantClass)
			if c.HasExpect("endpoint") {
				c.MustExpect(t, "endpoint", &wantEndpoint)
			}
			l, ok := map[string]Listener{"main": ListenerMain, "sub": ListenerSubscription}[listener]
			if !ok {
				t.Fatalf("unknown listener %q", listener)
			}
			class, endpoint := Classify(l, path, api, sub)
			got := map[Class]string{ClassSite: "site", ClassAPI: "api", ClassSubscription: "subscription"}[class]
			if got != wantClass || endpoint != wantEndpoint {
				t.Fatalf("Classify = %s %q, want %s %q", got, endpoint, wantClass, wantEndpoint)
			}
		default:
			t.Fatalf("unknown kind %q", kind)
		}
	})
}

func TestBasePathAndRedact(t *testing.T) {
	for p, want := range map[string]bool{
		"/EgijRRW-by_G5ho4L5LHkQ":    true,
		"/a/b/EgijRRW-by_G5ho4L5LHk": true,
		"":                           false,
		"/short":                     false,
		"/EgijRRW-by_G5ho4L5LHkQ/":   false,
		"/EgijRRW-by_G5ho4L5LHkQ/..": false,
		"EgijRRW-by_G5ho4L5LHkQab":   false,
	} {
		if got := ValidBasePath(p); got != want {
			t.Errorf("ValidBasePath(%q) = %v, want %v", p, got, want)
		}
	}
	if got := Redact("https://u:p@192.0.2.1:8443/secret?q=1"); got != "https://192.0.2.1:8443" {
		t.Errorf("Redact = %q", got)
	}
	if got := Redact("::secret"); got != "[redacted]" {
		t.Errorf("Redact = %q", got)
	}
}
