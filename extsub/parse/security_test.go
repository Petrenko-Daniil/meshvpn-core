package parse

import (
	"testing"
)

func TestSSRFIPv4EmbeddedIPv6(t *testing.T) {
	blocked := []struct {
		name string
		host string
	}{
		{"ipv4_compat_loopback", "::127.0.0.1"},
		{"ipv4_compat_metadata", "::169.254.169.254"},
		{"nat64_wk_loopback", "64:ff9b::127.0.0.1"},
		{"nat64_wk_metadata", "64:ff9b::169.254.169.254"},
		{"nat64_local_use", "64:ff9b:1::1"},
		{"6to4_loopback", "2002:7f00:0001::1"},
		{"6to4_metadata", "2002:a9fe:a9fe::1"},
		{"teredo_loopback_client", "2001:0000:c000:0201:0000:0000:80ff:fffe"},
		{"teredo_metadata_server", "2001:0000:a9fe:a9fe:0000:0000:3fff:fdfe"},
	}
	for _, tc := range blocked {
		t.Run("url/"+tc.name, func(t *testing.T) {
			u := "https://[" + tc.host + "]/sub"
			_, err := ValidateSourceURL(u, nil)
			expectDocErr(t, err, ErrForbiddenAddress)
		})
		t.Run("uri/"+tc.name, func(t *testing.T) {
			line := "hy2://pw@[" + tc.host + "]:443"
			r, err := Parse([]byte(line), Options{})
			if err != nil {
				t.Fatalf("Parse error: %v", err)
			}
			if len(r.Errors) != 1 || r.Errors[0].Code != CodeForbiddenAddress {
				t.Fatalf("errors = %+v, want %s", r.Errors, CodeForbiddenAddress)
			}
		})
	}

	allowed := []struct {
		name string
		host string
	}{
		{"nat64_wk_public", "64:ff9b::192.0.2.1"},
		{"6to4_public", "2002:c000:0201::1"},
		{"teredo_public", "2001:0000:c000:0201:0000:0000:3fff:fdfe"},
	}
	for _, tc := range allowed {
		t.Run("allow/"+tc.name, func(t *testing.T) {
			u := "https://[" + tc.host + "]/sub"
			if _, err := ValidateSourceURL(u, nil); err != nil {
				t.Fatalf("ValidateSourceURL(%s) rejected public embedded IPv4: %v", u, err)
			}
		})
	}
}

func TestJSONForbiddenKeysCaseInsensitive(t *testing.T) {
	chaining := []string{
		`{"type":"trojan","server":"a.example.net","server_port":443,"password":"p","tls":{"enabled":true},"Detour":"other"}`,
		`{"type":"trojan","server":"a.example.net","server_port":443,"password":"p","tls":{"enabled":true},"DIALERPROXY":"other"}`,
		`{"type":"trojan","server":"a.example.net","server_port":443,"password":"p","tls":{"enabled":true},"dialer-proxy":"other"}`,
		`{"protocol":"trojan","settings":{"servers":[{"address":"a.example.net","port":443,"password":"p"}]},"streamSettings":{"security":"tls"},"ProxySettings":{"tag":"other"}}`,
	}
	for _, js := range chaining {
		r, err := Parse([]byte(js), Options{})
		if err != nil {
			t.Fatalf("Parse(%s): %v", js, err)
		}
		if len(r.Errors) != 1 || r.Errors[0].Code != CodeChaining {
			t.Fatalf("Parse(%s): errors=%+v, want %s", js, r.Errors, CodeChaining)
		}
	}

	paths := []string{
		`{"type":"trojan","server":"a.example.net","server_port":443,"password":"p","tls":{"enabled":true,"CERT_PATH":"/etc/shadow"}}`,
		`{"protocol":"trojan","settings":{"servers":[{"address":"a.example.net","port":443,"password":"p"}]},"streamSettings":{"security":"tls","tlsSettings":{"CertificateFile":"/etc/shadow"}}}`,
		`{"protocol":"trojan","settings":{"servers":[{"address":"a.example.net","port":443,"password":"p"}]},"streamSettings":{"security":"tls","tlsSettings":{"key_file":"/etc/shadow"}}}`,
	}
	for _, js := range paths {
		r, err := Parse([]byte(js), Options{})
		if err != nil {
			t.Fatalf("Parse(%s): %v", js, err)
		}
		if len(r.Errors) != 1 || r.Errors[0].Code != CodeFilePath {
			t.Fatalf("Parse(%s): errors=%+v, want %s", js, r.Errors, CodeFilePath)
		}
	}

	remote := []string{
		`{"Providers":{},"outbounds":[]}`,
		`{"Outbound_Providers":{},"outbounds":[]}`,
		`{"Proxy-Providers":{},"outbounds":[]}`,
		`{"Rule-Providers":{},"outbounds":[]}`,
	}
	for _, js := range remote {
		_, err := Parse([]byte(js), Options{})
		expectDocErr(t, err, ErrRemoteInclude)
	}
}
