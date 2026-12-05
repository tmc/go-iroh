package netaddr

import (
	"net/url"
	"testing"
)

func TestRelayURLPathTrailingSlash(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"https://example.com", "https://example.com/"},
		{"https://example.com/", "https://example.com/"},
		{"https://example.com/prefix", "https://example.com/prefix/"},
		{"https://example.com/prefix/", "https://example.com/prefix/"},
		{"https://example.com/a/b?x=1", "https://example.com/a/b/?x=1"},
		{"http://[::1]:8443/prefix", "http://[::1]:8443/prefix/"},
	}
	for _, tt := range tests {
		u, err := ParseRelayURL(tt.in)
		if err != nil {
			t.Fatalf("ParseRelayURL(%q): %v", tt.in, err)
		}
		if got := u.String(); got != tt.want {
			t.Errorf("ParseRelayURL(%q).String() = %q, want %q", tt.in, got, tt.want)
		}

		parsed, err := url.Parse(tt.in)
		if err != nil {
			t.Fatalf("url.Parse(%q): %v", tt.in, err)
		}
		if got := RelayURLFromURL(parsed).String(); got != tt.want {
			t.Errorf("RelayURLFromURL(%q).String() = %q, want %q", tt.in, got, tt.want)
		}

		var unmarshaled RelayURL
		if err := unmarshaled.UnmarshalText([]byte(tt.in)); err != nil {
			t.Fatalf("UnmarshalText(%q): %v", tt.in, err)
		}
		if got := unmarshaled.String(); got != tt.want {
			t.Errorf("UnmarshalText(%q).String() = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestRelayURLSignatureCanonical(t *testing.T) {
	tests := []struct {
		name   string
		in     string
		want   string
		wantOK bool
	}{
		// Scheme normalization and default port omission.
		{"http default port omitted", "http://relay.example.com:80/", "http://relay.example.com/", true},
		{"https default port omitted", "https://relay.example.com:443/", "https://relay.example.com/", true},
		{"ws normalizes to http", "ws://relay.example.com:80", "http://relay.example.com/", true},
		{"wss normalizes to https", "wss://relay.example.com:443", "https://relay.example.com/", true},
		{"uppercase scheme and host", "WSS://RELAY.EXAMPLE.COM:443", "https://relay.example.com/", true},
		{"leading zero default port", "https://relay.example.com:00443/", "https://relay.example.com/", true},

		// Non-default ports preserved.
		{"http custom port", "http://relay.example.com:3340", "http://relay.example.com:3340/", true},
		{"https port 80 preserved", "https://relay.example.com:80/", "https://relay.example.com:80/", true},
		{"http port 443 preserved", "http://relay.example.com:443/", "http://relay.example.com:443/", true},
		{"ws custom port", "ws://relay.example.com:8080/r", "http://relay.example.com:8080/r/", true},

		// Trailing dot handling.
		{"single trailing dot stripped", "https://relay.example.com./", "https://relay.example.com/", true},
		{"single trailing dot no slash", "https://relay.example.com.", "https://relay.example.com/", true},
		{"dot only rejected", "https://./", "", false},
		{"double dot only rejected", "https://../", "", false},
		{"double trailing dot rejected", "https://relay.example.com../", "", false},
		{"triple trailing dot rejected", "https://relay.example.com.../", "", false},

		// IDNA / punycode.
		{"idna unicode lowercased and punycoded", "https://MÜNCHEN.de/", "https://xn--mnchen-3ya.de/", true},
		{"idna unicode with trailing dot", "https://bücher.example./", "https://xn--bcher-kva.example/", true},
		{"idna cjk", "https://日本語.jp/", "https://xn--wgv71a119e.jp/", true},
		{"already punycode", "https://xn--mnchen-3ya.de/", "https://xn--mnchen-3ya.de/", true},

		// IPv4 and IPv6.
		{"ipv4 default port", "http://127.0.0.1:80/", "http://127.0.0.1/", true},
		{"ipv4 custom port", "https://192.0.2.1:3340/relay", "https://192.0.2.1:3340/relay/", true},
		{"ipv6 compressed with port", "http://[0:0::1]:3340/", "http://[::1]:3340/", true},
		{"ipv6 compressed default port", "https://[2001:0db8:0000:0000::1]:443/prefix", "https://[2001:db8::1]/prefix/", true},
		{"ipv6 loopback default port", "http://[::1]:80", "http://[::1]/", true},

		// Userinfo, query, fragment stripped; path preserved with trailing slash.
		{"userinfo query fragment stripped", "https://user:pass@relay.example.com:443/prefix?foo=bar#frag", "https://relay.example.com/prefix/", true},
		{"nested path prefix", "https://relay.example.com/a/b", "https://relay.example.com/a/b/", true},
		{"nested path prefix with slash", "https://relay.example.com/a/b/", "https://relay.example.com/a/b/", true},

		// Invalid schemes / hosts / ports.
		{"ftp scheme rejected", "ftp://relay.example.com/", "", false},
		{"file scheme rejected", "file:///tmp/relay", "", false},
		{"opaque url rejected", "http:relay.example.com", "", false},
		{"empty host rejected", "https:///prefix", "", false},
		{"port overflow rejected", "https://relay.example.com:99999/", "", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u, err := ParseRelayURL(tt.in)
			if err != nil {
				t.Fatalf("ParseRelayURL(%q): %v", tt.in, err)
			}
			got, ok := u.SignatureCanonical()
			if ok != tt.wantOK || got != tt.want {
				t.Errorf("ParseRelayURL(%q).SignatureCanonical() = (%q, %v), want (%q, %v)", tt.in, got, ok, tt.want, tt.wantOK)
			}
		})
	}

	t.Run("zero value", func(t *testing.T) {
		var zero RelayURL
		if got, ok := zero.SignatureCanonical(); ok || got != "" {
			t.Errorf("zero.SignatureCanonical() = (%q, %v), want (\"\", false)", got, ok)
		}
	})

	t.Run("bracketed ipv4 rejected", func(t *testing.T) {
		u := RelayURLFromURL(&url.URL{Scheme: "http", Host: "[127.0.0.1]", Path: "/"})
		if got, ok := u.SignatureCanonical(); ok || got != "" {
			t.Errorf("bracketed ipv4 SignatureCanonical() = (%q, %v), want (\"\", false)", got, ok)
		}
	})
}
