package netaddr

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"
)

// RelayURL is a URL identifying a relay server.
//
// It wraps a parsed URL and is cheap to copy. It is encouraged to use a
// fully-qualified DNS domain name (one ending in a ".", e.g. "relay.example.com.")
// so that local DNS search domains do not interfere with resolution.
//
// The zero value is not usable; construct a RelayURL with [ParseRelayURL] or
// [RelayURLFromURL].
type RelayURL struct {
	url *url.URL
	s   string
}

// ParseRelayURL parses s into a RelayURL. It returns an error wrapping
// [ErrParseRelayURL] if s is not a valid URL.
func ParseRelayURL(s string) (RelayURL, error) {
	u, err := url.Parse(s)
	if err != nil {
		return RelayURL{}, fmt.Errorf("%w: %v", ErrParseRelayURL, err)
	}
	return RelayURLFromURL(u), nil
}

// RelayURLFromURL wraps an already-parsed URL as a RelayURL, normalizing it so
// that equivalent URLs compare equal (see [RelayURL.String]).
func RelayURLFromURL(u *url.URL) RelayURL {
	c := *u
	n := normalizeURL(&c)
	return RelayURL{url: n, s: n.String()}
}

// ErrParseRelayURL is returned (wrapped) when a relay URL cannot be parsed.
var ErrParseRelayURL = errors.New("failed to parse relay URL")

// URL returns a copy of the underlying parsed URL.
func (r RelayURL) URL() *url.URL {
	if r.url == nil {
		return nil
	}
	c := *r.url
	return &c
}

// String returns the normalized string form of the URL. Special schemes
// (http/https/ws/wss) normalize to a trailing "/" on the path, matching the
// Rust reference implementation (e.g. "https://example.com" ->
// "https://example.com/", "https://example.com/prefix" ->
// "https://example.com/prefix/").
func (r RelayURL) String() string { return r.s }

// Host returns the host (without port) of the relay URL.
func (r RelayURL) Host() string {
	if r.url == nil {
		return ""
	}
	return r.url.Hostname()
}

// IsZero reports whether r is the unusable zero value.
func (r RelayURL) IsZero() bool { return r.url == nil }

// SignatureCanonical returns the canonical URL string used to bind relay
// protocol v3 handshake signatures to a specific relay URL, matching Rust
// RelayUrl::signature_canonical.
//
// Schemes normalize to "http" (from http/ws, default port 80) or "https"
// (from https/wss, default port 443); other schemes return ("", false).
// Domain hosts are lowercased, converted to IDNA ASCII punycode, and have at
// most one trailing "." stripped (rejecting empty hosts or multiple trailing
// dots). IPv4 addresses use canonical dotted-quad form and IPv6 addresses use
// canonical compressed bracketed form. Default ports, userinfo, query, and
// fragment are stripped; the path is preserved with a trailing "/".
func (r RelayURL) SignatureCanonical() (string, bool) {
	if r.url == nil || r.url.Opaque != "" {
		return "", false
	}

	var scheme string
	var defaultPort uint16
	switch strings.ToLower(r.url.Scheme) {
	case "http", "ws":
		scheme = "http"
		defaultPort = 80
	case "https", "wss":
		scheme = "https"
		defaultPort = 443
	default:
		return "", false
	}

	rawHost := r.url.Host
	if rawHost == "" {
		return "", false
	}
	hostname := r.url.Hostname()
	if hostname == "" {
		return "", false
	}

	var portSuffix string
	if portStr := r.url.Port(); portStr != "" {
		p, err := strconv.ParseUint(portStr, 10, 16)
		if err != nil {
			return "", false
		}
		if uint16(p) != defaultPort {
			portSuffix = ":" + strconv.FormatUint(p, 10)
		}
	}

	var canonicalHost string
	bracketed := strings.HasPrefix(rawHost, "[")
	if addr, err := netip.ParseAddr(hostname); err == nil {
		if addr.Zone() != "" {
			return "", false
		}
		if addr.Is6() {
			canonicalHost = "[" + addr.String() + "]"
		} else {
			if bracketed {
				return "", false
			}
			canonicalHost = addr.String()
		}
	} else {
		if bracketed {
			return "", false
		}
		trimmed := strings.TrimSuffix(hostname, ".")
		if trimmed == "" || strings.HasSuffix(trimmed, ".") {
			return "", false
		}
		ascii, ok := domainToASCII(trimmed)
		if !ok || ascii == "" || strings.HasSuffix(ascii, ".") {
			return "", false
		}
		canonicalHost = ascii
	}

	path := r.url.EscapedPath()
	if path == "" {
		path = "/"
	} else {
		if !strings.HasPrefix(path, "/") {
			path = "/" + path
		}
		if !strings.HasSuffix(path, "/") {
			path += "/"
		}
	}

	return scheme + "://" + canonicalHost + portSuffix + path, true
}

// Equal reports whether r and other are the same relay URL.
func (r RelayURL) Equal(other RelayURL) bool { return r.String() == other.String() }

// Compare returns -1, 0, or +1 comparing r and other by their normalized
// string form, giving RelayURL a total order.
func (r RelayURL) Compare(other RelayURL) int {
	return strings.Compare(r.String(), other.String())
}

// MarshalText implements encoding.TextMarshaler.
func (r RelayURL) MarshalText() ([]byte, error) { return []byte(r.String()), nil }

// UnmarshalText implements encoding.TextUnmarshaler.
func (r *RelayURL) UnmarshalText(text []byte) error {
	parsed, err := ParseRelayURL(string(text))
	if err != nil {
		return err
	}
	*r = parsed
	return nil
}

// normalizeURL applies the small subset of WHATWG URL normalization that the
// reference implementation relies on: a special scheme (http/https/ws/wss)
// ends its path with "/" so relative relay paths join under any path prefix,
// and the host is lower-cased.
func normalizeURL(u *url.URL) *url.URL {
	u.Host = strings.ToLower(u.Host)
	if u.Opaque == "" && isSpecialScheme(u.Scheme) && !strings.HasSuffix(u.Path, "/") {
		u.Path += "/"
		if u.RawPath != "" && !strings.HasSuffix(u.RawPath, "/") {
			u.RawPath += "/"
		}
	}
	return u
}

func isSpecialScheme(scheme string) bool {
	switch strings.ToLower(scheme) {
	case "http", "https", "ws", "wss", "ftp", "file":
		return true
	}
	return false
}

// domainToASCII lowercases a domain name and converts non-ASCII labels to
// RFC 3492 Punycode ("xn--...") without external dependencies.
func domainToASCII(host string) (string, bool) {
	if !utf8.ValidString(host) {
		return "", false
	}
	// Map UTS #46 label separators to ASCII '.'.
	host = strings.NewReplacer("\u3002", ".", "\uff0e", ".", "\uff61", ".").Replace(host)
	host = strings.ToLower(host)
	labels := strings.Split(host, ".")
	for i, label := range labels {
		if label == "" {
			return "", false
		}
		asciiOnly := true
		for j := 0; j < len(label); j++ {
			b := label[j]
			if b >= utf8.RuneSelf {
				asciiOnly = false
				break
			}
			if isForbiddenHostByte(b) {
				return "", false
			}
		}
		if asciiOnly {
			continue
		}
		for _, r := range label {
			if r < utf8.RuneSelf && isForbiddenHostByte(byte(r)) {
				return "", false
			}
		}
		encoded, ok := punycodeEncode(label)
		if !ok {
			return "", false
		}
		labels[i] = "xn--" + encoded
	}
	return strings.Join(labels, "."), true
}

func isForbiddenHostByte(b byte) bool {
	if b <= 0x20 || b == 0x7f {
		return true
	}
	switch b {
	case '#', '/', ':', '<', '>', '?', '@', '[', '\\', ']', '^', '|', '%':
		return true
	}
	return false
}

// punycodeEncode encodes a single Unicode label per RFC 3492 Section 6.3.
func punycodeEncode(s string) (string, bool) {
	const (
		base        = 36
		tmin        = 1
		tmax        = 26
		skew        = 38
		damp        = 700
		initialBias = 72
		initialN    = 128
	)

	runes := []rune(s)
	out := make([]byte, 0, len(runes)*2)
	for _, r := range runes {
		if r < initialN {
			out = append(out, byte(r))
		}
	}
	b := len(out)
	h := b
	if b > 0 {
		out = append(out, '-')
	}

	n := rune(initialN)
	delta := 0
	bias := initialBias

	for h < len(runes) {
		m := rune(math.MaxInt32)
		for _, r := range runes {
			if r >= n && r < m {
				m = r
			}
		}
		if int(m-n) > (math.MaxInt32-delta)/(h+1) {
			return "", false
		}
		delta += int(m-n) * (h + 1)
		n = m

		for _, r := range runes {
			if r < n {
				if delta == math.MaxInt32 {
					return "", false
				}
				delta++
			} else if r == n {
				q := delta
				for k := base; ; k += base {
					t := k - bias
					if t < tmin {
						t = tmin
					} else if t > tmax {
						t = tmax
					}
					if q < t {
						break
					}
					out = append(out, punycodeDigit(t+(q-t)%(base-t)))
					q = (q - t) / (base - t)
				}
				out = append(out, punycodeDigit(q))
				bias = punycodeAdapt(delta, h+1, h == b)
				delta = 0
				h++
			}
		}
		delta++
		n++
	}
	return string(out), true
}

func punycodeDigit(d int) byte {
	if d < 26 {
		return byte('a' + d)
	}
	return byte('0' + d - 26)
}

func punycodeAdapt(delta, numPoints int, firstTime bool) int {
	const (
		base = 36
		tmin = 1
		tmax = 26
		skew = 38
		damp = 700
	)
	if firstTime {
		delta /= damp
	} else {
		delta /= 2
	}
	delta += delta / numPoints
	k := 0
	for delta > ((base-tmin)*tmax)/2 {
		delta /= base - tmin
		k += base
	}
	return k + (base-tmin+1)*delta/(delta+skew)
}
