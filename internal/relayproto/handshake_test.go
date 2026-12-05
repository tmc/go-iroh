package relayproto

import (
	"encoding/base64"
	"errors"
	"slices"
	"testing"

	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
)

func TestClientAuthRoundTrip(t *testing.T) {
	sk, _ := key.GenerateSecretKey()
	var challenge ServerChallenge
	for i := range challenge.Challenge {
		challenge.Challenge[i] = byte(i)
	}
	auth := NewClientAuth(sk, challenge)
	encoded := auth.AppendTo(nil)
	parsed, err := ParseHandshakeFrame(encoded)
	if err != nil {
		t.Fatalf("ParseHandshakeFrame: %v", err)
	}
	got, ok := parsed.(*ClientAuth)
	if !ok {
		t.Fatalf("parsed type = %T, want *ClientAuth", parsed)
	}
	if !got.PublicKey.Equal(auth.PublicKey) {
		t.Error("public key mismatch")
	}
	if !got.Signature.Equal(auth.Signature) {
		t.Error("signature mismatch")
	}
	// The signature must verify against the challenge.
	if err := got.Verify(challenge); err != nil {
		t.Errorf("Verify: %v", err)
	}
}

func TestClientAuthVerifyRejectsWrongChallenge(t *testing.T) {
	sk, _ := key.GenerateSecretKey()
	c1 := ServerChallenge{Challenge: [16]byte{1, 2, 3}}
	c2 := ServerChallenge{Challenge: [16]byte{4, 5, 6}}
	auth := NewClientAuth(sk, c1)
	if err := auth.Verify(c2); err == nil {
		t.Error("expected verification failure against a different challenge")
	}
}

func TestServerChallengeRoundTrip(t *testing.T) {
	var c ServerChallenge
	for i := range c.Challenge {
		c.Challenge[i] = byte(0xa0 + i)
	}
	encoded := c.AppendTo(nil)
	// frame type 0 (1 varint byte) + 16 challenge bytes.
	if len(encoded) != 1+16 {
		t.Fatalf("encoded len = %d, want 17", len(encoded))
	}
	parsed, err := ParseHandshakeFrame(encoded)
	if err != nil {
		t.Fatal(err)
	}
	got := parsed.(*ServerChallenge)
	if got.Challenge != c.Challenge {
		t.Error("challenge round-trip mismatch")
	}
}

func TestServerConfirmsAuthRoundTrip(t *testing.T) {
	encoded := ServerConfirmsAuth{}.AppendTo(nil)
	if len(encoded) != 1 { // just the frame type
		t.Fatalf("encoded len = %d, want 1", len(encoded))
	}
	parsed, err := ParseHandshakeFrame(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := parsed.(*ServerConfirmsAuth); !ok {
		t.Errorf("parsed type = %T, want *ServerConfirmsAuth", parsed)
	}
}

func TestServerDeniesAuthRoundTrip(t *testing.T) {
	d := ServerDeniesAuth{Reason: "not authorized"}
	encoded := d.AppendTo(nil)
	parsed, err := ParseHandshakeFrame(encoded)
	if err != nil {
		t.Fatal(err)
	}
	got := parsed.(*ServerDeniesAuth)
	if got.Reason != d.Reason {
		t.Errorf("reason = %q, want %q", got.Reason, d.Reason)
	}
}

func TestClientAuthPostcardLayout(t *testing.T) {
	// Verify the exact postcard body layout: 32-byte pubkey, then varint(64)=0x40,
	// then 64 signature bytes. Frame type ClientAuth = 1 (one varint byte 0x01).
	sk := key.NewSecretKey([32]byte{1})
	auth := ClientAuth{PublicKey: sk.Public(), Signature: key.NewSignature([64]byte{})}
	encoded := auth.AppendTo(nil)
	wantLen := 1 + 32 + 1 + 64 // frametype + pubkey + varint(64) + sig
	if len(encoded) != wantLen {
		t.Fatalf("encoded len = %d, want %d", len(encoded), wantLen)
	}
	if encoded[0] != 0x01 {
		t.Errorf("frame type byte = %#x, want 0x01", encoded[0])
	}
	if encoded[1+32] != 0x40 {
		t.Errorf("serde_bytes length prefix = %#x, want 0x40 (64)", encoded[1+32])
	}
}

func TestKeyMaterialClientAuthHeaderRoundTrip(t *testing.T) {
	sk, _ := key.GenerateSecretKey()
	var sigBytes [key.SignatureSize]byte
	for i := range sigBytes {
		sigBytes[i] = byte(i)
	}
	var suffix [16]byte
	for i := range suffix {
		suffix[i] = byte(0xa0 + i)
	}
	auth := KeyMaterialClientAuth{
		PublicKey:         sk.Public(),
		Signature:         key.NewSignature(sigBytes),
		KeyMaterialSuffix: suffix,
	}
	value, err := auth.HeaderValue()
	if err != nil {
		t.Fatal(err)
	}
	got, err := KeyMaterialClientAuthFromHeader(value)
	if err != nil {
		t.Fatal(err)
	}
	if !got.PublicKey.Equal(auth.PublicKey) {
		t.Fatal("public key mismatch")
	}
	if got.Signature != auth.Signature {
		t.Fatal("signature mismatch")
	}
	if got.KeyMaterialSuffix != auth.KeyMaterialSuffix {
		t.Fatal("suffix mismatch")
	}

	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := len(raw), key.PublicKeySize+1+key.SignatureSize+16; got != want {
		t.Fatalf("postcard len = %d, want %d", got, want)
	}
	if raw[key.PublicKeySize] != key.SignatureSize {
		t.Fatalf("signature length byte = %d, want %d", raw[key.PublicKeySize], key.SignatureSize)
	}
}

func TestClientAuthBoundRoundTrip(t *testing.T) {
	sk, _ := key.GenerateSecretKey()
	var challenge [16]byte
	for i := range challenge {
		challenge[i] = byte(i + 1)
	}
	u, err := netaddr.ParseRelayURL("wss://RELAY.EXAMPLE.COM:443/prefix?x=1")
	if err != nil {
		t.Fatal(err)
	}
	canonical, ok := u.SignatureCanonical()
	if !ok {
		t.Fatalf("SignatureCanonical(%q) failed", u)
	}

	auth := NewClientAuthBound(sk, challenge, canonical)
	parsed, err := ParseHandshakeFrame(auth.AppendTo(nil))
	if err != nil {
		t.Fatalf("ParseHandshakeFrame: %v", err)
	}
	got, ok := parsed.(*ClientAuth)
	if !ok {
		t.Fatalf("parsed type = %T, want *ClientAuth", parsed)
	}
	if err := got.VerifyBound(challenge, canonical); err != nil {
		t.Fatalf("VerifyBound: %v", err)
	}
}

func TestClientAuthBoundRejectsCrossURLAndVersionConfusion(t *testing.T) {
	sk, _ := key.GenerateSecretKey()
	challenge := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	urlA := "https://relay-a.example.com/"
	urlB := "https://relay-b.example.com/"

	authA := NewClientAuthBound(sk, challenge, urlA)

	// Cross-URL replay must fail.
	if err := authA.VerifyBound(challenge, urlB); !errors.Is(err, ErrSignatureInvalid) {
		t.Errorf("VerifyBound(urlB) = %v, want ErrSignatureInvalid", err)
	}

	// Wrong challenge must fail.
	otherChallenge := challenge
	otherChallenge[0] ^= 0xff
	if err := authA.VerifyBound(otherChallenge, urlA); !errors.Is(err, ErrSignatureInvalid) {
		t.Errorf("VerifyBound(otherChallenge) = %v, want ErrSignatureInvalid", err)
	}

	// v3 bound signature must not verify under v1/v2 unbound verifier.
	if err := authA.Verify(ServerChallenge{Challenge: challenge}); !errors.Is(err, ErrSignatureInvalid) {
		t.Errorf("v3 auth accepted by v1/v2 Verify: err = %v", err)
	}

	// v1/v2 unbound signature must not verify under v3 bound verifier.
	authV1 := NewClientAuth(sk, ServerChallenge{Challenge: challenge})
	if err := authV1.VerifyBound(challenge, urlA); !errors.Is(err, ErrSignatureInvalid) {
		t.Errorf("v1/v2 auth accepted by v3 VerifyBound: err = %v", err)
	}
}

func TestRelayURLs(t *testing.T) {
	u1, _ := netaddr.ParseRelayURL("https://relay-a.example.com./")
	u1Dup, _ := netaddr.ParseRelayURL("wss://RELAY-A.EXAMPLE.COM:443?foo=bar")
	u2, _ := netaddr.ParseRelayURL("http://[0:0::1]:3340/sub")
	uOther, _ := netaddr.ParseRelayURL("https://other.example.com/")

	urls, err := NewRelayURLs(u1, u1Dup, u2)
	if err != nil {
		t.Fatalf("NewRelayURLs: %v", err)
	}
	wantCanonical := []string{
		"https://relay-a.example.com/",
		"http://[::1]:3340/sub/",
	}
	if urls.Len() != 2 || urls.IsEmpty() {
		t.Fatalf("Len=%d IsEmpty=%v, want 2, false", urls.Len(), urls.IsEmpty())
	}
	if got := urls.Canonical(); !slices.Equal(got, wantCanonical) {
		t.Errorf("Canonical() = %v, want %v", got, wantCanonical)
	}

	sk, _ := key.GenerateSecretKey()
	challenge := [16]byte{0xaa, 0xbb, 0xcc}

	// Auth bound to either canonical URL in the set verifies.
	for _, c := range wantCanonical {
		auth := NewClientAuthBound(sk, challenge, c)
		if err := urls.Verify(auth, challenge); err != nil {
			t.Errorf("RelayURLs.Verify(%q): %v", c, err)
		}
	}

	// Auth bound to a URL outside the set fails.
	otherCanonical, _ := uOther.SignatureCanonical()
	authOther := NewClientAuthBound(sk, challenge, otherCanonical)
	if err := urls.Verify(authOther, challenge); !errors.Is(err, ErrSignatureInvalid) {
		t.Errorf("RelayURLs.Verify(other) = %v, want ErrSignatureInvalid", err)
	}

	// Invalid URL is rejected by NewRelayURLs.
	badURL, _ := netaddr.ParseRelayURL("ftp://relay.example.com/")
	if _, err := NewRelayURLs(u1, badURL); !errors.Is(err, ErrInvalidRelayURL) {
		t.Errorf("NewRelayURLs(badURL) = %v, want ErrInvalidRelayURL", err)
	}

	// Empty and nil RelayURLs reject verification.
	empty, err := NewRelayURLs()
	if err != nil || !empty.IsEmpty() {
		t.Fatalf("NewRelayURLs() = (%v, %v), want empty, nil", empty, err)
	}
	auth1 := NewClientAuthBound(sk, challenge, wantCanonical[0])
	if err := empty.Verify(auth1, challenge); !errors.Is(err, ErrSignatureInvalid) {
		t.Errorf("empty.Verify = %v, want ErrSignatureInvalid", err)
	}
	var nilURLs *RelayURLs
	if err := nilURLs.Verify(auth1, challenge); !errors.Is(err, ErrSignatureInvalid) {
		t.Errorf("nil.Verify = %v, want ErrSignatureInvalid", err)
	}
}
