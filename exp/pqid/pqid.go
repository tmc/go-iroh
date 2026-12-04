package pqid

import (
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base32"
	"errors"
	"fmt"
	"strings"

	itls "github.com/tmc/go-iroh/internal/itls/tls"
	"lukechampine.com/blake3"
)

const (
	// VersionMLDSA65 is the wire version tag for ML-DSA-65 EndpointIDs.
	VersionMLDSA65 byte = 0x02

	// DigestSize is the length in bytes of the BLAKE3 public-key digest.
	DigestSize = 32

	// WireSize is the length in bytes of a binary-encoded EndpointID:
	// 1 version byte followed by the 32-byte digest.
	WireSize = 1 + DigestSize

	// textPrefix distinguishes v2 ML-DSA-65 EndpointIDs from v1 Ed25519 keys.
	textPrefix = "pq2-"

	// tlsNameSuffix isolates v2 ML-DSA-65 SNIs from v1 ".iroh.invalid" servers.
	tlsNameSuffix = ".v2.iroh.invalid"

	deriveContext    = "iroh pqid v2 mldsa65"
	relayAuthLabel   = "EXPORTER-iroh-relay-auth-v2"
	relayAuthContext = "iroh-relay-auth-v2"
)

var base32DNSSEC = base32.NewEncoding("0123456789abcdefghijklmnopqrstuv").WithPadding(base32.NoPadding)

var (
	// ErrInvalidEndpointID is returned when an EndpointID string or wire
	// encoding is malformed or uses an unsupported version tag.
	ErrInvalidEndpointID = errors.New("pqid: invalid endpoint id")

	// ErrUnsupportedKey is returned when a key is nil or not ML-DSA-65.
	ErrUnsupportedKey = errors.New("pqid: key must be ML-DSA-65")

	// ErrDowngrade is returned when a TLS handshake negotiated a non-PQ key
	// exchange group or presented a non-ML-DSA-65 peer identity.
	ErrDowngrade = errors.New("pqid: post-quantum security requirement not met")

	// ErrIdentityMismatch is returned when a peer's ML-DSA-65 public key does
	// not match the expected EndpointID.
	ErrIdentityMismatch = errors.New("pqid: peer identity mismatch")

	// ErrInvalidSignature is returned when an ML-DSA-65 signature fails verification.
	ErrInvalidSignature = errors.New("pqid: invalid signature")
)

// EndpointID is a self-certifying v2 post-quantum endpoint identifier derived
// from an ML-DSA-65 public key via domain-separated BLAKE3.
//
// The zero value is not usable; construct an EndpointID with [FromPublicKey],
// [ParseEndpointID], or [EndpointIDFromWire].
type EndpointID struct {
	digest [DigestSize]byte
	valid  bool
}

// GenerateKey generates a fresh ML-DSA-65 private key for a v2 endpoint.
func GenerateKey() (*mldsa.PrivateKey, error) {
	return mldsa.GenerateKey(mldsa.MLDSA65())
}

// FromPublicKey derives the v2 EndpointID for pub. It returns [ErrUnsupportedKey]
// if pub is nil or not an ML-DSA-65 public key.
func FromPublicKey(pub *mldsa.PublicKey) (EndpointID, error) {
	if pub == nil || pub.Parameters() != mldsa.MLDSA65() {
		return EndpointID{}, ErrUnsupportedKey
	}
	var id EndpointID
	blake3.DeriveKey(id.digest[:], deriveContext, pub.Bytes())
	id.valid = true
	return id, nil
}

// ParseEndpointID parses a canonical "pq2-<base32DNSSEC>" EndpointID string.
func ParseEndpointID(s string) (EndpointID, error) {
	rest, ok := strings.CutPrefix(s, textPrefix)
	if !ok {
		return EndpointID{}, ErrInvalidEndpointID
	}
	raw, err := base32DNSSEC.DecodeString(rest)
	if err != nil || len(raw) != DigestSize {
		return EndpointID{}, ErrInvalidEndpointID
	}
	// Reject non-canonical encodings (e.g. non-zero trailing pad bits).
	if base32DNSSEC.EncodeToString(raw) != rest {
		return EndpointID{}, ErrInvalidEndpointID
	}
	var id EndpointID
	copy(id.digest[:], raw)
	id.valid = true
	return id, nil
}

// EndpointIDFromWire decodes a 33-byte [0x02][digest:32B] binary EndpointID.
func EndpointIDFromWire(b []byte) (EndpointID, error) {
	if len(b) != WireSize || b[0] != VersionMLDSA65 {
		return EndpointID{}, ErrInvalidEndpointID
	}
	var id EndpointID
	copy(id.digest[:], b[1:])
	id.valid = true
	return id, nil
}

// IsZero reports whether id is the unusable zero value.
func (id EndpointID) IsZero() bool { return !id.valid }

// Equal reports whether id and other represent the same EndpointID.
func (id EndpointID) Equal(other EndpointID) bool {
	return id.valid == other.valid && id.digest == other.digest
}

// Digest returns the 32-byte BLAKE3 digest of the ML-DSA-65 public key.
func (id EndpointID) Digest() [DigestSize]byte { return id.digest }

// Wire returns the 33-byte version-tagged binary encoding [0x02][digest].
func (id EndpointID) Wire() [WireSize]byte {
	var out [WireSize]byte
	if !id.valid {
		return out
	}
	out[0] = VersionMLDSA65
	copy(out[1:], id.digest[:])
	return out
}

// String returns the canonical "pq2-<base32DNSSEC>" representation, or "" for
// the zero value.
func (id EndpointID) String() string {
	if !id.valid {
		return ""
	}
	return textPrefix + base32DNSSEC.EncodeToString(id.digest[:])
}

// ServerName returns the TLS SNI for id: "<base32DNSSEC(digest)>.v2.iroh.invalid".
// Because v1 iroh servers reject any SNI with a "." before ".iroh.invalid",
// v2 dials never collide with v1 servers or v1 session-ticket buckets.
func (id EndpointID) ServerName() string {
	if !id.valid {
		return ""
	}
	return base32DNSSEC.EncodeToString(id.digest[:]) + tlsNameSuffix
}

// MarshalText implements [encoding.TextMarshaler].
func (id EndpointID) MarshalText() ([]byte, error) {
	if !id.valid {
		return nil, ErrInvalidEndpointID
	}
	return []byte(id.String()), nil
}

// UnmarshalText implements [encoding.TextUnmarshaler].
func (id *EndpointID) UnmarshalText(text []byte) error {
	parsed, err := ParseEndpointID(string(text))
	if err != nil {
		return err
	}
	*id = parsed
	return nil
}

// MarshalBinary implements [encoding.BinaryMarshaler].
func (id EndpointID) MarshalBinary() ([]byte, error) {
	if !id.valid {
		return nil, ErrInvalidEndpointID
	}
	w := id.Wire()
	return w[:], nil
}

// UnmarshalBinary implements [encoding.BinaryUnmarshaler].
func (id *EndpointID) UnmarshalBinary(data []byte) error {
	parsed, err := EndpointIDFromWire(data)
	if err != nil {
		return err
	}
	*id = parsed
	return nil
}

func pqCurves() []itls.CurveID {
	return []itls.CurveID{itls.X25519MLKEM768, itls.SecP384r1MLKEM1024}
}

func isPQCurve(c itls.CurveID) bool {
	return c == itls.X25519MLKEM768 || c == itls.SecP384r1MLKEM1024
}

// v2SessionCache isolates v2 ML-DSA-65 session tickets from any v1 or
// classical tickets stored in the same underlying cache.
type v2SessionCache struct {
	base itls.ClientSessionCache
}

func (c v2SessionCache) Get(sessionKey string) (*itls.ClientSessionState, bool) {
	return c.base.Get("pq2:" + sessionKey)
}

func (c v2SessionCache) Put(sessionKey string, cs *itls.ClientSessionState) {
	c.base.Put("pq2:"+sessionKey, cs)
}

// PeerEndpointID verifies that cs completed with a hybrid post-quantum key
// exchange and a single ML-DSA-65 raw public key, returning its v2 EndpointID.
func PeerEndpointID(cs itls.ConnectionState) (EndpointID, error) {
	if !isPQCurve(cs.CurveID) {
		return EndpointID{}, fmt.Errorf("%w: curve %v", ErrDowngrade, cs.CurveID)
	}
	if len(cs.PeerCertificates) != 1 {
		return EndpointID{}, fmt.Errorf("%w: expected 1 peer certificate, got %d", ErrDowngrade, len(cs.PeerCertificates))
	}
	pub, ok := cs.PeerCertificates[0].PublicKey.(*mldsa.PublicKey)
	if !ok {
		return EndpointID{}, fmt.Errorf("%w: peer key is %T, want *mldsa.PublicKey", ErrDowngrade, cs.PeerCertificates[0].PublicKey)
	}
	id, err := FromPublicKey(pub)
	if err != nil {
		return EndpointID{}, fmt.Errorf("%w: %v", ErrDowngrade, err)
	}
	return id, nil
}

// ClientTLSConfig builds a strict post-quantum RFC 7250 TLS 1.3 configuration
// for dialing want with priv. It requires hybrid PQ key exchange and ML-DSA-65
// raw public key authentication, failing closed on any downgrade attempt.
func ClientTLSConfig(priv *mldsa.PrivateKey, want EndpointID, alpns []string, cache itls.ClientSessionCache) (*itls.Config, error) {
	if priv == nil || priv.PublicKey().Parameters() != mldsa.MLDSA65() {
		return nil, ErrUnsupportedKey
	}
	if want.IsZero() {
		return nil, ErrInvalidEndpointID
	}
	cert, err := itls.MarshalRawPublicKeyCertificate(priv.PublicKey(), priv)
	if err != nil {
		return nil, err
	}
	var wrappedCache itls.ClientSessionCache
	if cache != nil {
		wrappedCache = v2SessionCache{base: cache}
	}
	return &itls.Config{
		Certificates:           []itls.Certificate{cert},
		RawPublicKeys:          true,
		MinVersion:             itls.VersionTLS13,
		MaxVersion:             itls.VersionTLS13,
		CurvePreferences:       pqCurves(),
		SessionTicketsDisabled: wrappedCache == nil,
		ClientSessionCache:     wrappedCache,
		NextProtos:             alpns,
		ServerName:             want.ServerName(),
		InsecureSkipVerify:     true, // replaced by fail-closed VerifyConnection
		VerifyConnection: func(cs itls.ConnectionState) error {
			got, err := PeerEndpointID(cs)
			if err != nil {
				return err
			}
			if !got.Equal(want) {
				return fmt.Errorf("%w: dialed %s, got %s", ErrIdentityMismatch, want, got)
			}
			return nil
		},
	}, nil
}

// ServerTLSConfig builds a strict post-quantum RFC 7250 TLS 1.3 configuration
// for accepting v2 peers with priv. Mutual ML-DSA-65 authentication and hybrid
// PQ key exchange are required.
func ServerTLSConfig(priv *mldsa.PrivateKey, alpns []string) (*itls.Config, error) {
	if priv == nil || priv.PublicKey().Parameters() != mldsa.MLDSA65() {
		return nil, ErrUnsupportedKey
	}
	cert, err := itls.MarshalRawPublicKeyCertificate(priv.PublicKey(), priv)
	if err != nil {
		return nil, err
	}
	return &itls.Config{
		Certificates:       []itls.Certificate{cert},
		RawPublicKeys:      true,
		MinVersion:         itls.VersionTLS13,
		MaxVersion:         itls.VersionTLS13,
		CurvePreferences:   pqCurves(),
		NextProtos:         alpns,
		ClientAuth:         itls.RequireAnyClientCert,
		InsecureSkipVerify: true, // replaced by fail-closed VerifyConnection
		VerifyConnection: func(cs itls.ConnectionState) error {
			_, err := PeerEndpointID(cs)
			return err
		},
	}, nil
}

func relayAuthChallenge(cs itls.ConnectionState, relayID []byte, clientID EndpointID) ([]byte, error) {
	if !isPQCurve(cs.CurveID) {
		return nil, fmt.Errorf("%w: relay TLS curve %v", ErrDowngrade, cs.CurveID)
	}
	if clientID.IsZero() {
		return nil, ErrInvalidEndpointID
	}
	ctxData := make([]byte, 0, len(relayID)+WireSize)
	ctxData = append(ctxData, relayID...)
	w := clientID.Wire()
	ctxData = append(ctxData, w[:]...)
	return cs.ExportKeyingMaterial(relayAuthLabel, ctxData, 32)
}

// SignRelayAuth signs a TLS-exporter-bound v2 relay authentication challenge
// using ML-DSA-65 with the non-empty FIPS 204 context "iroh-relay-auth-v2".
func SignRelayAuth(priv *mldsa.PrivateKey, cs itls.ConnectionState, relayID []byte) ([]byte, error) {
	if priv == nil || priv.PublicKey().Parameters() != mldsa.MLDSA65() {
		return nil, ErrUnsupportedKey
	}
	clientID, err := FromPublicKey(priv.PublicKey())
	if err != nil {
		return nil, err
	}
	challenge, err := relayAuthChallenge(cs, relayID, clientID)
	if err != nil {
		return nil, err
	}
	return priv.Sign(rand.Reader, challenge, &mldsa.Options{Context: relayAuthContext})
}

// VerifyRelayAuth verifies that pub derives want and that sig is a valid
// ML-DSA-65 signature over the TLS-exporter-bound v2 relay challenge.
func VerifyRelayAuth(want EndpointID, pub *mldsa.PublicKey, cs itls.ConnectionState, relayID, sig []byte) error {
	if want.IsZero() {
		return ErrInvalidEndpointID
	}
	got, err := FromPublicKey(pub)
	if err != nil {
		return err
	}
	if !got.Equal(want) {
		return fmt.Errorf("%w: want %s, got %s", ErrIdentityMismatch, want, got)
	}
	challenge, err := relayAuthChallenge(cs, relayID, want)
	if err != nil {
		return err
	}
	if err := mldsa.Verify(pub, challenge, sig, &mldsa.Options{Context: relayAuthContext}); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidSignature, err)
	}
	return nil
}
