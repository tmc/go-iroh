// RFC 7250 raw public key support for TLS 1.3.
//
// This file adds the negotiation glue and certificate handling for the
// client_certificate_type / server_certificate_type extensions. The wire-level
// extension marshaling lives in handshake_messages.go; the per-message
// negotiation hooks call into the helpers here. When raw public keys are
// negotiated, the Certificate message carries a bare SubjectPublicKeyInfo
// instead of an X.509 chain.
//
// This is the addition that makes the vendored crypto/tls wire-compatible with
// iroh's raw-public-key P2P handshake; it is not present in upstream crypto/tls.

package tls

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"time"

	"golang.org/x/crypto/cryptobyte"
	cb_asn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// rawPublicKeyValidityWindow bounds the synthetic NotAfter attached to parsed
// RFC 7250 raw public keys so cached session tickets cannot outlive policy
// upgrades indefinitely.
const rawPublicKeyValidityWindow = 24 * time.Hour

var (
	oidPublicKeyEd25519 = asn1.ObjectIdentifier{1, 3, 101, 112}
	oidPublicKeyMLDSA44 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}
	oidPublicKeyMLDSA65 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}
	oidPublicKeyMLDSA87 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}
)

// RawPublicKeys, when set on a [Config], makes the connection use RFC 7250 raw
// public keys for both the local certificate and peer verification (TLS 1.3
// only, mutual). The local [Config.Certificates] entry's leaf bytes must be a
// DER SubjectPublicKeyInfo (see [MarshalRawPublicKeyCertificate]); peer
// verification is delegated to [Config.VerifyConnection], where the peer's
// public key is available as ConnectionState.PeerCertificates[0].PublicKey.
//
// Session resumption (including 0-RTT) is supported: a resumed handshake skips
// the Certificate message, so the peer's raw public key is recovered from the
// certificate stored in the session ticket. The ticket carries the bare
// SubjectPublicKeyInfo, which [ParseSessionState] decodes via
// parseSessionStateCertificate.
type rawPublicKeysConfig struct {
	enabled bool
}

// rawPublicKeysEnabled reports whether c opts into RFC 7250 raw public keys.
func (c *Config) rawPublicKeysEnabled() bool {
	return c != nil && c.RawPublicKeys
}

// MarshalRawPublicKeyCertificate returns a [Certificate] suitable for a raw
// public key handshake: its single leaf entry is the DER SubjectPublicKeyInfo of
// pub, and priv is the matching private key. pub/priv must be an ed25519 key for
// iroh compatibility, though any key type x509.MarshalPKIXPublicKey supports
// works.
func MarshalRawPublicKeyCertificate(pub any, priv any) (Certificate, error) {
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return Certificate{}, err
	}
	return Certificate{Certificate: [][]byte{spki}, PrivateKey: priv}, nil
}

// parseStrictRawPublicKeySPKI decodes a DER SubjectPublicKeyInfo strictly,
// accepting only Ed25519 and RFC 9881 ML-DSA (44/65/87) keys with absent
// AlgorithmIdentifier parameters, zero unused bits, and no trailing bytes.
func parseStrictRawPublicKeySPKI(spki []byte) (any, error) {
	s := cryptobyte.String(spki)
	var seq, algSeq cryptobyte.String
	var oid asn1.ObjectIdentifier
	var pubBytes []byte
	if !s.ReadASN1(&seq, cb_asn1.SEQUENCE) || !s.Empty() {
		return nil, errors.New("invalid SubjectPublicKeyInfo DER")
	}
	if !seq.ReadASN1(&algSeq, cb_asn1.SEQUENCE) {
		return nil, errors.New("invalid AlgorithmIdentifier DER")
	}
	if !algSeq.ReadASN1ObjectIdentifier(&oid) || !algSeq.Empty() {
		return nil, errors.New("invalid or parameterized AlgorithmIdentifier")
	}
	if !seq.ReadASN1BitStringAsBytes(&pubBytes) || !seq.Empty() {
		return nil, errors.New("invalid subjectPublicKey BIT STRING")
	}
	switch {
	case oid.Equal(oidPublicKeyEd25519):
		if len(pubBytes) != ed25519.PublicKeySize {
			return nil, errors.New("invalid Ed25519 public key length")
		}
		out := make(ed25519.PublicKey, ed25519.PublicKeySize)
		copy(out, pubBytes)
		return out, nil
	case oid.Equal(oidPublicKeyMLDSA44):
		return mldsa.NewPublicKey(mldsa.MLDSA44(), pubBytes)
	case oid.Equal(oidPublicKeyMLDSA65):
		return mldsa.NewPublicKey(mldsa.MLDSA65(), pubBytes)
	case oid.Equal(oidPublicKeyMLDSA87):
		return mldsa.NewPublicKey(mldsa.MLDSA87(), pubBytes)
	default:
		return nil, errors.New("unsupported raw public key algorithm OID")
	}
}

// parseRawPublicKeyCert parses a DER SubjectPublicKeyInfo into a synthetic
// *x509.Certificate carrying only the PublicKey and PublicKeyAlgorithm, so the
// existing CertificateVerify path (which reads peerCertificates[0].PublicKey)
// works unchanged.
func parseRawPublicKeyCert(spki []byte) (*x509.Certificate, error) {
	pub, err := parseStrictRawPublicKeySPKI(spki)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	cert := &x509.Certificate{
		// Raw mirrors RawSubjectPublicKeyInfo so the cert survives the session-ticket
		// round trip: SessionState.Bytes serializes peer certificates by their Raw
		// bytes (ticket.go certificatesToBytesSlice). A raw-key "certificate" has no
		// DER body of its own, so we carry the SPKI; parseSessionStateCertificate
		// reads it back with parseRawPublicKeyCert when x509.ParseCertificate fails.
		Raw:                     spki,
		RawSubjectPublicKeyInfo: spki,
		PublicKey:               pub,
		PublicKeyAlgorithm:      publicKeyAlgorithmFor(pub),
		// RFC 7250 raw public keys carry no validity period on the wire. Use a
		// bounded local validity window so cached raw-key sessions work for 0-RTT
		// without remaining resumable indefinitely across policy changes.
		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.Add(rawPublicKeyValidityWindow),
	}
	return cert, nil
}

// parseSessionStateCertificate reconstructs a peer certificate stored in a TLS
// 1.3 session ticket (see [ParseSessionState]). Tickets serialize each peer
// certificate by its Raw bytes; for an X.509 chain those are a DER certificate,
// but for an RFC 7250 raw public key they are a bare SubjectPublicKeyInfo, which
// x509.ParseCertificate cannot decode. When the normal parse fails, fall back to
// parseRawPublicKeyCert so resumption and 0-RTT work for raw-key peers. The two
// encodings are unambiguous: an SPKI is never a valid certificate and vice
// versa, so the fallback only triggers for genuine raw keys.
func parseSessionStateCertificate(der []byte) (*x509.Certificate, error) {
	c, err := globalCertCache.newCert(der)
	if err == nil {
		return c, nil
	}
	raw, rawErr := parseRawPublicKeyCert(der)
	if rawErr != nil {
		// Surface the original X.509 error; the raw-key fallback is best-effort.
		return nil, err
	}
	return raw, nil
}

// publicKeyAlgorithmFor maps a parsed public key to its x509.PublicKeyAlgorithm.
func publicKeyAlgorithmFor(pub any) x509.PublicKeyAlgorithm {
	switch pub.(type) {
	case ed25519.PublicKey:
		return x509.Ed25519
	case *mldsa.PublicKey:
		return x509.MLDSA
	default:
		return x509.UnknownPublicKeyAlgorithm
	}
}

// verifyServerRawPublicKey handles the client-side verification of a server that
// presented a raw public key (RFC 7250). The peer's public key is exposed via
// ConnectionState.PeerCertificates[0].PublicKey for the application's
// VerifyConnection callback (which performs the iroh endpoint-id check); there is
// no X.509 chain to validate.
func (c *Conn) verifyServerRawPublicKey(certificates [][]byte) error {
	if len(certificates) != 1 {
		c.sendAlert(alertBadCertificate)
		return errors.New("tls: raw public key handshake requires exactly one certificate entry")
	}
	cert, err := parseRawPublicKeyCert(certificates[0])
	if err != nil {
		c.sendAlert(alertDecodeError)
		return errors.New("tls: failed to parse server raw public key: " + err.Error())
	}
	c.peerCertificates = []*x509.Certificate{cert}

	if c.config.VerifyPeerCertificate != nil {
		if err := c.config.VerifyPeerCertificate(certificates, nil); err != nil {
			c.sendAlert(alertBadCertificate)
			return err
		}
	}
	if c.config.VerifyConnection != nil {
		if err := c.config.VerifyConnection(c.connectionStateLocked()); err != nil {
			c.sendAlert(alertBadCertificate)
			return err
		}
	}
	return nil
}
