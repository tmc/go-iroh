package tls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"io"
	"net"
	"testing"
)

func TestRawPublicKeyMutualHandshakeMLDSA(t *testing.T) {
	tests := []struct {
		name   string
		params mldsa.Parameters
		curve  CurveID
	}{
		{name: "MLDSA65+X25519MLKEM768", params: mldsa.MLDSA65(), curve: X25519MLKEM768},
		{name: "MLDSA65+SecP384r1MLKEM1024", params: mldsa.MLDSA65(), curve: SecP384r1MLKEM1024},
		{name: "MLDSA87+MLKEM1024", params: mldsa.MLDSA87(), curve: MLKEM1024},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			serverPriv, err := mldsa.GenerateKey(tt.params)
			if err != nil {
				t.Fatal(err)
			}
			clientPriv, err := mldsa.GenerateKey(tt.params)
			if err != nil {
				t.Fatal(err)
			}
			serverCert, err := MarshalRawPublicKeyCertificate(serverPriv.PublicKey(), serverPriv)
			if err != nil {
				t.Fatal(err)
			}
			clientCert, err := MarshalRawPublicKeyCertificate(clientPriv.PublicKey(), clientPriv)
			if err != nil {
				t.Fatal(err)
			}

			cConn, sConn := net.Pipe()
			defer cConn.Close()
			defer sConn.Close()

			serverCfg := &Config{
				Certificates:       []Certificate{serverCert},
				RawPublicKeys:      true,
				MinVersion:         VersionTLS13,
				MaxVersion:         VersionTLS13,
				ClientAuth:         RequireAnyClientCert,
				InsecureSkipVerify: true,
				CurvePreferences:   []CurveID{tt.curve},
			}
			clientCfg := &Config{
				Certificates:       []Certificate{clientCert},
				RawPublicKeys:      true,
				MinVersion:         VersionTLS13,
				MaxVersion:         VersionTLS13,
				InsecureSkipVerify: true,
				CurvePreferences:   []CurveID{tt.curve},
				ServerName:         "pq.iroh.invalid",
			}

			srvErr := make(chan error, 1)
			var srvPeer *mldsa.PublicKey
			go func() {
				s := Server(sConn, serverCfg)
				if err := s.Handshake(); err != nil {
					srvErr <- err
					return
				}
				cs := s.ConnectionState()
				if len(cs.PeerCertificates) != 1 {
					srvErr <- io.ErrUnexpectedEOF
					return
				}
				pk, ok := cs.PeerCertificates[0].PublicKey.(*mldsa.PublicKey)
				if !ok {
					srvErr <- io.ErrUnexpectedEOF
					return
				}
				srvPeer = pk
				buf := make([]byte, 4)
				if _, err := io.ReadFull(s, buf); err != nil {
					srvErr <- err
					return
				}
				_, err := s.Write(buf)
				srvErr <- err
			}()

			c := Client(cConn, clientCfg)
			if err := c.Handshake(); err != nil {
				t.Fatalf("client handshake: %v", err)
			}
			cs := c.ConnectionState()
			if cs.CurveID != tt.curve {
				t.Fatalf("CurveID = %v, want %v", cs.CurveID, tt.curve)
			}
			gotServerPub, ok := cs.PeerCertificates[0].PublicKey.(*mldsa.PublicKey)
			if !ok || !gotServerPub.Equal(serverPriv.PublicKey()) {
				t.Fatalf("server peer key mismatch")
			}
			if _, err := c.Write([]byte("ping")); err != nil {
				t.Fatal(err)
			}
			reply := make([]byte, 4)
			if _, err := io.ReadFull(c, reply); err != nil {
				t.Fatal(err)
			}
			if string(reply) != "ping" {
				t.Fatalf("reply = %q, want ping", reply)
			}
			if err := <-srvErr; err != nil {
				t.Fatalf("server: %v", err)
			}
			if !srvPeer.Equal(clientPriv.PublicKey()) {
				t.Fatalf("client peer key mismatch")
			}
		})
	}
}

func TestStrictRawPublicKeySPKIRejectsUnsupportedAndMalformed(t *testing.T) {
	// ECDSA must be rejected by the strict SPKI decoder.
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecSPKI, err := x509.MarshalPKIXPublicKey(&ecPriv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseRawPublicKeyCert(ecSPKI); err == nil {
		t.Fatal("accepted ECDSA SPKI, want error")
	}

	// Trailing bytes after a valid ML-DSA-65 SPKI must be rejected.
	mlPriv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	mlSPKI, err := x509.MarshalPKIXPublicKey(mlPriv.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseRawPublicKeyCert(mlSPKI); err != nil {
		t.Fatalf("valid ML-DSA-65 SPKI failed: %v", err)
	}
	withTrailing := append(append([]byte(nil), mlSPKI...), 0x00)
	if _, err := parseRawPublicKeyCert(withTrailing); err == nil {
		t.Fatal("accepted ML-DSA-65 SPKI with trailing byte, want error")
	}

	// Session ticket round-trip for ML-DSA-65 raw public key.
	parsed, err := parseSessionStateCertificate(mlSPKI)
	if err != nil {
		t.Fatalf("parseSessionStateCertificate(ML-DSA-65): %v", err)
	}
	if parsed.PublicKeyAlgorithm != x509.MLDSA {
		t.Fatalf("PublicKeyAlgorithm = %v, want MLDSA", parsed.PublicKeyAlgorithm)
	}
}
