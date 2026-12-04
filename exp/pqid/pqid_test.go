package pqid

import (
	"crypto/mldsa"
	"errors"
	"io"
	"net"
	"strings"
	"testing"

	itls "github.com/tmc/go-iroh/internal/itls/tls"
	"github.com/tmc/go-iroh/key"
)

func TestEndpointIDRoundTrip(t *testing.T) {
	priv, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	id, err := FromPublicKey(priv.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if id.IsZero() {
		t.Fatal("derived EndpointID is zero")
	}

	s := id.String()
	if !strings.HasPrefix(s, "pq2-") || len(s) != 56 {
		t.Fatalf("String() = %q (len %d), want pq2-<52 chars>", s, len(s))
	}
	parsed, err := ParseEndpointID(s)
	if err != nil {
		t.Fatalf("ParseEndpointID(%q): %v", s, err)
	}
	if !parsed.Equal(id) {
		t.Fatalf("parsed = %s, want %s", parsed, id)
	}

	// Text and binary marshaling round-trip.
	tb, err := id.MarshalText()
	if err != nil {
		t.Fatal(err)
	}
	var fromText EndpointID
	if err := fromText.UnmarshalText(tb); err != nil {
		t.Fatal(err)
	}
	if !fromText.Equal(id) {
		t.Fatalf("UnmarshalText mismatch")
	}

	bb, err := id.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if len(bb) != WireSize || bb[0] != VersionMLDSA65 {
		t.Fatalf("MarshalBinary len=%d ver=0x%02x", len(bb), bb[0])
	}
	var fromBin EndpointID
	if err := fromBin.UnmarshalBinary(bb); err != nil {
		t.Fatal(err)
	}
	if !fromBin.Equal(id) {
		t.Fatalf("UnmarshalBinary mismatch")
	}

	// ServerName fits in DNS labels and uses .v2.iroh.invalid.
	sni := id.ServerName()
	if !strings.HasSuffix(sni, ".v2.iroh.invalid") {
		t.Fatalf("ServerName() = %q, want .v2.iroh.invalid suffix", sni)
	}
}

func TestFromPublicKeyRejectsNonMLDSA65(t *testing.T) {
	if _, err := FromPublicKey(nil); !errors.Is(err, ErrUnsupportedKey) {
		t.Fatalf("nil pub: err = %v, want ErrUnsupportedKey", err)
	}
	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA87()} {
		priv, err := mldsa.GenerateKey(params)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := FromPublicKey(priv.PublicKey()); !errors.Is(err, ErrUnsupportedKey) {
			t.Fatalf("params %v: err = %v, want ErrUnsupportedKey", params, err)
		}
	}
}

func TestMutualPQHandshakeAndRelayAuth(t *testing.T) {
	serverPriv, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	clientPriv, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	serverID, err := FromPublicKey(serverPriv.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	clientID, err := FromPublicKey(clientPriv.PublicKey())
	if err != nil {
		t.Fatal(err)
	}

	serverCfg, err := ServerTLSConfig(serverPriv, []string{"iroh-pq2/0"})
	if err != nil {
		t.Fatal(err)
	}
	clientCfg, err := ClientTLSConfig(clientPriv, serverID, []string{"iroh-pq2/0"}, nil)
	if err != nil {
		t.Fatal(err)
	}

	cConn, sConn := net.Pipe()
	defer cConn.Close()
	defer sConn.Close()

	srvState := make(chan itls.ConnectionState, 1)
	srvErr := make(chan error, 1)
	go func() {
		s := itls.Server(sConn, serverCfg)
		if err := s.Handshake(); err != nil {
			srvErr <- err
			return
		}
		srvState <- s.ConnectionState()
		buf := make([]byte, 4)
		if _, err := io.ReadFull(s, buf); err != nil {
			srvErr <- err
			return
		}
		_, err := s.Write(buf)
		srvErr <- err
	}()

	c := itls.Client(cConn, clientCfg)
	if err := c.Handshake(); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	cState := c.ConnectionState()
	if cState.CurveID != itls.X25519MLKEM768 {
		t.Fatalf("CurveID = %v, want X25519MLKEM768", cState.CurveID)
	}
	gotServer, err := PeerEndpointID(cState)
	if err != nil || !gotServer.Equal(serverID) {
		t.Fatalf("PeerEndpointID(client) = (%s, %v), want %s", gotServer, err, serverID)
	}

	if _, err := c.Write([]byte("pqok")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != "pqok" {
		t.Fatalf("echo = %q, want pqok", got)
	}
	if err := <-srvErr; err != nil {
		t.Fatalf("server: %v", err)
	}
	sState := <-srvState
	gotClient, err := PeerEndpointID(sState)
	if err != nil || !gotClient.Equal(clientID) {
		t.Fatalf("PeerEndpointID(server) = (%s, %v), want %s", gotClient, err, clientID)
	}

	// Verify TLS-exporter-bound v2 relay auth across the completed PQ connection.
	relayID := []byte("https://relay.example.invalid")
	sig, err := SignRelayAuth(clientPriv, cState, relayID)
	if err != nil {
		t.Fatalf("SignRelayAuth: %v", err)
	}
	if err := VerifyRelayAuth(clientID, clientPriv.PublicKey(), sState, relayID, sig); err != nil {
		t.Fatalf("VerifyRelayAuth: %v", err)
	}
	// Cross-relay replay must fail.
	if err := VerifyRelayAuth(clientID, clientPriv.PublicKey(), sState, []byte("https://other.example.invalid"), sig); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("cross-relay VerifyRelayAuth = %v, want ErrInvalidSignature", err)
	}
}

func TestV1Ed25519NeverParsesAsV2(t *testing.T) {
	v1Key, err := key.GenerateSecretKey()
	if err != nil {
		t.Fatal(err)
	}
	v1ID := v1Key.Public().EndpointID()
	v1Bytes := v1ID.Bytes()

	if _, err := EndpointIDFromWire(v1Bytes[:]); !errors.Is(err, ErrInvalidEndpointID) {
		t.Fatalf("32B v1 key accepted by EndpointIDFromWire: %v", err)
	}
	if _, err := ParseEndpointID(v1ID.String()); !errors.Is(err, ErrInvalidEndpointID) {
		t.Fatalf("v1 hex string accepted by ParseEndpointID: %v", err)
	}
	wrongVer := append([]byte{0x01}, v1Bytes[:]...)
	if _, err := EndpointIDFromWire(wrongVer); !errors.Is(err, ErrInvalidEndpointID) {
		t.Fatalf("v1 version byte accepted by EndpointIDFromWire: %v", err)
	}
}
