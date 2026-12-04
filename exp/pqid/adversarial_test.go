package pqid

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"errors"
	"net"
	"sync"
	"testing"

	itls "github.com/tmc/go-iroh/internal/itls/tls"
)

// tcpPipe returns a buffered TCP loopback pair so TLS alert writes never
// deadlock against concurrent server writes (unlike synchronous net.Pipe).
func tcpPipe(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srvCh := make(chan net.Conn, 1)
	errCh := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			errCh <- err
			return
		}
		srvCh <- c
	}()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	select {
	case server := <-srvCh:
		t.Cleanup(func() {
			_ = client.Close()
			_ = server.Close()
		})
		return client, server
	case err := <-errCh:
		_ = client.Close()
		t.Fatal(err)
		return nil, nil
	}
}

// Adversarial Test 1: Strip-and-downgrade peer.
// A server that strips PQ key exchange (classical X25519 only) or presents a
// v1 Ed25519 raw public key when dialed for a v2 pqid MUST hard-fail.
func TestAdversarialStripAndDowngrade(t *testing.T) {
	clientPriv, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	serverPriv, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	serverID, err := FromPublicKey(serverPriv.PublicKey())
	if err != nil {
		t.Fatal(err)
	}

	t.Run("classical_kex_stripped", func(t *testing.T) {
		serverCfg, err := ServerTLSConfig(serverPriv, []string{"iroh-pq2/0"})
		if err != nil {
			t.Fatal(err)
		}
		serverCfg.CurvePreferences = []itls.CurveID{itls.X25519}

		clientCfg, err := ClientTLSConfig(clientPriv, serverID, []string{"iroh-pq2/0"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		cConn, sConn := tcpPipe(t)

		go func() {
			s := itls.Server(sConn, serverCfg)
			_ = s.Handshake()
			_ = s.Close()
		}()
		c := itls.Client(cConn, clientCfg)
		if err := c.Handshake(); err == nil {
			t.Fatal("v2 client connected to classical-only X25519 server")
		}
	})

	t.Run("v1_ed25519_server_cert", func(t *testing.T) {
		edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		edCert, err := itls.MarshalRawPublicKeyCertificate(edPub, edPriv)
		if err != nil {
			t.Fatal(err)
		}
		serverCfg := &itls.Config{
			Certificates:       []itls.Certificate{edCert},
			RawPublicKeys:      true,
			MinVersion:         itls.VersionTLS13,
			MaxVersion:         itls.VersionTLS13,
			CurvePreferences:   pqCurves(),
			NextProtos:         []string{"iroh-pq2/0"},
			ClientAuth:         itls.RequireAnyClientCert,
			InsecureSkipVerify: true,
		}
		clientCfg, err := ClientTLSConfig(clientPriv, serverID, []string{"iroh-pq2/0"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		cConn, sConn := tcpPipe(t)

		go func() {
			s := itls.Server(sConn, serverCfg)
			_ = s.Handshake()
			_ = s.Close()
		}()
		c := itls.Client(cConn, clientCfg)
		err = c.Handshake()
		if err == nil {
			t.Fatal("v2 client accepted v1 Ed25519 server raw public key")
		}
		if !errors.Is(err, ErrDowngrade) {
			t.Fatalf("err = %v, want ErrDowngrade", err)
		}
	})
}

// Adversarial Test 2: Fragment-dropper MITM.
// A network path that drops packets larger than 1200 bytes (attempting to force
// a fallback from PQ to smaller v1 handshakes) MUST fail cleanly without fallback.
type dropLargeWritesConn struct {
	net.Conn
	limit int
}

func (d *dropLargeWritesConn) Write(p []byte) (int, error) {
	if len(p) > d.limit {
		_ = d.Conn.Close()
		return 0, errors.New("mitm: dropped fragmented PQ packet")
	}
	return d.Conn.Write(p)
}

func TestAdversarialFragmentDropperMITM(t *testing.T) {
	clientPriv, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	serverPriv, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	serverID, err := FromPublicKey(serverPriv.PublicKey())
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

	cConn, sConn := tcpPipe(t)

	go func() {
		s := itls.Server(&dropLargeWritesConn{Conn: sConn, limit: 1200}, serverCfg)
		_ = s.Handshake()
		_ = s.Close()
	}()
	c := itls.Client(&dropLargeWritesConn{Conn: cConn, limit: 1200}, clientCfg)
	if err := c.Handshake(); err == nil {
		t.Fatal("handshake unexpectedly succeeded under >1200B packet-dropper MITM")
	}
}

// Adversarial Test 3: Cross-policy / cross-version 0-RTT session-ticket replay.
// A ticket stored under a v1/classical key in a shared ClientSessionCache MUST
// NEVER be retrieved or resumed by a v2 pqid ClientTLSConfig.
type mapSessionCache struct {
	mu sync.Mutex
	m  map[string]*itls.ClientSessionState
}

func (c *mapSessionCache) Get(key string) (*itls.ClientSessionState, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.m[key]
	return v, ok
}

func (c *mapSessionCache) Put(key string, cs *itls.ClientSessionState) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = make(map[string]*itls.ClientSessionState)
	}
	if cs == nil {
		delete(c.m, key)
		return
	}
	c.m[key] = cs
}

func TestAdversarialCrossVersionSessionTicketReplay(t *testing.T) {
	clientPriv, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	serverPriv, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	serverID, err := FromPublicKey(serverPriv.PublicKey())
	if err != nil {
		t.Fatal(err)
	}

	shared := &mapSessionCache{}
	// Pre-populate the shared cache under the raw SNI (simulating a v1/classical ticket).
	shared.Put(serverID.ServerName(), &itls.ClientSessionState{})

	clientCfg, err := ClientTLSConfig(clientPriv, serverID, []string{"iroh-pq2/0"}, shared)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := clientCfg.ClientSessionCache.Get(serverID.ServerName()); ok || got != nil {
		t.Fatalf("v2 session cache leaked unprefixed v1/classical ticket: (%v, %v)", got, ok)
	}
}

// Adversarial Test 4: SPKI/OID parameter-set confusion.
// A server presenting an ML-DSA-44 or ML-DSA-87 raw public key (valid ML-DSA,
// wrong parameter set for v2) MUST be rejected pre-application-data.
func TestAdversarialMLDSAParameterConfusion(t *testing.T) {
	clientPriv, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	wantServerPriv, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	wantServerID, err := FromPublicKey(wantServerPriv.PublicKey())
	if err != nil {
		t.Fatal(err)
	}

	for _, badParams := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA87()} {
		badPriv, err := mldsa.GenerateKey(badParams)
		if err != nil {
			t.Fatal(err)
		}
		badCert, err := itls.MarshalRawPublicKeyCertificate(badPriv.PublicKey(), badPriv)
		if err != nil {
			t.Fatal(err)
		}
		serverCfg := &itls.Config{
			Certificates:       []itls.Certificate{badCert},
			RawPublicKeys:      true,
			MinVersion:         itls.VersionTLS13,
			MaxVersion:         itls.VersionTLS13,
			CurvePreferences:   pqCurves(),
			NextProtos:         []string{"iroh-pq2/0"},
			ClientAuth:         itls.RequireAnyClientCert,
			InsecureSkipVerify: true,
		}
		clientCfg, err := ClientTLSConfig(clientPriv, wantServerID, []string{"iroh-pq2/0"}, nil)
		if err != nil {
			t.Fatal(err)
		}

		cConn, sConn := tcpPipe(t)
		go func() {
			s := itls.Server(sConn, serverCfg)
			_ = s.Handshake()
			_ = s.Close()
		}()
		c := itls.Client(cConn, clientCfg)
		err = c.Handshake()
		_ = cConn.Close()
		_ = sConn.Close()
		if err == nil {
			t.Fatalf("v2 client accepted wrong ML-DSA parameter set %v", badParams)
		}
		if !errors.Is(err, ErrDowngrade) {
			t.Fatalf("params %v: err = %v, want ErrDowngrade", badParams, err)
		}
	}
}

// Adversarial Test 5: Wrong v2 peer identity (impersonation) and cross-context
// signature reuse (empty TLS context vs non-empty relay-auth context).
func TestAdversarialImpersonationAndContextSeparation(t *testing.T) {
	clientPriv, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	wantServerPriv, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	impostorPriv, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	wantServerID, err := FromPublicKey(wantServerPriv.PublicKey())
	if err != nil {
		t.Fatal(err)
	}

	serverCfg, err := ServerTLSConfig(impostorPriv, []string{"iroh-pq2/0"})
	if err != nil {
		t.Fatal(err)
	}
	clientCfg, err := ClientTLSConfig(clientPriv, wantServerID, []string{"iroh-pq2/0"}, nil)
	if err != nil {
		t.Fatal(err)
	}

	cConn, sConn := tcpPipe(t)

	go func() {
		s := itls.Server(sConn, serverCfg)
		_ = s.Handshake()
		_ = s.Close()
	}()
	c := itls.Client(cConn, clientCfg)
	err = c.Handshake()
	if err == nil {
		t.Fatal("v2 client accepted impostor ML-DSA-65 server")
	}
	if !errors.Is(err, ErrIdentityMismatch) {
		t.Fatalf("err = %v, want ErrIdentityMismatch", err)
	}

	// Verify FIPS 204 context separation: a signature made with empty context
	// (like TLS CertificateVerify) must not verify under relayAuthContext.
	msg := []byte("domain-separation-test")
	emptyCtxSig, err := clientPriv.Sign(rand.Reader, msg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := mldsa.Verify(clientPriv.PublicKey(), msg, emptyCtxSig, &mldsa.Options{Context: relayAuthContext}); err == nil {
		t.Fatal("empty-context ML-DSA signature verified under relayAuthContext")
	}
}
