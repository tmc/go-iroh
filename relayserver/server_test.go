package relayserver

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/tmc/go-iroh/internal/relayclient"
	"github.com/tmc/go-iroh/internal/relayproto"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/metrics"
	"github.com/tmc/go-iroh/netaddr"
	"github.com/tmc/go-iroh/relay"
)

func TestRelayServerForwardsDatagramAndPong(t *testing.T) {
	srv := New()
	ts := httptest.NewServer(srv)
	defer ts.Close()

	u, err := netaddr.ParseRelayURL(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	sk1, _ := key.GenerateSecretKey()
	c1, err := relayclient.Connect(ctx, u, relayclient.Options{SecretKey: sk1})
	if err != nil {
		t.Fatalf("connect c1: %v", err)
	}
	defer c1.Close()

	sk2, _ := key.GenerateSecretKey()
	c2, err := relayclient.Connect(ctx, u, relayclient.Options{SecretKey: sk2})
	if err != nil {
		t.Fatalf("connect c2: %v", err)
	}
	defer c2.Close()

	var ping [8]byte
	copy(ping[:], "pingpong")
	if err := c1.Send(ctx, relayproto.ClientToRelayMsg{Type: relayproto.FramePing, Ping: ping}); err != nil {
		t.Fatalf("send ping: %v", err)
	}
	pong, err := c1.Recv(ctx)
	if err != nil {
		t.Fatalf("recv pong: %v", err)
	}
	if pong.Type != relayproto.FramePong || pong.Ping != ping {
		t.Fatalf("pong = %+v, want ping echo", pong)
	}

	payload := []byte("hello relay")
	if err := c1.Send(ctx, relayproto.ClientToRelayMsg{
		Type:          relayproto.FrameClientToRelayDatagram,
		DstEndpointID: sk2.Public().EndpointID(),
		Datagrams:     relayproto.DatagramsFromBytes(payload),
	}); err != nil {
		t.Fatalf("send datagram: %v", err)
	}
	got, err := c2.Recv(ctx)
	if err != nil {
		t.Fatalf("recv forwarded datagram: %v", err)
	}
	if got.Type != relayproto.FrameRelayToClientDatagram {
		t.Fatalf("type = %v, want datagram", got.Type)
	}
	if !got.RemoteEndpointID.Equal(sk1.Public().EndpointID()) {
		t.Fatalf("remote id = %s, want %s", got.RemoteEndpointID, sk1.Public().EndpointID())
	}
	if string(got.Datagrams.Contents) != string(payload) {
		t.Fatalf("datagram = %q, want %q", got.Datagrams.Contents, payload)
	}

	// The forwarding counter is incremented after the datagram is queued, so
	// the reader above can observe delivery before the server has counted it.
	// Wait for the counter rather than assume the two are ordered.
	snapshot := waitForSnapshot(t, srv, func(s metrics.Snapshot) bool {
		return s["clients_accepted"] == 2 && s["pings"] == 1 && s["datagrams_forwarded"] == 1
	})
	if snapshot == nil {
		t.Fatalf("Snapshot = %+v, want clients=2 pings=1 datagrams=1", srv.Snapshot())
	}
}

// waitForSnapshot polls srv's counters until want is satisfied, returning the
// matching snapshot or nil if it never settles.
func waitForSnapshot(t *testing.T, srv *Server, want func(metrics.Snapshot) bool) metrics.Snapshot {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		if s := srv.Snapshot(); want(s) {
			return s
		}
		time.Sleep(time.Millisecond)
	}
	return nil
}

func TestRelayServerAcceptsTLSKeyMaterialAuth(t *testing.T) {
	srv := New()
	ts := httptest.NewTLSServer(srv)
	defer ts.Close()

	u, err := netaddr.ParseRelayURL(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	certPool := ts.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	tlsConfig := &tls.Config{RootCAs: certPool}
	sk, _ := key.GenerateSecretKey()
	c, err := relayclient.Connect(ctx, u, relayclient.Options{SecretKey: sk, TLSConfig: tlsConfig})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer c.Close()

	var ping [8]byte
	copy(ping[:], "fastauth")
	if err := c.Send(ctx, relayproto.ClientToRelayMsg{Type: relayproto.FramePing, Ping: ping}); err != nil {
		t.Fatalf("send ping: %v", err)
	}
	pong, err := c.Recv(ctx)
	if err != nil {
		t.Fatalf("recv pong: %v", err)
	}
	if pong.Type != relayproto.FramePong || pong.Ping != ping {
		t.Fatalf("pong = %+v, want ping echo", pong)
	}
	if got := srv.Snapshot()["clients_accepted"]; got != 1 {
		t.Fatalf("clients_accepted = %d, want 1", got)
	}
}

func TestRelayServerTimesOutAuthentication(t *testing.T) {
	srv := New()
	srv.establishTimeout = 20 * time.Millisecond
	ts := httptest.NewServer(srv)
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	url := "ws" + strings.TrimPrefix(ts.URL, "http") + "/relay"
	conn, _, err := websocket.Dial(ctx, url, &websocket.DialOptions{
		Subprotocols: relayproto.SupportedProtocolVersions(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseNow()

	if _, _, err := conn.Read(ctx); err != nil {
		t.Fatalf("read challenge: %v", err)
	}
	if _, _, err := conn.Read(ctx); err == nil {
		t.Fatal("unauthenticated connection remained open")
	} else if errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("connection outlived authentication timeout: %v", err)
	}
}

func TestRelayServerLimitsPendingAuthentication(t *testing.T) {
	srv := New()
	srv.pendingAuth = make(chan struct{}, 1)
	ts := httptest.NewServer(srv)
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	url := "ws" + strings.TrimPrefix(ts.URL, "http") + "/relay"
	options := &websocket.DialOptions{Subprotocols: relayproto.SupportedProtocolVersions()}
	first, _, err := websocket.Dial(ctx, url, options)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := first.Read(ctx); err != nil {
		t.Fatalf("read first challenge: %v", err)
	}

	second, resp, err := websocket.Dial(ctx, url, options)
	if second != nil {
		second.CloseNow()
	}
	if err == nil {
		t.Fatal("second unauthenticated connection was accepted")
	}
	if resp == nil || resp.StatusCode != http.StatusServiceUnavailable {
		if resp == nil {
			t.Fatal("second connection has no HTTP response")
		}
		resp.Body.Close()
		t.Fatalf("second connection status = %d, want %d", resp.StatusCode, http.StatusServiceUnavailable)
	}
	resp.Body.Close()

	first.CloseNow()
	deadline := time.Now().Add(time.Second)
	for len(srv.pendingAuth) != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := len(srv.pendingAuth); got != 0 {
		t.Fatalf("pending authentication count = %d, want 0", got)
	}
	third, _, err := websocket.Dial(ctx, url, options)
	if err != nil {
		t.Fatalf("connect after slot release: %v", err)
	}
	third.CloseNow()
}

func TestRelayServerReplacesSameEndpointSession(t *testing.T) {
	srv := New()
	ts := httptest.NewServer(srv)
	defer ts.Close()
	u, err := netaddr.ParseRelayURL(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	secret, _ := key.GenerateSecretKey()
	first, err := relayclient.Connect(ctx, u, relayclient.Options{SecretKey: secret})
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := relayclient.Connect(ctx, u, relayclient.Options{SecretKey: secret})
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()

	status, err := first.Recv(ctx)
	if err != nil {
		t.Fatalf("receive replacement status: %v", err)
	}
	if status.Type != relayproto.FrameStatus || status.Status != relayproto.StatusSameEndpointIDConnected {
		t.Fatalf("replacement status = %+v", status)
	}
	if _, err := first.Recv(ctx); err == nil {
		t.Fatal("replaced connection remained open")
	}

	var ping [8]byte
	copy(ping[:], "new conn")
	if err := second.Send(ctx, relayproto.ClientToRelayMsg{Type: relayproto.FramePing, Ping: ping}); err != nil {
		t.Fatalf("send on replacement connection: %v", err)
	}
	pong, err := second.Recv(ctx)
	if err != nil {
		t.Fatalf("receive on replacement connection: %v", err)
	}
	if pong.Type != relayproto.FramePong || pong.Ping != ping {
		t.Fatalf("pong = %+v, want ping echo", pong)
	}
}

func TestRelayServerOutlivesHTTPDeadlines(t *testing.T) {
	srv := New()
	ts := httptest.NewUnstartedServer(srv)
	ts.Config.ReadTimeout = 20 * time.Millisecond
	ts.Config.WriteTimeout = 20 * time.Millisecond
	ts.Start()
	defer ts.Close()

	u, err := netaddr.ParseRelayURL(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	sk, _ := key.GenerateSecretKey()
	conn, err := relayclient.Connect(ctx, u, relayclient.Options{SecretKey: sk})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	time.Sleep(50 * time.Millisecond)
	var ping [8]byte
	copy(ping[:], "deadline")
	if err := conn.Send(ctx, relayproto.ClientToRelayMsg{Type: relayproto.FramePing, Ping: ping}); err != nil {
		t.Fatalf("send ping: %v", err)
	}
	msg, err := conn.Recv(ctx)
	if err != nil {
		t.Fatalf("receive pong: %v", err)
	}
	if msg.Type != relayproto.FramePong || msg.Ping != ping {
		t.Fatalf("pong = %+v, want ping echo", msg)
	}
}

func TestSessionQueueByteLimit(t *testing.T) {
	msg := relayproto.RelayToClientMsg{Type: relayproto.FrameStatus, Status: relayproto.StatusHealthy}
	n := int64(len(msg.AppendTo(nil)))
	sess := &session{
		send:           make(chan *[]byte, 2),
		maxQueuedBytes: n,
	}
	if !sess.enqueue(msg) {
		t.Fatal("first message was dropped")
	}
	if sess.enqueue(msg) {
		t.Fatal("message exceeding byte limit was queued")
	}
	if got := sess.queuedBytes.Load(); got != n {
		t.Fatalf("queued bytes = %d, want %d", got, n)
	}
	if got := len(sess.send); got != 1 {
		t.Fatalf("queue depth = %d, want 1", got)
	}
}

func TestByteLimiterHonorsContext(t *testing.T) {
	limiter := newByteLimiter(1, 1)
	if err := limiter.wait(context.Background(), 1); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := limiter.wait(ctx, 1); !errors.Is(err, context.Canceled) {
		t.Fatalf("wait error = %v, want %v", err, context.Canceled)
	}
}

func TestPingProbeReturns200(t *testing.T) {
	srv := New()
	ts := httptest.NewServer(srv)
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/ping")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("GET /ping = %d, want %d (Rust net-report probes require it)", resp.StatusCode, http.StatusOK)
	}
}

func TestUnroutableDatagramsAreCounted(t *testing.T) {
	srv := New()
	sk1, _ := key.GenerateSecretKey()
	sk2, _ := key.GenerateSecretKey()
	src := &session{id: sk1.Public().EndpointID()}

	// sk2 never connected, so there is no session to route to.
	srv.handleClientMsg(src, relayproto.ClientToRelayMsg{
		Type:          relayproto.FrameClientToRelayDatagram,
		DstEndpointID: sk2.Public().EndpointID(),
		Datagrams:     relayproto.DatagramsFromBytes([]byte("nobody home")),
	})
	snapshot := srv.Snapshot()
	if snapshot["datagrams_dropped"] != 1 || snapshot["datagrams_forwarded"] != 0 {
		t.Fatalf("Snapshot = %+v, want dropped=1 forwarded=0", snapshot)
	}
}

func TestDroppedDatagramsAreCounted(t *testing.T) {
	srv := New()
	sk1, _ := key.GenerateSecretKey()
	sk2, _ := key.GenerateSecretKey()
	src := &session{id: sk1.Public().EndpointID()}
	dst := &session{
		id:   sk2.Public().EndpointID(),
		send: make(chan *[]byte), // unbuffered and never drained: enqueue always fails
	}
	srv.register(dst)

	srv.handleClientMsg(src, relayproto.ClientToRelayMsg{
		Type:          relayproto.FrameClientToRelayDatagram,
		DstEndpointID: dst.id,
		Datagrams:     relayproto.DatagramsFromBytes([]byte("drop me")),
	})
	snapshot := srv.Snapshot()
	if snapshot["datagrams_dropped"] != 1 || snapshot["datagrams_forwarded"] != 0 {
		t.Fatalf("Snapshot = %+v, want dropped=1 forwarded=0", snapshot)
	}
}

func TestDepartureNoticeReachesOnlyPeersSentTo(t *testing.T) {
	newSession := func(id key.EndpointID) *session {
		return &session{id: id, send: make(chan *[]byte, 4), maxQueuedBytes: 1 << 20}
	}
	secret, _ := key.GenerateSecretKey()
	sentToKey, _ := key.GenerateSecretKey()
	quietKey, _ := key.GenerateSecretKey()

	srv := New()
	leaving := newSession(secret.Public().EndpointID())
	sentTo := newSession(sentToKey.Public().EndpointID())
	quiet := newSession(quietKey.Public().EndpointID())
	srv.register(leaving)
	srv.register(sentTo)
	srv.register(quiet)

	srv.handleClientMsg(leaving, relayproto.ClientToRelayMsg{
		Type:          relayproto.FrameClientToRelayDatagram,
		DstEndpointID: sentTo.id,
		Datagrams:     relayproto.DatagramsFromBytes([]byte("hello")),
	})
	<-sentTo.send // drain the forwarded datagram
	srv.unregister(leaving)

	tests := []struct {
		name string
		sess *session
		want bool
	}{
		{"peer sent to", sentTo, true},
		{"peer never sent to", quiet, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			select {
			case b := <-tt.sess.send:
				msg, err := relayproto.ParseRelayToClientMsg(*b, relayproto.ProtocolV2)
				if err != nil {
					t.Fatalf("parse queued frame: %v", err)
				}
				if !tt.want {
					t.Fatalf("queued %v for %s, want no departure notice", msg.Type, leaving.id)
				}
				if msg.Type != relayproto.FrameEndpointGone || !msg.EndpointGone.Equal(leaving.id) {
					t.Fatalf("queued %+v, want endpoint gone for %s", msg, leaving.id)
				}
			default:
				if tt.want {
					t.Fatalf("no departure notice for %s queued", leaving.id)
				}
			}
		})
	}
}

func TestSentToTableIsBounded(t *testing.T) {
	sess := &session{}
	var id key.EndpointID
	for range maxSentTo + 1 {
		secret, _ := key.GenerateSecretKey()
		id = secret.Public().EndpointID()
		sess.noteSentTo(id)
	}
	if got := len(sess.sentTo); got != 1 {
		t.Fatalf("table size = %d, want 1 (cleared at %d)", got, maxSentTo)
	}
	if !sess.sentTo[id] {
		t.Fatalf("destination recorded after the reset is missing")
	}
}

func TestRelayPathPrefixPreservation(t *testing.T) {
	for _, strip := range []string{"/prefix", "/prefix/"} {
		t.Run("strip="+strip, func(t *testing.T) {
			srv := New()
			mux := http.NewServeMux()
			mux.Handle("/prefix/", http.StripPrefix(strip, srv))
			ts := httptest.NewServer(mux)
			defer ts.Close()

			resp, err := http.Get(ts.URL + "/prefix/ping")
			if err != nil {
				t.Fatalf("GET /prefix/ping: %v", err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("GET /prefix/ping = %d, want %d", resp.StatusCode, http.StatusOK)
			}

			u, err := netaddr.ParseRelayURL(ts.URL + "/prefix")
			if err != nil {
				t.Fatalf("ParseRelayURL: %v", err)
			}
			sk, _ := key.GenerateSecretKey()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			c, err := relayclient.Connect(ctx, u, relayclient.Options{SecretKey: sk})
			if err != nil {
				t.Fatalf("Connect(%s): %v", u, err)
			}
			c.Close()
		})
	}
}

func TestHTTPAccessControlSendsEndpointIDAndLegacyNodeID(t *testing.T) {
	var allow atomic.Bool
	allow.Store(true)

	type seenReq struct {
		method     string
		endpointID string
		nodeID     string
		auth       string
	}
	seenCh := make(chan seenReq, 4)
	authSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenCh <- seenReq{
			method:     r.Method,
			endpointID: r.Header.Get(HeaderEndpointID),
			nodeID:     r.Header.Get(HeaderNodeID),
			auth:       r.Header.Get("Authorization"),
		}
		if allow.Load() {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("true"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("false"))
	}))
	defer authSrv.Close()

	for _, useTLS := range []bool{false, true} {
		name := "challenge-auth"
		if useTLS {
			name = "tls-key-material-auth"
		}
		t.Run(name, func(t *testing.T) {
			srv := NewWithOptions(WithAccessControl(HTTPAccessControl(authSrv.URL, "service-secret", authSrv.Client())))
			var ts *httptest.Server
			var opts relayclient.Options
			if useTLS {
				ts = httptest.NewTLSServer(srv)
				opts.TLSConfig = ts.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
			} else {
				ts = httptest.NewServer(srv)
			}
			defer ts.Close()

			u, err := netaddr.ParseRelayURL(ts.URL)
			if err != nil {
				t.Fatal(err)
			}
			sk, _ := key.GenerateSecretKey()
			opts.SecretKey = sk
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			allow.Store(true)
			c, err := relayclient.Connect(ctx, u, opts)
			if err != nil {
				t.Fatalf("Connect(allow): %v", err)
			}
			c.Close()

			got := <-seenCh
			wantID := sk.Public().EndpointID().String()
			if got.method != http.MethodPost {
				t.Errorf("auth method = %q, want POST", got.method)
			}
			if got.endpointID != wantID {
				t.Errorf("%s = %q, want %q", HeaderEndpointID, got.endpointID, wantID)
			}
			if got.nodeID != wantID {
				t.Errorf("%s = %q, want %q", HeaderNodeID, got.nodeID, wantID)
			}
			if got.auth != "Bearer service-secret" {
				t.Errorf("Authorization = %q, want %q", got.auth, "Bearer service-secret")
			}

			allow.Store(false)
			if c, err := relayclient.Connect(ctx, u, opts); err == nil {
				c.Close()
				t.Fatal("Connect(deny) succeeded, want ErrServerDeniedAuth")
			} else if !errors.Is(err, relayproto.ErrServerDeniedAuth) {
				t.Fatalf("Connect(deny) error = %v, want ErrServerDeniedAuth", err)
			}
			<-seenCh
		})
	}
}

func TestCaptivePortalGenerate204NonKeepAlive(t *testing.T) {
	srv := New()
	if srv.captivePortalTimeout != 30*time.Second {
		t.Fatalf("captivePortalTimeout = %v, want 30s", srv.captivePortalTimeout)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()

	req, err := http.NewRequest(http.MethodGet, ts.URL+"/generate_204", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Iroh-Challenge", "ts_relay.example")
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	if resp.StatusCode != http.StatusNoContent {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusNoContent)
	}
	if got := resp.Header.Get("X-Iroh-Response"); got != "response ts_relay.example" {
		t.Errorf("X-Iroh-Response = %q, want %q", got, "response ts_relay.example")
	}
	if !resp.Close {
		t.Error("resp.Close = false, want true (Connection: close / non-keepalive)")
	}
}

func TestEmptyDatagramDoesNotDisconnect(t *testing.T) {
	srv := New()
	ts := httptest.NewServer(srv)
	defer ts.Close()

	u, err := netaddr.ParseRelayURL(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	skA, _ := key.GenerateSecretKey()
	skB, _ := key.GenerateSecretKey()
	idA := skA.Public().EndpointID()
	idB := skB.Public().EndpointID()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	clientA, err := relayclient.Connect(ctx, u, relayclient.Options{SecretKey: skA})
	if err != nil {
		t.Fatalf("connect A: %v", err)
	}
	defer clientA.Close()
	clientB, err := relayclient.Connect(ctx, u, relayclient.Options{SecretKey: skB})
	if err != nil {
		t.Fatalf("connect B: %v", err)
	}
	defer clientB.Close()

	// Empty datagram A -> B must pass through without disconnecting either client.
	if err := clientA.Send(ctx, relayproto.ClientToRelayMsg{
		Type:          relayproto.FrameClientToRelayDatagram,
		DstEndpointID: idB,
		Datagrams:     relayproto.Datagrams{},
	}); err != nil {
		t.Fatalf("send empty A->B: %v", err)
	}
	got, err := clientB.Recv(ctx)
	if err != nil {
		t.Fatalf("recv empty at B: %v", err)
	}
	if !got.RemoteEndpointID.Equal(idA) || len(got.Datagrams.Contents) != 0 {
		t.Fatalf("B got %+v, want empty datagram from A", got)
	}
	got.Datagrams.Release()

	// Subsequent non-empty datagram confirms both connections remain usable.
	if err := clientA.Send(ctx, relayproto.ClientToRelayMsg{
		Type:          relayproto.FrameClientToRelayDatagram,
		DstEndpointID: idB,
		Datagrams:     relayproto.DatagramsFromBytes([]byte("still alive")),
	}); err != nil {
		t.Fatalf("send non-empty A->B: %v", err)
	}
	got, err = clientB.Recv(ctx)
	if err != nil {
		t.Fatalf("recv non-empty at B: %v", err)
	}
	defer got.Datagrams.Release()
	if string(got.Datagrams.Contents) != "still alive" {
		t.Fatalf("B got %q, want %q", got.Datagrams.Contents, "still alive")
	}
}

func TestOversizedPacketDroppedWithoutDisconnectingReceiver(t *testing.T) {
	srv := New()
	ts := httptest.NewServer(srv)
	defer ts.Close()

	u, err := netaddr.ParseRelayURL(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	skA, _ := key.GenerateSecretKey()
	skB, _ := key.GenerateSecretKey()
	idA := skA.Public().EndpointID()
	idB := skB.Public().EndpointID()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	clientB, err := relayclient.Connect(ctx, u, relayclient.Options{SecretKey: skB})
	if err != nil {
		t.Fatalf("connect B: %v", err)
	}
	defer clientB.Close()

	// Payload of MaxPacketSize bytes exceeds MaxPacketSize once the 32-byte
	// sender EndpointID and ECN byte are added.
	src := &session{id: idA}
	srv.handleClientMsg(src, relayproto.ClientToRelayMsg{
		Type:          relayproto.FrameClientToRelayDatagram,
		DstEndpointID: idB,
		Datagrams:     relayproto.Datagrams{Contents: make([]byte, relayproto.MaxPacketSize)},
	})
	if snap := srv.Snapshot(); snap["datagrams_dropped"] != 1 {
		t.Fatalf("datagrams_dropped = %d, want 1", snap["datagrams_dropped"])
	}

	// Receiver B must stay connected and receive the next valid packet.
	srv.handleClientMsg(src, relayproto.ClientToRelayMsg{
		Type:          relayproto.FrameClientToRelayDatagram,
		DstEndpointID: idB,
		Datagrams:     relayproto.DatagramsFromBytes([]byte("still here")),
	})
	got, err := clientB.Recv(ctx)
	if err != nil {
		t.Fatalf("recv after oversized drop: %v", err)
	}
	defer got.Datagrams.Release()
	if !got.RemoteEndpointID.Equal(idA) || string(got.Datagrams.Contents) != "still here" {
		t.Fatalf("B got %+v, want %q from A", got, "still here")
	}
}

func dialWSURL(httpURL string) string {
	return "ws" + strings.TrimPrefix(httpURL, "http") + "/relay"
}

func doV3Handshake(t *testing.T, ctx context.Context, conn *websocket.Conn, sk key.SecretKey, canonicalURL string) any {
	t.Helper()
	msgType, data, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("read challenge: %v", err)
	}
	if msgType != websocket.MessageBinary {
		t.Fatalf("challenge msgType = %v, want binary", msgType)
	}
	frame, err := relayproto.ParseHandshakeFrame(data)
	if err != nil {
		t.Fatalf("parse challenge: %v", err)
	}
	challenge, ok := frame.(*relayproto.ServerChallenge)
	if !ok {
		t.Fatalf("frame = %T, want *ServerChallenge", frame)
	}
	auth := relayproto.NewClientAuthBound(sk, challenge.Challenge, canonicalURL)
	if err := conn.Write(ctx, websocket.MessageBinary, auth.AppendTo(nil)); err != nil {
		t.Fatalf("write client auth: %v", err)
	}
	_, respData, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("read auth response: %v", err)
	}
	respFrame, err := relayproto.ParseHandshakeFrame(respData)
	if err != nil {
		t.Fatalf("parse auth response: %v", err)
	}
	return respFrame
}

func TestRelayServerV3URLBoundHandshake(t *testing.T) {
	u1, err := netaddr.ParseRelayURL("https://relay1.example.com")
	if err != nil {
		t.Fatal(err)
	}
	u2, err := netaddr.ParseRelayURL("https://relay2.example.com:8443/prefix/")
	if err != nil {
		t.Fatal(err)
	}
	canon1, ok := u1.SignatureCanonical()
	if !ok {
		t.Fatal("u1 has no canonical form")
	}
	canon2, ok := u2.SignatureCanonical()
	if !ok {
		t.Fatal("u2 has no canonical form")
	}

	srv := NewWithOptions(WithRelayURLs(u1, u2))
	ts := httptest.NewServer(srv)
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	t.Run("matching canonical URL succeeds", func(t *testing.T) {
		for _, canon := range []string{canon1, canon2} {
			conn, _, err := websocket.Dial(ctx, dialWSURL(ts.URL), &websocket.DialOptions{
				Subprotocols: relayproto.SupportedProtocolVersions(),
			})
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			defer conn.CloseNow()

			if got := conn.Subprotocol(); got != relay.ProtocolV3.WireString() {
				t.Fatalf("subprotocol = %q, want %q", got, relay.ProtocolV3.WireString())
			}
			sk, _ := key.GenerateSecretKey()
			resp := doV3Handshake(t, ctx, conn, sk, canon)
			if _, ok := resp.(*relayproto.ServerConfirmsAuth); !ok {
				t.Fatalf("auth response for %q = %T (%+v), want *ServerConfirmsAuth", canon, resp, resp)
			}
		}
	})

	t.Run("mismatched URL denied", func(t *testing.T) {
		conn, _, err := websocket.Dial(ctx, dialWSURL(ts.URL), &websocket.DialOptions{
			Subprotocols: []string{relay.ProtocolV3.WireString()},
		})
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer conn.CloseNow()

		sk, _ := key.GenerateSecretKey()
		resp := doV3Handshake(t, ctx, conn, sk, "https://wrong.example.com/")
		denied, ok := resp.(*relayproto.ServerDeniesAuth)
		if !ok {
			t.Fatalf("auth response = %T (%+v), want *ServerDeniesAuth", resp, resp)
		}
		if denied.Reason != "signature invalid" {
			t.Fatalf("deny reason = %q, want %q", denied.Reason, "signature invalid")
		}
	})

	t.Run("unbound v2 signature denied on v3", func(t *testing.T) {
		conn, _, err := websocket.Dial(ctx, dialWSURL(ts.URL), &websocket.DialOptions{
			Subprotocols: []string{relay.ProtocolV3.WireString()},
		})
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer conn.CloseNow()

		_, data, err := conn.Read(ctx)
		if err != nil {
			t.Fatalf("read challenge: %v", err)
		}
		frame, err := relayproto.ParseHandshakeFrame(data)
		if err != nil {
			t.Fatalf("parse challenge: %v", err)
		}
		challenge := frame.(*relayproto.ServerChallenge)
		sk, _ := key.GenerateSecretKey()
		auth := relayproto.NewClientAuth(sk, *challenge)
		if err := conn.Write(ctx, websocket.MessageBinary, auth.AppendTo(nil)); err != nil {
			t.Fatalf("write auth: %v", err)
		}
		_, respData, err := conn.Read(ctx)
		if err != nil {
			t.Fatalf("read deny: %v", err)
		}
		respFrame, err := relayproto.ParseHandshakeFrame(respData)
		if err != nil {
			t.Fatalf("parse deny: %v", err)
		}
		denied, ok := respFrame.(*relayproto.ServerDeniesAuth)
		if !ok || denied.Reason != "signature invalid" {
			t.Fatalf("resp = %T (%+v), want ServerDeniesAuth(signature invalid)", respFrame, respFrame)
		}
	})
}

func TestRelayServerDynamicSetRelayURLs(t *testing.T) {
	srv := New()
	ts := httptest.NewServer(srv)
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Without RelayURLs configured, server must not offer v3 and negotiates v2.
	conn1, _, err := websocket.Dial(ctx, dialWSURL(ts.URL), &websocket.DialOptions{
		Subprotocols: relayproto.SupportedProtocolVersions(),
	})
	if err != nil {
		t.Fatalf("dial without relay URLs: %v", err)
	}
	if got := conn1.Subprotocol(); got != relay.ProtocolV2.WireString() {
		conn1.CloseNow()
		t.Fatalf("subprotocol without relay URLs = %q, want %q", got, relay.ProtocolV2.WireString())
	}
	conn1.CloseNow()

	// Invalid URL returns an error and does not enable v3.
	if err := srv.SetRelayURLs(netaddr.RelayURL{}); !errors.Is(err, relayproto.ErrInvalidRelayURL) {
		t.Fatalf("SetRelayURLs(zero) = %v, want ErrInvalidRelayURL", err)
	}

	// Setting valid relay URLs at runtime enables v3 for subsequent connections.
	u, err := netaddr.ParseRelayURL(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	canon, ok := u.SignatureCanonical()
	if !ok {
		t.Fatal("ts.URL has no canonical form")
	}
	if err := srv.SetRelayURLs(u); err != nil {
		t.Fatalf("SetRelayURLs: %v", err)
	}

	conn2, _, err := websocket.Dial(ctx, dialWSURL(ts.URL), &websocket.DialOptions{
		Subprotocols: relayproto.SupportedProtocolVersions(),
	})
	if err != nil {
		t.Fatalf("dial after SetRelayURLs: %v", err)
	}
	defer conn2.CloseNow()
	if got := conn2.Subprotocol(); got != relay.ProtocolV3.WireString() {
		t.Fatalf("subprotocol after SetRelayURLs = %q, want %q", got, relay.ProtocolV3.WireString())
	}
	sk, _ := key.GenerateSecretKey()
	resp := doV3Handshake(t, ctx, conn2, sk, canon)
	if _, ok := resp.(*relayproto.ServerConfirmsAuth); !ok {
		t.Fatalf("v3 auth after SetRelayURLs = %T (%+v), want *ServerConfirmsAuth", resp, resp)
	}

	// Clearing relay URLs stops offering v3 again.
	if err := srv.SetRelayURLs(); err != nil {
		t.Fatalf("SetRelayURLs(): %v", err)
	}
	conn3, _, err := websocket.Dial(ctx, dialWSURL(ts.URL), &websocket.DialOptions{
		Subprotocols: relayproto.SupportedProtocolVersions(),
	})
	if err != nil {
		t.Fatalf("dial after clearing relay URLs: %v", err)
	}
	defer conn3.CloseNow()
	if got := conn3.Subprotocol(); got != relay.ProtocolV2.WireString() {
		t.Fatalf("subprotocol after clear = %q, want %q", got, relay.ProtocolV2.WireString())
	}
}

func TestRelayServerPreUpgradeHTTP426(t *testing.T) {
	u, err := netaddr.ParseRelayURL("https://relay.example.com")
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name              string
		opts              []Option
		clientSubprotos   []string
		wantOfferedHeader string
	}{
		{
			name:              "min v3 rejects v1",
			opts:              []Option{WithMinProtocolVersion(relay.ProtocolV3), WithRelayURLs(u)},
			clientSubprotos:   []string{relay.ProtocolV1.WireString()},
			wantOfferedHeader: "iroh-relay-v3",
		},
		{
			name:              "min v3 rejects missing subprotocol",
			opts:              []Option{WithMinProtocolVersion(relay.ProtocolV3), WithRelayURLs(u)},
			clientSubprotos:   nil,
			wantOfferedHeader: "iroh-relay-v3",
		},
		{
			name:              "min v3 without relay URLs rejects v3",
			opts:              []Option{WithMinProtocolVersion(relay.ProtocolV3)},
			clientSubprotos:   relayproto.SupportedProtocolVersions(),
			wantOfferedHeader: "",
		},
		{
			name:              "min v2 rejects v1",
			opts:              []Option{WithMinProtocolVersion(relay.ProtocolV2)},
			clientSubprotos:   []string{relay.ProtocolV1.WireString()},
			wantOfferedHeader: "iroh-relay-v2",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := NewWithOptions(tt.opts...)
			ts := httptest.NewServer(srv)
			defer ts.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			conn, resp, err := websocket.Dial(ctx, dialWSURL(ts.URL), &websocket.DialOptions{
				Subprotocols: tt.clientSubprotos,
			})
			if conn != nil {
				conn.CloseNow()
			}
			if err == nil {
				t.Fatal("dial succeeded, want HTTP 426 rejection")
			}
			if resp == nil {
				t.Fatalf("dial error = %v, want HTTP response", err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusUpgradeRequired {
				t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusUpgradeRequired)
			}
			if got := resp.Header.Get("Upgrade"); got != "websocket" {
				t.Errorf("Upgrade header = %q, want %q", got, "websocket")
			}
			if got := resp.Header.Get("Sec-WebSocket-Protocol"); got != tt.wantOfferedHeader {
				t.Errorf("Sec-WebSocket-Protocol = %q, want %q", got, tt.wantOfferedHeader)
			}
		})
	}
}

func TestRelayServerRejectsNonBinaryFrameDuringAuth(t *testing.T) {
	srv := New()
	ts := httptest.NewServer(srv)
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	conn, _, err := websocket.Dial(ctx, dialWSURL(ts.URL), &websocket.DialOptions{
		Subprotocols: relayproto.SupportedProtocolVersions(),
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.CloseNow()

	// Read challenge.
	if _, _, err := conn.Read(ctx); err != nil {
		t.Fatalf("read challenge: %v", err)
	}
	// Send a text frame instead of a binary frame.
	if err := conn.Write(ctx, websocket.MessageText, []byte("not binary")); err != nil {
		t.Fatalf("write text frame: %v", err)
	}
	// Server must close the connection rather than accepting the client.
	if _, _, err := conn.Read(ctx); err == nil {
		t.Fatal("connection remained open after non-binary auth frame")
	}
	if got := srv.Snapshot()["clients_accepted"]; got != 0 {
		t.Fatalf("clients_accepted = %d, want 0", got)
	}
}
