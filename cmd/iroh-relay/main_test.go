package main

import (
	"bytes"
	"context"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/tmc/go-iroh/internal/relayclient"
	"github.com/tmc/go-iroh/internal/relayproto"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
	"github.com/tmc/go-iroh/relay"
	"github.com/tmc/go-iroh/relayserver"
)

// TestServeRelaysAndHealth stands up the command's server on a real listener,
// checks the health endpoint, and round-trips a datagram between two relay
// clients through it — the self-host proof for deliverable 2.
func TestServeRelaysAndHealth(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	logger := log.New(io.Discard, "", 0)

	done := make(chan error, 1)
	go func() { done <- serve(ctx, ln, logger, time.Second) }()

	base := "http://" + ln.Addr().String()

	// Health endpoint is up.
	resp, err := http.Get(base + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "ok\n" {
		t.Fatalf("/healthz = %d %q, want 200 \"ok\\n\"", resp.StatusCode, body)
	}

	// Net-report probe endpoint answers 200 (Rust clients require it before
	// selecting a home relay).
	resp, err = http.Get(base + "/ping")
	if err != nil {
		t.Fatalf("GET /ping: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/ping = %d, want 200", resp.StatusCode)
	}

	// Two endpoints connect through the relay and a datagram round-trips.
	u, err := netaddr.ParseRelayURL(base)
	if err != nil {
		t.Fatal(err)
	}
	// Connecting and the round trip get separate budgets, so a slow dial
	// cannot spend the deadline the forwarding assertion is waiting on and
	// report itself as a forwarding failure.
	dialCtx, dialCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer dialCancel()

	sk1, _ := key.GenerateSecretKey()
	c1, err := relayclient.Connect(dialCtx, u, relayclient.Options{SecretKey: sk1})
	if err != nil {
		t.Fatalf("connect c1: %v", err)
	}
	defer c1.Close()

	sk2, _ := key.GenerateSecretKey()
	c2, err := relayclient.Connect(dialCtx, u, relayclient.Options{SecretKey: sk2})
	if err != nil {
		t.Fatalf("connect c2: %v", err)
	}
	defer c2.Close()

	cctx, ccancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer ccancel()

	payload := []byte("self-hosted relay works")
	if err := c1.Send(cctx, relayproto.ClientToRelayMsg{
		Type:          relayproto.FrameClientToRelayDatagram,
		DstEndpointID: sk2.Public().EndpointID(),
		Datagrams:     relayproto.DatagramsFromBytes(payload),
	}); err != nil {
		t.Fatalf("send datagram: %v", err)
	}
	got, err := c2.Recv(cctx)
	if err != nil {
		t.Fatalf("recv forwarded datagram: %v", err)
	}
	if string(got.Datagrams.Contents) != string(payload) {
		t.Fatalf("datagram = %q, want %q", got.Datagrams.Contents, payload)
	}

	// Graceful shutdown returns without error.
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve returned %v, want nil on graceful shutdown", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("serve did not return after shutdown")
	}
}

// TestRunRejectsExtraArgs is a small guard on argument handling.
func TestRunRejectsExtraArgs(t *testing.T) {
	var buf bytes.Buffer
	if err := run([]string{"unexpected"}, &buf); err == nil {
		t.Fatal("run with extra arg = nil, want error")
	}
}

func TestRunRejectsPprofAddressInUse(t *testing.T) {
	pprofListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pprofListener.Close()

	var logOut bytes.Buffer
	err = run([]string{
		"-addr=127.0.0.1:0",
		"-pprof-addr=" + pprofListener.Addr().String(),
	}, &logOut)
	if err == nil {
		t.Fatal("run succeeded with pprof address in use")
	}
	if !strings.Contains(err.Error(), "pprof listener") {
		t.Fatalf("run error = %q, want pprof listener context", err)
	}
}

func TestHTTPServerTimeouts(t *testing.T) {
	srv := newHTTPServer(http.NotFoundHandler())
	if srv.ReadHeaderTimeout != httpReadHeaderTimeout {
		t.Fatalf("ReadHeaderTimeout = %v, want %v", srv.ReadHeaderTimeout, httpReadHeaderTimeout)
	}
	if srv.ReadTimeout != httpReadTimeout {
		t.Fatalf("ReadTimeout = %v, want %v", srv.ReadTimeout, httpReadTimeout)
	}
	if srv.WriteTimeout != httpWriteTimeout {
		t.Fatalf("WriteTimeout = %v, want %v", srv.WriteTimeout, httpWriteTimeout)
	}
	if srv.IdleTimeout != httpIdleTimeout {
		t.Fatalf("IdleTimeout = %v, want %v", srv.IdleTimeout, httpIdleTimeout)
	}
}

func TestRunRelayURLAndMinProtocolValidation(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{
			name:    "v3 without relay-url fails fast",
			args:    []string{"-addr=127.0.0.1:0", "-min-protocol-version=v3"},
			wantErr: "requires at least one -relay-url",
		},
		{
			name:    "unknown min-protocol-version",
			args:    []string{"-addr=127.0.0.1:0", "-min-protocol-version=v99"},
			wantErr: "invalid -min-protocol-version",
		},
		{
			name:    "unparseable relay-url",
			args:    []string{"-addr=127.0.0.1:0", "-relay-url=://bad"},
			wantErr: "invalid -relay-url",
		},
		{
			name:    "empty relay-url",
			args:    []string{"-addr=127.0.0.1:0", "-relay-url="},
			wantErr: "empty relay URL",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			err := run(tt.args, &buf)
			if err == nil {
				t.Fatalf("run(%v) = nil, want error containing %q", tt.args, tt.wantErr)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("run(%v) error = %q, want substring %q", tt.args, err.Error(), tt.wantErr)
			}
		})
	}
}

func TestRelayURLListFlag(t *testing.T) {
	var f relayURLListFlag
	if err := f.Set("https://a.example.com, https://b.example.com"); err != nil {
		t.Fatalf("Set comma list: %v", err)
	}
	if err := f.Set("https://c.example.com"); err != nil {
		t.Fatalf("Set repeated: %v", err)
	}
	want := []string{"https://a.example.com", "https://b.example.com", "https://c.example.com"}
	if len(f) != len(want) {
		t.Fatalf("got %v, want %v", f, want)
	}
	for i := range want {
		if f[i] != want[i] {
			t.Errorf("f[%d] = %q, want %q", i, f[i], want[i])
		}
	}
}

func TestServeWithV3Options(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	base := "http://" + ln.Addr().String()
	u, err := netaddr.ParseRelayURL(base)
	if err != nil {
		t.Fatal(err)
	}
	canon, ok := u.SignatureCanonical()
	if !ok {
		t.Fatal("relay URL has no canonical form")
	}

	ctx, cancel := context.WithCancel(context.Background())
	logger := log.New(io.Discard, "", 0)
	done := make(chan error, 1)
	go func() {
		done <- serve(ctx, ln, logger, time.Second,
			relayserver.WithMinProtocolVersion(relay.ProtocolV3),
			relayserver.WithRelayURLs(u),
		)
	}()
	defer func() {
		cancel()
		<-done
	}()

	wsURL := "ws://" + ln.Addr().String() + "/relay"
	dialCtx, dialCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer dialCancel()

	// v1 client is rejected with HTTP 426.
	if c, resp, err := websocket.Dial(dialCtx, wsURL, &websocket.DialOptions{
		Subprotocols: []string{relay.ProtocolV1.WireString()},
	}); err == nil {
		c.CloseNow()
		t.Fatal("v1 client succeeded against v3-only server")
	} else if resp == nil || resp.StatusCode != http.StatusUpgradeRequired {
		t.Fatalf("v1 client resp = %v (err=%v), want 426", resp, err)
	} else {
		resp.Body.Close()
	}

	// v3 client completes URL-bound handshake.
	conn, _, err := websocket.Dial(dialCtx, wsURL, &websocket.DialOptions{
		Subprotocols: relayproto.SupportedProtocolVersions(),
	})
	if err != nil {
		t.Fatalf("v3 dial: %v", err)
	}
	defer conn.CloseNow()
	if got := conn.Subprotocol(); got != relay.ProtocolV3.WireString() {
		t.Fatalf("subprotocol = %q, want %q", got, relay.ProtocolV3.WireString())
	}
	_, data, err := conn.Read(dialCtx)
	if err != nil {
		t.Fatalf("read challenge: %v", err)
	}
	frame, err := relayproto.ParseHandshakeFrame(data)
	if err != nil {
		t.Fatalf("parse challenge: %v", err)
	}
	challenge := frame.(*relayproto.ServerChallenge)
	sk, _ := key.GenerateSecretKey()
	auth := relayproto.NewClientAuthBound(sk, challenge.Challenge, canon)
	if err := conn.Write(dialCtx, websocket.MessageBinary, auth.AppendTo(nil)); err != nil {
		t.Fatalf("write auth: %v", err)
	}
	_, respData, err := conn.Read(dialCtx)
	if err != nil {
		t.Fatalf("read confirm: %v", err)
	}
	respFrame, err := relayproto.ParseHandshakeFrame(respData)
	if err != nil {
		t.Fatalf("parse confirm: %v", err)
	}
	if _, ok := respFrame.(*relayproto.ServerConfirmsAuth); !ok {
		t.Fatalf("resp = %T (%+v), want *ServerConfirmsAuth", respFrame, respFrame)
	}
}
