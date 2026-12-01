package iroh

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/tmc/go-iroh/internal/netreport"
	"github.com/tmc/go-iroh/internal/socket"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
	"github.com/tmc/go-iroh/relay"
)

// pathLog is a PathFilter that records what it was asked.
type pathLog struct {
	mu    sync.Mutex
	allow func(netaddr.TransportAddr) bool
	seen  []netaddr.TransportAddr
	ids   []key.EndpointID
}

func (l *pathLog) filter(remote key.EndpointID, addr netaddr.TransportAddr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.seen = append(l.seen, addr)
	l.ids = append(l.ids, remote)
	return l.allow(addr)
}

func (l *pathLog) saw(want netaddr.TransportAddr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, a := range l.seen {
		if a.Compare(want) == 0 {
			return true
		}
	}
	return false
}

func allowIP(ip string) func(netaddr.TransportAddr) bool {
	want := netip.MustParseAddr(ip)
	return func(a netaddr.TransportAddr) bool {
		ipa, ok := a.(netaddr.IPAddr)
		return ok && ipa.Addr.Addr() == want
	}
}

func allowRelayOnly(a netaddr.TransportAddr) bool {
	_, ok := a.(netaddr.RelayAddr)
	return ok
}

// TestPathFilterFirstPath checks that the server refuses a connection whose
// first path the filter refuses, and accepts it when the filter allows it.
func TestPathFilterFirstPath(t *testing.T) {
	tests := []struct {
		name    string
		allowed string
		wantErr error
	}{
		{name: "refused", allowed: "127.0.0.2", wantErr: ErrPathRefused},
		{name: "allowed", allowed: "127.0.0.1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			const alpn = "iroh-pathfilter/0"
			log := &pathLog{allow: allowIP(tt.allowed)}
			server, err := Bind(ctx, WithALPNs(alpn), WithBindAddr(netip.MustParseAddrPort("127.0.0.1:0")), WithPathFilter(log.filter))
			if err != nil {
				t.Fatal(err)
			}
			defer server.Shutdown(context.Background())
			client, err := Bind(ctx, WithBindAddr(netip.MustParseAddrPort("127.0.0.1:0")))
			if err != nil {
				t.Fatal(err)
			}
			defer client.Shutdown(context.Background())

			accepted := make(chan error, 1)
			go func() {
				conn, err := server.Accept(ctx)
				if err == nil {
					conn.CloseWithError(0, "")
				}
				accepted <- err
			}()
			conn, err := client.Connect(ctx, netaddr.NewEndpointAddr(server.ID()).WithIP(server.LocalAddr()), alpn)
			if err == nil {
				defer conn.CloseWithError(0, "")
			}
			err = <-accepted
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("server Accept err = %v, want %v", err, tt.wantErr)
			}
			if want := (netaddr.IPAddr{Addr: client.LocalAddr()}); !log.saw(want) {
				t.Fatalf("filter saw %v, want %v", log.seen, want)
			}
			if !log.ids[0].Equal(client.ID()) {
				t.Fatalf("filter remote = %v, want client %v", log.ids[0], client.ID())
			}
		})
	}
}

// TestPathFilterDialTarget checks that a client never dials a refused target:
// Connect fails with ErrPathRefused and the server sees no handshake.
func TestPathFilterDialTarget(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	const alpn = "iroh-pathfilter/0"
	server, err := Bind(ctx, WithALPNs(alpn), WithBindAddr(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	defer server.Shutdown(context.Background())
	log := &pathLog{allow: allowIP("127.0.0.2")}
	client, err := Bind(ctx, WithBindAddr(netip.MustParseAddrPort("127.0.0.1:0")), WithPathFilter(log.filter))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Shutdown(context.Background())

	accepted := make(chan error, 1)
	acceptCtx, acceptCancel := context.WithTimeout(ctx, time.Second)
	defer acceptCancel()
	go func() {
		conn, err := server.Accept(acceptCtx)
		if err == nil {
			conn.CloseWithError(0, "")
		}
		accepted <- err
	}()
	_, err = client.Connect(ctx, netaddr.NewEndpointAddr(server.ID()).WithIP(server.LocalAddr()), alpn)
	if !errors.Is(err, ErrPathRefused) {
		t.Fatalf("Connect err = %v, want ErrPathRefused", err)
	}
	if err := <-accepted; !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("server Accept err = %v, want no connection (deadline exceeded)", err)
	}
	if want := (netaddr.IPAddr{Addr: server.LocalAddr()}); !log.saw(want) {
		t.Fatalf("filter saw %v, want %v", log.seen, want)
	}
}

// TestPathFilterQNTPath connects over a relay and lets NAT traversal find a
// direct path. A client that refuses direct paths never opens one and stays
// on the relay; one that allows them opens and selects it.
func TestPathFilterQNTPath(t *testing.T) {
	for _, allowDirect := range []bool{false, true} {
		name := "refused"
		if allowDirect {
			name = "allowed"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()

			relayServer := newEchoRelayServer(t)
			relayURL := relayServer.url(t)
			mode := relay.ModeCustom(relay.MapFromURLs(relayURL))
			const alpn = "iroh-pathfilter-qnt/0"
			server, err := Bind(ctx, WithALPNs(alpn), WithRelayMode(mode))
			if err != nil {
				t.Fatal(err)
			}
			defer server.Shutdown(context.Background())
			log := &pathLog{allow: allowRelayOnly}
			if allowDirect {
				log.allow = func(netaddr.TransportAddr) bool { return true }
			}
			client, err := Bind(ctx, WithRelayMode(mode), WithPathFilter(log.filter))
			if err != nil {
				t.Fatal(err)
			}
			defer client.Shutdown(context.Background())
			if err := server.Online(ctx); err != nil {
				t.Fatal(err)
			}
			if err := client.Online(ctx); err != nil {
				t.Fatal(err)
			}
			serverQAD := loopbackQADCandidate(server)
			server.applyNetReport(netreport.Report{GlobalV6: serverQAD})
			client.applyNetReport(netreport.Report{GlobalV6: loopbackQADCandidate(client)})

			accepted := make(chan *Conn, 1)
			go func() {
				conn, _ := server.Accept(ctx)
				accepted <- conn
			}()
			conn, err := client.Connect(ctx, netaddr.NewEndpointAddr(server.ID()).WithRelayURL(relayURL), alpn)
			if err != nil {
				t.Fatalf("relay Connect: %v", err)
			}
			defer conn.CloseWithError(0, "")
			serverConn := <-accepted
			if serverConn == nil {
				t.Fatal("server Accept failed")
			}
			defer serverConn.CloseWithError(0, "")

			clientActor := client.remotes.Actor(server.ID())
			waitForSelectedPath(t, ctx, clientActor, socket.RelayAddr(relayURL, server.ID()))
			waitForConnNATAddress(t, ctx, conn.qc, serverQAD)
			if err := clientActor.TriggerHolepunch(); err != nil {
				t.Fatalf("TriggerHolepunch: %v", err)
			}
			if allowDirect {
				waitForQNTRoutePath(t, ctx, conn.qc, serverQAD)
				waitForSelectedPath(t, ctx, clientActor, socket.IPAddr(serverQAD))
				return
			}

			deadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) {
				for _, p := range conn.qc.Paths() {
					if p.ID != 0 && p.RemoteAddr == serverQAD {
						t.Fatalf("client opened path %d to refused %v (validated=%v)", p.ID, serverQAD, p.Validated)
					}
				}
				time.Sleep(20 * time.Millisecond)
			}
			if !log.saw(netaddr.IPAddr{Addr: serverQAD}) {
				t.Fatalf("filter never asked about %v; NAT traversal did not reach it (saw %v)", serverQAD, log.seen)
			}
			for _, p := range serverConn.qc.Paths() {
				if p.ID != 0 && p.Validated {
					t.Fatalf("server validated path %d to %v", p.ID, p.RemoteAddr)
				}
			}
			if sel, ok := clientActor.SelectedPath(); !ok || sel.Kind() != socket.AddrRelay {
				t.Fatalf("selected path = %v, %v; want the relay", sel, ok)
			}
			const msg = "still-on-relay"
			if err := conn.SendDatagram([]byte(msg)); err != nil {
				t.Fatalf("SendDatagram: %v", err)
			}
			got, err := serverConn.ReadDatagram(ctx)
			if err != nil || string(got) != msg {
				t.Fatalf("server ReadDatagram = %q, %v; want %q", got, err, msg)
			}
		})
	}
}

// TestPathFilterSeesUnmappedIPv4 checks that a dual-stack server's filter sees
// an IPv4 client as a plain IPv4 address, not an IPv4-mapped IPv6 one.
func TestPathFilterSeesUnmappedIPv4(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	const alpn = "iroh-pathfilter/0"
	log := &pathLog{allow: allowIP("127.0.0.1")}
	server, err := Bind(ctx, WithALPNs(alpn), WithPathFilter(log.filter))
	if err != nil {
		t.Fatal(err)
	}
	defer server.Shutdown(context.Background())
	client, err := Bind(ctx, WithBindAddr(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Shutdown(context.Background())
	accepted := make(chan error, 1)
	go func() {
		conn, err := server.Accept(ctx)
		if err == nil {
			conn.CloseWithError(0, "")
		}
		accepted <- err
	}()
	target := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), server.LocalAddr().Port())
	conn, err := client.Connect(ctx, netaddr.NewEndpointAddr(server.ID()).WithIP(target), alpn)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer conn.CloseWithError(0, "")
	if err := <-accepted; err != nil {
		t.Fatalf("server Accept: %v (filter saw %v)", err, log.seen)
	}
	if want := (netaddr.IPAddr{Addr: client.LocalAddr()}); !log.saw(want) {
		t.Fatalf("filter saw %v, want %v", log.seen, want)
	}
}
