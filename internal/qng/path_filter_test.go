package quic

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tmc/go-iroh/internal/qng/internal/monotime"
	"github.com/tmc/go-iroh/internal/qng/internal/qerr"
	"github.com/tmc/go-iroh/internal/qng/internal/wire"
)

// writeRecorder counts the datagrams a packet conn writes to each address.
type writeRecorder struct {
	net.PacketConn
	mu     sync.Mutex
	writes map[netip.AddrPort]int
}

func (w *writeRecorder) WriteTo(p []byte, addr net.Addr) (int, error) {
	w.mu.Lock()
	if w.writes == nil {
		w.writes = make(map[netip.AddrPort]int)
	}
	w.writes[packetSourceAddrPort(addr)]++
	w.mu.Unlock()
	return w.PacketConn.WriteTo(p, addr)
}

func (w *writeRecorder) count(addr net.Addr) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.writes[packetSourceAddrPort(addr)]
}

// rebindConn sends through alt once rebound is set, as a client behind a NAT
// that changed its mapping. It keeps reading on the original socket.
type rebindConn struct {
	net.PacketConn
	alt     net.PacketConn
	rebound atomic.Bool
}

func (r *rebindConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if r.rebound.Load() {
		return r.alt.WriteTo(p, addr)
	}
	return r.PacketConn.WriteTo(p, addr)
}

// filterLog records the addresses a path filter was asked about.
type filterLog struct {
	mu   sync.Mutex
	seen []netip.AddrPort
}

func (l *filterLog) filter(allow func(netip.AddrPort) bool) func(net.Addr) bool {
	return func(addr net.Addr) bool {
		ap := packetSourceAddrPort(addr)
		l.mu.Lock()
		l.seen = append(l.seen, ap)
		l.mu.Unlock()
		return allow(ap)
	}
}

func (l *filterLog) saw(addr net.Addr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	want := packetSourceAddrPort(addr)
	for _, a := range l.seen {
		if a == want {
			return true
		}
	}
	return false
}

func listenLoopback(t *testing.T) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// pathFilterPair connects a client over clientPC to a server over serverPC,
// whose config sets RequirePathFilter, and completes one stream round trip.
func pathFilterPair(t *testing.T, serverPC, clientPC net.PacketConn, serverCfg *Config) (client, server *Conn) {
	t.Helper()
	serverTLS, clientTLS, _, _, _, _ := multipathTLSConfigs(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	serverTr := &Transport{Conn: serverPC, ConnectionIDLength: 8}
	t.Cleanup(func() { serverTr.Close() })
	ln, err := serverTr.Listen(serverTLS, serverCfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	accepted := make(chan *Conn, 1)
	go func() {
		c, err := ln.Accept(ctx)
		if err != nil {
			accepted <- nil
			return
		}
		accepted <- c
	}()

	clientTr := &Transport{Conn: clientPC, ConnectionIDLength: 8}
	t.Cleanup(func() { clientTr.Close() })
	client, err = clientTr.Dial(ctx, ln.Addr(), clientTLS, &Config{})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { client.CloseWithError(0, "") })
	server = <-accepted
	if server == nil {
		t.Fatal("accept failed")
	}
	t.Cleanup(func() { server.CloseWithError(0, "") })
	roundTrip(t, client, server)
	return client, server
}

// roundTrip sends one message from client to server on a new stream.
func roundTrip(t *testing.T, client, server *Conn) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	str, err := client.OpenStreamSync(ctx)
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	if _, err := str.Write([]byte("ping")); err != nil {
		t.Fatalf("write: %v", err)
	}
	str.Close()
	sstr, err := server.AcceptStream(ctx)
	if err != nil {
		t.Fatalf("accept stream: %v", err)
	}
	got, err := io.ReadAll(sstr)
	if err != nil || string(got) != "ping" {
		t.Fatalf("server read %q, %v; want ping", got, err)
	}
}

// TestPathFilterRefusesMigration migrates the client to a second socket with
// Conn.AddPath. A refused address never gets a reply from the server, so the
// path never validates and the server keeps the old path; an allowed one
// validates and the server switches to it.
func TestPathFilterRefusesMigration(t *testing.T) {
	for _, allowNew := range []bool{false, true} {
		name := "refused"
		if allowNew {
			name = "allowed"
		}
		t.Run(name, func(t *testing.T) {
			serverUDP := listenLoopback(t)
			serverPC := &writeRecorder{PacketConn: serverUDP}
			clientUDP := listenLoopback(t)
			client, server := pathFilterPair(t, serverPC, clientUDP, &Config{RequirePathFilter: true})

			newUDP := listenLoopback(t)
			newAddr := newUDP.LocalAddr()
			var log filterLog
			server.SetPathFilter(log.filter(func(ap netip.AddrPort) bool {
				return allowNew || ap != packetSourceAddrPort(newAddr)
			}))

			path, err := client.AddPath(&Transport{Conn: newUDP, ConnectionIDLength: 8})
			if err != nil {
				t.Fatalf("AddPath: %v", err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			probeErr := path.Probe(ctx)
			cancel()

			if !log.saw(newAddr) {
				t.Fatalf("filter never asked about %v; harness did not reach the server from the new address", newAddr)
			}
			if !allowNew {
				if probeErr == nil {
					t.Fatal("Probe of refused path succeeded")
				}
				if n := serverPC.count(newAddr); n != 0 {
					t.Fatalf("server wrote %d datagrams to refused %v, want 0", n, newAddr)
				}
				if got := server.RemoteAddr(); !addrsEqual(got, clientUDP.LocalAddr()) {
					t.Fatalf("server remote = %v, want old path %v", got, clientUDP.LocalAddr())
				}
				roundTrip(t, client, server)
				return
			}
			if probeErr != nil {
				t.Fatalf("Probe of allowed path: %v", probeErr)
			}
			if err := path.Switch(); err != nil {
				t.Fatalf("Switch: %v", err)
			}
			roundTrip(t, client, server)
			deadline := time.Now().Add(5 * time.Second)
			for !addrsEqual(server.RemoteAddr(), newAddr) {
				if time.Now().After(deadline) {
					t.Fatalf("server remote = %v, want migrated %v", server.RemoteAddr(), newAddr)
				}
				time.Sleep(10 * time.Millisecond)
			}
		})
	}
}

// TestPathFilterRebindClosesWithNoViablePath rebinds the client to a new
// source address. When the filter refuses it, the server's only allowed path
// goes silent while the client keeps sending from the refused address, so the
// connection closes with NO_VIABLE_PATH. When the filter allows it, the
// connection keeps running.
func TestPathFilterRebindClosesWithNoViablePath(t *testing.T) {
	const idle = 300 * time.Millisecond
	for _, allowNew := range []bool{false, true} {
		name := "refused"
		if allowNew {
			name = "allowed"
		}
		t.Run(name, func(t *testing.T) {
			serverUDP := listenLoopback(t)
			clientUDP := listenLoopback(t)
			alt := listenLoopback(t)
			clientPC := &rebindConn{PacketConn: clientUDP, alt: alt}
			client, server := pathFilterPair(t, serverUDP, clientPC, &Config{RequirePathFilter: true, MaxIdleTimeout: idle})

			var log filterLog
			server.SetPathFilter(log.filter(func(ap netip.AddrPort) bool {
				return allowNew || ap != packetSourceAddrPort(alt.LocalAddr())
			}))
			clientPC.rebound.Store(true)

			// Keep the client sending from the new address.
			stop := make(chan struct{})
			defer close(stop)
			str, err := client.OpenUniStream()
			if err != nil {
				t.Fatal(err)
			}
			go func() {
				for {
					select {
					case <-stop:
						return
					case <-time.After(20 * time.Millisecond):
					}
					if _, err := str.Write([]byte("x")); err != nil {
						return
					}
				}
			}()

			select {
			case <-server.Context().Done():
			case <-time.After(10 * idle):
			}
			if !log.saw(alt.LocalAddr()) {
				t.Fatalf("filter never asked about %v", alt.LocalAddr())
			}
			err = context.Cause(server.Context())
			if allowNew {
				if err != nil {
					t.Fatalf("allowed rebind closed the connection: %v", err)
				}
				return
			}
			var te *TransportError
			if !errors.As(err, &te) || te.ErrorCode != qerr.NoViablePathError || te.Remote {
				t.Fatalf("server closed with %v, want local NO_VIABLE_PATH", err)
			}
		})
	}
}

func TestQNTNextProbeFrameSkipsRefused(t *testing.T) {
	refused := netip.MustParseAddrPort("198.51.100.1:1001")
	allowed := netip.MustParseAddrPort("198.51.100.2:1002")
	tests := []struct {
		name      string
		install   bool
		wantProbe []netip.AddrPort
	}{
		{name: "filter", install: true, wantProbe: []netip.AddrPort{allowed}},
		{name: "not installed", install: false, wantProbe: nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newNegotiatedQNTConn(8, 16)
			c.config.RequirePathFilter = true
			if tt.install {
				c.SetPathFilter(func(addr net.Addr) bool { return packetSourceAddrPort(addr) != refused })
			}
			if err := c.AddNATTraversalAddress(netip.MustParseAddrPort("192.0.2.1:1234")); err != nil {
				t.Fatal(err)
			}
			for i, a := range []netip.AddrPort{refused, allowed} {
				if err := c.addRemoteNATTraversalAddressFrame(&wire.AddAddressFrame{SeqNo: uint64(i + 1), Addr: a.Addr(), Port: a.Port()}); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := c.InitiateNATTraversalRound(context.Background()); err != nil {
				t.Fatal(err)
			}
			var got []netip.AddrPort
			for {
				remote, _, ok, err := c.qntNextProbeFrame()
				if err != nil {
					t.Fatal(err)
				}
				if !ok {
					break
				}
				got = append(got, remote)
			}
			if len(got) != len(tt.wantProbe) || (len(got) > 0 && got[0] != tt.wantProbe[0]) {
				t.Fatalf("probed %v, want %v", got, tt.wantProbe)
			}
			if n := len(c.qntLocalState().sentProbes); n != len(tt.wantProbe) {
				t.Fatalf("recorded %d sent probes, want %d", n, len(tt.wantProbe))
			}
		})
	}
}

func TestQNTNextProbeFrameNoFilter(t *testing.T) {
	c := newNegotiatedQNTConn(8, 16)
	remote := netip.MustParseAddrPort("198.51.100.1:1001")
	if err := c.AddNATTraversalAddress(netip.MustParseAddrPort("192.0.2.1:1234")); err != nil {
		t.Fatal(err)
	}
	if err := c.addRemoteNATTraversalAddressFrame(&wire.AddAddressFrame{SeqNo: 1, Addr: remote.Addr(), Port: remote.Port()}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.InitiateNATTraversalRound(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got, _, ok, err := c.qntNextProbeFrame(); err != nil || !ok || got != remote {
		t.Fatalf("qntNextProbeFrame = %v, %v, %v; want %v", got, ok, err, remote)
	}
}

func benchPathFilterConn(b *testing.B, require bool) (*Conn, net.Addr) {
	current := &net.UDPAddr{IP: net.IPv6loopback, Port: 4000}
	c := &Conn{config: &Config{RequirePathFilter: require}}
	c.conn = remoteOnlySendConn{remote: current}
	if require {
		c.SetPathFilter(func(net.Addr) bool { return true })
	}
	return c, current
}

func BenchmarkPathFilter(b *testing.B) {
	current := &net.UDPAddr{IP: net.IPv6loopback, Port: 4000}
	other := &net.UDPAddr{IP: net.IPv6loopback, Port: 4001}
	now := monotime.Now()
	b.Run("unset", func(b *testing.B) {
		c, _ := benchPathFilterConn(b, false)
		for b.Loop() {
			if c.config.RequirePathFilter && c.refusePacketPath(other, now) {
				b.Fatal("refused")
			}
		}
	})
	b.Run("set/current", func(b *testing.B) {
		c, _ := benchPathFilterConn(b, true)
		for b.Loop() {
			if c.config.RequirePathFilter && c.refusePacketPath(current, now) {
				b.Fatal("refused")
			}
		}
	})
	b.Run("set/cached", func(b *testing.B) {
		c, _ := benchPathFilterConn(b, true)
		for b.Loop() {
			if c.config.RequirePathFilter && c.refusePacketPath(other, now) {
				b.Fatal("refused")
			}
		}
	})
	b.Run("set/miss", func(b *testing.B) {
		c, _ := benchPathFilterConn(b, true)
		for b.Loop() {
			c.pathVerdicts = c.pathVerdicts[:0]
			if c.config.RequirePathFilter && c.refusePacketPath(other, now) {
				b.Fatal("refused")
			}
		}
	})
}

// remoteOnlySendConn is a sendConn that only reports its remote address.
type remoteOnlySendConn struct {
	sendConn
	remote net.Addr
}

func (c remoteOnlySendConn) RemoteAddr() net.Addr { return c.remote }
