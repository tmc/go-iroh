package gossip

import (
	"context"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/tmc/go-iroh/internal/gossipproto"
	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/netaddr"
	"github.com/tmc/go-iroh/relay"
)

func bindTestGossipEndpoint(t *testing.T, ctx context.Context, relayURL *netaddr.RelayURL) *iroh.Endpoint {
	t.Helper()
	var (
		ep  *iroh.Endpoint
		err error
	)
	if relayURL != nil {
		ep, err = iroh.Bind(ctx,
			iroh.WithoutIPTransports(),
			iroh.WithoutNetReport(),
			iroh.WithRelayMode(relay.ModeCustom(relay.MapFromURLs(*relayURL))),
			iroh.WithALPNs(ALPN),
		)
	} else {
		ep, err = iroh.Bind(ctx,
			iroh.WithBindAddr(netip.MustParseAddrPort("127.0.0.1:0")),
			iroh.WithRelayMode(relay.ModeDisabled()),
			iroh.WithoutNetReport(),
			iroh.WithALPNs(ALPN),
		)
	}
	if err != nil {
		t.Fatalf("bind endpoint: %v", err)
	}
	t.Cleanup(func() { _ = ep.Shutdown(context.Background()) })
	if relayURL != nil {
		if err := ep.Online(ctx); err != nil {
			t.Fatalf("Online: %v", err)
		}
	}
	return ep
}

func runAcceptRedialCheck(t *testing.T, viaRelay bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	var relayURL *netaddr.RelayURL
	if viaRelay {
		u := loopbackRelay(t)
		relayURL = &u
	}
	epA := bindTestGossipEndpoint(t, ctx, relayURL)
	epB := bindTestGossipEndpoint(t, ctx, relayURL)

	gA := NewGossip(epA)
	defer gA.Shutdown(context.Background())

	// B dials A; A accepts via Gossip.Accept (no PeerData sent).
	acceptDone := make(chan error, 1)
	go func() {
		conn, err := epA.Accept(ctx)
		if err != nil {
			acceptDone <- err
			return
		}
		acceptDone <- gA.Accept(ctx, conn)
	}()

	dialAddr := epA.Addr()
	if viaRelay {
		// Force relay-only path so Accept sees only a relayed path, not a direct IP.
		dialAddr = netaddr.NewEndpointAddr(epA.ID()).WithRelayURL(*relayURL)
	}
	connB, err := epB.Connect(ctx, dialAddr, ALPN)
	if err != nil {
		t.Fatalf("B connect A: %v", err)
	}
	// Wait until gA has registered peerSenders[peerB].
	peerB := peerIDFromEndpoint(epB.ID())
	deadline := time.Now().Add(5 * time.Second)
	for {
		gA.mu.Lock()
		_, seen := gA.peerSenders[peerB]
		gA.mu.Unlock()
		if seen {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for gA.Accept to register peerB")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Close B's initial connection so gA clears peerSenders[peerB].
	_ = connB.Close()
	select {
	case <-acceptDone:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for gA.Accept to exit after close")
	}

	// Verify that on relay paths, gA recorded the relay transport address
	// rather than a synthetic mapped IP.
	if viaRelay {
		gA.mu.Lock()
		learned := gA.learnedAddrs[peerB]
		gA.mu.Unlock()
		if len(learned.RelayURLs()) == 0 {
			t.Fatalf("gA.learnedAddrs[peerB] = %v, want relay URL", learned.Addrs())
		}
	}

	// Now B listens for a redial from A, and A sends a message to peerB.
	redialed := make(chan error, 1)
	go func() {
		conn, err := epB.Accept(ctx)
		if err != nil {
			redialed <- err
			return
		}
		defer conn.Close()
		if !conn.RemoteID().Equal(epA.ID()) {
			redialed <- fmt.Errorf("redial from %v, want %v", conn.RemoteID(), epA.ID())
			return
		}
		redialed <- nil
	}()

	var topic TopicID
	copy(topic[:], "redial-test")
	q := &sendQueue{ctx: ctx, cancel: func() {}}
	item := sendItem{
		msg: gossipproto.Message{
			Topic: topic,
			Message: gossipproto.TopicMessage{
				Kind:  gossipproto.TopicMessageSwarm,
				Swarm: gossipproto.HyparviewMessage{Kind: gossipproto.HyparviewJoin},
			},
		},
	}
	if err := gA.send(q, peerB, item); err != nil {
		t.Fatalf("gA.send redial to accepted peerB failed: %v", err)
	}
	select {
	case err := <-redialed:
		if err != nil {
			t.Fatalf("epB accept redial: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for epB to accept redial from gA")
	}
}

// TestAcceptRecordsPeerAddrForRedial verifies that a peer accepted via
// Gossip.Accept has its transport address recorded from conn.Paths() so
// Gossip.send can dial it back after the initial connection closes, on both
// direct UDP and relay-only paths.
func TestAcceptRecordsPeerAddrForRedial(t *testing.T) {
	t.Run("direct", func(t *testing.T) {
		runAcceptRedialCheck(t, false)
	})
	t.Run("relay", func(t *testing.T) {
		runAcceptRedialCheck(t, true)
	})
}
