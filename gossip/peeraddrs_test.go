package gossip

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/tmc/go-iroh/internal/gossipproto"
	"github.com/tmc/go-iroh/iroh"
)

func bindTestGossipEndpoint(t *testing.T, ctx context.Context) *iroh.Endpoint {
	t.Helper()
	ep, err := iroh.Bind(ctx,
		iroh.WithBindAddr(netip.MustParseAddrPort("127.0.0.1:0")),
		iroh.WithALPNs(ALPN),
	)
	if err != nil {
		t.Fatalf("bind endpoint: %v", err)
	}
	t.Cleanup(func() { _ = ep.Shutdown(context.Background()) })
	return ep
}

// TestAcceptRecordsPeerAddrForRedial verifies that a peer accepted via
// Gossip.Accept has its remote address recorded so Gossip.send can dial it
// back after the initial connection closes, even without a relay or prior
// bootstrap/PeerData exchange.
func TestAcceptRecordsPeerAddrForRedial(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	epA := bindTestGossipEndpoint(t, ctx)
	epB := bindTestGossipEndpoint(t, ctx)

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

	connB, err := epB.Connect(ctx, epA.Addr(), ALPN)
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
			redialed <- err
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
