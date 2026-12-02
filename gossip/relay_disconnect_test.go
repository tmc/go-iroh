package gossip

import (
	"context"
	"testing"
	"time"

	"github.com/tmc/go-iroh/netaddr"
)

func TestRelayDisconnectClosesConnection(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	url := loopbackRelay(t)
	a := relayGossip(t, ctx, url)
	b := relayGossip(t, ctx, url)
	id := TopicID{2}
	left, err := a.Subscribe(ctx, id, nil)
	if err != nil {
		t.Fatal(err)
	}
	right, err := b.SubscribeAndJoin(ctx, id, []netaddr.EndpointAddr{a.ep.Addr()})
	if err != nil {
		t.Fatal(err)
	}
	if err := left.Joined(ctx); err != nil {
		t.Fatal(err)
	}
	b.mu.Lock()
	sender := b.peerSenders[peerIDFromEndpoint(a.ep.ID())]
	b.mu.Unlock()
	if sender == nil {
		t.Fatal("joined without a gossip connection")
	}
	if err := right.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-sender.conn.Context().Done():
	case <-time.After(2 * time.Second):
		t.Fatal("the last topic closed but its gossip connection stayed open")
	}
}
