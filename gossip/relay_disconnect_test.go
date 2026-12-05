package gossip

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/netaddr"
	"github.com/tmc/go-iroh/relay"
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

func TestBroadcastBeforeTopicCloseDelivered(t *testing.T) {
	for _, viaRelay := range []bool{false, true} {
		name := "direct"
		if viaRelay {
			name = "relay"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()

			var a, b *Gossip
			if viaRelay {
				url := loopbackRelay(t)
				a = relayGossip(t, ctx, url)
				b = relayGossip(t, ctx, url)
			} else {
				a = directGossip(t, ctx)
				b = directGossip(t, ctx)
			}

			id := TopicID{3}
			left, err := a.Subscribe(ctx, id, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer left.Close()

			right, err := b.SubscribeAndJoin(ctx, id, []netaddr.EndpointAddr{a.ep.Addr()})
			if err != nil {
				t.Fatal(err)
			}
			if err := left.Joined(ctx); err != nil {
				t.Fatal(err)
			}

			// Broadcast a final message and immediately close the topic,
			// mirroring a graceful leave during shutdown.
			const want = "goodbye"
			if err := right.Broadcast(ctx, []byte(want)); err != nil {
				t.Fatalf("Broadcast: %v", err)
			}
			if err := right.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}

			got := make(chan string, 1)
			go func() {
				for ev, err := range left.Events() {
					if err != nil {
						return
					}
					if ev.Kind == Received {
						got <- string(ev.Content)
						return
					}
				}
			}()

			select {
			case msg := <-got:
				if msg != want {
					t.Fatalf("received %q, want %q", msg, want)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("broadcast sent immediately before Topic.Close was not delivered")
			}
		})
	}
}

func directGossip(t *testing.T, ctx context.Context) *Gossip {
	t.Helper()
	ep, err := iroh.Bind(ctx,
		iroh.WithBindAddr(netip.MustParseAddrPort("127.0.0.1:0")),
		iroh.WithRelayMode(relay.ModeDisabled()),
		iroh.WithoutNetReport(),
	)
	if err != nil {
		t.Fatalf("Bind: %v", err)
	}
	t.Cleanup(func() { _ = ep.Shutdown(context.Background()) })
	g := NewGossip(ep)
	r, err := iroh.NewRouter(ep, map[string]iroh.ProtocolHandler{ALPN: g.Handler()}, nil)
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	t.Cleanup(func() { _ = r.Shutdown(context.Background()) })
	return g
}
