package gossip_test

import (
	"context"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/tmc/go-iroh/gossip"
	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
)

func TestTopicFilter(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var allowed, refusedIn, refusedOut gossip.TopicID
	copy(allowed[:], "allowed")
	copy(refusedIn[:], "refused-in")
	copy(refusedOut[:], "refused-out")

	start := func(opts ...gossip.GossipOption) (*iroh.Endpoint, *gossip.Gossip) {
		ep, err := iroh.Bind(ctx, iroh.WithBindAddr(netip.AddrPortFrom(netip.IPv6Loopback(), 0)))
		if err != nil {
			t.Fatal(err)
		}
		g := gossip.NewGossip(ep, opts...)
		r, err := iroh.NewRouter(ep, map[string]iroh.ProtocolHandler{gossip.ALPN: g.Handler()}, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { r.Shutdown(context.Background()) })
		return ep, g
	}
	client, clientGossip := start()
	var (
		mu          sync.Mutex
		refusedPeer key.EndpointID
	)
	server, serverGossip := start(gossip.WithTopicFilter(func(peer key.EndpointID, topic gossip.TopicID) bool {
		if topic == allowed {
			return true
		}
		mu.Lock()
		refusedPeer = peer
		mu.Unlock()
		return false
	}))
	serverAddr := netaddr.NewEndpointAddr(server.ID()).WithIP(server.LocalAddr())
	clientAddr := netaddr.NewEndpointAddr(client.ID()).WithIP(client.LocalAddr())

	subscribe := func(g *gossip.Gossip, topic gossip.TopicID, bootstrap ...netaddr.EndpointAddr) *gossip.Topic {
		tp, err := g.Subscribe(ctx, topic, bootstrap)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { tp.Close() })
		return tp
	}
	sAllowed := subscribe(serverGossip, allowed)
	sIn := subscribe(serverGossip, refusedIn)
	cIn := subscribe(clientGossip, refusedIn, serverAddr)
	cOut := subscribe(clientGossip, refusedOut)
	sOut := subscribe(serverGossip, refusedOut, clientAddr)
	cAllowed := subscribe(clientGossip, allowed, serverAddr)

	// The allowed topic works: a positive control on the same pair of
	// endpoints and the same connection.
	if err := cAllowed.Joined(ctx); err != nil {
		t.Fatalf("allowed topic: %v", err)
	}
	if err := cAllowed.Broadcast(ctx, []byte("hello")); err != nil {
		t.Fatal(err)
	}
	for {
		ev := nextEvent(ctx, t, sAllowed)
		if ev.Kind == gossip.Received {
			if string(ev.Content) != "hello" {
				t.Fatalf("allowed topic: got %q", ev.Content)
			}
			break
		}
	}

	// Refused topics never gain a neighbor, inbound or outbound.
	time.Sleep(time.Second)
	for name, tp := range map[string]*gossip.Topic{"server refused-in": sIn, "client refused-in": cIn, "server refused-out": sOut, "client refused-out": cOut} {
		if n := tp.Neighbors(); len(n) != 0 {
			t.Errorf("%s: neighbors %v, want none", name, n)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if !refusedPeer.Equal(client.ID()) {
		t.Errorf("filter refused %v, want the client %v", refusedPeer, client.ID())
	}
}
