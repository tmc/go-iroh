package gossip

import (
	"context"
	"fmt"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/netaddr"
	"github.com/tmc/go-iroh/relay"
	"github.com/tmc/go-iroh/relayserver"
)

func relayGossip(t *testing.T, ctx context.Context, url netaddr.RelayURL) *Gossip {
	t.Helper()
	ep, err := iroh.Bind(ctx, iroh.WithoutIPTransports(), iroh.WithRelayMode(relay.ModeCustom(relay.MapFromURLs(url))))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ep.Shutdown(context.Background()) })
	g := NewGossip(ep)
	r, err := iroh.NewRouter(ep, map[string]iroh.ProtocolHandler{ALPN: g.Handler()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Shutdown(context.Background()) })
	if err := ep.Online(ctx); err != nil {
		t.Fatal(err)
	}
	return g
}

func loopbackRelay(t *testing.T) netaddr.RelayURL {
	t.Helper()
	server := httptest.NewServer(relayserver.New())
	t.Cleanup(server.Close)
	url, err := netaddr.ParseRelayURL(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	return url
}

func TestRelayStarFanout(t *testing.T) {
	// Six joiners overflow the hub's default five-entry active view.
	const nodes = 7
	const rounds = 3
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	url := loopbackRelay(t)
	hub := relayGossip(t, ctx, url)
	var topics [nodes]*Topic
	for i := range topics {
		g := hub
		var bootstrap []netaddr.EndpointAddr
		if i != 0 {
			g = relayGossip(t, ctx, url)
			bootstrap = []netaddr.EndpointAddr{hub.ep.Addr()}
		}
		topic, err := g.Subscribe(ctx, TopicID{1}, bootstrap)
		if err != nil {
			t.Fatal(err)
		}
		topics[i] = topic
		if i > 0 && i < nodes-1 {
			if err := topic.Joined(ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
	// The extra joiner must settle on an alternate route.
	type copy struct {
		node int
		text string
	}
	delivery := make(chan copy, nodes*nodes*rounds)
	for i, topic := range topics {
		go func() {
			for event, err := range topic.Events() {
				if err != nil {
					return
				}
				if event.Kind == Received {
					delivery <- copy{i, string(event.Content)}
				}
			}
		}()
	}
	// Give the maintenance timer an opportunity to repair the mesh.
	select {
	case <-time.After(3 * time.Second):
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	want := nodes * (nodes - 1) * rounds
	seen := make(map[copy]bool)
	for seq := range nodes * rounds {
		if err := topics[seq%nodes].Broadcast(ctx, []byte(fmt.Sprint(seq))); err != nil {
			t.Fatal(err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	for len(seen) < want {
		select {
		case d := <-delivery:
			if seen[d] {
				t.Fatalf("duplicate %+v", d)
			}
			seen[d] = true
		case <-deadline.C:
			t.Fatalf("delivered %d/%d copies", len(seen), want)
		}
	}
	for seq := range nodes * rounds {
		for i := range nodes {
			if got := seen[copy{i, fmt.Sprint(seq)}]; got != (i != seq%nodes) {
				t.Errorf("sequence %d at node %d: received = %v", seq, i, got)
			}
		}
	}
}
