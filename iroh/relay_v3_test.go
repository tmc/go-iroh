package iroh

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/tmc/go-iroh/internal/socket"
	"github.com/tmc/go-iroh/netaddr"
	"github.com/tmc/go-iroh/relay"
)

func TestWithMinRelayProtocolVersionAndIncompatibleStatus(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	var (
		mu       sync.Mutex
		gotProto string
	)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		if gotProto == "" {
			gotProto = r.Header.Get("Sec-WebSocket-Protocol")
		}
		mu.Unlock()
		http.Error(w, "upgrade required", http.StatusUpgradeRequired)
	}))
	defer ts.Close()

	u, err := netaddr.ParseRelayURL(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	ep, err := Bind(ctx,
		WithRelayMode(relay.ModeCustom(relay.MapFromURLs(u))),
		WithMinRelayProtocolVersion(relay.ProtocolV3),
		WithoutIPTransports(),
		WithoutNetReport(),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer ep.Shutdown(ctx)

	w := ep.HomeRelayStatus()
	for {
		st, err := w.Updated(ctx)
		if err != nil {
			t.Fatalf("HomeRelayStatus: %v", err)
		}
		if st != nil && st.State == socket.RelayDisconnected {
			if !st.IsProtocolIncompatible() {
				t.Fatalf("IsProtocolIncompatible() = false (LastError=%v), want true", st.LastError)
			}
			break
		}
	}

	mu.Lock()
	proto := gotProto
	mu.Unlock()
	if proto != relay.ProtocolV3.WireString() {
		t.Errorf("Sec-WebSocket-Protocol = %q, want %q", proto, relay.ProtocolV3.WireString())
	}
}
