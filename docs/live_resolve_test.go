package docs

import (
	"context"
	"errors"
	"iter"
	"net/netip"
	"testing"

	"github.com/tmc/go-iroh/blobs"
	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
)

// TestLiveSyncResolveNil checks that LiveSync tolerates an AddressResolver
// that returns a nil sequence, as the interface allows and as
// iroh.StaticLookup does for an unknown peer. It used to panic the first time
// an unknown peer's ID arrived by gossip.
func TestLiveSyncResolveNil(t *testing.T) {
	known := key.NewSecretKey(repeat32(1)).Public().EndpointID()
	unknown := key.NewSecretKey(repeat32(2)).Public().EndpointID()
	ap := netip.MustParseAddrPort("127.0.0.1:4433")
	tests := []struct {
		name     string
		resolver iroh.AddressResolver
		id       key.EndpointID
		wantOK   bool
	}{
		{
			name: "nil sequence",
			resolver: iroh.AddressResolverFunc(func(context.Context, key.EndpointID) iter.Seq2[iroh.Item, error] {
				return nil
			}),
			id: unknown,
		},
		{name: "static lookup, unknown peer", resolver: iroh.StaticLookupFromAddrs(netaddr.NewEndpointAddr(known).WithIP(ap)), id: unknown},
		{name: "static lookup, known peer", resolver: iroh.StaticLookupFromAddrs(netaddr.NewEndpointAddr(known).WithIP(ap)), id: known, wantOK: true},
		{
			name: "errors only",
			resolver: iroh.AddressResolverFunc(func(context.Context, key.EndpointID) iter.Seq2[iroh.Item, error] {
				return func(yield func(iroh.Item, error) bool) { yield(iroh.Item{}, errors.New("no")) }
			}),
			id: unknown,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			l := &LiveSync{}
			addr, ok := l.resolvePeer(ctx, tt.resolver, tt.id)
			if ok != tt.wantOK {
				t.Fatalf("resolvePeer ok = %v, want %v", ok, tt.wantOK)
			}
			if ok && (addr.ID != tt.id || len(addr.IPAddrs()) != 1) {
				t.Fatalf("resolvePeer = %v", addr)
			}

			// The gossip path: a Put delivered by the peer queues a
			// download from it, falling back to its bare ID.
			l.downloads = make(chan liveDownload, 1)
			blobStore, err := blobs.NewMemStore()
			if err != nil {
				t.Fatal(err)
			}
			opts := liveSyncOptions{LiveSyncOptions: LiveSyncOptions{BlobStore: blobStore, Resolver: tt.resolver}}
			l.queueDownload(ctx, opts, blobs.NewHash([]byte("content")), []byte("k"), true, tt.id)
			select {
			case req := <-l.downloads:
				if p := req.pending.snapshot(); len(p) != 1 || p[0].ID != tt.id {
					t.Fatalf("queued providers %v, want %v", p, tt.id)
				}
			default:
				t.Fatal("no download queued")
			}
		})
	}
}
