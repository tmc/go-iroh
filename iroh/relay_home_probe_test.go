package iroh

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/tmc/go-iroh/internal/netreport"
	"github.com/tmc/go-iroh/netaddr"
	"github.com/tmc/go-iroh/relay"
)

func withRelayProber(p relay.Prober) Option {
	return func(c *config) error {
		c.relayProber = p
		return nil
	}
}

func TestBindBackgroundSelectsFastestRelay(t *testing.T) {
	aps, _ := netaddr.ParseRelayURL("https://aps1-1.relay.example.")
	euc, _ := netaddr.ParseRelayURL("https://euc1-1.relay.example.")
	usw, _ := netaddr.ParseRelayURL("https://usw1-1.relay.example.")
	m := relay.MapFromURLs(aps, euc, usw)

	probing := make(chan struct{}, 1)
	releaseFast := make(chan struct{})
	slowCanceled := make(chan netaddr.RelayURL, 2)

	prober := func(ctx context.Context, u netaddr.RelayURL) (time.Duration, error) {
		if u.Equal(usw) {
			select {
			case probing <- struct{}{}:
			default:
			}
			select {
			case <-releaseFast:
				return 25 * time.Millisecond, nil
			case <-ctx.Done():
				return 0, ctx.Err()
			}
		}
		<-ctx.Done()
		slowCanceled <- u
		return 0, ctx.Err()
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Bind must return immediately while all probes are still blocked.
	ep, err := Bind(ctx,
		WithoutIPTransports(),
		WithoutNetReport(),
		WithRelayMode(relay.ModeCustom(m)),
		withRelayProber(prober),
	)
	if err != nil {
		t.Fatalf("Bind: %v", err)
	}
	defer ep.Shutdown(context.Background())

	w := ep.HomeRelayStatus()
	if st := w.Current(); st == nil || !st.URL.Equal(aps) {
		t.Fatalf("initial bootstrap home = %v, want %v", st, aps)
	}

	// Wait for the background probe to start, then let usw1-1 win.
	select {
	case <-probing:
	case <-ctx.Done():
		t.Fatal("background probe never started")
	}
	close(releaseFast)

	for {
		st := w.Current()
		if st != nil && st.URL.Equal(usw) {
			break
		}
		if _, err := w.Updated(ctx); err != nil {
			t.Fatalf("waiting for background switch to %v: %v (last=%v)", usw, err, w.Current())
		}
	}

	select {
	case <-ep.probeDone:
	case <-ctx.Done():
		t.Fatal("background probe goroutine did not exit")
	}

	if relays := ep.Addr().RelayURLs(); !slices.ContainsFunc(relays, usw.Equal) {
		t.Fatalf("Addr().RelayURLs() = %v, want %v", relays, usw)
	}

	for range 2 {
		select {
		case <-slowCanceled:
		case <-ctx.Done():
			t.Fatal("slow probes were not canceled after usw1-1 won")
		}
	}
}

func TestBindBackgroundSkipsSwitchAfterNetReport(t *testing.T) {
	aps, _ := netaddr.ParseRelayURL("https://aps1-1.relay.example.")
	euc, _ := netaddr.ParseRelayURL("https://euc1-1.relay.example.")
	usw, _ := netaddr.ParseRelayURL("https://usw1-1.relay.example.")
	m := relay.MapFromURLs(aps, euc, usw)

	probing := make(chan struct{}, 1)
	releaseFast := make(chan struct{})
	prober := func(ctx context.Context, u netaddr.RelayURL) (time.Duration, error) {
		if u.Equal(usw) {
			select {
			case probing <- struct{}{}:
			default:
			}
			select {
			case <-releaseFast:
				return 20 * time.Millisecond, nil
			case <-ctx.Done():
				return 0, ctx.Err()
			}
		}
		<-ctx.Done()
		return 0, ctx.Err()
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	ep, err := Bind(ctx,
		WithoutIPTransports(),
		WithoutNetReport(),
		WithRelayMode(relay.ModeCustom(m)),
		withRelayProber(prober),
	)
	if err != nil {
		t.Fatalf("Bind: %v", err)
	}
	defer ep.Shutdown(context.Background())

	select {
	case <-probing:
	case <-ctx.Done():
		t.Fatal("background probe never started")
	}

	// Land a net_report that keeps the bootstrap relay as preferred so only
	// the "no net_report has landed yet" guard stops the background switch.
	ep.applyNetReport(netreport.Report{PreferredRelay: aps})
	close(releaseFast)

	select {
	case <-ep.probeDone:
	case <-ctx.Done():
		t.Fatal("background probe did not finish")
	}

	if st := ep.HomeRelayStatus().Current(); st == nil || !st.URL.Equal(aps) {
		t.Fatalf("home relay after net_report = %v, want %v", st, aps)
	}
}

func TestBindBackgroundSkipsSwitchAfterHomeChanged(t *testing.T) {
	aps, _ := netaddr.ParseRelayURL("https://aps1-1.relay.example.")
	euc, _ := netaddr.ParseRelayURL("https://euc1-1.relay.example.")
	usw, _ := netaddr.ParseRelayURL("https://usw1-1.relay.example.")
	m := relay.MapFromURLs(aps, euc, usw)

	probing := make(chan struct{}, 1)
	releaseFast := make(chan struct{})
	prober := func(ctx context.Context, u netaddr.RelayURL) (time.Duration, error) {
		if u.Equal(usw) {
			select {
			case probing <- struct{}{}:
			default:
			}
			select {
			case <-releaseFast:
				return 20 * time.Millisecond, nil
			case <-ctx.Done():
				return 0, ctx.Err()
			}
		}
		<-ctx.Done()
		return 0, ctx.Err()
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	ep, err := Bind(ctx,
		WithoutIPTransports(),
		WithoutNetReport(),
		WithRelayMode(relay.ModeCustom(m)),
		withRelayProber(prober),
	)
	if err != nil {
		t.Fatalf("Bind: %v", err)
	}
	defer ep.Shutdown(context.Background())

	select {
	case <-probing:
	case <-ctx.Done():
		t.Fatal("background probe never started")
	}

	// Change home away from the bootstrap pick before the probe finishes.
	ep.relay.SetHomeRelay(euc)
	close(releaseFast)

	select {
	case <-ep.probeDone:
	case <-ctx.Done():
		t.Fatal("background probe did not finish")
	}

	if st := ep.HomeRelayStatus().Current(); st == nil || !st.URL.Equal(euc) {
		t.Fatalf("home relay after explicit change = %v, want %v", st, euc)
	}
}
