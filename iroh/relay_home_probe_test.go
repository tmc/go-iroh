package iroh

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tmc/go-iroh/internal/netreport"
	"github.com/tmc/go-iroh/netaddr"
	"github.com/tmc/go-iroh/relay"
)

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
		WithInitialRelayProber(prober),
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
		WithInitialRelayProber(prober),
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
		WithInitialRelayProber(prober),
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

func TestBindWithoutInitialRelayProbe(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Default relays with WithoutInitialRelayProbe must not start background probing.
	ep, err := Bind(ctx,
		WithoutIPTransports(),
		WithoutNetReport(),
		WithRelayMode(relay.ModeDefault()),
		WithoutInitialRelayProbe(),
	)
	if err != nil {
		t.Fatalf("Bind(ModeDefault, WithoutInitialRelayProbe): %v", err)
	}
	defer ep.Shutdown(context.Background())

	if ep.probeDone != nil {
		t.Fatal("WithoutInitialRelayProbe still started background probe")
	}
	wantBootstrap := relay.DefaultMap().URLs()[0]
	if st := ep.HomeRelayStatus().Current(); st == nil || !st.URL.Equal(wantBootstrap) {
		t.Fatalf("home relay = %v, want bootstrap %v", st, wantBootstrap)
	}

	// WithoutInitialRelayProbe overrides an earlier WithInitialRelayProber.
	var called atomic.Int32
	prober := func(_ context.Context, _ netaddr.RelayURL) (time.Duration, error) {
		called.Add(1)
		return 0, errors.New("should not be called")
	}
	epDisabled, err := Bind(ctx,
		WithoutIPTransports(),
		WithoutNetReport(),
		WithRelayMode(relay.ModeDefault()),
		WithInitialRelayProber(prober),
		WithoutInitialRelayProbe(),
	)
	if err != nil {
		t.Fatalf("Bind(WithInitialRelayProber, WithoutInitialRelayProbe): %v", err)
	}
	defer epDisabled.Shutdown(context.Background())

	if epDisabled.probeDone != nil {
		t.Fatal("WithoutInitialRelayProbe did not override WithInitialRelayProber")
	}
	if called.Load() != 0 {
		t.Fatalf("prober called %d times, want 0", called.Load())
	}

	// WithInitialRelayProber overrides an earlier WithoutInitialRelayProbe.
	usw := relay.DefaultMap().URLs()[len(relay.DefaultMap().URLs())-1]
	epEnabled, err := Bind(ctx,
		WithoutIPTransports(),
		WithoutNetReport(),
		WithRelayMode(relay.ModeDefault()),
		WithoutInitialRelayProbe(),
		WithInitialRelayProber(func(_ context.Context, u netaddr.RelayURL) (time.Duration, error) {
			if u.Equal(usw) {
				return 10 * time.Millisecond, nil
			}
			return 0, errors.New("offline")
		}),
	)
	if err != nil {
		t.Fatalf("Bind(WithoutInitialRelayProbe, WithInitialRelayProber): %v", err)
	}
	defer epEnabled.Shutdown(context.Background())

	if epEnabled.probeDone == nil {
		t.Fatal("WithInitialRelayProber did not re-enable background probe")
	}
	select {
	case <-epEnabled.probeDone:
	case <-ctx.Done():
		t.Fatal("background probe did not finish")
	}
	if st := epEnabled.HomeRelayStatus().Current(); st == nil || !st.URL.Equal(usw) {
		t.Fatalf("home relay = %v, want %v", st, usw)
	}
}
