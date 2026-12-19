package iroh

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tmc/go-iroh/internal/netreport"
	"github.com/tmc/go-iroh/netaddr"
	"github.com/tmc/go-iroh/relay"
)

func TestBindBackgroundSelectsFastestRelay(t *testing.T) {
	m := relay.MapFromURLs(
		newEchoRelayServer(t).url(t),
		newEchoRelayServer(t).url(t),
		newEchoRelayServer(t).url(t),
	)
	urls := m.URLs()
	bootstrap, other, winner := urls[0], urls[1], urls[2]

	for _, tt := range []struct {
		name        string
		remove      netaddr.RelayURL
		want        netaddr.RelayURL
		wantChanges uint64
	}{
		{"unchanged", netaddr.RelayURL{}, winner, 1},
		{"winner-retained", other, winner, 1},
		{"winner-removed", winner, bootstrap, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()

			probing := make(chan struct{}, len(urls))
			releaseFast := make(chan struct{})
			slowCanceled := make(chan error, 2)
			prober := func(ctx context.Context, u netaddr.RelayURL) (time.Duration, error) {
				probing <- struct{}{}
				if u.Equal(winner) {
					select {
					case <-releaseFast:
						return 25 * time.Millisecond, nil
					case <-ctx.Done():
						return 0, ctx.Err()
					}
				}
				<-ctx.Done()
				slowCanceled <- ctx.Err()
				return 0, ctx.Err()
			}

			ep, err := Bind(ctx,
				WithoutIPTransports(),
				WithoutNetReport(),
				WithRelayMode(relay.ModeCustom(m)),
				WithInitialRelayProber(prober),
			)
			if err != nil {
				t.Fatal(err)
			}
			defer ep.Shutdown(context.Background())

			// Bind must return while every probe is still blocked.
			for range urls {
				select {
				case <-probing:
				case <-ctx.Done():
					t.Fatal("background probes did not start")
				}
			}
			home := ep.HomeRelayStatus()
			addr := ep.WatchAddr()
			checkHome := func(want netaddr.RelayURL) {
				t.Helper()
				if st := home.Current(); st == nil || !st.URL.Equal(want) {
					t.Errorf("HomeRelayStatus = %v, want %v", st, want)
				}
				if got := ep.Addr().RelayURLs(); len(got) != 1 || !got[0].Equal(want) {
					t.Errorf("Addr relay URLs = %v, want [%v]", got, want)
				}
				if got := addr.Current().RelayURLs(); len(got) != 1 || !got[0].Equal(want) {
					t.Errorf("WatchAddr relay URLs = %v, want [%v]", got, want)
				}
			}
			checkHome(bootstrap)

			// The probe races a snapshot. Only the live relay map may
			// decide whether its winner is still eligible to become home.
			if !tt.remove.IsZero() {
				if got := ep.RemoveRelay(tt.remove); got == nil || !got.URL.Equal(tt.remove) {
					t.Fatalf("RemoveRelay(%v) = %v", tt.remove, got)
				}
				checkHome(bootstrap)
			}
			select {
			case <-ep.probeDone:
				t.Fatal("background probe finished before release")
			default:
			}
			close(releaseFast)
			select {
			case <-ep.probeDone:
			case <-ctx.Done():
				t.Fatal("background probe did not finish")
			}
			checkHome(tt.want)
			if got := ep.Metrics().Socket.RelayHomeChange; got != tt.wantChanges {
				t.Errorf("relay home changes = %d, want %d", got, tt.wantChanges)
			}

			for range 2 {
				select {
				case err := <-slowCanceled:
					if err != context.Canceled {
						t.Errorf("slow probe ended with %v, want cancellation", err)
					}
				case <-ctx.Done():
					t.Fatal("slow probes were not canceled")
				}
			}
		})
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
