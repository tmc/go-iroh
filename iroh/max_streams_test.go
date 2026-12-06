package iroh

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/tmc/go-iroh/relay"
)

// TestMaxStreamsDuplicateFIN verifies that opening and closing more than
// DefaultMaxIncomingStreams (100) bidirectional streams over loopback — both
// sequentially and in concurrent batches, including duplicate Close calls —
// properly recycles MAX_STREAMS credits so OpenStreamSync never blocks or
// exhausts stream credits.
func TestMaxStreamsDuplicateFIN(t *testing.T) {
	const (
		alpn           = "iroh-max-streams-dup-fin/0"
		seqStreams     = 70
		batchCount     = 6
		batchSize      = 10
		totalStreams   = seqStreams + batchCount*batchSize // 130 > DefaultMaxIncomingStreams (100)
		perOpenTimeout = 5 * time.Second
		overallTimeout = 20 * time.Second
	)

	ctx, cancel := context.WithTimeout(context.Background(), overallTimeout)
	defer cancel()

	lo := netip.MustParseAddrPort("127.0.0.1:0")
	server, err := Bind(ctx, WithALPNs(alpn), WithBindAddr(lo), WithRelayMode(relay.ModeDisabled()))
	if err != nil {
		t.Fatalf("bind server: %v", err)
	}
	t.Cleanup(func() { _ = server.Shutdown(context.Background()) })

	client, err := Bind(ctx, WithBindAddr(lo), WithRelayMode(relay.ModeDisabled()))
	if err != nil {
		t.Fatalf("bind client: %v", err)
	}
	t.Cleanup(func() { _ = client.Shutdown(context.Background()) })

	clientDone := make(chan struct{})
	var closeClientDone sync.Once
	markClientDone := func() { closeClientDone.Do(func() { close(clientDone) }) }
	defer markClientDone()

	srvErr := make(chan error, 1)
	go func() {
		conn, err := server.Accept(ctx)
		if err != nil {
			srvErr <- fmt.Errorf("accept: %w", err)
			return
		}
		defer conn.Close()

		var wg sync.WaitGroup
		errCh := make(chan error, totalStreams)
		for i := range totalStreams {
			s, err := conn.AcceptStream(ctx)
			if err != nil {
				srvErr <- fmt.Errorf("accept stream %d: %w", i, err)
				return
			}
			wg.Add(1)
			go func(idx int, st *Stream) {
				defer wg.Done()
				got, err := io.ReadAll(st)
				if err != nil {
					errCh <- fmt.Errorf("server read stream %d: %w", idx, err)
					return
				}
				if _, err := st.Write(got); err != nil {
					errCh <- fmt.Errorf("server write stream %d: %w", idx, err)
					return
				}
				// Exercise duplicate Close / FIN handling on the server side.
				if err := st.Close(); err != nil {
					errCh <- fmt.Errorf("server first close stream %d: %w", idx, err)
					return
				}
				_ = st.Close()
			}(i, s)
		}
		wg.Wait()
		// Wait for the client to finish reading all echoed streams before
		// defer conn.Close() sends CONNECTION_CLOSE.
		select {
		case <-clientDone:
		case <-ctx.Done():
		}
		close(errCh)
		for err := range errCh {
			srvErr <- err
			return
		}
		srvErr <- nil
	}()

	conn, err := client.Connect(ctx, server.Addr(), alpn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer conn.Close()

	runOne := func(i int) error {
		openCtx, openCancel := context.WithTimeout(ctx, perOpenTimeout)
		defer openCancel()

		s, err := conn.OpenStreamSync(openCtx)
		if err != nil {
			return fmt.Errorf("OpenStreamSync(%d): %w", i, err)
		}
		want := []byte(fmt.Sprintf("stream-payload-%03d", i))
		if _, err := s.Write(want); err != nil {
			return fmt.Errorf("write(%d): %w", i, err)
		}
		// Exercise duplicate Close / FIN handling on the client side.
		if err := s.Close(); err != nil {
			return fmt.Errorf("first close(%d): %w", i, err)
		}
		_ = s.Close()

		got, err := io.ReadAll(s)
		if err != nil {
			return fmt.Errorf("read(%d): %w", i, err)
		}
		if !bytes.Equal(got, want) {
			return fmt.Errorf("stream %d payload = %q, want %q", i, got, want)
		}
		return nil
	}

	// Phase 1: sequential open/close across the stream credit window.
	for i := range seqStreams {
		if err := runOne(i); err != nil {
			t.Fatal(err)
		}
	}

	// Phase 2: concurrent batches pushing total streams well past DefaultMaxIncomingStreams.
	for b := range batchCount {
		var wg sync.WaitGroup
		errs := make(chan error, batchSize)
		for j := range batchSize {
			idx := seqStreams + b*batchSize + j
			wg.Add(1)
			go func(n int) {
				defer wg.Done()
				if err := runOne(n); err != nil {
					errs <- err
				}
			}(idx)
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatal(err)
		}
	}

	markClientDone()
	if err := <-srvErr; err != nil {
		t.Fatalf("server: %v", err)
	}
}
