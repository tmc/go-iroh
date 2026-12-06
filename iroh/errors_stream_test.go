package iroh

import (
	"context"
	"fmt"
	"io"
	"testing"
	"time"
)

// TestAsStreamError verifies that AsStreamError extracts application error
// codes from RESET_STREAM reads, STOP_SENDING CloseWrite/Write errors, and
// wrapped StreamError values, while ignoring io.EOF.
func TestAsStreamError(t *testing.T) {
	client, server := connPair(t, "iroh-stream-reset/0")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	t.Run("reset_stream_read", func(t *testing.T) {
		cs, err := client.OpenStreamSync(ctx)
		if err != nil {
			t.Fatalf("OpenStreamSync: %v", err)
		}
		if _, err := cs.Write([]byte{1}); err != nil {
			t.Fatalf("Write: %v", err)
		}
		ss, err := server.AcceptStream(ctx)
		if err != nil {
			t.Fatalf("AcceptStream: %v", err)
		}
		const code = 6
		cs.CancelWrite(code)

		_, err = io.ReadAll(ss)
		se, ok := AsStreamError(err)
		if !ok {
			t.Fatalf("AsStreamError(%v) returned false", err)
		}
		if se.Code != code || !se.Remote {
			t.Fatalf("AsStreamError = %+v, want code %d remote true", se, code)
		}
	})

	t.Run("stop_sending_close_write", func(t *testing.T) {
		cs, err := client.OpenStreamSync(ctx)
		if err != nil {
			t.Fatalf("OpenStreamSync: %v", err)
		}
		if _, err := cs.Write([]byte{1}); err != nil {
			t.Fatalf("Write: %v", err)
		}
		ss, err := server.AcceptStream(ctx)
		if err != nil {
			t.Fatalf("AcceptStream: %v", err)
		}
		const code = 2
		ss.CancelRead(code)

		// Wait until the peer's STOP_SENDING arrives on cs.
		select {
		case <-cs.Context().Done():
		case <-ctx.Done():
			t.Fatal("timed out waiting for STOP_SENDING")
		}

		err = cs.CloseWrite()
		se, ok := AsStreamError(err)
		if !ok {
			t.Fatalf("AsStreamError(CloseWrite()=%v) returned false", err)
		}
		if se.Code != code || !se.Remote {
			t.Fatalf("AsStreamError = %+v, want code %d remote true", se, code)
		}
	})

	t.Run("wrapped_public_stream_error", func(t *testing.T) {
		wrapped := fmt.Errorf("rpc: %w", &StreamError{Code: 3, Remote: true})
		se, ok := AsStreamError(wrapped)
		if !ok || se.Code != 3 || !se.Remote {
			t.Fatalf("AsStreamError(%v) = %+v, %v", wrapped, se, ok)
		}
		if _, ok := AsStreamError(io.EOF); ok {
			t.Fatal("AsStreamError(io.EOF) returned true")
		}
	})
}

func ExampleAsStreamError() {
	err := fmt.Errorf("read response: %w", &StreamError{Code: 6, Remote: true})
	if se, ok := AsStreamError(err); ok {
		fmt.Printf("code=%d remote=%v\n", se.Code, se.Remote)
	}
	// Output:
	// code=6 remote=true
}
