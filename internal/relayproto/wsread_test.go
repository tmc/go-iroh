package relayproto

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/coder/websocket"
)

func TestFrameReaderBinaryAndRejectsText(t *testing.T) {
	ctx := t.Context()

	largePayload := bytes.Repeat([]byte{0x5a}, 4096)
	serverErr := make(chan error, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			serverErr <- err
			return
		}
		defer c.CloseNow()

		if err := c.Write(r.Context(), websocket.MessageBinary, []byte("hello")); err != nil {
			serverErr <- err
			return
		}
		if err := c.Write(r.Context(), websocket.MessageBinary, largePayload); err != nil {
			serverErr <- err
			return
		}
		if err := c.Write(r.Context(), websocket.MessageText, []byte("not-binary")); err != nil {
			serverErr <- err
			return
		}
		serverErr <- nil
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	c, _, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		t.Fatalf("websocket.Dial: %v", err)
	}
	defer c.CloseNow()

	var fr FrameReader

	got1, err := fr.Read(ctx, c)
	if err != nil {
		t.Fatalf("Read binary 1: %v", err)
	}
	if string(got1) != "hello" {
		t.Errorf("Read binary 1 = %q, want %q", got1, "hello")
	}

	got2, err := fr.Read(ctx, c)
	if err != nil {
		t.Fatalf("Read binary 2: %v", err)
	}
	if !bytes.Equal(got2, largePayload) {
		t.Errorf("Read binary 2 len = %d, want %d", len(got2), len(largePayload))
	}

	_, err = fr.Read(ctx, c)
	if !errors.Is(err, ErrNonBinaryMessage) {
		t.Fatalf("Read text frame err = %v, want ErrNonBinaryMessage", err)
	}

	if err := <-serverErr; err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("server write error: %v", err)
	}
}
