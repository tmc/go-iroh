//go:build js

package relayclient

import (
	"net/http"

	"github.com/coder/websocket"
)

func dialOptions(_ *http.Client, _ http.Header, subprotocols []string) *websocket.DialOptions {
	return &websocket.DialOptions{
		Subprotocols: subprotocols,
	}
}
