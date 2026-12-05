//go:build !js

package relayclient

import (
	"net/http"

	"github.com/coder/websocket"
)

func dialOptions(httpClient *http.Client, header http.Header, subprotocols []string) *websocket.DialOptions {
	return &websocket.DialOptions{
		HTTPClient:   httpClient,
		HTTPHeader:   header,
		Subprotocols: subprotocols,
	}
}
