// Package relayserver implements the server side of the iroh relay protocol.
//
// It accepts relay WebSocket clients, authenticates them with the relay
// challenge protocol, and forwards relay datagrams between connected endpoint
// ids. It is intentionally small: persistence, metrics, access control, and
// clustering belong above this package.
//
// The Go API is not stable before v1 and may change in any v0 release.
package relayserver

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/tmc/go-iroh/internal/relayproto"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/metrics"
	"github.com/tmc/go-iroh/netaddr"
	"github.com/tmc/go-iroh/relay"
)

// HTTP headers used by [HTTPAccessControl] requests (upstream
// n0-computer/iroh#4586). Both headers carry the connecting endpoint's ID so
// existing auth services that still read X-Iroh-NodeId continue working.
const (
	HeaderEndpointID = "X-Iroh-Endpoint-Id"
	// HeaderNodeID is deprecated; use [HeaderEndpointID].
	HeaderNodeID = "X-Iroh-NodeId"
)

const (
	captivePortalPath            = "generate_204"
	captivePortalChallengeHeader = "X-Iroh-Challenge"
	captivePortalResponseHeader  = "X-Iroh-Response"
	maxFrameSize                 = 1024 * 1024
	defaultEstablishTimeout      = 30 * time.Second
	defaultCaptivePortalTimeout  = 30 * time.Second
	defaultWriteTimeout          = 2 * time.Second
	defaultClientRate            = 64 * 1024 * 1024
	defaultMaxQueuedBytes        = 8 * 1024 * 1024
	defaultMaxPendingAuth        = 256
)

// maxSentTo bounds a session's destination table. Its keys are chosen by the
// client itself -- one entry per distinct connected peer it addresses -- so the
// table is grown by the sender's own traffic and cannot be left unbounded. A
// full table is cleared rather than grown: the session then remembers only the
// peers it addresses after the reset, so a departure notice can be lost but is
// never sent to a peer that was not written to. A peer that misses the notice
// keeps a relay route until its own loss recovery tears the path down, the same
// as when the notice is dropped by a full send queue.
const maxSentTo = 1024

// Server is an iroh relay protocol HTTP handler.
type Server struct {
	mu                   sync.Mutex
	clients              map[key.EndpointID]*session
	establishTimeout     time.Duration
	captivePortalTimeout time.Duration
	writeTimeout         time.Duration
	clientRate           int64
	maxQueuedBytes       int64
	pendingAuth          chan struct{}
	accessControl        func(ctx context.Context, id key.EndpointID) error
	minProtocolVersion   relay.ProtocolVersion
	relayURLs            atomic.Pointer[relayproto.RelayURLs]
	metrics              relayMetrics
}

type relayMetrics struct {
	clientsAccepted    atomic.Uint64
	pings              atomic.Uint64
	datagramsForwarded atomic.Uint64
	datagramsDropped   atomic.Uint64
}

// Option configures a [Server].
type Option func(*Server)

// WithClientRate sets the per-client receive rate limit in bytes per
// second (default 64 MiB/s); <= 0 disables it.
func WithClientRate(bytesPerSecond int64) Option {
	return func(s *Server) { s.clientRate = bytesPerSecond }
}

// WithAccessControl sets a callback invoked after authentication to decide
// whether an endpoint may connect to the relay. Returning a non-nil error
// denies the connection with a ServerDeniesAuth frame.
func WithAccessControl(fn func(ctx context.Context, id key.EndpointID) error) Option {
	return func(s *Server) { s.accessControl = fn }
}

// WithRelayURLs configures the canonical relay URLs accepted for protocol v3
// URL-bound handshake signatures. A server without configured relay URLs does
// not offer protocol v3. If any URL lacks a valid canonical form for signature
// binding, the option leaves the relay URLs unchanged; use [Server.SetRelayURLs]
// to observe validation errors.
func WithRelayURLs(urls ...netaddr.RelayURL) Option {
	return func(s *Server) { _ = s.SetRelayURLs(urls...) }
}

// WithMinProtocolVersion sets the minimum relay protocol version the server
// will accept (default [relay.ProtocolOldest]).
func WithMinProtocolVersion(v relay.ProtocolVersion) Option {
	return func(s *Server) { s.minProtocolVersion = v }
}

// SetRelayURLs replaces the server's configured relay URLs for protocol v3
// handshake verification. It is safe for concurrent use. Setting non-empty
// valid URLs enables offering protocol v3 on subsequent connections; setting
// empty URLs disables protocol v3.
func (s *Server) SetRelayURLs(urls ...netaddr.RelayURL) error {
	r, err := relayproto.NewRelayURLs(urls...)
	if err != nil {
		return err
	}
	s.relayURLs.Store(r)
	return nil
}

// HTTPAccessControl returns an access-control function suitable for
// [WithAccessControl] that sends an empty-body HTTP POST to authURL for each
// connecting endpoint. It sets both [HeaderEndpointID] ("X-Iroh-Endpoint-Id")
// and the deprecated [HeaderNodeID] ("X-Iroh-NodeId") to the endpoint's ID, and
// sets an Authorization Bearer header when bearerToken is non-empty. Access is
// granted only on HTTP 200 with response body "true".
func HTTPAccessControl(authURL, bearerToken string, client *http.Client) func(ctx context.Context, id key.EndpointID) error {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	return func(ctx context.Context, id key.EndpointID) error {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, authURL, nil)
		if err != nil {
			return fmt.Errorf("relayserver: build access request: %w", err)
		}
		idStr := id.String()
		req.Header.Set(HeaderEndpointID, idStr)
		req.Header.Set(HeaderNodeID, idStr)
		if bearerToken != "" {
			req.Header.Set("Authorization", "Bearer "+bearerToken)
		}
		resp, err := client.Do(req)
		if err != nil {
			return fmt.Errorf("relayserver: access check: %w", err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, 64))
		if err != nil {
			return fmt.Errorf("relayserver: read access response: %w", err)
		}
		if resp.StatusCode != http.StatusOK || string(body) != "true" {
			return fmt.Errorf("relayserver: access denied (status %d)", resp.StatusCode)
		}
		return nil
	}
}

// New returns a relay server with default settings.
// Use [NewWithOptions] to configure it.
func New() *Server { return NewWithOptions() }

// NewWithOptions returns a relay server configured by opts.
func NewWithOptions(opts ...Option) *Server {
	s := &Server{
		clients:              make(map[key.EndpointID]*session),
		establishTimeout:     defaultEstablishTimeout,
		captivePortalTimeout: defaultCaptivePortalTimeout,
		writeTimeout:         defaultWriteTimeout,
		clientRate:           defaultClientRate,
		maxQueuedBytes:       defaultMaxQueuedBytes,
		pendingAuth:          make(chan struct{}, defaultMaxPendingAuth),
		minProtocolVersion:   relay.ProtocolOldest,
	}
	for _, o := range opts {
		o(s)
	}
	return s
}

// Snapshot returns the server's counter snapshot for [metrics.Registry].
func (s *Server) Snapshot() metrics.Snapshot {
	return metrics.Snapshot{
		"clients_accepted":    s.metrics.clientsAccepted.Load(),
		"pings":               s.metrics.pings.Load(),
		"datagrams_forwarded": s.metrics.datagramsForwarded.Load(),
		"datagrams_dropped":   s.metrics.datagramsDropped.Load(),
	}
}

// ServeHTTP handles relay WebSocket requests at /relay, net-report latency
// probes at /ping, and captive-portal checks at /generate_204. Rust iroh
// clients require a 200 from /ping before selecting a relay as their home
// relay (iroh-relay/src/http.rs).
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch strings.TrimPrefix(r.URL.Path, "/") {
	case relay.RelayRelativePath:
		s.handleRelay(w, r)
	case relay.RelayProbeRelativePath:
		w.WriteHeader(http.StatusOK)
	case captivePortalPath:
		s.handleCaptivePortal(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) handleCaptivePortal(w http.ResponseWriter, r *http.Request) {
	if s.captivePortalTimeout > 0 {
		rc := http.NewResponseController(w)
		deadline := time.Now().Add(s.captivePortalTimeout)
		_ = rc.SetReadDeadline(deadline)
		_ = rc.SetWriteDeadline(deadline)
	}
	// Close the connection after responding (no HTTP keep-alive), matching
	// upstream n0-computer/iroh#4614.
	w.Header().Set("Connection", "close")
	if challenge := r.Header.Get(captivePortalChallengeHeader); isValidCaptivePortalChallenge(challenge) {
		w.Header().Set(captivePortalResponseHeader, "response "+challenge)
	}
	w.WriteHeader(http.StatusNoContent)
}

func isValidCaptivePortalChallenge(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

type session struct {
	id             key.EndpointID
	version        relayproto.ProtocolVersion
	send           chan *[]byte
	queuedBytes    atomic.Int64
	maxQueuedBytes int64
	replaced       chan []byte
	replaceOnce    sync.Once

	// sentTo holds the peers this session has sent a datagram to, which are
	// exactly the peers that hold a relay route back to it (a client records a
	// route only on receipt, internal/socket/relay_actor.go:888) and so the
	// only ones its departure concerns. It is read and written solely by the
	// session's read goroutine, which also runs the deferred unregister, and
	// needs no lock of its own.
	sentTo map[key.EndpointID]bool
}

func (s *Server) handleRelay(w http.ResponseWriter, r *http.Request) {
	select {
	case s.pendingAuth <- struct{}{}:
	case <-r.Context().Done():
		return
	default:
		http.Error(w, "too many unauthenticated connections", http.StatusServiceUnavailable)
		return
	}
	pendingAuth := true
	defer func() {
		if pendingAuth {
			<-s.pendingAuth
		}
	}()

	relayURLs := s.relayURLs.Load()
	offeredVersions := s.offeredProtocolVersions(relayURLs)
	offered := offeredWireStrings(offeredVersions)
	if !clientOffersAny(r, offered) {
		w.Header().Set("Upgrade", "websocket")
		if len(offered) > 0 {
			w.Header().Set("Sec-WebSocket-Protocol", strings.Join(offered, ", "))
		}
		w.WriteHeader(http.StatusUpgradeRequired)
		return
	}

	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		Subprotocols: offered,
	})
	if err != nil {
		return
	}
	conn.SetReadLimit(maxFrameSize)
	ctx := r.Context()
	established := false
	defer func() {
		if established {
			_ = conn.Close(websocket.StatusNormalClosure, "")
		} else {
			_ = conn.CloseNow()
		}
	}()

	version, ok := relayproto.ParseProtocolVersion(conn.Subprotocol())
	if !ok {
		conn.Close(websocket.StatusProtocolError, "bad relay protocol")
		return
	}

	authCtx, authCancel := context.WithTimeout(ctx, s.establishTimeout)
	id, err := authenticate(authCtx, conn, version, relayURLs, r.TLS, r.Header.Get(relayproto.ClientAuthHeader))
	if err != nil {
		authCancel()
		return
	}
	if s.accessControl != nil {
		if err := s.accessControl(authCtx, id); err != nil {
			deny(authCtx, conn, "not allowed")
			authCancel()
			return
		}
	}
	<-s.pendingAuth
	pendingAuth = false
	s.metrics.clientsAccepted.Add(1)

	sess := &session{
		id:             id,
		version:        version,
		send:           make(chan *[]byte, relayproto.PerClientSendQueueDepth),
		maxQueuedBytes: s.maxQueuedBytes,
		replaced:       make(chan []byte, 1),
	}
	if old := s.register(sess); old != nil {
		old.replace(relayproto.RelayToClientMsg{
			Type:   relayproto.FrameStatus,
			Status: relayproto.StatusSameEndpointIDConnected,
		})
	}
	defer s.unregister(sess)

	// Confirm the handshake only once the session can be routed to. The client
	// treats the confirmation as permission to send, and peers may already be
	// sending to it; a datagram that arrives before registration is dropped
	// with nothing to tell either side it happened.
	err = confirmAuth(authCtx, conn)
	authCancel()
	if err != nil {
		return
	}
	established = true

	writerCtx, writerCancel := context.WithCancel(ctx)
	defer writerCancel()
	go func() {
		if writeLoop(writerCtx, conn, sess, s.writeTimeout) != nil {
			_ = conn.CloseNow()
		}
	}()
	// The WebSocket read limit also bounds the limiter burst, so every frame
	// passed to wait fits in a full bucket.
	limiter := newByteLimiter(s.clientRate, maxFrameSize)

	var rd relayproto.FrameReader
	for {
		data, err := rd.Read(ctx, conn)
		if err != nil {
			return
		}
		if err := limiter.wait(ctx, len(data)); err != nil {
			return
		}
		msg, err := relayproto.ParseClientToRelayMsgNoCopy(data)
		if err != nil {
			conn.Close(websocket.StatusProtocolError, "bad relay frame")
			return
		}
		s.handleClientMsg(sess, msg)
	}
}

func (s *Server) offeredProtocolVersions(relayURLs *relayproto.RelayURLs) []relayproto.ProtocolVersion {
	min := s.minProtocolVersion
	if min < relay.ProtocolOldest {
		min = relay.ProtocolOldest
	}
	hasURLs := relayURLs != nil && !relayURLs.IsEmpty()
	all := relayproto.ProtocolVersionsAtLeast(min)
	out := make([]relayproto.ProtocolVersion, 0, len(all))
	for _, v := range all {
		if v.BindsRelayURL() && !hasURLs {
			continue
		}
		out = append(out, v)
	}
	return out
}

func offeredWireStrings(versions []relayproto.ProtocolVersion) []string {
	if len(versions) == 0 {
		return nil
	}
	out := make([]string, len(versions))
	for i, v := range versions {
		out[i] = v.WireString()
	}
	return out
}

func clientOffersAny(r *http.Request, offered []string) bool {
	if len(offered) == 0 {
		return false
	}
	for _, hdr := range r.Header.Values("Sec-WebSocket-Protocol") {
		for tok := range strings.SplitSeq(hdr, ",") {
			if slices.Contains(offered, strings.TrimSpace(tok)) {
				return true
			}
		}
	}
	return false
}

// authenticate verifies the client and returns its endpoint ID. It does not
// confirm the handshake to the client; see confirmAuth.
func authenticate(ctx context.Context, conn *websocket.Conn, version relayproto.ProtocolVersion, relayURLs *relayproto.RelayURLs, state *tls.ConnectionState, clientAuthHeader string) (key.EndpointID, error) {
	if clientAuthHeader != "" {
		auth, err := relayproto.KeyMaterialClientAuthFromHeader(clientAuthHeader)
		if err == nil && auth.Verify(state) == nil {
			return auth.PublicKey.EndpointID(), nil
		}
	}

	var challenge relayproto.ServerChallenge
	if _, err := rand.Read(challenge.Challenge[:]); err != nil {
		return key.EndpointID{}, err
	}
	if err := conn.Write(ctx, websocket.MessageBinary, challenge.AppendTo(nil)); err != nil {
		return key.EndpointID{}, err
	}
	msgType, data, err := conn.Read(ctx)
	if err != nil {
		return key.EndpointID{}, err
	}
	if msgType != websocket.MessageBinary {
		return key.EndpointID{}, fmt.Errorf("%w: got %s", relayproto.ErrNonBinaryMessage, msgType)
	}
	frame, err := relayproto.ParseHandshakeFrame(data)
	if err != nil {
		return key.EndpointID{}, err
	}
	auth, ok := frame.(*relayproto.ClientAuth)
	if !ok {
		deny(ctx, conn, "expected client auth")
		return key.EndpointID{}, errors.New("relayserver: expected client auth")
	}
	if version.BindsRelayURL() {
		if err := relayURLs.Verify(*auth, challenge.Challenge); err != nil {
			deny(ctx, conn, "signature invalid")
			return key.EndpointID{}, err
		}
	} else {
		if err := auth.Verify(challenge); err != nil {
			deny(ctx, conn, "bad auth")
			return key.EndpointID{}, err
		}
	}
	return auth.PublicKey.EndpointID(), nil
}

// confirmAuth tells the client its handshake succeeded. It is separate from
// authenticate so the caller can register the session first.
func confirmAuth(ctx context.Context, conn *websocket.Conn) error {
	return conn.Write(ctx, websocket.MessageBinary, relayproto.ServerConfirmsAuth{}.AppendTo(nil))
}

func deny(ctx context.Context, conn *websocket.Conn, reason string) {
	_ = conn.Write(ctx, websocket.MessageBinary, relayproto.ServerDeniesAuth{Reason: reason}.AppendTo(nil))
}

func writeLoop(ctx context.Context, conn *websocket.Conn, sess *session, timeout time.Duration) error {
	write := func(b []byte) error {
		writeCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		return conn.Write(writeCtx, websocket.MessageBinary, b)
	}
	for {
		select {
		case b := <-sess.replaced:
			if err := write(b); err != nil {
				return err
			}
			return errors.New("relayserver: session replaced")
		default:
		}
		select {
		case <-ctx.Done():
			return nil
		case b := <-sess.replaced:
			if err := write(b); err != nil {
				return err
			}
			return errors.New("relayserver: session replaced")
		case b := <-sess.send:
			sess.queuedBytes.Add(-int64(len(*b)))
			err := write(*b)
			relayproto.PutBuf(b)
			if err != nil {
				return err
			}
		}
	}
}

func (s *Server) handleClientMsg(src *session, msg relayproto.ClientToRelayMsg) {
	switch msg.Type {
	case relayproto.FrameClientToRelayDatagram, relayproto.FrameClientToRelayDatagramBat:
		dst := s.lookup(msg.DstEndpointID)
		if dst == nil {
			// The destination is not connected here, so there is nowhere to put
			// this datagram. Count it: to the sender an unrouted datagram and a
			// dropped one are indistinguishable, and only the counter separates
			// "nobody was there" from "the queue was full".
			s.metrics.datagramsDropped.Add(1)
			return
		}
		src.noteSentTo(msg.DstEndpointID)
		// Dropped datagrams surface downstream as QUIC loss and retransmission;
		// count them so overload is visible without packet captures.
		if !dst.enqueue(relayproto.RelayToClientMsg{
			Type:             relayproto.FrameRelayToClientDatagram,
			RemoteEndpointID: src.id,
			Datagrams:        msg.Datagrams,
		}) {
			s.metrics.datagramsDropped.Add(1)
			return
		}
		s.metrics.datagramsForwarded.Add(1)
	case relayproto.FramePing:
		s.metrics.pings.Add(1)
		src.enqueue(relayproto.RelayToClientMsg{Type: relayproto.FramePong, Ping: msg.Ping})
	}
}

func (s *Server) register(sess *session) *session {
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.clients[sess.id]
	s.clients[sess.id] = sess
	return old
}

func (s *Server) unregister(sess *session) {
	s.mu.Lock()
	if s.clients[sess.id] != sess {
		s.mu.Unlock()
		return
	}
	delete(s.clients, sess.id)
	// Tell only the peers this session sent to, as iroh does. Telling every
	// client would publish the endpoint id of everyone who ever disconnects to
	// the whole relay population, and would turn one connect and disconnect
	// into a write to every client.
	for id := range sess.sentTo {
		if peer := s.clients[id]; peer != nil {
			peer.enqueue(relayproto.RelayToClientMsg{Type: relayproto.FrameEndpointGone, EndpointGone: sess.id})
		}
	}
	s.mu.Unlock()
}

func (s *Server) lookup(id key.EndpointID) *session {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.clients[id]
}

func (s *session) enqueue(msg relayproto.RelayToClientMsg) bool {
	// If a packet exceeds MaxPacketSize, that is an issue with the sender, not
	// the receiver. Drop the packet rather than sending an unparseable frame
	// that would disconnect the receiver (upstream n0-computer/iroh#4694).
	if msg.PayloadLen() > relayproto.MaxPacketSize {
		return false
	}
	b := relayproto.GetBuf(msg.EncodedLen())
	*b = msg.AppendTo((*b)[:0])
	n := int64(len(*b))
	for {
		queued := s.queuedBytes.Load()
		if n > s.maxQueuedBytes || queued > s.maxQueuedBytes-n {
			relayproto.PutBuf(b)
			return false
		}
		if s.queuedBytes.CompareAndSwap(queued, queued+n) {
			break
		}
	}
	select {
	case s.send <- b:
		return true
	default:
		s.queuedBytes.Add(-n)
		relayproto.PutBuf(b)
		return false
	}
}

// noteSentTo records that s has sent a datagram to id, so that id learns when s
// goes away. See maxSentTo for the table bound.
func (s *session) noteSentTo(id key.EndpointID) {
	if s.sentTo[id] {
		return
	}
	if s.sentTo == nil {
		s.sentTo = make(map[key.EndpointID]bool)
	} else if len(s.sentTo) >= maxSentTo {
		clear(s.sentTo)
	}
	s.sentTo[id] = true
}

func (s *session) replace(msg relayproto.RelayToClientMsg) {
	s.replaceOnce.Do(func() {
		s.replaced <- msg.AppendTo(nil)
	})
}

type byteLimiter struct {
	rate   float64
	burst  float64
	tokens float64
	last   time.Time
}

func newByteLimiter(rate int64, burst int) *byteLimiter {
	now := time.Now()
	return &byteLimiter{
		rate:   float64(rate),
		burst:  float64(burst),
		tokens: float64(burst),
		last:   now,
	}
}

func (l *byteLimiter) wait(ctx context.Context, n int) error {
	if l.rate <= 0 {
		return nil
	}
	for {
		now := time.Now()
		l.tokens += now.Sub(l.last).Seconds() * l.rate
		if l.tokens > l.burst {
			l.tokens = l.burst
		}
		l.last = now
		if l.tokens >= float64(n) {
			l.tokens -= float64(n)
			return nil
		}

		wait := time.Duration((float64(n) - l.tokens) / l.rate * float64(time.Second))
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}
