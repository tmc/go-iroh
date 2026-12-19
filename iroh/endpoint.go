package iroh

import (
	"context"
	stdtls "crypto/tls"
	"errors"
	"fmt"
	"io"
	"iter"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/tmc/go-iroh/dns"
	itls "github.com/tmc/go-iroh/internal/itls/tls"
	"github.com/tmc/go-iroh/internal/netreport"
	"github.com/tmc/go-iroh/internal/portmapper"
	"github.com/tmc/go-iroh/internal/proxyurl"
	quic "github.com/tmc/go-iroh/internal/qng"
	"github.com/tmc/go-iroh/internal/qng/qlog"
	"github.com/tmc/go-iroh/internal/qng/qlogwriter"
	"github.com/tmc/go-iroh/internal/socket"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
	"github.com/tmc/go-iroh/relay"
	"github.com/tmc/go-iroh/watch"
)

// Endpoint is a bound iroh node: it owns a secret key, a UDP socket, and the
// QUIC transport used to dial and accept connections. Create one with [Bind].
//
// An Endpoint is safe for concurrent use. Close it with [Endpoint.Shutdown].
type Endpoint struct {
	secretKey key.SecretKey
	alpns     []string
	// bindALPNs is the ALPN set WithALPNs configured at Bind. It is fixed for
	// the endpoint's lifetime, unlike alpns, which SetALPNs replaces.
	bindALPNs []string

	udp          *net.UDPConn
	sock         *socket.Socket
	magic        *socket.MagicConn
	relay        *socket.RelayTransport // nil when relays are disabled
	serveCtx     context.Context
	serveStop    context.CancelFunc
	transport    *quic.Transport
	listener     *quic.EarlyListener
	quicConf     *quic.Config
	keyLogWriter io.Writer
	keyExchange  KeyExchangePolicy
	sessionCache *SessionCache
	disableIP    bool
	relayFirst   bool
	verifySource func(net.Addr) bool
	pathFilter   PathFilter
	hooks        []EndpointHooks
	custom       []CustomTransport

	// remotes is the per-remote state registry. The endpoint owns it: it
	// registers every established connection so the actor for that remote can
	// track paths and select between them. The actor never holds a reference
	// back to the endpoint, so there is no import cycle.
	remotes *socket.RemoteMap
	lookup  *AddressLookupServices
	proxy   func(*url.URL) (*url.URL, error)

	mu          sync.Mutex
	closed      bool
	closedCh    chan struct{}
	acceptOwner acceptOwner
	// accepted holds the outcomes of handshakes that Accept started and
	// finished after the call that started them returned, for the next
	// Accept. acceptReady is signalled when one is added. acceptGen advances
	// when another loop takes over accepting, so that a handshake started
	// before then is not kept.
	accepted    []acceptResult
	acceptReady chan struct{}
	acceptGen   uint64
	admissions  admissions
	addrWatch   *watch.Value[netaddr.EndpointAddr]
	// externalPinned holds addresses pinned via AddExternalAddr until
	// RemoveExternalAddr. externalDiscovered holds the latest net report's
	// reflexive addresses, replaced wholesale per report. localDiscovered holds
	// local interface addresses refreshed on NetworkChange when no relays are
	// configured. Kept apart so each source can replace its own set cleanly.
	externalPinned      []netip.AddrPort
	externalDiscovered  []netip.AddrPort
	localDiscovered     []netip.AddrPort
	localInterfaceAddrs func() []netip.Addr
	netChangeCh         chan struct{}
	netReport           netReportRunner
	lastReport         *NetReport
	probeDone          chan struct{}
	nextStable         uint64
	stableIDs          map[*quic.Conn]uint64
	// lastGood records, per remote, the path whose handshake last completed,
	// keyed by Addr.String. The remote actor's selected path is not a
	// substitute: it covers a live connection only, and a dial needs the fact
	// to outlive it.
	lastGood map[key.EndpointID]string
	metrics  endpointMetrics
}

type acceptOwner int

const (
	acceptOwnerNone acceptOwner = iota
	acceptOwnerAccept
	acceptOwnerIncoming
	acceptOwnerListenStreams
	acceptOwnerRouter
)

// config holds the options assembled by [Option] values before [Bind].
type config struct {
	secretKey        key.SecretKey
	haveKey          bool
	alpns            []string
	bindAddr         netip.AddrPort
	bindOpts         BindOpts
	haveBindAddr     bool
	disableIP        bool
	relayMode                relay.Mode
	minRelayProtocolVersion  relay.ProtocolVersion
	relayProber              relay.Prober
	disableInitialRelayProbe bool
	lookup           *AddressLookupServices
	disableNetReport    bool
	netReport           netReportRunner
	netReportEvery      time.Duration
	localInterfaceAddrs func() []netip.Addr
	natPMP           bool
	natPMPGateway    netip.Addr
	natPMPPort       uint16
	keyLogWriter     io.Writer
	qlogSink         func(context.Context, QLOGConnection) io.WriteCloser
	keyExchange      KeyExchangePolicy
	transportConfig  *QUICTransportConfig
	pathSelector     socket.PathSelector
	relayFirst       bool
	verifySource     func(net.Addr) bool
	pathFilter       PathFilter
	hooks            []EndpointHooks
	custom           []CustomTransport
	proxy            func(*url.URL) (*url.URL, error)
}

// Option configures an [Endpoint] at [Bind] time.
type Option func(*config) error

type netReportRunner func(context.Context) (*netreport.Report, error)

// BindOpts configures how a bound IP socket participates in route selection.
//
// PrefixLen is the network prefix length matched by this socket. IsRequired
// keeps parity with Rust's bind options: a required bind fails the endpoint when
// the socket cannot be opened, which is also the behavior of this single-socket
// Go build. IsDefaultRoute marks the socket as a default route when non-nil.
//
// The zero value is usable and means "host route, required, default inferred".
type BindOpts struct {
	PrefixLen      uint8
	IsRequired     bool
	IsDefaultRoute *bool
}

// QUICTransportConfig configures stable QUIC transport settings used by
// endpoints. A zero field keeps the default.
type QUICTransportConfig struct {
	KeepAlivePeriod time.Duration
	MaxIdleTimeout  time.Duration
	// InitialPacketSize is the initial QUIC packet size in bytes.
	InitialPacketSize uint16
	// MaxIncomingStreams is the maximum number of concurrent bidirectional
	// streams accepted from a peer.
	MaxIncomingStreams int64
}

// WithSecretKey sets the endpoint's identity. If unset, [Bind] generates a
// random key.
func WithSecretKey(sk key.SecretKey) Option {
	return func(c *config) error {
		c.secretKey = sk
		c.haveKey = true
		return nil
	}
}

// WithALPNs sets the ALPN protocols this endpoint accepts on incoming
// connections. ALPN is Application-Layer Protocol Negotiation, the TLS
// extension QUIC uses to agree on the application protocol carried by a
// connection.
//
// Each ALPN is an arbitrary byte string represented as a Go string, matching
// crypto/tls and quic-go. Printable ASCII such as "example/1" is common, but
// strings may contain arbitrary bytes.
func WithALPNs(alpns ...string) Option {
	return func(c *config) error {
		c.alpns = append(c.alpns, alpns...)
		return nil
	}
}

// WithSourceAddressValidation sets the QUIC Retry policy for unvalidated
// incoming source addresses. The function receives the unvalidated remote
// address and returns true when qng should send a Retry packet before allowing
// the connection through to AcceptIncoming.
func WithSourceAddressValidation(f func(net.Addr) bool) Option {
	return func(c *config) error {
		c.verifySource = f
		return nil
	}
}

// WithPathFilter restricts the network paths connections may use. f is
// consulted with the remote endpoint and the path's transport address
// ([netaddr.IPAddr], [netaddr.RelayAddr] or [netaddr.CustomAddr]):
//
//   - for the first path of every connection, once the handshake has
//     authenticated the remote; a refused connection is closed and the accept
//     or connect fails with an error wrapping [ErrPathRefused];
//   - for each dial target before it is dialed;
//   - for every later path, incoming or outgoing: packets from a refused
//     address are dropped before any frame is processed, so a refused address
//     never becomes a path (multipath, NAT traversal, or migration), and NAT
//     traversal probes are never sent to it.
//
// A refused migration keeps the connection on its current path. If that path
// then goes silent while packets keep arriving on refused paths, the
// connection closes with a QUIC NO_VIABLE_PATH transport error instead of an
// idle timeout.
//
// f may be called concurrently and repeatedly: dial targets and first paths
// are checked on the calling goroutine, later paths on the connection's
// packet-processing goroutine, which caches a few verdicts per connection.
// f must be fast and must not block. With no filter set none of these checks
// run. Data accepted as 0-RTT early data may reach the application before the
// first-path check, as with [EndpointHooks].
//
// Rust iroh has no equivalent; the filter is local policy and changes nothing
// on the wire.
func WithPathFilter(f PathFilter) Option {
	return func(c *config) error {
		c.pathFilter = f
		return nil
	}
}

// PathFilter reports whether a connection to remote may use the network path
// addr. See [WithPathFilter].
type PathFilter func(remote key.EndpointID, addr netaddr.TransportAddr) bool

// ErrPathRefused reports that [WithPathFilter] refused every path to a remote.
var ErrPathRefused = errors.New("iroh: path refused by filter")

// WithBindAddr sets the local UDP address to bind. The default is an
// OS-assigned port on the IPv6 unspecified address, which the OS gives a
// dual-stack socket.
//
// An IPv4 address, 0.0.0.0 included, binds an IPv4-only socket, so the endpoint
// reaches IPv4 peers only and [Endpoint.LocalAddr] reports the family that was
// asked for. Pass an IPv6 address, or nothing, for dual-stack.
func WithBindAddr(addr netip.AddrPort) Option {
	return func(c *config) error {
		c.bindAddr = addr
		c.bindOpts = BindOpts{}
		c.haveBindAddr = true
		return nil
	}
}

// WithBindAddrOpts sets the local UDP address to bind with route-selection
// metadata. PrefixLen must fit the address family: at most 32 for IPv4 and at
// most 128 for IPv6.
func WithBindAddrOpts(addr netip.AddrPort, opts BindOpts) Option {
	return func(c *config) error {
		if err := validateBindOpts(addr, opts); err != nil {
			return err
		}
		c.bindAddr = addr
		c.bindOpts = opts
		c.haveBindAddr = true
		return nil
	}
}

func validateBindOpts(addr netip.AddrPort, opts BindOpts) error {
	if !addr.IsValid() {
		return errors.New("iroh: invalid bind address")
	}
	if addr.Addr().Is4() {
		if opts.PrefixLen > 32 {
			return fmt.Errorf("iroh: invalid IPv4 bind prefix length %d", opts.PrefixLen)
		}
		return nil
	}
	if opts.PrefixLen > 128 {
		return fmt.Errorf("iroh: invalid IPv6 bind prefix length %d", opts.PrefixLen)
	}
	return nil
}

// WithoutIPTransports prevents the endpoint from binding, advertising, or
// dialing direct IP addresses. Relay and custom transports still use the magic
// connection machinery.
func WithoutIPTransports() Option {
	return func(c *config) error {
		c.disableIP = true
		return nil
	}
}

// WithoutRelayTransports disables relay connectivity.
func WithoutRelayTransports() Option {
	return func(c *config) error {
		c.relayMode = relay.ModeDisabled()
		return nil
	}
}

// WithRelayFirstDial makes Connect try relay addresses before direct IP
// addresses when both are present. Direct IP addresses are still registered as
// QNT candidates after the handshake, so a connection can establish through a
// relay and then migrate ordinary traffic to a validated direct path.
func WithRelayFirstDial() Option {
	return func(c *config) error {
		c.relayFirst = true
		return nil
	}
}

// WithAddressLookup sets the address-lookup services the endpoint uses to
// resolve additional addresses for a remote endpoint (pkarr, DNS, in-memory).
// The per-remote state machine consults them through its resolve hook, and
// [Endpoint.Connect] consults them to seed a dial by endpoint ID alone. When
// unset, the endpoint does no lookup-driven address resolution and connects only
// to the addresses passed to Connect.
func WithAddressLookup(s *AddressLookupServices) Option {
	return func(c *config) error {
		c.lookup = s
		return nil
	}
}

// WithDNSResolver configures DNS endpoint discovery through the number0
// production origin. It is a convenience wrapper around [WithAddressLookup].
func WithDNSResolver(r *dns.Resolver) Option {
	return func(c *config) error {
		if c.lookup == nil {
			c.lookup = &AddressLookupServices{}
		}
		c.lookup.AddResolver(NewDNSAddressLookup(dns.N0DNSEndpointOriginProd, r))
		return nil
	}
}

// WithRelayMode selects which relay servers the endpoint uses. The default is
// [relay.ModeDisabled] (no relays), matching this build's direct-only default.
// Pass [relay.ModeDefault], [relay.ModeStaging], or [relay.ModeCustom] to enable
// relay connectivity.
func WithRelayMode(mode relay.Mode) Option {
	return func(c *config) error {
		c.relayMode = mode
		return nil
	}
}

// RelayProtocolVersion identifies a version of the iroh relay WebSocket
// protocol.
type RelayProtocolVersion = relay.ProtocolVersion

// WithMinRelayProtocolVersion sets the minimum relay protocol version the
// endpoint will offer and accept when connecting to relay servers. The zero
// value accepts all supported versions ([relay.ProtocolOldest]).
func WithMinRelayProtocolVersion(v RelayProtocolVersion) Option {
	return func(c *config) error {
		c.minRelayProtocolVersion = v
		return nil
	}
}

// WithInitialRelayProber sets the latency prober used by [Bind]'s background
// fastest-relay probe when multiple relays are configured. A nil prober uses
// [relay.HTTPConnectProber]. Calling WithInitialRelayProber re-enables
// background probing if [WithoutInitialRelayProbe] was set earlier.
func WithInitialRelayProber(p relay.Prober) Option {
	return func(c *config) error {
		c.relayProber = p
		c.disableInitialRelayProbe = false
		return nil
	}
}

// WithoutInitialRelayProbe disables the background fastest-relay probe started
// by [Bind] when multiple relays are configured. Without it the home relay
// stays on the initial bootstrap pick until a net_report lands or the home
// relay is changed explicitly.
func WithoutInitialRelayProbe() Option {
	return func(c *config) error {
		c.disableInitialRelayProbe = true
		c.relayProber = nil
		return nil
	}
}

// WithProxy routes relay connections, net report HTTP requests, and pkarr
// address-lookup requests through the proxy returned for each target URL. A nil
// proxy URL means connect directly. The proxy function may be called
// concurrently.
func WithProxy(proxy func(*url.URL) (*url.URL, error)) Option {
	return func(c *config) error {
		if proxy == nil {
			c.proxy = nil
			return nil
		}
		c.proxy = func(target *url.URL) (*url.URL, error) {
			proxyURL, err := proxy(target)
			if err != nil || proxyURL == nil {
				return proxyURL, err
			}
			if err := proxyurl.Validate(proxyURL); err != nil {
				return nil, fmt.Errorf("iroh: invalid proxy URL %s", proxyURL.Redacted())
			}
			return proxyURL, nil
		}
		return nil
	}
}

// ProxyFromEnvironment selects a proxy using the same rules as
// [http.ProxyFromEnvironment]. Like net/http, it reads the environment once
// per process. It selects HTTP_PROXY for HTTP requests and
// HTTPS_PROXY for HTTPS requests, honors NO_PROXY, and bypasses loopback
// targets.
func ProxyFromEnvironment(target *url.URL) (*url.URL, error) {
	if target == nil {
		return nil, errors.New("iroh: nil proxy target")
	}
	return http.ProxyFromEnvironment(&http.Request{URL: target})
}

// ProxyURL returns a proxy function that always returns u. The URL must use
// the http or https scheme and include a host.
func ProxyURL(u *url.URL) func(*url.URL) (*url.URL, error) {
	return func(*url.URL) (*url.URL, error) {
		if u == nil {
			return nil, errors.New("iroh: nil proxy URL")
		}
		proxyURL := *u
		return &proxyURL, nil
	}
}

// WithNetReport enables background net_report refreshes after [Bind].
//
// Deprecated: net_report runs by default whenever relays are configured. Use
// [WithoutNetReport] to turn it off.
func WithNetReport() Option {
	return func(c *config) error {
		c.disableNetReport = false
		return nil
	}
}

// WithoutNetReport disables background net_report refreshes.
//
// net_report measures relay latency and reports the QAD-derived global
// addresses that are advertised as local QNT candidates for active remotes.
// Without it the home relay stays whichever relay [Bind] picked to bootstrap
// with, which is the first in the relay map rather than the nearest one, and
// [Endpoint.NetReport] never reports a measurement.
func WithoutNetReport() Option {
	return func(c *config) error {
		c.disableNetReport = true
		return nil
	}
}

// WithNATPMP enables NAT-PMP UDP port mapping through gateway.
//
// NAT-PMP does not define a portable default-gateway discovery mechanism; pass
// the IPv4 address of the gateway that should receive NAT-PMP requests.
func WithNATPMP(gateway netip.Addr) Option {
	return func(c *config) error {
		if !gateway.IsValid() || !gateway.Is4() {
			return errors.New("iroh: invalid nat-pmp gateway")
		}
		c.natPMP = true
		c.natPMPGateway = gateway
		return nil
	}
}

func withNATPMPPort(port uint16) Option {
	return func(c *config) error {
		c.natPMPPort = port
		return nil
	}
}

func withLocalInterfaceAddrs(fn func() []netip.Addr) Option {
	return func(c *config) error {
		c.localInterfaceAddrs = fn
		return nil
	}
}

// WithKeyLogWriter writes TLS traffic secrets for direct peer QUIC handshakes
// in NSS SSLKEYLOGFILE format. It is for debugging only; writing these secrets
// compromises connection confidentiality.
func WithKeyLogWriter(w io.Writer) Option {
	return func(c *config) error {
		c.keyLogWriter = w
		return nil
	}
}

// QLOGConnection identifies the connection a qlog trace belongs to. It is
// passed to the sink installed by [WithQLOG].
type QLOGConnection struct {
	// ConnectionID is the original destination connection ID, lowercase hex.
	// It is the stem QLOGDIR uses for the trace's file name, so its exact
	// form is part of this API.
	ConnectionID string
	// Client reports whether this endpoint dialed the connection.
	Client bool
}

// WithQLOG sends this endpoint's qlog traces to sink instead of to the
// directory named by the QLOGDIR environment variable. sink is called once per
// connection, before the handshake; returning nil traces that connection not at
// all. The returned writer receives one JSON-seq qlog trace and is closed once,
// when the connection ends.
//
// The environment variable is process-wide, so several endpoints in one process
// interleave their traces in one directory keyed only by connection id. A sink
// is per-endpoint: give each one its own directory with [QLOGDir], or its own
// io.WriteCloser to route traces anywhere. QLOGDIR still applies to endpoints
// that install no sink.
func WithQLOG(sink func(context.Context, QLOGConnection) io.WriteCloser) Option {
	return func(c *config) error {
		c.qlogSink = sink
		return nil
	}
}

// QLOGDir returns a [WithQLOG] sink that writes <connection id>_<client|server>.sqlog
// files in dir, the layout QLOGDIR produces. It creates dir if needed, and
// traces nothing it cannot write.
func QLOGDir(dir string) func(context.Context, QLOGConnection) io.WriteCloser {
	return func(_ context.Context, conn QLOGConnection) io.WriteCloser {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil
		}
		side := "server"
		if conn.Client {
			side = "client"
		}
		f, err := os.Create(filepath.Join(dir, fmt.Sprintf("%s_%s.sqlog", conn.ConnectionID, side)))
		if err != nil {
			return nil
		}
		return f
	}
}

// qlogTracer adapts a WithQLOG sink to the QUIC stack's connection tracer,
// keeping qlogwriter's event model out of the iroh API. Without a sink the
// QLOGDIR tracer is used, exactly as before.
func qlogTracer(sink func(context.Context, QLOGConnection) io.WriteCloser) func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace {
	if sink == nil {
		return qlog.DefaultConnectionTracer
	}
	return func(ctx context.Context, isClient bool, connID quic.ConnectionID) qlogwriter.Trace {
		w := sink(ctx, QLOGConnection{ConnectionID: connID.String(), Client: isClient})
		if w == nil {
			return nil
		}
		trace := qlogwriter.NewConnectionFileSeq(w, isClient, connID)
		go trace.Run()
		return trace
	}
}

// WithKeyExchangePolicy selects the TLS key-exchange groups used for direct
// peer connections. The zero policy keeps the package default.
//
// Both peers must offer a group the other accepts. A dial to a peer with no
// group in common fails with [ErrTLSHandshakeFailure], whichever side's policy
// is the narrower one.
func WithKeyExchangePolicy(policy KeyExchangePolicy) Option {
	return func(c *config) error {
		if !policy.valid() {
			return fmt.Errorf("iroh: invalid key exchange policy %d", policy)
		}
		c.keyExchange = policy
		return nil
	}
}

// WithHooks registers endpoint hooks. Hooks run in registration order and may
// reject outgoing dials or completed handshakes.
func WithHooks(h EndpointHooks) Option {
	return func(c *config) error {
		if h != nil {
			c.hooks = append(c.hooks, h)
		}
		return nil
	}
}

// WithTransportConfig overrides stable QUIC transport settings. Unsupported
// qng internals remain private to the endpoint.
func WithTransportConfig(tc *QUICTransportConfig) Option {
	return func(c *config) error {
		c.transportConfig = tc
		return nil
	}
}

// WithPathSelector sets the policy used to choose among candidate network paths
// to a remote endpoint. When unset, the endpoint uses [BiasedRttPathSelector].
func WithPathSelector(selector PathSelector) Option {
	return func(c *config) error {
		if selector != nil {
			c.pathSelector = pathSelectorAdapter{selector: selector}
		}
		return nil
	}
}

// WithCustomTransport adds a custom transport backend to the magic socket.
// Custom transports own their wire format and exchange datagrams using
// [netaddr.CustomAddr] values advertised in endpoint addresses.
func WithCustomTransport(t CustomTransport) Option {
	return func(c *config) error {
		if t != nil {
			c.custom = append(c.custom, t)
		}
		return nil
	}
}

// Bind binds a UDP socket and returns a ready [Endpoint].
//
// By default the endpoint enables qng datagrams and advertises the iroh
// multipath path limit. Direct UDP works without relays; relay transport,
// address discovery, and QNT hole-punching are separate connectivity features.
func Bind(ctx context.Context, opts ...Option) (*Endpoint, error) {
	var c config
	for _, opt := range opts {
		if err := opt(&c); err != nil {
			return nil, err
		}
	}
	if c.netReportEvery == 0 {
		c.netReportEvery = 5 * time.Minute
	}
	if !c.haveKey {
		sk, err := key.GenerateSecretKey()
		if err != nil {
			return nil, fmt.Errorf("iroh: generate key: %w", err)
		}
		c.secretKey = sk
	}

	bind := c.bindAddr
	if !c.haveBindAddr {
		bind = netip.AddrPortFrom(netip.IPv6Unspecified(), 0)
	}
	udp, err := bindPacketConn(c, bind)
	if err != nil {
		return nil, fmt.Errorf("iroh: bind udp: %w", err)
	}

	quicConf := &quic.Config{
		KeepAlivePeriod:                HeartbeatInterval,
		MaxIdleTimeout:                 RelayPathMaxIdleTimeout,
		EnableDatagrams:                true,
		InitialMaxPathID:               initialMaxPathID(),
		MaxRemoteNATTraversalAddresses: maxRemoteNATTraversalAddresses(),
		Tracer:                         qlogTracer(c.qlogSink),
		// Accept 0-RTT early data on incoming connections that resume a prior
		// session. Allow0RTT is ignored for dialed connections, so sharing this
		// config with Connect is safe. Mirrors the Rust server enabling early
		// data with max_early_data_size = u32::MAX (iroh/src/tls.rs:118).
		Allow0RTT: true,
		// Remember the server's NEW_TOKEN frames so a resuming dial can present a
		// validation token. Without it the server cannot validate the client's
		// address ahead of the handshake and rejects 0-RTT. Tokens are keyed by
		// the TLS server name (ServerName(id)), the same per-peer bucketing the
		// session cache uses. The capacity matches maxTLSTickets.
		TokenStore: quic.NewLRUTokenStore(32, 8),
		// The first path is checked in afterHandshake, which installs the
		// per-connection filter; until then qng refuses every other path.
		RequirePathFilter: c.pathFilter != nil,
	}
	if c.transportConfig != nil {
		if c.transportConfig.KeepAlivePeriod != 0 {
			quicConf.KeepAlivePeriod = c.transportConfig.KeepAlivePeriod
		}
		if c.transportConfig.MaxIdleTimeout != 0 {
			quicConf.MaxIdleTimeout = c.transportConfig.MaxIdleTimeout
		}
		if c.transportConfig.InitialPacketSize != 0 {
			quicConf.InitialPacketSize = c.transportConfig.InitialPacketSize
		}
		if c.transportConfig.MaxIncomingStreams != 0 {
			quicConf.MaxIncomingStreams = c.transportConfig.MaxIncomingStreams
		}
	}
	// The QUIC transport is driven over the magic socket rather than the raw
	// UDP socket: a single net.PacketConn that multiplexes every iroh path. The
	// magic socket always carries the direct-IP transport and, when relays are
	// configured, a relay transport.
	sock := socket.NewSocket()

	var relayActor *socket.RelayActor
	var relayTLS *stdtls.Config
	relayMap := c.relayMode.Map()
	if !relayMap.IsEmpty() {
		if curves := c.keyExchange.CurvePreferences(); len(curves) > 0 {
			relayTLS = &stdtls.Config{
				MinVersion:       stdtls.VersionTLS13,
				CurvePreferences: curves,
			}
		}
		relayActor = socket.NewRelayActor(socket.RelayActorConfig{
			SecretKey:          c.secretKey,
			Map:                relayMap,
			Proxy:              c.proxy,
			MinProtocolVersion: c.minRelayProtocolVersion,
			TLSConfig:          relayTLS,
		})
	}

	custom := customTransportAdapters(c.custom)
	var magic *socket.MagicConn
	if udp == nil {
		magic = socket.NewMagicConnRelayOnly(sock, relayActor, custom...)
	} else {
		magic = socket.NewMagicConnWithTransports(sock, udp, relayActor, custom...)
	}
	serveCtx, serveStop := context.WithCancel(context.Background())
	go magic.Serve(serveCtx)

	ep := &Endpoint{
		secretKey: c.secretKey,
		alpns:     slices.Clone(c.alpns),
		bindALPNs: slices.Clone(c.alpns),
		udp:       udp,
		sock:      sock,
		magic:     magic,
		relay:     magic.Relay(),
		serveCtx:  serveCtx,
		serveStop: serveStop,
		transport: &quic.Transport{
			Conn:                magic,
			ConnectionIDLength:  8,
			VerifySourceAddress: c.verifySource,
		},
		quicConf:     quicConf,
		keyLogWriter: c.keyLogWriter,
		keyExchange:  c.keyExchange,
		sessionCache: NewSessionCache(),
		// A nil udp means there is no IP transport (relay-only bind, or the js
		// build where bindPacketConn never returns a socket), so IP addresses
		// must not be advertised regardless of the requested disableIP.
		disableIP:    c.disableIP || udp == nil,
		relayFirst:   c.relayFirst,
		verifySource: c.verifySource,
		pathFilter:   c.pathFilter,
		hooks:               append([]EndpointHooks(nil), c.hooks...),
		custom:              append([]CustomTransport(nil), c.custom...),
		lookup:              c.lookup,
		proxy:               c.proxy,
		localInterfaceAddrs: c.localInterfaceAddrs,
		netChangeCh:         make(chan struct{}, 1),
		closedCh:            make(chan struct{}),
		acceptReady:         make(chan struct{}, 1),
		admissions:          admissions{max: maxAdmitting},
		stableIDs:           make(map[*quic.Conn]uint64),
	}
	if ep.localInterfaceAddrs == nil {
		ep.localInterfaceAddrs = hostInterfaceAddrs
	}
	if ep.proxy != nil && ep.lookup != nil {
		ep.lookup.setProxy(ep.proxy)
	}
	// Assigned after the literal: the runner needs ep.transport so QAD
	// probes ride the endpoint's own socket (see qadDialer).
	ep.netReport = endpointNetReportRunner(c, relayMap, ep.qadDialer())
	// The per-remote state registry shares the serve context: its actors stop
	// when the endpoint's recv loop stops. Its resolve hook is backed by the
	// endpoint's address-lookup services (slice G), passed down as a func value
	// so internal/socket does not import iroh.
	ep.remotes = socket.NewRemoteMapWithMetrics(serveCtx, c.pathSelector, ep.resolveFunc(), magic.MetricsSet())
	if ep.disableIP {
		// No IP transports: upgrade-tick hole punching has nothing to punch
		// toward and wedges in-flight relay streams (perflab: relay-forced
		// transfers stall at the 60 s upgrade tick).
		ep.remotes.DisableHolepunch()
	}
	// Reaped remotes release their mapped addresses, so the socket's tables do
	// not grow without bound under peer churn (upstream iroh issue #4293).
	ep.remotes.SetOnEvict(func(id key.EndpointID, addrs []socket.Addr) {
		sock.EvictRemote(id, addrs)
		ep.forgetRemote(id)
	})
	ep.magic.SetEndpointSender(func(id key.EndpointID, p []byte) bool {
		err := ep.remotes.Actor(id).SendDatagram(p, func(addr socket.Addr, data []byte) bool {
			return ep.magic.SendAddr(addr, data)
		})
		return err == nil
	})

	// Select an initial home relay immediately so Bind never blocks on
	// network probes. This bootstrap pick is the relay map's order, not a
	// latency measurement; when multiple relays are configured, a background
	// probe races for the fastest reachable relay and switches away from the
	// bootstrap pick only if it is still active and no net_report has landed.
	var bootstrapRelay netaddr.RelayURL
	var relayURLs []netaddr.RelayURL
	if ep.relay != nil {
		relayURLs = relayMap.URLs()
		if len(relayURLs) > 0 {
			bootstrapRelay = relayURLs[0]
			ep.relay.SetHomeRelay(bootstrapRelay)
		}
	}

	if len(c.alpns) > 0 {
		if err := ep.startListener(); err != nil {
			serveStop()
			if udp != nil {
				udp.Close()
			}
			return nil, err
		}
	}
	ep.addrWatch = watch.NewValueFunc(ep.Addr(), endpointAddrEqual)
	if ep.relay != nil && len(relayURLs) > 1 && !c.disableInitialRelayProbe && (c.relayProber != nil || (c.netReport == nil && !socket.AllLoopbackRelays(relayURLs))) {
		prober := c.relayProber
		if prober == nil {
			prober = relay.HTTPConnectProber(relayTLS)
		}
		ep.probeDone = make(chan struct{})
		go ep.probeInitialHomeRelay(serveCtx, relayMap.Clone(), bootstrapRelay, prober)
	}
	if ep.netReport != nil {
		go ep.runNetReport(serveCtx, c.netReportEvery)
	}
	if c.natPMP {
		go ep.runNATPMP(serveCtx, c.natPMPGateway, c.natPMPPort)
	}
	return ep, nil
}

// probeInitialHomeRelay races concurrent latency probes in the background
// after Bind sets the bootstrap home relay. It switches away from bootstrap
// only if no net_report has landed yet and the home relay is still bootstrap.
func (e *Endpoint) probeInitialHomeRelay(ctx context.Context, m *relay.Map, bootstrap netaddr.RelayURL, prober relay.Prober) {
	defer close(e.probeDone)
	res, err := m.Fastest(ctx, prober)
	if err != nil || res.URL.Equal(bootstrap) {
		return
	}
	e.mu.Lock()
	switched := false
	if e.lastReport == nil {
		switched = e.relay.ReplaceHomeRelay(bootstrap, res.URL)
		if switched {
			e.updateAddrWatchLocked()
		}
	}
	e.mu.Unlock()
	if switched && e.magic != nil {
		e.magic.RecordRelayHomeChange()
	}
}

func (e *Endpoint) setSourceAddressValidation(f func(net.Addr) bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.verifySource = f
	e.transport.VerifySourceAddress = f
}

func (e *Endpoint) sourceAddressValidation() func(net.Addr) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.verifySource
}

func endpointNetReportRunner(c config, relayMap *relay.Map, dialer netreport.QADDialer) netReportRunner {
	if c.netReport != nil {
		return c.netReport
	}
	if c.disableNetReport || relayMap.IsEmpty() {
		return nil
	}
	client := netreport.NewClient(relayMap)
	client = client.WithProxy(c.proxy)
	if dialer != nil {
		client = client.WithQADDialer(dialer)
	}
	return func(ctx context.Context) (*netreport.Report, error) {
		return client.GetReport(ctx, netreport.IfStateDetails{HaveV4: true, HaveV6: true}, false)
	}
}

// qadDialer returns the dialer net_report uses for QAD probes. Dials on the
// endpoint's own transport share its UDP socket, so the address a relay
// observes is the endpoint's real public mapping — a usable dial and
// hole-punch candidate. Nil when there is no IP transport; net_report then
// falls back to a private per-probe socket.
func (e *Endpoint) qadDialer() netreport.QADDialer {
	if e.udp == nil {
		return nil
	}
	return func(ctx context.Context, addr netip.AddrPort, tlsConf *itls.Config, cfg *quic.Config) (*quic.Conn, error) {
		return e.transport.Dial(ctx, net.UDPAddrFromAddrPort(addr), tlsConf, cfg)
	}
}

func initialMaxPathID() *uint32 {
	v := uint32(MaxMultipathPaths)
	return &v
}

func maxRemoteNATTraversalAddresses() *uint8 {
	v := uint8(MaxQNTAddresses)
	return &v
}

// startListener begins accepting incoming connections with the current ALPNs.
// It uses an early listener so the QUIC stack can accept 0-RTT early data from
// peers that resume a prior session.
func (e *Endpoint) startListener() error {
	serverTLS, err := serverTLSConfigWithCurves(e.secretKey, e.alpns, e.keyExchange.curves())
	if err != nil {
		return err
	}
	serverTLS.KeyLogWriter = e.keyLogWriter
	ln, err := e.transport.ListenEarly(serverTLS, e.quicConf)
	if err != nil {
		return fmt.Errorf("iroh: listen: %w", err)
	}
	e.listener = ln
	return nil
}

// SetALPNs sets the ALPN protocols the endpoint accepts and begins (or
// continues) listening for incoming connections. It is the Go analog of the Rust
// Endpoint::set_alpns (iroh/src/endpoint.rs), used by [Router.Spawn] to register
// every protocol's ALPN at once.
//
// SetALPNs replaces the accepted ALPN set. If a listener is already running, it
// is closed first; established connections are unaffected. SetALPNs returns an
// error while an accept loop owner such as [Endpoint.Accept], [Endpoint.AcceptIncoming],
// [Endpoint.ListenStreams], or [Router] is active. Pass each ALPN as an arbitrary
// byte string represented as a Go string; see [WithALPNs].
func (e *Endpoint) SetALPNs(alpns []string) error {
	return e.setALPNs(alpns, acceptOwnerNone)
}

// boundALPNs returns the ALPNs [WithALPNs] configured at [Bind], not the set
// the endpoint accepts now: [SetALPNs] and [Router] both replace that set by
// design, so the current one says nothing about the caller's intent.
func (e *Endpoint) boundALPNs() []string {
	return slices.Clone(e.bindALPNs)
}

func (e *Endpoint) setALPNs(alpns []string, allowedOwner acceptOwner) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return ErrEndpointClosed
	}
	if e.acceptOwner != acceptOwnerNone && e.acceptOwner != allowedOwner {
		return ErrEndpointAcceptLoopInUse
	}
	next := slices.Clone(alpns)
	if e.listener != nil {
		if err := e.listener.Close(); err != nil {
			return fmt.Errorf("iroh: close listener: %w", err)
		}
		e.listener = nil
	}
	prev := e.alpns
	e.alpns = next
	if err := e.startListener(); err != nil {
		e.alpns = prev
		return err
	}
	return nil
}

// ID returns the endpoint's network identifier.
func (e *Endpoint) ID() key.EndpointID { return e.secretKey.Public().EndpointID() }

// SecretKey returns the endpoint's secret key.
func (e *Endpoint) SecretKey() key.SecretKey { return e.secretKey }

// LocalAddr returns the bound UDP address, as reported by the socket. For a
// dual-stack socket that is an IPv6 address whatever [WithBindAddr] was given;
// see WithBindAddr for which bind addresses are dual-stack.
func (e *Endpoint) LocalAddr() netip.AddrPort {
	if e.udp == nil {
		return netip.AddrPort{}
	}
	return e.udp.LocalAddr().(*net.UDPAddr).AddrPort()
}

// externalNATLocked returns the pinned, net-report-discovered, and locally
// discovered direct candidates, deduplicated. e.mu must be held.
func (e *Endpoint) externalNATLocked() []netip.AddrPort {
	out := append([]netip.AddrPort(nil), e.externalPinned...)
	for _, addr := range e.externalDiscovered {
		out = appendUniqueNATTraversalCandidate(out, addr)
	}
	for _, addr := range e.localDiscovered {
		out = appendUniqueNATTraversalCandidate(out, addr)
	}
	return out
}

// NetworkChange notifies the endpoint that the host's network interfaces or
// routes have changed.
//
// When no relays are configured, NetworkChange immediately refreshes local
// direct addresses from the host's network interfaces and updates [WatchAddr]
// and NAT traversal candidates without waiting for a periodic refresh (upstream
// n0-computer/iroh#4605). When relays are configured and net_report is enabled,
// it triggers an immediate net_report refresh.
func (e *Endpoint) NetworkChange() {
	if e.isClosed() {
		return
	}
	if e.relay == nil {
		e.updateLocalDirectAddrs()
		if e.netReport != nil {
			select {
			case e.netChangeCh <- struct{}{}:
			default:
			}
		}
		return
	}
	if e.netReport != nil {
		select {
		case e.netChangeCh <- struct{}{}:
		default:
		}
	}
}

func (e *Endpoint) updateLocalDirectAddrs() bool {
	if e.disableIP || e.localInterfaceAddrs == nil {
		return false
	}
	local := e.LocalAddr()
	if !local.IsValid() || local.Port() == 0 {
		return false
	}
	var next []netip.AddrPort
	if !local.Addr().IsUnspecified() {
		next = appendUniqueNATTraversalCandidate(next, local)
	} else {
		v4Only := local.Addr().Is4()
		for _, ip := range e.localInterfaceAddrs() {
			ip = ip.Unmap()
			if v4Only && !ip.Is4() {
				continue
			}
			next = appendUniqueNATTraversalCandidate(next, netip.AddrPortFrom(ip, local.Port()))
		}
	}

	e.mu.Lock()
	if equalAddrPorts(e.localDiscovered, next) {
		e.mu.Unlock()
		return false
	}
	e.localDiscovered = next
	e.updateAddrWatchLocked()
	e.mu.Unlock()

	e.advertiseNATTraversalCandidates()
	return true
}

// localNATTraversalCandidates returns concrete local direct addresses this
// endpoint can hand to qng's QNT state. The default bind address is unspecified
// ([::]:port), which is not a usable candidate and must not be advertised.
// QAD-derived external addresses are appended after the same canonicalization
// and validity checks.
func (e *Endpoint) localNATTraversalCandidates() []netip.AddrPort {
	var addrs []netip.AddrPort
	if e.disableIP {
		return addrs
	}
	if addr, ok := canonicalNATTraversalCandidate(e.LocalAddr()); ok {
		addrs = appendUniqueNATTraversalCandidate(addrs, addr)
	}
	e.mu.Lock()
	external := e.externalNATLocked()
	e.mu.Unlock()
	for _, addr := range external {
		addrs = appendUniqueNATTraversalCandidate(addrs, addr)
	}
	return addrs
}

// setExternalNATTraversalCandidates replaces the discovered external
// candidate set: net reports are authoritative, and replacement retires
// mappings the NAT rebound. Pinned addresses are a separate set.
func (e *Endpoint) setExternalNATTraversalCandidates(addrs ...netip.AddrPort) bool {
	var next []netip.AddrPort
	for _, addr := range addrs {
		next = appendUniqueNATTraversalCandidate(next, addr)
	}

	e.mu.Lock()
	if equalAddrPorts(e.externalDiscovered, next) {
		e.mu.Unlock()
		return false
	}
	e.externalDiscovered = next
	e.updateAddrWatchLocked()
	e.mu.Unlock()

	e.advertiseNATTraversalCandidates()
	return true
}

// AddExternalAddr pins addr as an externally reachable address and advertises
// it as a QNT NAT traversal candidate until RemoveExternalAddr; net reports
// never drop it. Invalid, unspecified, or zero-port addresses are ignored.
func (e *Endpoint) AddExternalAddr(addr netip.AddrPort) {
	if e.disableIP {
		return
	}
	e.mu.Lock()
	next := appendUniqueNATTraversalCandidate(append([]netip.AddrPort(nil), e.externalPinned...), addr)
	if equalAddrPorts(e.externalPinned, next) {
		e.mu.Unlock()
		return
	}
	e.externalPinned = next
	e.updateAddrWatchLocked()
	e.mu.Unlock()
	e.advertiseNATTraversalCandidates()
}

// RemoveExternalAddr removes addr from the endpoint's externally reachable
// addresses and stops advertising it as a QNT NAT traversal candidate. It
// returns true if addr was present. Invalid, unspecified, or zero-port addresses
// are ignored.
func (e *Endpoint) RemoveExternalAddr(addr netip.AddrPort) bool {
	if e.disableIP {
		return false
	}
	addr, ok := canonicalNATTraversalCandidate(addr)
	if !ok {
		return false
	}

	e.mu.Lock()
	i := slices.Index(e.externalPinned, addr)
	if i < 0 {
		e.mu.Unlock()
		return false
	}
	e.externalPinned = slices.Delete(e.externalPinned, i, i+1)
	e.updateAddrWatchLocked()
	e.mu.Unlock()
	e.advertiseNATTraversalCandidates()
	return true
}

func (e *Endpoint) applyNetReport(report netreport.Report) bool {
	publicReport := netReportFromInternal(report)
	e.mu.Lock()
	e.lastReport = &publicReport
	e.mu.Unlock()

	changed := e.setExternalNATTraversalCandidates(report.GlobalV4, report.GlobalV6)
	// A net_report in flight when a relay is removed still names it as
	// preferred; applying that report would move the home relay back to a
	// relay that is no longer configured. Only a still-configured relay may
	// become home.
	if e.relay != nil && !report.PreferredRelay.IsZero() && e.relay.HasRelay(report.PreferredRelay) {
		current := e.relay.HomeRelayStatus().Current()
		if current == nil || !current.URL.Equal(report.PreferredRelay) {
			e.relay.SetHomeRelay(report.PreferredRelay)
			if e.magic != nil {
				e.magic.RecordRelayHomeChange()
			}
			e.mu.Lock()
			e.updateAddrWatchLocked()
			e.mu.Unlock()
			changed = true
		}
	}
	return changed
}

// NetReport returns the most recent network report applied to the endpoint.
// The boolean result is false when no report has completed yet.
func (e *Endpoint) NetReport() (NetReport, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.lastReport == nil {
		return NetReport{}, false
	}
	return e.lastReport.clone(), true
}

// RemoteInfo returns a snapshot of known addressing information for remote.
// It returns false if the endpoint has no recent state for remote.
func (e *Endpoint) RemoteInfo(remote key.EndpointID) (RemoteInfo, bool) {
	if e == nil || e.remotes == nil {
		return RemoteInfo{}, false
	}
	info, ok := e.remotes.RemoteInfo(remote)
	if !ok {
		return RemoteInfo{}, false
	}
	return remoteInfoFromSocket(info), true
}

func (e *Endpoint) refreshNetReport(ctx context.Context) error {
	if e.netReport == nil {
		return nil
	}
	report, err := e.netReport(ctx)
	if report != nil {
		e.metrics.netReportReports.Add(1)
		if report.Full {
			e.metrics.netReportReportsFull.Add(1)
			e.metrics.netReportPortmapAttempts.Add(1)
		}
		if e.applyNetReport(*report) {
			e.metrics.netReportPortmapExternalAddressUpdated.Add(1)
		}
	}
	if err != nil {
		e.metrics.netReportFailed.Add(1)
		return fmt.Errorf("iroh: netreport: %w", err)
	}
	return nil
}

func (e *Endpoint) runNetReport(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 5 * time.Minute
	}
	_ = e.refreshNetReport(ctx)
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_ = e.refreshNetReport(ctx)
		case <-e.netChangeCh:
			_ = e.refreshNetReport(ctx)
			t.Reset(interval)
		}
	}
}

func (e *Endpoint) runNATPMP(ctx context.Context, gateway netip.Addr, port uint16) {
	if e.disableIP {
		return
	}
	local := e.LocalAddr()
	if !local.IsValid() || local.Port() == 0 {
		return
	}
	client := portmapper.NATPMPClient{
		Gateway: gateway,
		Port:    port,
		Timeout: 2 * time.Second,
	}
	const requestedLifetime = time.Hour
	internalPort := local.Port()
	var current netip.AddrPort
	defer func() {
		if current.IsValid() {
			e.RemoveExternalAddr(current)
			deleteCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_, _ = client.MapUDP(deleteCtx, internalPort, current.Port(), 0)
		}
	}()

	for {
		mapping, err := client.MapUDP(ctx, internalPort, internalPort, requestedLifetime)
		if err == nil && mapping.ExternalAddr.IsValid() {
			if current.IsValid() && current != mapping.ExternalAddr {
				e.RemoveExternalAddr(current)
			}
			current = mapping.ExternalAddr
			e.AddExternalAddr(current)
			e.metrics.netReportPortmapAttempts.Add(1)
			e.metrics.netReportPortmapExternalAddressUpdated.Add(1)
		} else if err != nil {
			e.metrics.netReportFailed.Add(1)
		}
		wait := requestedLifetime / 2
		if err == nil && mapping.Lifetime > 0 {
			wait = mapping.Lifetime / 2
		}
		if wait < 30*time.Second {
			wait = 30 * time.Second
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
	}
}

func (e *Endpoint) advertiseNATTraversalCandidates() {
	if e.remotes == nil {
		return
	}
	candidates := e.localNATTraversalCandidates()
	e.remotes.AddNATTraversalAddresses(candidates)
}

func canonicalNATTraversalCandidate(addr netip.AddrPort) (netip.AddrPort, bool) {
	if !addr.IsValid() || addr.Port() == 0 || addr.Addr().IsUnspecified() {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port()), true
}

func appendUniqueNATTraversalCandidate(addrs []netip.AddrPort, addr netip.AddrPort) []netip.AddrPort {
	addr, ok := canonicalNATTraversalCandidate(addr)
	if !ok {
		return addrs
	}
	for _, a := range addrs {
		if a == addr {
			return addrs
		}
	}
	return append(addrs, addr)
}

func equalAddrPorts(a, b []netip.AddrPort) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// Addr returns the endpoint's [netaddr.EndpointAddr] from currently-known local
// information: its id, the bound direct address, any custom transport
// addresses, and (when relays are enabled and a home relay is connected) its
// home relay URL. Later slices add reflexive addresses.
func (e *Endpoint) Addr() netaddr.EndpointAddr {
	a := netaddr.NewEndpointAddr(e.ID())
	if !e.disableIP {
		// The bind address is unspecified ([::]:port) unless the caller chose
		// one, and that is not something a peer can dial: it means "every
		// interface on that host". Advertising it gives peers a target that
		// resolves to their own loopback, and it makes NAT traversal probes
		// arrive from a source the connection does not recognize.
		if addr, ok := canonicalNATTraversalCandidate(e.LocalAddr()); ok {
			a = a.WithIP(addr)
		}
	}
	e.mu.Lock()
	external := e.externalNATLocked()
	e.mu.Unlock()
	if !e.disableIP {
		for _, addr := range external {
			a = a.WithIP(addr)
		}
	}
	for _, addr := range e.localCustomAddrs(context.Background()) {
		a = a.WithAddrs(addr)
	}
	if e.relay != nil {
		if st := e.relay.HomeRelayStatus().Current(); st != nil {
			a = a.WithRelayURL(st.URL)
		}
	}
	return a
}

// WatchAddr returns a watcher over the endpoint's current advertised address.
// It updates when local external NAT candidates are added or replaced.
func (e *Endpoint) WatchAddr() watch.Observer[netaddr.EndpointAddr] {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.addrWatch == nil {
		e.addrWatch = watch.NewValueFunc(e.addrLocked(), endpointAddrEqual)
	}
	return e.addrWatch.Watch()
}

func (e *Endpoint) updateAddrWatchLocked() {
	if e.addrWatch != nil {
		e.addrWatch.Set(e.addrLocked())
	}
}

func endpointAddrEqual(a, b netaddr.EndpointAddr) bool {
	return a.ID.Equal(b.ID) && equalTransportAddrs(a.Addrs(), b.Addrs())
}

func (e *Endpoint) addrLocked() netaddr.EndpointAddr {
	a := netaddr.NewEndpointAddr(e.ID())
	if !e.disableIP {
		if addr, ok := canonicalNATTraversalCandidate(e.LocalAddr()); ok {
			a = a.WithIP(addr)
		}
		for _, addr := range e.externalNATLocked() {
			a = a.WithIP(addr)
		}
	}
	for _, addr := range e.localCustomAddrs(context.Background()) {
		a = a.WithAddrs(addr)
	}
	if e.relay != nil {
		if st := e.relay.HomeRelayStatus().Current(); st != nil {
			a = a.WithRelayURL(st.URL)
		}
	}
	return a
}

func (e *Endpoint) localCustomAddrs(ctx context.Context) []netaddr.CustomAddr {
	return customTransportLocalAddrs(ctx, e.custom)
}

func equalTransportAddrs(a, b []netaddr.TransportAddr) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Compare(b[i]) != 0 {
			return false
		}
	}
	return true
}

// RelayStatus is the connection status of the endpoint's home relay, observed
// through [Endpoint.HomeRelayStatus].
type RelayStatus = socket.RelayStatus

// RelayConfig configures a relay server used by an endpoint.
type RelayConfig = relay.Config

// HomeRelayStatus returns a watcher over the endpoint's home relay connection
// status. The watched value is nil until a home relay is selected; it updates
// whenever the home relay or its connection state changes. When relays are
// disabled the watcher always reports nil.
//
// It is the Go analog of the Rust Endpoint::home_relay_status
// (iroh/src/endpoint.rs:1324).
func (e *Endpoint) HomeRelayStatus() watch.Observer[*RelayStatus] {
	if e.relay == nil {
		return watch.NewValue[*RelayStatus](nil).Watch()
	}
	return e.relay.HomeRelayStatus()
}

// Online blocks until the endpoint has a connected home relay, or until ctx is
// done. It returns nil once connected, or ctx.Err() if the context ends first.
// When relays are disabled it returns [ErrNoRelay] immediately.
//
// It is the Go analog of the Rust Endpoint::online (iroh/src/endpoint.rs:1295).
func (e *Endpoint) Online(ctx context.Context) error {
	if e.relay == nil {
		return ErrNoRelay
	}
	w := e.relay.HomeRelayStatus()
	for {
		if st := w.Current(); st != nil && st.IsConnected() {
			return nil
		}
		if _, err := w.Updated(ctx); err != nil {
			return err
		}
	}
}

// ErrNoRelay is returned by [Endpoint.Online] when the endpoint has no relays
// configured (relays disabled), so it can never come online via a relay.
var ErrNoRelay = errors.New("iroh: no relays configured")

// InsertRelay adds or replaces a relay server configuration. It returns the
// previous config for url when one existed.
func (e *Endpoint) InsertRelay(url netaddr.RelayURL, cfg *RelayConfig) (*RelayConfig, error) {
	if e.isClosed() {
		return nil, ErrEndpointClosed
	}
	if e.relay == nil {
		return nil, ErrNoRelay
	}
	next := RelayConfig{URL: url}
	if cfg != nil {
		next = *cfg
		next.URL = url
	}
	prev, ok := e.relay.InsertRelay(url, next)
	e.mu.Lock()
	e.updateAddrWatchLocked()
	e.mu.Unlock()
	if !ok {
		return nil, nil
	}
	return &prev, nil
}

// RemoveRelay removes a relay server configuration. It returns the removed
// config, or nil if url was not configured.
func (e *Endpoint) RemoveRelay(url netaddr.RelayURL) *RelayConfig {
	if e.isClosed() || e.relay == nil {
		return nil
	}
	prev, ok := e.relay.RemoveRelay(url)
	e.mu.Lock()
	e.updateAddrWatchLocked()
	e.mu.Unlock()
	if !ok {
		return nil
	}
	return &prev
}

// errNoALPNs reports an endpoint that cannot accept because it was bound
// without any ALPNs.
var errNoALPNs = errors.New("iroh: no ALPNs configured; nothing to accept")

// ErrEndpointClosed is returned by operations on a closed [Endpoint].
var ErrEndpointClosed = errors.New("iroh: endpoint closed")

// ErrEndpointAcceptLoopInUse is returned when an operation would start or
// reconfigure an endpoint accept loop while another accept owner is active.
var ErrEndpointAcceptLoopInUse = errors.New("iroh: endpoint accept loop in use")

// ErrSelfConnect is returned by [Endpoint.Connect] when asked to dial the
// endpoint's own id.
var ErrSelfConnect = errors.New("iroh: cannot connect to self")

// ErrNoAddress is returned when an [netaddr.EndpointAddr] has no usable address:
// no direct IP and no relay URL (or relays are disabled on this endpoint).
var ErrNoAddress = errors.New("iroh: no reachable address for endpoint")

// ErrConnectRejected is returned when an endpoint hook rejects a dial before
// any packet is sent.
var ErrConnectRejected = errors.New("iroh: connect rejected by hook")

// ErrHandshakeRejected is returned when an endpoint hook rejects a completed
// handshake.
var ErrHandshakeRejected = errors.New("iroh: handshake rejected by hook")

// ErrConnClosedDuringHandshake is returned when an incoming connection attempt
// dies before completing its handshake (for example, a handshake timeout).
// [Endpoint.Accept] skips such attempts and keeps accepting.
var ErrConnClosedDuringHandshake = errors.New("iroh: connection closed during handshake")

// Connect dials the endpoint identified by addr and negotiates alpn, returning
// an established [Conn]. It starts a handshake on the direct IP addresses in
// addr and then (if relays are enabled) on the relay URLs, in that order but
// staggered rather than one after the other, and takes the first that completes.
// A relay path carries the QUIC handshake over a relay mapped address that
// routes through the relay transport.
//
// When addr carries no usable address at all - a dial by endpoint ID alone -
// Connect resolves one through the services given to [WithAddressLookup] and
// dials the first answer that has any. Such a call waits on the lookup, so it
// blocks where it would once have failed at once; it still returns
// [ErrNoAddress] when no service is configured or none answers before the
// deadline. Connect does not consult the lookup when addr already has an
// address, even if none of them work.
//
// Connect blocks until the handshake completes and the peer identity is
// verified. To send 0-RTT early data before the handshake completes, use
// [Endpoint.ConnectEarly] and [Connecting.Into0RTT].
func (e *Endpoint) Connect(ctx context.Context, addr netaddr.EndpointAddr, alpn string) (*Conn, error) {
	e.metrics.connectsStarted.Add(1)
	ok := false
	defer func() {
		if !ok {
			e.metrics.connectsFailed.Add(1)
		}
	}()
	// Bound the whole connect, including the handshake hooks run by Connection,
	// by ConnectTimeout. connectEarly sees this deadline and does not re-wrap.
	if _, has := ctx.Deadline(); !has {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, ConnectTimeout)
		defer cancel()
	}
	c, err := e.connectEarly(ctx, addr, alpn)
	if err != nil {
		return nil, err
	}
	conn, err := c.Connection(ctx)
	if err != nil {
		return nil, err
	}
	e.metrics.connectsAccepted.Add(1)
	ok = true
	return conn, nil
}

// ConnectEarly begins dialing the endpoint identified by addr for alpn and
// returns immediately with a [Connecting] handle, without waiting for the
// handshake. It tries the same dial targets as [Endpoint.Connect].
//
// Await [Connecting.Connection] for the verified [Conn] (the same result
// [Endpoint.Connect] returns), or call [Connecting.Into0RTT] to send 0-RTT early
// data before the handshake completes when a resumable session is cached.
func (e *Endpoint) ConnectEarly(ctx context.Context, addr netaddr.EndpointAddr, alpn string) (*Connecting, error) {
	return e.connectEarly(ctx, addr, alpn)
}

// connectEarly performs the shared dial setup for Connect and ConnectEarly: it
// validates the endpoint, runs the BeforeConnect hooks, resolves dial targets,
// builds the client TLS config, and dials with 0-RTT enabled. It returns a
// Connecting holding the early QUIC connection, before afterHandshake runs.
//
// DialEarly attempts 0-RTT: if the session cache holds a valid ticket for
// addr.ID (bucketed by its SNI), the QUIC stack restores the session and
// DialEarly returns before the handshake completes, with the connection ready
// for 0-RTT early data. Without a ticket, DialEarly returns only once the
// handshake completes, exactly like Dial.
//
// The peer identity is the dialed addr.ID; the RFC 7250 VerifyConnection check
// enforces it once the handshake completes, so an early connection carries an
// asserted-but-not-yet-authenticated identity. Callers that sent 0-RTT data wait
// on [Conn.HandshakeComplete] and check [Conn.Used0RTT] to learn whether the
// server accepted the early data; on rejection the data must be resent.
func (e *Endpoint) connectEarly(ctx context.Context, addr netaddr.EndpointAddr, alpn string) (*Connecting, error) {
	if e.isClosed() {
		return nil, ErrEndpointClosed
	}
	if addr.ID.Equal(e.ID()) {
		return nil, ErrSelfConnect
	}
	if err := e.beforeConnect(ctx, addr, alpn); err != nil {
		return nil, err
	}

	dials := e.dialTargets(addr)
	if len(dials) == 0 {
		// Nothing to dial: this is the bare-ID case WithAddressLookup exists
		// for. Ask the lookup services for a path before giving up.
		if found, ok := e.lookupAddr(ctx, addr); ok {
			addr = found
			dials = e.dialTargets(addr)
		}
	}
	if len(dials) == 0 {
		if e.pathFilter != nil && len(addr.Addrs()) > 0 {
			return nil, fmt.Errorf("iroh: connect to %s: %w", addr.ID, ErrPathRefused)
		}
		return nil, ErrNoAddress
	}

	clientTLS, err := clientTLSConfigWithPolicy(e.secretKey, addr.ID, []string{alpn}, e.sessionCache, e.keyExchange)
	if err != nil {
		return nil, err
	}
	clientTLS.KeyLogWriter = e.keyLogWriter

	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, ConnectTimeout)
		defer cancel()
	}

	// With a resumable ticket DialEarly returns at the 0-RTT window, before any
	// packet from the peer, so success says nothing about whether the target
	// answers. Handshake completion is the first real evidence, needed for every
	// target except one the path selector has already proven.
	var firstErr error
	if target, ok := e.provenTarget(addr.ID, dials); ok {
		qc, err := e.transport.DialEarly(ctx, target, clientTLS, e.quicConf)
		if err == nil {
			return &Connecting{ep: e, qc: qc, remoteID: addr.ID, addr: addr, alpn: alpn}, nil
		}
		firstErr = err
	}
	qc, err := e.dialAny(ctx, dials, clientTLS)
	if err != nil {
		if firstErr == nil {
			firstErr = err
		}
		return nil, fmt.Errorf("iroh: connect to %s: %w", addr.ID, tlsHandshakeFailure(firstErr))
	}
	return &Connecting{ep: e, qc: qc, remoteID: addr.ID, addr: addr, alpn: alpn}, nil
}

// provenTarget returns the one of targets that the path selector currently
// prefers for id, if any. A dial to it needs no further evidence that id
// answers there.
func (e *Endpoint) provenTarget(id key.EndpointID, targets []net.Addr) (net.Addr, bool) {
	sel, ok := e.goodTarget(id)
	if !ok {
		return nil, false
	}
	for _, target := range targets {
		if e.sock.PathAddr(id, target).String() == sel {
			return target, true
		}
	}
	return nil, false
}

// dialAny starts a handshake with each target dialAttemptDelay apart and returns
// the first whose handshake completes, so unreachable direct addresses delay the
// relay path by that step rather than by dialAttemptTimeout each. Losing
// handshakes are cancelled or closed; the peer may briefly accept one.
func (e *Endpoint) dialAny(ctx context.Context, targets []net.Addr, clientTLS *itls.Config) (*quic.Conn, error) {
	if len(targets) == 1 {
		// Nothing left to race against, so there is no winner to pick and no
		// reason to wait past the 0-RTT window.
		return e.transport.DialEarly(ctx, targets[0], clientTLS, e.quicConf)
	}
	type result struct {
		qc  *quic.Conn
		err error
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan result, len(targets))
	for i, target := range targets {
		go func() {
			if i > 0 {
				select {
				case <-time.After(time.Duration(i) * dialAttemptDelay):
				case <-ctx.Done():
					results <- result{nil, ctx.Err()}
					return
				}
			}
			qc, err := e.transport.DialEarly(ctx, target, clientTLS.Clone(), e.quicConf)
			if err == nil {
				select {
				case <-qc.HandshakeComplete():
				case <-ctx.Done():
					qc.CloseWithError(0, "")
					qc, err = nil, ctx.Err()
				case <-time.After(dialAttemptTimeout):
					qc.CloseWithError(0, "")
					qc, err = nil, fmt.Errorf("dial %s: no handshake within %v", target, dialAttemptTimeout)
				}
			}
			results <- result{qc, err}
		}()
	}
	var firstErr error
	for got := 1; got <= len(targets); got++ {
		r := <-results
		if r.err == nil {
			cancel()
			go func() {
				for range len(targets) - got {
					if late := <-results; late.qc != nil {
						late.qc.CloseWithError(0, "")
					}
				}
			}()
			return r.qc, nil
		}
		if firstErr == nil {
			firstErr = r.err
		}
	}
	return nil, firstErr
}

// Dial dials addr, negotiates alpn, opens a bidirectional stream, and returns it
// as a [net.Conn].
func (e *Endpoint) Dial(ctx context.Context, addr netaddr.EndpointAddr, alpn string) (net.Conn, error) {
	conn, err := e.Connect(ctx, addr, alpn)
	if err != nil {
		return nil, err
	}
	stream, err := conn.OpenStreamConn(ctx)
	if err != nil {
		conn.CloseWithError(0, "")
		return nil, err
	}
	return stream, nil
}

// dialTargets returns the ordered net.Addr dial targets for addr: real UDP
// addresses for direct IPs, custom mapped addresses, then relay mapped
// addresses (when relays are enabled). Each mapped target is registered in the
// mapped-address table so the magic socket routes its QUIC packets to the
// selected transport.
func (e *Endpoint) dialTargets(addr netaddr.EndpointAddr) []net.Addr {
	var ips, customs, relays []net.Addr
	if !e.disableIP {
		for _, ip := range addr.IPAddrs() {
			ips = append(ips, net.UDPAddrFromAddrPort(ip))
		}
	}
	for _, ta := range addr.Addrs() {
		c, ok := ta.(netaddr.CustomAddr)
		if !ok {
			continue
		}
		m := e.sock.CustomMappedAddrFor(c)
		customs = append(customs, net.UDPAddrFromAddrPort(m.AddrPort()))
	}
	if e.relay != nil {
		for _, u := range addr.RelayURLs() {
			m := e.sock.RelayMappedAddrFor(u, addr.ID)
			relays = append(relays, net.UDPAddrFromAddrPort(m.AddrPort()))
		}
	}
	var targets []net.Addr
	if e.relayFirst {
		targets = append(targets, relays...)
		targets = append(targets, ips...)
	} else {
		targets = append(targets, ips...)
	}
	targets = append(targets, customs...)
	if !e.relayFirst {
		targets = append(targets, relays...)
	}
	if e.pathFilter != nil {
		targets = slices.DeleteFunc(targets, func(t net.Addr) bool { return !e.allowPath(addr.ID, t) })
	}
	// The address set is sorted by netaddr.TransportAddr.Compare, so slot order
	// carries no reachability information.
	if sel, ok := e.goodTarget(addr.ID); ok {
		for i, t := range targets {
			if e.sock.PathAddr(addr.ID, t).String() != sel {
				continue
			}
			copy(targets[1:i+1], targets[:i])
			targets[0] = t
			break
		}
	}
	return targets
}

// goodTarget returns the path whose handshake last completed with id.
func (e *Endpoint) goodTarget(id key.EndpointID) (string, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	a, ok := e.lastGood[id]
	return a, ok
}

// noteGoodTarget records path as working for remote. Callers must wait for the
// handshake first; see connectEarly for why an earlier signal proves nothing.
func (e *Endpoint) noteGoodTarget(remote key.EndpointID, path socket.Addr) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return
	}
	if e.lastGood == nil {
		e.lastGood = make(map[key.EndpointID]string)
	}
	e.lastGood[remote] = path.String()
}

// forgetRemote drops the cached dial hint for id.
func (e *Endpoint) forgetRemote(id key.EndpointID) {
	e.mu.Lock()
	defer e.mu.Unlock()
	delete(e.lastGood, id)
}

// AcceptIncoming blocks until an incoming connection attempt arrives. The
// returned [Incoming] can be accepted, refused, retried, or ignored.
func (e *Endpoint) AcceptIncoming(ctx context.Context) (*Incoming, error) {
	if err := e.acquireAcceptOwner(acceptOwnerIncoming); err != nil {
		return nil, err
	}
	defer e.releaseAcceptOwner(acceptOwnerIncoming)
	return e.acceptIncoming(ctx)
}

func (e *Endpoint) acceptIncoming(ctx context.Context) (*Incoming, error) {
	e.mu.Lock()
	closed := e.closed
	ln := e.listener
	e.mu.Unlock()
	if closed {
		return nil, ErrEndpointClosed
	}
	if ln == nil {
		return nil, errNoALPNs
	}
	qc, err := ln.Accept(ctx)
	if err != nil {
		return nil, err
	}
	return &Incoming{ep: e, qc: qc}, nil
}

// Accept blocks until an incoming connection completes its handshake, then
// returns it as a [Conn]. Handshakes proceed concurrently, so a slow or
// stalled peer does not hold up others; when too many are pending, the oldest
// is abandoned to make room for a new one. It returns
// an error if the endpoint is closed or has no configured ALPNs, and
// [ErrHandshakeRejected] (or the hook's own error) when an
// [EndpointHooks.AfterHandshake] hook turns a peer away; after the latter,
// call Accept again. ctx cancels the wait.
func (e *Endpoint) Accept(ctx context.Context) (*Conn, error) {
	e.metrics.acceptsStarted.Add(1)
	if err := e.acquireAcceptOwner(acceptOwnerAccept); err != nil {
		e.metrics.acceptsFailed.Add(1)
		return nil, err
	}
	defer e.releaseAcceptOwner(acceptOwnerAccept)
	conn, err := e.accept(ctx)
	if err != nil {
		e.metrics.acceptsFailed.Add(1)
		return nil, err
	}
	e.metrics.acceptsAccepted.Add(1)
	return conn, nil
}

type acceptResult struct {
	conn *Conn
	err  error
}

// accept returns the next connection to finish its handshake, or the error
// that ended one. Handshakes run concurrently, each on its own goroutine and
// under an admission (see [admissions]), so a peer that stalls its handshake
// or is held in an AfterHandshake hook delays only itself. A handshake still
// running when accept returns is finished anyway and its outcome kept for the
// next call, unless another loop has taken over accepting by then. accept
// starts new handshakes only while none are kept, so the kept outcomes are
// bounded by the admissions, plus one connection that may already have been
// pulled when the first was kept.
func (e *Endpoint) accept(ctx context.Context) (*Conn, error) {
	if r, ok := e.popAccepted(); ok {
		return r.conn, r.err
	}
	e.mu.Lock()
	gen := e.acceptGen
	e.mu.Unlock()
	pullCtx, stop := context.WithCancel(ctx)
	pullErr := make(chan error, 1)
	go func() {
		for {
			if e.hasAccepted() {
				// Let the wait below take it; pulling more would keep
				// results beyond those admitted.
				pullErr <- pullCtx.Err()
				return
			}
			in, err := e.acceptIncoming(pullCtx)
			if err != nil {
				pullErr <- err
				return
			}
			go e.finishAccept(in.qc, gen)
		}
	}()
	defer func() {
		stop()
		<-pullErr
	}()
	for {
		if r, ok := e.popAccepted(); ok {
			return r.conn, r.err
		}
		select {
		case <-e.acceptReady:
		case err := <-pullErr:
			pullErr <- err // for the deferred wait
			if r, ok := e.popAccepted(); ok {
				return r.conn, r.err
			}
			return nil, err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func (e *Endpoint) finishAccept(qc *quic.Conn, gen uint64) {
	ctx, admitted := e.admissions.admit(e.serveCtx, qc)
	conn, err := e.finishAccepting(ctx, qc)
	if admitted() != nil || errors.Is(err, ErrConnClosedDuringHandshake) || e.serveCtx.Err() != nil {
		// A handshake abandoned for a newer one, a connection attempt that
		// dies before its handshake completes, or one cut short by shutdown
		// is not something to report.
		if conn != nil {
			conn.Close()
		}
		return
	}
	e.mu.Lock()
	if e.closed || e.acceptGen != gen {
		// No Accept will return a connection finished after the endpoint
		// closed or another loop took over accepting.
		e.mu.Unlock()
		if conn != nil {
			conn.CloseWithError(0, "not accepted")
		}
		return
	}
	e.accepted = append(e.accepted, acceptResult{conn, err})
	e.mu.Unlock()
	select {
	case e.acceptReady <- struct{}{}:
	default:
	}
}

func (e *Endpoint) hasAccepted() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.accepted) > 0
}

func (e *Endpoint) popAccepted() (acceptResult, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.accepted) == 0 {
		return acceptResult{}, false
	}
	r := e.accepted[0]
	e.accepted[0] = acceptResult{}
	e.accepted = e.accepted[1:]
	return r, true
}

func (e *Endpoint) finishAccepting(ctx context.Context, qc *quic.Conn) (*Conn, error) {
	// The early listener returns connections before the handshake completes so
	// the QUIC stack can buffer 0-RTT early data. The peer's identity is only
	// authenticated once the handshake finishes, so wait for it before reading
	// the verified peer id and negotiated ALPN. Any 0-RTT streams are preserved
	// and surface through Accept{,Uni}Stream after this returns.
	select {
	case <-qc.HandshakeComplete():
		return e.connFromHandshake(ctx, qc)
	default:
	}
	select {
	case <-qc.HandshakeComplete():
	case <-qc.Context().Done():
		// The connection attempt died before completing its handshake
		// (e.g. handshake timeout). HandshakeComplete only closes on
		// success, so without this case the accept would block forever.
		return nil, fmt.Errorf("%w: %w", ErrConnClosedDuringHandshake, context.Cause(qc.Context()))
	case <-ctx.Done():
		qc.CloseWithError(0, "")
		return nil, ctx.Err()
	}
	return e.connFromHandshake(ctx, qc)
}

func (e *Endpoint) connFromHandshake(ctx context.Context, qc *quic.Conn) (*Conn, error) {
	remote, err := peerEndpointID(qc.ConnectionState().TLS)
	if err != nil {
		qc.CloseWithError(0, "bad peer certificate")
		return nil, err
	}
	alpn := qc.ConnectionState().TLS.NegotiatedProtocol
	conn, err := newConn(qc, remote, alpn, SideServer, e.connStableID(qc))
	if err != nil {
		return nil, err
	}
	conn.pathState, conn.pathConn = e.registerConn(remote, qc, netaddr.NewEndpointAddr(remote))
	if err := e.afterHandshake(ctx, conn); err != nil {
		conn.CloseWithError(0, "rejected by hook")
		return nil, err
	}
	return conn, nil
}

func (e *Endpoint) beforeConnect(ctx context.Context, addr netaddr.EndpointAddr, alpn string) error {
	for _, h := range e.hooks {
		if err := h.BeforeConnect(ctx, addr, alpn); err != nil {
			return err
		}
	}
	return nil
}

func (e *Endpoint) afterHandshake(ctx context.Context, conn *Conn) error {
	if e.pathFilter != nil {
		if err := e.admitFirstPath(conn); err != nil {
			return err
		}
	}
	for _, h := range e.hooks {
		err := h.AfterHandshake(ctx, conn)
		if err != nil {
			var reject *HandshakeRejectError
			if errors.As(err, &reject) {
				if closeErr := conn.CloseWithError(reject.Code, reject.Reason); closeErr != nil {
					return closeErr
				}
				return fmt.Errorf("%w: %w", ErrHandshakeRejected, err)
			}
			return err
		}
	}
	return nil
}

// admitFirstPath checks conn's current path against the path filter and
// installs the filter for its later paths.
func (e *Endpoint) admitFirstPath(conn *Conn) error {
	qc := conn.qc
	remote := conn.RemoteID()
	allow := func(addr net.Addr) bool { return e.allowPath(remote, addr) }
	qc.SetPathFilter(allow)
	if ra := qc.RemoteAddr(); !allow(ra) {
		qc.CloseWithError(0, "path refused")
		return fmt.Errorf("iroh: accept %s from %v: %w", remote, ra, ErrPathRefused)
	}
	return nil
}

// allowPath reports whether the path filter allows QUIC remote address ra,
// as the magic socket sees it, for a connection to remote.
func (e *Endpoint) allowPath(remote key.EndpointID, ra net.Addr) bool {
	addr, _ := transportAddrFromSocket(e.sock.PathAddr(remote, ra))
	if addr == nil {
		return false
	}
	return e.pathFilter(remote, addr)
}

// registerConn registers an established QUIC connection with the per-remote
// state actor for remote, so the actor tracks its path and selects between
// available paths. Registration failures are non-fatal: the connection still
// works; it just is not path-managed. It mirrors the Rust RemoteMap::add_connection
// (iroh/src/socket/remote_map.rs:273).
func (e *Endpoint) registerConn(remote key.EndpointID, qc *quic.Conn, remoteAddr netaddr.EndpointAddr) (*socket.RemoteStateActor, *connAdapter) {
	if e.remotes == nil {
		return nil, nil
	}
	if remoteAddr.ID.IsZero() || !remoteAddr.ID.Equal(remote) {
		remoteAddr = netaddr.NewEndpointAddr(remote)
	}
	pathAddr := e.sock.PathAddr(remote, qc.RemoteAddr())
	adapter := newConnAdapter(qc, pathAddr)
	go func() {
		select {
		case <-qc.HandshakeComplete():
			e.noteGoodTarget(remote, pathAddr)
		case <-qc.Context().Done():
			// HandshakeComplete is closed only on success, so a connection
			// that dies first would park this goroutine until shutdown.
		case <-e.closedCh:
		}
	}()
	if pathAddr.Kind() == socket.AddrIP {
		for _, u := range remoteAddr.RelayURLs() {
			m := e.sock.RelayMappedAddrFor(u, remote)
			qc.SetMigrationFallbackRemote(net.UDPAddrFromAddrPort(m.AddrPort()))
			break
		}
	}
	_, actor := e.remotes.AddConnectionActor(remote, adapter)
	go func() {
		_ = e.remotes.ResolveRemote(remoteAddr)
	}()
	if !qc.ConnectionState().MultipathNegotiated {
		return actor, adapter
	}
	// Candidate seeding is opportunistic: QNT may still be disabled or
	// incomplete, and path management must not make an otherwise-established
	// connection fail. The actor/qng layers keep the failure visible to explicit
	// hole-punch calls.
	_ = actor.AddNATTraversalAddresses(e.localNATTraversalCandidates())
	_ = actor.AddRemoteNATTraversalAddresses(remoteAddr.IPAddrs())
	// Punch as soon as a remote candidate is known instead of waiting for
	// the 60s upgrade tick: immediately when the dial carried IP addresses
	// (the seed above closed the channel), or when the server's first
	// ADD_ADDRESS lands after a relay-won dial. The server side of QNT
	// receives no ADD_ADDRESS and parks here until the connection closes.
	go func() {
		select {
		case <-qc.NATTraversalRemoteAddrsReady():
			if actor.TriggerHolepunchConn(adapter) == nil {
				actor.NotifyHolepunched()
			}
		case <-qc.Context().Done():
		}
	}()
	return actor, adapter
}

func (e *Endpoint) connStableID(qc *quic.Conn) uint64 {
	if qc == nil {
		return 0
	}
	e.mu.Lock()
	if id, ok := e.stableIDs[qc]; ok {
		e.mu.Unlock()
		return id
	}
	e.nextStable++
	id := e.nextStable
	e.stableIDs[qc] = id
	e.mu.Unlock()
	go e.removeStableIDWhenClosed(qc)
	return id
}

func (e *Endpoint) removeStableIDWhenClosed(qc *quic.Conn) {
	<-qc.Context().Done()
	e.mu.Lock()
	delete(e.stableIDs, qc)
	e.mu.Unlock()
}

// lookupAddr asks the endpoint's address-lookup services for addresses for
// addr.ID and returns addr merged with the first answer that carries any,
// reporting whether it found one. It is bounded by ctx, and stops at the first
// usable answer: a lookup is a way to start dialing, not a way to collect every
// path a peer might have. "Usable" means the answer carried addresses, not that
// this endpoint can dial them: a relay-only answer with relays disabled, or an
// IP-only answer with direct paths disabled, ends the search and then leaves
// dialTargets empty, so the dial fails with [ErrNoAddress] as it would have
// without the lookup.
func (e *Endpoint) lookupAddr(ctx context.Context, addr netaddr.EndpointAddr) (netaddr.EndpointAddr, bool) {
	if e.lookup == nil || addr.ID.IsZero() {
		return addr, false
	}
	for item, err := range e.lookup.Resolve(ctx, addr.ID) {
		if err != nil {
			continue
		}
		found := item.Addr()
		if !found.ID.Equal(addr.ID) || found.IsEmpty() {
			continue
		}
		return addr.WithAddrs(found.Addrs()...), true
	}
	return addr, false
}

// resolveFunc returns the address-lookup hook the RemoteMap actors use to
// resolve additional addresses for a remote, or nil when no lookup services are
// configured. It adapts the iroh AddressLookupServices stream to the socket
// package's ResolveFunc, so internal/socket does not import iroh.
func (e *Endpoint) resolveFunc() socket.ResolveFunc {
	lookup := e.lookup
	if lookup == nil {
		return nil
	}
	return func(ctx context.Context, id key.EndpointID) iter.Seq2[socket.ResolvedAddr, error] {
		return func(yield func(socket.ResolvedAddr, error) bool) {
			for item, err := range lookup.Resolve(ctx, id) {
				if err != nil {
					if !yield(socket.ResolvedAddr{}, err) {
						return
					}
					continue
				}
				for _, addr := range item.Addr().Addrs() {
					if !yield(socket.ResolvedAddr{
						Addr:       addr,
						Provenance: item.Provenance(),
					}, nil) {
						return
					}
				}
			}
		}
	}
}

// Shutdown shuts down the endpoint: it stops accepting, closes the QUIC
// transport, and releases the UDP socket. In-flight connections are not
// forcibly closed.
func (e *Endpoint) Shutdown(ctx context.Context) error {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return nil
	}
	e.closed = true
	close(e.closedCh)
	accepted := e.accepted
	e.accepted = nil
	e.mu.Unlock()
	for _, r := range accepted {
		if r.conn != nil {
			r.conn.Close()
		}
	}

	var firstErr error
	if e.listener != nil {
		if err := e.listener.Close(); err != nil {
			firstErr = err
		}
	}
	// Stop the magic socket's recv loop, then close the QUIC transport (which
	// closes the MagicConn and, through it, the UDP socket).
	e.serveStop()
	if err := e.transport.Close(); err != nil && firstErr == nil {
		firstErr = err
	}
	if e.udp != nil {
		if err := e.udp.Close(); err != nil && firstErr == nil && !errors.Is(err, net.ErrClosed) {
			firstErr = err
		}
	}
	return firstErr
}

// Closed returns a channel closed when the endpoint is closed.
func (e *Endpoint) Closed() <-chan struct{} { return e.closedCh }

func (e *Endpoint) isClosed() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.closed
}

func (e *Endpoint) acquireAcceptOwner(owner acceptOwner) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return ErrEndpointClosed
	}
	if e.acceptOwner != acceptOwnerNone {
		return ErrEndpointAcceptLoopInUse
	}
	e.acceptOwner = owner
	if owner != acceptOwnerAccept {
		// Connections Accept finished or is finishing but never returned
		// will not be returned now that another loop owns accepting.
		e.acceptGen++
		for _, r := range e.accepted {
			if r.conn != nil {
				r.conn.CloseWithError(0, "not accepted")
			}
		}
		e.accepted = nil
	}
	return nil
}

func (e *Endpoint) releaseAcceptOwner(owner acceptOwner) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.acceptOwner == owner {
		e.acceptOwner = acceptOwnerNone
	}
}
