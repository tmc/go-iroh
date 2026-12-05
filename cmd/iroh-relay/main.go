// Command iroh-relay runs a small, self-hostable iroh relay server.
//
// Run your own relay on a host near your endpoints so they do not depend on the
// number0 canary infrastructure:
//
//	iroh-relay -addr :3340
//
// Clients point at it with a custom relay map:
//
//	url, _ := netaddr.ParseRelayURL("https://my-relay.example.:3340")
//	mode := relay.ModeCustom(relay.MapFromURLs(url))
//
// The server exposes the relay protocol at /relay and a liveness probe at
// /healthz. It shuts down gracefully on SIGINT or SIGTERM.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/tmc/go-iroh/internal/pprofserver"
	"github.com/tmc/go-iroh/netaddr"
	"github.com/tmc/go-iroh/relay"
	"github.com/tmc/go-iroh/relayserver"
)

const (
	httpReadHeaderTimeout = 5 * time.Second
	httpReadTimeout       = 10 * time.Second
	httpWriteTimeout      = 10 * time.Second
	httpIdleTimeout       = time.Minute
)

func main() {
	if err := run(os.Args[1:], os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "iroh-relay:", err)
		os.Exit(1)
	}
}

type relayURLListFlag []string

func (f *relayURLListFlag) String() string {
	return strings.Join(*f, ",")
}

func (f *relayURLListFlag) Set(value string) error {
	for part := range strings.SplitSeq(value, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			return errors.New("empty relay URL")
		}
		*f = append(*f, part)
	}
	return nil
}

func parseMinProtocolVersion(s string) (relay.ProtocolVersion, error) {
	switch strings.TrimSpace(s) {
	case "v1", "iroh-relay-v1":
		return relay.ProtocolV1, nil
	case "v2", "iroh-relay-v2":
		return relay.ProtocolV2, nil
	case "v3", "iroh-relay-v3":
		return relay.ProtocolV3, nil
	default:
		return 0, fmt.Errorf("invalid -min-protocol-version %q (want v1, v2, or v3)", s)
	}
}

// run parses args, starts the relay server, and blocks until a shutdown signal
// or a serve error. logOut receives startup and shutdown lines so tests can
// capture them.
func run(args []string, logOut io.Writer) error {
	fs := flag.NewFlagSet("iroh-relay", flag.ContinueOnError)
	fs.SetOutput(logOut)
	addr := fs.String("addr", ":3340", "listen address")
	pprofAddr := fs.String("pprof-addr", "", "pprof HTTP listen address (disabled if empty)")
	shutdownTimeout := fs.Duration("shutdown-timeout", 5*time.Second, "grace period for in-flight connections on shutdown")
	var rawRelayURLs relayURLListFlag
	fs.Var(&rawRelayURLs, "relay-url", "canonical relay URL for protocol v3 handshakes (comma-separated or repeatable)")
	minProtoFlag := fs.String("min-protocol-version", "v1", "minimum relay protocol version (v1, v2, or v3)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}

	minVersion, err := parseMinProtocolVersion(*minProtoFlag)
	if err != nil {
		return err
	}
	var relayURLs []netaddr.RelayURL
	for _, raw := range rawRelayURLs {
		u, err := netaddr.ParseRelayURL(raw)
		if err != nil {
			return fmt.Errorf("invalid -relay-url %q: %w", raw, err)
		}
		if _, ok := u.SignatureCanonical(); !ok {
			return fmt.Errorf("invalid -relay-url %q: not valid for signature binding", raw)
		}
		relayURLs = append(relayURLs, u)
	}
	if minVersion.BindsRelayURL() && len(relayURLs) == 0 {
		return fmt.Errorf("-min-protocol-version=%s requires at least one -relay-url", *minProtoFlag)
	}

	opts := []relayserver.Option{
		relayserver.WithMinProtocolVersion(minVersion),
	}
	if len(relayURLs) > 0 {
		opts = append(opts, relayserver.WithRelayURLs(relayURLs...))
	}

	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		return err
	}
	defer ln.Close()
	logger := log.New(logOut, "", log.LstdFlags)
	if *pprofAddr != "" {
		profiler, err := pprofserver.Start(*pprofAddr, logger)
		if err != nil {
			return err
		}
		defer profiler.Close()
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return serve(ctx, ln, logger, *shutdownTimeout, opts...)
}

// serve runs a relay server on ln until ctx is canceled, then drains in-flight
// connections within shutdownTimeout. It is separate from run so tests can drive
// it with their own listener and cancellation.
func serve(ctx context.Context, ln net.Listener, logger *log.Logger, shutdownTimeout time.Duration, opts ...relayserver.Option) error {
	mux := http.NewServeMux()
	relaySrv := relayserver.NewWithOptions(opts...)
	mux.Handle("/relay", relaySrv)
	// Rust iroh clients probe /ping before selecting a home relay.
	mux.Handle("/ping", relaySrv)
	mux.Handle("/generate_204", relaySrv)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "ok\n")
	})

	srv := newHTTPServer(mux)
	logger.Printf("iroh-relay listening on %s (relay: /relay, probe: /ping, health: /healthz)", ln.Addr())

	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()

	select {
	case err := <-errc:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		logger.Printf("iroh-relay shutting down (grace %s)", shutdownTimeout)
		shutCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		return srv.Shutdown(shutCtx)
	}
}

func newHTTPServer(handler http.Handler) *http.Server {
	return &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: httpReadHeaderTimeout,
		ReadTimeout:       httpReadTimeout,
		WriteTimeout:      httpWriteTimeout,
		IdleTimeout:       httpIdleTimeout,
	}
}
