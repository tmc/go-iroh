package runner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/tmc/go-iroh/internal/relayclient"
	"github.com/tmc/go-iroh/internal/relayproto"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
)

func RunRelayMatrix(goRelay, rustRelay, rustClient, version, relayDigest, rustClientDigest string) []Cell {
	return []Cell{
		runGoRelayClient(rustRelay, true, version, relayDigest, "relay/go-client-rust-relay"),
		runRustRelayClient(goRelay, false, rustClient, version, rustClientDigest, "relay/rust-client-go-relay"),
		runRustRelayClient(rustRelay, true, rustClient, version, rustClientDigest, "relay/rust-client-rust-relay"),
		runGoRelayClient(rustRelay, true, version, relayDigest, "relay/websocket-upgrade"),
		runGoRelayClient(rustRelay, true, version, relayDigest, "relay/ping-pong"),
		runRelayEstablishTimeout(rustRelay, version, relayDigest),
		runGoRelayClientV3(rustRelay, version, relayDigest),
		runRustRelayClientV3(goRelay, rustClient, version, rustClientDigest),
		runRelayV3MinVersionReject(goRelay, rustRelay, rustClient, version, relayDigest),
	}
}

func runGoRelayClient(bin string, rust bool, version, digest, scenario string) (cell Cell) {
	cell = relayCell(scenario, version, digest)
	start := time.Now()
	defer func() { cell.DurationMS = time.Since(start).Milliseconds() }()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	server, err := startRelayServer(ctx, bin, rust)
	if err != nil {
		return finishCell(cell, SetupError, err.Error())
	}
	defer server.close()
	cell.PeerPID = server.cmd.Process.Pid

	if err := runGoRelayClientAgainst(ctx, server.addr); err != nil {
		return finishCell(cell, Fail, err.Error()+": "+server.output.String())
	}
	return finishCell(cell, Pass, "Go client negotiated relay protocol and received the Rust pong")
}

func runGoRelayClientAgainst(ctx context.Context, addr string) error {
	return runGoRelayClientWithMinVersion(ctx, addr, 0)
}

func runGoRelayClientWithMinVersion(ctx context.Context, addr string, minVersion relayproto.ProtocolVersion) error {
	u, err := netaddr.ParseRelayURL("http://" + addr)
	if err != nil {
		return fmt.Errorf("parse relay URL: %w", err)
	}
	sk := key.NewSecretKey([key.SeedSize]byte{0x31})
	client, err := relayclient.Connect(ctx, u, relayclient.Options{
		SecretKey:          sk,
		MinProtocolVersion: minVersion,
	})
	if err != nil {
		return fmt.Errorf("go client websocket/auth: %w", err)
	}
	defer client.Close()
	if minVersion != 0 && client.Version() < minVersion {
		return fmt.Errorf("negotiated protocol %s, want >= %s", client.Version(), minVersion)
	}
	var ping [8]byte
	copy(ping[:], "parity42")
	if err := client.Send(ctx, relayproto.ClientToRelayMsg{Type: relayproto.FramePing, Ping: ping}); err != nil {
		return fmt.Errorf("send ping: %w", err)
	}
	msg, err := client.Recv(ctx)
	if err != nil {
		return fmt.Errorf("receive pong: %w", err)
	}
	if msg.Type != relayproto.FramePong || msg.Ping != ping {
		return fmt.Errorf("pong = %#v", msg)
	}
	return nil
}

func supportsRelayV3(train string) bool {
	majorStr, minorStr, ok := strings.Cut(train, ".")
	if !ok {
		return false
	}
	major, err1 := strconv.Atoi(majorStr)
	minor, err2 := strconv.Atoi(minorStr)
	if err1 != nil || err2 != nil {
		return false
	}
	return major > 1 || (major == 1 && minor >= 6)
}

func runGoRelayClientV3(rustRelay, version, digest string) (cell Cell) {
	cell = relayCell("relay/v3-go-client-rust-relay", version, digest)
	start := time.Now()
	defer func() { cell.DurationMS = time.Since(start).Milliseconds() }()
	if !supportsRelayV3(version) {
		return finishCell(cell, Unsupported, "upstream iroh-relay "+version+" does not implement relay protocol v3")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	server, err := startRelayServerV3(ctx, rustRelay, true)
	if err != nil {
		return finishCell(cell, SetupError, err.Error())
	}
	defer server.close()
	cell.PeerPID = server.cmd.Process.Pid

	if err := runGoRelayClientWithMinVersion(ctx, server.addr, relayproto.ProtocolV3); err != nil {
		return finishCell(cell, Fail, err.Error()+": "+server.output.String())
	}
	return finishCell(cell, Pass, "Go client negotiated iroh-relay-v3 URL-bound handshake with Rust relay and received pong")
}

func runRustRelayClientV3(goRelay, rustClient, version, digest string) (cell Cell) {
	cell = relayCell("relay/v3-rust-client-go-relay", version, digest)
	cell.Peer = "rust-driver@" + digest
	start := time.Now()
	defer func() { cell.DurationMS = time.Since(start).Milliseconds() }()
	if !supportsRelayV3(version) {
		return finishCell(cell, Unsupported, "upstream iroh "+version+" client does not implement relay protocol v3")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	server, err := startRelayServerV3(ctx, goRelay, false)
	if err != nil {
		return finishCell(cell, SetupError, err.Error())
	}
	defer server.close()

	cmd := exec.CommandContext(ctx, rustClient, "relay-ping", "http://"+server.addr)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		return finishCell(cell, SetupError, fmt.Sprintf("start Rust relay client: %v", err))
	}
	cell.PeerPID = cmd.Process.Pid
	if err := cmd.Wait(); err != nil {
		return finishCell(cell, Fail, fmt.Sprintf("Rust relay client: %v: %s", err, out.String()))
	}
	if !strings.Contains(out.String(), "relay pong") {
		return finishCell(cell, Fail, "Rust driver did not report a successful relay ping: "+out.String())
	}
	return finishCell(cell, Pass, "Rust test driver negotiated iroh-relay-v3 URL-bound handshake with Go relay and received pong")
}

func runRelayV3MinVersionReject(goRelay, rustRelay, rustClient, version, digest string) (cell Cell) {
	cell = relayCell("relay/v3-min-version-reject", version, digest)
	start := time.Now()
	defer func() { cell.DurationMS = time.Since(start).Milliseconds() }()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// 1. Go relay requiring v3 rejects a v2-only WebSocket upgrade with HTTP 426.
	goServer, err := startRelayServerV3(ctx, goRelay, false)
	if err != nil {
		return finishCell(cell, SetupError, err.Error())
	}
	defer goServer.close()
	if err := expectRelayUpgrade426(ctx, goServer.addr, "iroh-relay-v2"); err != nil {
		return finishCell(cell, Fail, "Go v3-only relay vs v2 client: "+err.Error())
	}

	// 2. Go client requiring v3 refuses a v2-only Rust relay (started without relay_urls).
	rustLegacy, err := startRelayServer(ctx, rustRelay, true)
	if err != nil {
		return finishCell(cell, SetupError, err.Error())
	}
	defer rustLegacy.close()
	cell.PeerPID = rustLegacy.cmd.Process.Pid

	u, err := netaddr.ParseRelayURL("http://" + rustLegacy.addr)
	if err != nil {
		return finishCell(cell, SetupError, fmt.Sprintf("parse relay URL: %v", err))
	}
	sk := key.NewSecretKey([key.SeedSize]byte{0x32})
	c, dialErr := relayclient.Connect(ctx, u, relayclient.Options{
		SecretKey:          sk,
		MinProtocolVersion: relayproto.ProtocolV3,
	})
	if dialErr == nil {
		_ = c.Close()
		return finishCell(cell, Fail, "Go v3-only client unexpectedly connected to v2-only Rust relay")
	}
	if supportsRelayV3(version) && !errors.Is(dialErr, relayclient.ErrNoCommonProtocolVersion) {
		return finishCell(cell, Fail, fmt.Sprintf("Go v3-only client against v2-only Rust relay: got %v, want ErrNoCommonProtocolVersion", dialErr))
	}

	if !supportsRelayV3(version) {
		// On < 1.6, also verify the older Rust driver (v2-only) is rejected by Go's v3-only relay.
		cmd := exec.CommandContext(ctx, rustClient, "relay-ping", "http://"+goServer.addr)
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		if err := cmd.Run(); err == nil {
			return finishCell(cell, Fail, "Rust "+version+" v2-only client unexpectedly connected to Go v3-only relay")
		}
		return finishCell(cell, Pass, "Go v3-only relay rejected v2 upgrade with HTTP 426 and rejected Rust "+version+" client; Go v3-only client refused v2-only Rust relay")
	}

	// 3. On >= 1.6, Rust relay requiring v3 rejects a v2-only WebSocket upgrade with HTTP 426.
	rustV3, err := startRelayServerV3(ctx, rustRelay, true)
	if err != nil {
		return finishCell(cell, SetupError, err.Error())
	}
	defer rustV3.close()
	cell.PeerPID = rustV3.cmd.Process.Pid
	if err := expectRelayUpgrade426(ctx, rustV3.addr, "iroh-relay-v2"); err != nil {
		return finishCell(cell, Fail, "Rust v3-only relay vs v2 client: "+err.Error()+": "+rustV3.output.String())
	}
	return finishCell(cell, Pass, "Go and Rust v3-only relays both rejected v2 upgrades with HTTP 426, and Go v3-only client refused v2-only Rust relay with ErrNoCommonProtocolVersion")
}

func expectRelayUpgrade426(ctx context.Context, addr, offeredSubprotocol string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/relay", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	req.Header.Set("Sec-WebSocket-Protocol", offeredSubprotocol)
	resp, err := (&http.Client{}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUpgradeRequired {
		return fmt.Errorf("HTTP status %d, want 426 Upgrade Required", resp.StatusCode)
	}
	return nil
}

func runRustRelayClient(relayBin string, rustRelay bool, rustClient, version, digest, scenario string) (cell Cell) {
	cell = relayCell(scenario, version, digest)
	cell.Peer = "rust-driver@" + digest
	start := time.Now()
	defer func() { cell.DurationMS = time.Since(start).Milliseconds() }()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	server, err := startRelayServer(ctx, relayBin, rustRelay)
	if err != nil {
		return finishCell(cell, SetupError, err.Error())
	}
	defer server.close()

	cmd := exec.CommandContext(ctx, rustClient, "relay-ping", "http://"+server.addr)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		return finishCell(cell, SetupError, fmt.Sprintf("start Rust relay client: %v", err))
	}
	cell.PeerPID = cmd.Process.Pid
	if err := cmd.Wait(); err != nil {
		return finishCell(cell, Fail, fmt.Sprintf("Rust relay client: %v: %s", err, out.String()))
	}
	if !strings.Contains(out.String(), "relay pong") {
		return finishCell(cell, Fail, "Rust driver did not report a successful relay ping: "+out.String())
	}
	return finishCell(cell, Pass, "Rust test driver negotiated the upstream relay protocol and received a pong")
}

func runRelayEstablishTimeout(bin, version, digest string) (cell Cell) {
	cell = relayCell("relay/idle-timeout", version, digest)
	start := time.Now()
	defer func() { cell.DurationMS = time.Since(start).Milliseconds() }()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	server, err := startRelayServer(ctx, bin, true)
	if err != nil {
		return finishCell(cell, SetupError, err.Error())
	}
	defer server.close()
	cell.PeerPID = server.cmd.Process.Pid

	conn, err := net.DialTimeout("tcp", server.addr, 3*time.Second)
	if err != nil {
		return finishCell(cell, SetupError, fmt.Sprintf("dial Rust relay: %v", err))
	}
	defer conn.Close()
	wait := time.Now()
	if err := conn.SetReadDeadline(time.Now().Add(40 * time.Second)); err != nil {
		return finishCell(cell, SetupError, fmt.Sprintf("set read deadline: %v", err))
	}
	var b [1]byte
	_, err = conn.Read(b[:])
	elapsed := time.Since(wait)
	if err == nil {
		return finishCell(cell, Fail, "idle pre-WebSocket connection unexpectedly received data")
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		return finishCell(cell, Fail, "Rust relay did not enforce its 30-second establish timeout")
	}
	if elapsed < 25*time.Second || elapsed > 40*time.Second {
		return finishCell(cell, Fail, fmt.Sprintf("Rust relay closed idle connection after %s, want about 30s", elapsed.Round(time.Millisecond)))
	}
	return finishCell(cell, Pass, fmt.Sprintf("Rust relay closed an idle pre-WebSocket connection after %s", elapsed.Round(time.Millisecond)))
}

func relayCell(scenario, version, digest string) Cell {
	return Cell{Scenario: scenario, Iroh: version, Peer: "iroh-relay@" + digest, PeerDigest: digest}
}

type relayProcess struct {
	cmd     *exec.Cmd
	addr    string
	output  bytes.Buffer
	cleanup func()
}

func startRelayServer(ctx context.Context, bin string, rust bool) (*relayProcess, error) {
	return startRelayServerWithOpts(ctx, bin, rust, false)
}

func startRelayServerV3(ctx context.Context, bin string, rust bool) (*relayProcess, error) {
	return startRelayServerWithOpts(ctx, bin, rust, true)
}

func startRelayServerWithOpts(ctx context.Context, bin string, rust, requireV3 bool) (*relayProcess, error) {
	addr, err := unusedTCPAddr()
	if err != nil {
		return nil, fmt.Errorf("reserve relay address: %w", err)
	}
	relayURL := "http://" + addr + "/"
	var cmd *exec.Cmd
	var cleanup func()
	if rust {
		dir, err := parityTempDir("rust-relay.")
		if err != nil {
			return nil, fmt.Errorf("create Rust relay config directory: %w", err)
		}
		cleanup = func() { os.RemoveAll(dir) }
		config := filepath.Join(dir, "relay.toml")
		text := fmt.Sprintf("http_bind_addr = %q\nenable_metrics = false\n", addr)
		if requireV3 {
			text += fmt.Sprintf("relay_urls = [%q]\nmin_protocol_version = \"iroh-relay-v3\"\n", relayURL)
		}
		if err := os.WriteFile(config, []byte(text), 0o600); err != nil {
			cleanup()
			return nil, fmt.Errorf("write Rust relay config: %w", err)
		}
		cmd = exec.CommandContext(ctx, bin, "--dev", "--config-path", config)
	} else {
		cleanup = func() {}
		args := []string{"-addr", addr}
		if requireV3 {
			args = append(args, "-relay-url", relayURL, "-min-protocol-version", "v3")
		}
		cmd = exec.CommandContext(ctx, bin, args...)
	}
	p := &relayProcess{cmd: cmd, addr: addr, cleanup: cleanup}
	cmd.Stdout, cmd.Stderr = &p.output, &p.output
	if err := cmd.Start(); err != nil {
		cleanup()
		return nil, fmt.Errorf("start relay server: %w", err)
	}
	if err := waitForTCP(ctx, addr); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		cleanup()
		return nil, fmt.Errorf("relay readiness: %w: %s", err, p.output.String())
	}
	return p, nil
}

// close terminates a relay process. Temporary configuration is removed by the
// command context or the process-specific cleanup registered in startRelayServer.
func (p *relayProcess) close() {
	if p.cmd.Process != nil {
		_ = p.cmd.Process.Kill()
		_ = p.cmd.Wait()
	}
	if p.cleanup != nil {
		p.cleanup()
	}
}

func unusedTCPAddr() (string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	addr := ln.Addr().String()
	err = ln.Close()
	return addr, err
}

func waitForTCP(ctx context.Context, addr string) error {
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			return conn.Close()
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func parityTempDir(pattern string) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	base := filepath.Join(home, "tmp")
	if err := os.MkdirAll(base, 0o755); err != nil {
		return "", err
	}
	return os.MkdirTemp(base, pattern)
}
