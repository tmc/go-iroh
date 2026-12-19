# Iroh wire compatibility

go-iroh is an independent Go implementation of iroh wire v1. This matrix records observed interoperability with real, pinned Rust iroh peers; unsupported cells are not compatibility claims.

Go-client↔Go-relay pairings contain no Rust peer, so they are outside this matrix's scope; that path is covered by the standard test suite.

Generated from commit `c38a6aa17021ab96048b02737a78e4f1f758585c` at 2026-12-05T06:12:24Z (1.5 and 1.6 columns), with the 1.7 (1.7.0) column measured against `a49b25e4cbb533e14bc7449d6f958c5add5c86b7` at 2026-12-19T11:41:09Z against pinned upstream iroh 1.7.0 (`21eba9a79aacee3542db5ca2e820c8414e36f26f`). A pass requires a recorded Rust process and binary digest; setup errors, unsupported cells, and untested cells never count as passes.

## How to read this table

- `pass` means the implementations interoperated in the observed scenario and matched the expected verdict.
- `fail (expected)` means the scenario ran, observed a wire incompatibility, and matched the expected verdict.
- `FAIL (unexpected)` or `PASS (unexpected)` means the observation disagreed with the expected verdict.
- `unsupported` means go-iroh lacks the feature, not that the feature is broken.
- `setup-error` means the environment could not run the scenario, so it makes no compatibility claim.
- `—` means the scenario was not run for that version.

Released columns are compatibility claims against a pinned Rust release. A `-pre` column is expected-enforced evidence against a pinned upstream commit, not a claim about a shipped version. Experimental rows may change wire format to track upstream without a major go-iroh version bump.

The Rust counterpart is either an **upstream CLI**, a program shipped by upstream iroh and built from a pinned upstream commit, or a **Rust test driver**, a purpose-built peer linked to the pinned upstream libraries. CLI results have the strongest black-box provenance; test-driver results cover protocol behavior that upstream CLIs do not expose. Where an upstream CLI's own release does not target the pinned iroh train, or where building it required any deviation from upstream sources, that is recorded against the peer in the **Peers** table; read those notes as part of the claim.

Matrix cells reference the **Peers** table below. Each peer entry records the Rust executable and its SHA-256 digest. The machine-readable result also records the peer process ID, so a pass cannot be emitted without evidence of a real Rust process.

## Compatibility envelope

| Surface | Tier | Upstream train | Status | Detail |
|---|---|---|---|---|
| CustomAddr endpoint tickets | experimental | 1.7 (1.7.0) | verified-interop | Measured at released upstream 1.5.0 (fefd9168), 1.6.0 (94325909), and 1.7.0 (21eba9a7), as at 1.2.0, 1.3.0, and 1.4.2: Go accepted 6/6 Rust tickets and Rust accepted 6/6 Go tickets. Upstream moved to go-iroh's length-prefixed byte format; no go-iroh codec change is required. The superseded 1.0.3 enum encoding is kept as a frozen negative fixture in vectors/legacy_custom_addr.json, which go-iroh must keep rejecting. |
| IPv6 addresses in endpoint tickets | stable | 1.7 (1.7.0) | verified-interop | Measured at released upstream 1.5.0 (fefd9168), 1.6.0 (94325909), and 1.7.0 (21eba9a7): Go decoded 5/5 Rust tickets holding IPv6 addresses and Rust decoded 5/5 Go tickets, re-encoding them to Go's bytes. go-iroh once wrote a flowinfo and a scope id varint after every IPv6 port (endpointticket/ticket.go, since 955f0117); iroh-tickets serializes a SocketAddrV6 through serde as (ip, port) only, and go-iroh now writes and reads that form. |
| Blob requests for hash sequence children | stable | 1.7 (1.7.0) | verified-interop | Measured at released upstream 1.5.0 (fefd9168), 1.6.0 (94325909), and 1.7.0 (21eba9a7): an iroh-blobs 0.105.0 client verified every blob a Go provider sent for sendme receive's first request, the sequence and every child's last chunk, and for two children in full as a resumed download asks. go-iroh's provider (blobs.ServeBlob) once answered only the root of a hash sequence; it now answers each entry of the request against its child's blob, with the chunk-range proofs below. |
| Partial-block blob range proofs | stable | 1.7 (1.7.0) | verified-interop | Measured at released upstream 1.5.0, 1.6.0, and 1.7.0: Go encodes the same bytes as bao-tree 0.17.0 and decodes bao-tree's encoding for all 52 corpus ranges, including two spans in one block, the chunk at infinity, and a start past the end, which is iroh-blobs' size-proof request. go-iroh once proved whole 16 KiB chunk groups (for chunks 5..7 of a 100000-byte blob, 16584 bytes where bao-tree writes 2568); blobs.EncodeBlobChunks and DecodeBlobChunks now take bao-tree chunk ranges and descend inside a group as bao-tree does, and the provider serves through them. The byte-offset EncodeBlobRange keeps the whole-group form and is not an iroh-blobs wire format. |
| Relay protocol v3 | stable | 1.7 (1.7.0) | verified-interop | Measured at released upstream 1.6.0 (94325909) and 1.7.0 (21eba9a7): Go clients requiring iroh-relay-v3 complete the URL-bound challenge handshake against Rust iroh-relay configured with relay_urls and min_protocol_version=iroh-relay-v3, Rust clients complete the v3 handshake against Go cmd/iroh-relay with -relay-url and -min-protocol-version=v3, and both servers reject v2-only upgrades with HTTP 426 Upgrade Required while Go v3-only clients refuse v2-only relays with ErrNoCommonProtocolVersion. |
| Relay TLS key exchange | stable | 1.7 (1.7.0) | verified-interop | Measured against released upstream iroh-relay 1.7.0 (21eba9a7) with manual TLS: Go's default TLS and go-iroh's WSS relay client both negotiate TLS 1.3 with X25519MLKEM768 (0x11ec) and exchange relay ping/pong frames, and classical-only X25519 clients fall back cleanly to X25519 (0x001d). |
| Non-canonical varints | stable | 1.7 (1.7.0) | observed-divergence | go-iroh is strictly stricter: it rejects padded varint encodings that postcard accepts (1.1.3 in 1.6.0, 1.2.0 in 1.7.0). No traffic produced by a conforming postcard serializer is affected, since both upstream's serializer and go-iroh's emit only canonical forms. Content relayed verbatim through gossip carries varints produced by the originating endpoint rather than the forwarding peer (gossip/discovery.go:269, docs/heads.go:77), so a non-conforming originator's own message is dropped by go-iroh while upstream accepts it, affecting only that originator. |

## Compatibility matrix

| Scenario | Tier | Rust counterpart | 1.5 (1.5.0) | 1.6 (1.6.0) | 1.7 (1.7.0) |
|---|---|---|:---:|:---:|:---:|
| blobs/rust-get-per-child | stable | Rust test driver | pass [1] | pass [2] | pass [9] |
| blobs/rust-get-sendme | stable | Rust test driver | pass [1] | pass [2] | pass [9] |
| discovery/go-publish-rust-dns | stable | upstream CLI | pass [3] | pass [4] | pass [10] |
| discovery/qad-report | stable | upstream CLI | pass [5] | pass [6] | pass [11] |
| discovery/relay-urls | stable | upstream CLI | pass [7] | pass [8] | pass [12] |
| discovery/rust-publish-go-dns | stable | Rust test driver | pass [1] | pass [2] | pass [9] |
| handshake/alpn-mismatch | stable | upstream CLI | pass [5] | pass [6] | pass [11] |
| handshake/close-semantics | stable | Rust test driver | pass [1] | pass [2] | pass [9] |
| handshake/datagrams | stable | Rust test driver | pass [1] | pass [2] | pass [9] |
| handshake/go-client-rust-server | stable | upstream CLI | pass [5] | pass [6] | pass [11] |
| handshake/pq-only | stable | Rust test driver | pass [1] | pass [2] | pass [9] |
| handshake/prefer-pq | stable | Rust test driver | pass [1] | pass [2] | pass [9] |
| handshake/remote-info | stable | Rust test driver | pass [1] | pass [2] | pass [9] |
| handshake/rust-client-go-server | stable | upstream CLI | pass [5] | pass [6] | pass [11] |
| handshake/wrong-endpoint-id | stable | upstream CLI | pass [5] | pass [6] | pass [11] |
| handshake/zero-rtt | stable | Rust test driver | pass [1] | pass [2] | pass [9] |
| relay/go-client-rust-relay | stable | upstream CLI | pass [7] | pass [8] | pass [12] |
| relay/idle-timeout | stable | upstream CLI | pass [7] | pass [8] | pass [12] |
| relay/ping-pong | stable | upstream CLI | pass [7] | pass [8] | pass [12] |
| relay/rust-client-go-relay | stable | Rust test driver | pass [1] | pass [2] | pass [9] |
| relay/rust-client-rust-relay | stable | Rust test driver | pass [1] | pass [2] | pass [9] |
| relay/v3-go-client-rust-relay | stable | upstream CLI | unsupported [7] | pass [8] | pass [12] |
| relay/v3-min-version-reject | stable | upstream CLI | pass [7] | pass [8] | pass [12] |
| relay/v3-rust-client-go-relay | stable | Rust test driver | unsupported [1] | pass [2] | pass [9] |
| relay/websocket-upgrade | stable | upstream CLI | pass [7] | pass [8] | pass [12] |
| vectors/bao-chunk-ranges | stable | Rust test driver | pass [1] | pass [2] | pass [9] |
| vectors/bao-range-proofs | stable | Rust test driver | pass [1] | pass [2] | pass [9] |
| vectors/custom-addr-ticket-go-to-rust | experimental | Rust test driver | pass [1] | pass [2] | pass [9] |
| vectors/custom-addr-ticket-rust-to-go | experimental | Rust test driver | pass [1] | pass [2] | pass [9] |
| vectors/endpoint-ticket-roundtrip | stable | Rust test driver | pass [1] | pass [2] | pass [9] |
| vectors/gossip-frame | stable | Rust test driver | pass [1] | pass [2] | pass [9] |
| vectors/ip-ticket-go-to-rust | stable | Rust test driver | pass [1] | pass [2] | pass [9] |
| vectors/ip-ticket-rust-to-go | stable | Rust test driver | pass [1] | pass [2] | pass [9] |
| vectors/keys-z32-sign | stable | Rust test driver | pass [1] | pass [2] | pass [9] |
| vectors/pkarr-txt | stable | Rust test driver | pass [1] | pass [2] | pass [9] |
| vectors/postcard-8bit | stable | Rust test driver | pass [1] | pass [2] | pass [9] |
| vectors/postcard-varint-strictness | stable | Rust test driver | fail (expected) [1] | fail (expected) [2] | fail (expected) [9] |
| vectors/postcard-varints | stable | Rust test driver | pass [1] | pass [2] | pass [9] |

Every scenario is measured against every released pin.

### Peers

| Ref | Rust peer | Pin | SHA-256 digest |
|---:|---|---|---|
| [1] | rust-driver | 1.5 (1.5.0) | `09f75132bbfe487877af3012e32342cf7ca1c0acd15991c9595612e2cd2e06b2` |
| [2] | rust-driver | 1.6 (1.6.0) | `0df08c04488837bad4ca39f3c5d8151fdd03a9ec8f15b50566797f3c1eccdc86` |
| [3] | iroh-dns-server | 1.5 (1.5.0) | `4a25a772c6da4680c4fbee9cb2d134308ddc627975f2470f2fe68bb3d7dc1128` |
| [4] | iroh-dns-server | 1.6 (1.6.0) | `cf096f33d15eb4e7804eecc64201d74881db38b27b5bbcabd6bc6d27454b3ca1` |
| [5] | iroh-doctor (*) | 1.5 (1.5.0) | `ec709af7c8b3a7c9c713bfa28c67d0ae4466f2434b7103f1ee5c875f97251f35` |
| [6] | iroh-doctor (*) | 1.6 (1.6.0) | `e06e7c4fd65a99c9bb97c5448d341aabfeb32e5037a699992140b9b25553b227` |
| [7] | iroh-relay | 1.5 (1.5.0) | `8153e31b9166c3db39a5c1172831e6630165d7b71b02e2d196d02087d5797d0f` |
| [8] | iroh-relay | 1.6 (1.6.0) | `e64e004800aa4a69570612100b8ecef0d794da7692aef6610b042bdf234f8f8b` |
| [9] | rust-driver | 1.7 (1.7.0) | `f113350222f15103a8d25a7acf9fe804372d85bd2007db607d5fccce3b59f32b` |
| [10] | iroh-dns-server | 1.7 (1.7.0) | `7f425a56276d90c0b366db33279e05ccf175bd1a823523cca8e19d149db5ab50` |
| [11] | iroh-doctor (*) | 1.7 (1.7.0) | `131c1b3fd36789804d7b85c2f0fe2aae6f1dc5965a9ab3736e718eaa78c60dcc` |
| [12] | iroh-relay | 1.7 (1.7.0) | `bf26939f6c89468618b7113db1a7ee25044d8e394d07c3ce26b7494e8f032714` |

* **iroh-doctor provenance.** Upstream has shipped no iroh-doctor release for the 1.2–1.7 trains. The pin is iroh-doctor 0.101.0, whose manifest declares `iroh = "1.0.0"` and is caret-resolved up to 1.7.0, so upstream does not itself publish or test this pairing; the matrix measures it, upstream does not endorse it. Building it against 1.2.0 and later also needs one additive line in iroh-doctor's own manifest, declaring tokio's `rt-multi-thread` feature that its `Builder::new_multi_thread` call already requires and that the iroh 1.0.x dependency graph supplied incidentally through `hickory-net`, which iroh 1.2.0 and later no longer use. No iroh source is modified, and the feature is already present in the committed lock, so the `--locked` build resolves identically; the build gate in `images/iroh-*/Dockerfile` fails if that edit is not exactly one line.

### Observed incompatibility evidence

- `vectors/postcard-varint-strictness` at 1.5 (1.5.0): Go and Rust agreed on 3/7 canonical-varint cases: overlong-300: Go accepted=false, Rust accepted=true.
- `vectors/postcard-varint-strictness` at 1.6 (1.6.0): Go and Rust agreed on 3/7 canonical-varint cases: overlong-300: Go accepted=false, Rust accepted=true.
- `vectors/postcard-varint-strictness` at 1.7 (1.7.0): Go and Rust agreed on 3/7 canonical-varint cases: overlong-300: Go accepted=false, Rust accepted=true.

## Scenario definitions

| Scenario | What a pass proves |
|---|---|
| blobs/rust-get-per-child | The Rust driver's iroh-blobs 0.103.0 client asks a Go provider for the second and fourth children of the same hash sequence in full, and nothing else, as a resumed download does, and a pass proves that go-iroh answers a per-child request with exactly those blobs. |
| blobs/rust-get-sendme | The Rust driver's iroh-blobs 0.103.0 client asks a Go provider for a hash sequence of empty, 1-chunk, 16-chunk, 17-chunk, and 100000-byte blobs with sendme receive's first request, the whole sequence and the last chunk of every child, and a pass proves that go-iroh answers it with every blob iroh-blobs expects and that each verifies. |
| discovery/go-publish-rust-dns | A Go client publishes a signed pkarr packet to the upstream Rust DNS server, and a pass proves that the server stores and returns the packet byte for byte. |
| discovery/qad-report | Go and upstream iroh-doctor probe the same network, and a pass proves that their QAD reports agree on shared reachability fields and satisfy address and latency invariants. |
| discovery/relay-urls | Go and the Rust test driver contact the same upstream relay URL, and a pass proves that both implementations resolve it, negotiate the relay protocol, and receive a pong. |
| discovery/rust-publish-go-dns | The Rust test driver publishes a signed pkarr packet to the Go DNS server, and a pass proves that the server stores and returns the packet byte for byte. |
| handshake/alpn-mismatch | A Go client offers the wrong ALPN to an upstream Rust server, and a pass proves that the incompatible handshake is rejected instead of silently connecting. |
| handshake/close-semantics | Go closes a connection to the Rust test driver with application code 42 and reason bye, and a pass proves that the Rust peer observes both values. |
| handshake/datagrams | Go and the Rust test driver exchange QUIC datagrams in both directions, and a pass proves compatible datagram framing and acknowledgement behavior. |
| handshake/go-client-rust-server | A Go client runs the doctor send, receive, and echo exchange against an upstream Rust server, and a pass proves compatible identity, ALPN, QUIC, and stream behavior. |
| handshake/pq-only | Go and Rust peers exchange data in both directions under a PQ-only policy, and a pass proves X25519MLKEM768 negotiation plus NoKxGroupsInCommon refusal of classical-only peers. |
| handshake/prefer-pq | Go and Rust peers exchange data in both directions while preferring post-quantum key exchange, and a pass proves that both negotiate X25519MLKEM768. |
| handshake/remote-info | Go and the Rust test driver exchange an authenticated stream and record peer addressing, and a pass proves that Go reports the Rust endpoint ID and a direct address. |
| handshake/rust-client-go-server | An upstream Rust client runs the doctor send, receive, and echo exchange against a Go server, and a pass proves compatible identity, ALPN, QUIC, and stream behavior. |
| handshake/wrong-endpoint-id | A Go client dials an upstream Rust server using the wrong endpoint ID, and a pass proves that peer authentication rejects the connection. |
| handshake/zero-rtt | A Go client resumes a Rust-issued TLS session and sends an early stream, and a pass proves that the Rust peer accepts the data as QUIC 0-RTT. |
| relay/go-client-rust-relay | A Go client authenticates to an upstream Rust relay and exchanges ping and pong frames, and a pass proves compatible relay protocol negotiation and framing. |
| relay/idle-timeout | A client leaves a TCP connection idle before WebSocket establishment on an upstream Rust relay, and a pass proves that the relay closes it after the expected timeout. |
| relay/ping-pong | A Go client sends an eight-byte relay ping to an upstream Rust relay, and a pass proves that the corresponding pong preserves the payload. |
| relay/rust-client-go-relay | The Rust test driver authenticates to a Go relay and exchanges ping and pong frames, and a pass proves that the Go relay accepts the upstream wire protocol. |
| relay/rust-client-rust-relay | The Rust test driver authenticates to an upstream Rust relay and exchanges ping and pong frames, and a pass proves that the pinned control path is operational. |
| relay/v3-go-client-rust-relay | A Go client requiring iroh-relay-v3 completes the URL-bound challenge handshake against an upstream Rust relay configured with relay_urls and min_protocol_version=iroh-relay-v3, and exchanges ping and pong frames. |
| relay/v3-min-version-reject | Go and upstream Rust relays configured with minimum protocol version v3 reject v2-only WebSocket upgrades with HTTP 426 Upgrade Required, and a Go v3-only client refuses to downgrade against a v2-only Rust relay. |
| relay/v3-rust-client-go-relay | The Rust test driver completes the iroh-relay-v3 URL-bound challenge handshake against a Go relay running with -relay-url and -min-protocol-version=v3, and exchanges ping and pong frames. |
| relay/websocket-upgrade | A Go client performs the authenticated WebSocket upgrade against an upstream Rust relay, and a pass proves compatible HTTP upgrade and relay session setup. |
| vectors/bao-chunk-ranges | Go produces and verifies bao-tree's range proofs for chunk ranges no byte range expresses: two spans in one block, the chunk at infinity, and ranges starting past the end, which iroh-blobs sends to ask for a size proof, and a pass proves go-iroh serves any range iroh-blobs can request. |
| vectors/bao-range-proofs | Go encodes range proofs for blobs of 0 to 300000 bytes and compares them to bao-tree's for whole blobs, the last chunk, chunk ranges inside, across, and past a 16-chunk block, and two spans in one block, then verifies bao-tree's encodings, and a pass proves go-iroh serves and accepts the partial-block proofs iroh-blobs does. |
| vectors/custom-addr-ticket-go-to-rust | Rust decodes CustomAddr endpoint tickets generated by Go at lengths 0, 1, 29, 30, 31, and 255, and a pass proves Go-to-Rust compatibility across the inline-storage boundary. |
| vectors/custom-addr-ticket-rust-to-go | Go decodes CustomAddr endpoint tickets generated by Rust at lengths 0, 1, 29, 30, 31, and 255, and a pass proves Rust-to-Go compatibility across the inline-storage boundary. |
| vectors/endpoint-ticket-roundtrip | Go decodes and re-encodes endpoint tickets generated by Rust, and a pass proves a byte-identical ticket round trip. |
| vectors/gossip-frame | Go and the Rust test driver exchange framed gossip broadcasts in both directions, and a pass proves compatible topic, sender, and payload encoding. |
| vectors/ip-ticket-go-to-rust | Rust decodes the same five endpoint tickets encoded by Go, and a pass proves Rust recovers the same addresses and relay and re-encodes them to Go's bytes. |
| vectors/ip-ticket-rust-to-go | Go decodes endpoint tickets generated by Rust that hold one IPv6 address, two, IPv4 and IPv6 together, IPv6 with a relay, and an IPv4-mapped IPv6 address, and a pass proves Go reads the (ip, port) form serde writes for a SocketAddrV6. |
| vectors/keys-z32-sign | Go verifies endpoint IDs, z-base-32 encodings, signatures, and signed packets generated by Rust, and a pass proves byte-compatible key and signature representations. |
| vectors/pkarr-txt | Go verifies and parses a Rust-generated signed pkarr TXT packet, and a pass proves compatible packet signatures and TXT payload encoding. |
| vectors/postcard-8bit | Go encodes u8 and i8 values and compares them to the Rust driver's output at 0, 1, 127, 128, 200, 255 and -128, -2, -1, 0, 127, and a pass proves that both write a single raw byte rather than a varint above the 128 boundary. |
| vectors/postcard-varint-strictness | Go and the Rust driver decode the same canonical and non-canonically padded varint byte strings, and the recorded verdict is that they diverge: go-iroh rejects the padded encodings that postcard 1.1.3 accepts. |
| vectors/postcard-varints | Go decodes postcard integer encodings generated by Rust, and a pass proves byte-compatible varint serialization at the tested boundaries. |

## Reproduce

The harness lives on the [`compat-harness`](https://github.com/tmc/go-iroh/tree/compat-harness) branch, not on main:

```sh
git checkout compat-harness
cd iroh-compat-harness
make parity
```

See the [harness README](https://github.com/tmc/go-iroh/blob/compat-harness/iroh-compat-harness/README.md) for prerequisites, the [scenario declarations](https://github.com/tmc/go-iroh/tree/compat-harness/iroh-compat-harness/scenarios) for predicted verdicts and definitions, and [results.json](https://github.com/tmc/go-iroh/blob/compat-harness/iroh-compat-harness/results/results.json) for the machine-readable report.

## Go API and wire changes

This hand-written appendix records API and wire changes the matrix cannot
show. Report generation preserves it.

### v0.6.1

- Added `iroh.StreamError` and `iroh.AsStreamError` to expose QUIC stream
  cancellation application error codes (`RESET_STREAM` and `STOP_SENDING`) from
  `Stream`, `SendStream`, and `ReceiveStream` reads, writes, and `Close` /
  `CloseWrite` errors (updating `internal/qng` `SendStream.Close` to wrap the
  underlying cancellation error).
- Re-exported `postcard.ErrTrailingBytes` and `postcard.ErrOverlongVarint` from
  package `postcard` so external callers can match them with `errors.Is`.

### v0.6.0

- Added relay protocol v3 (`iroh-relay-v3`) URL-bound challenge authentication
  matching upstream Rust `iroh 1.6.0`:
  - `netaddr.RelayURL.SignatureCanonical` computes the canonical URL bound into
    v3 handshake signatures (normalizing `http`/`ws` and `https`/`wss`, IDNA
    punycode domains, IP literals, default ports, and trailing-slash paths).
  - `relay` exports `ProtocolVersion`, `ProtocolV1`, `ProtocolV2`, `ProtocolV3`,
    and `ProtocolOldest` (aliased as `iroh.RelayProtocolVersion`).
  - Clients offer `iroh-relay-v3`, `iroh-relay-v2`, and `iroh-relay-v1` by
    default and support minimum-version enforcement via
    `iroh.WithMinRelayProtocolVersion` (translating HTTP `426 Upgrade Required`
    into `relayclient.ErrNoCommonProtocolVersion` and surfacing
    `RelayStatus.IsProtocolIncompatible`).
  - `relayserver` adds `WithRelayURLs`, `WithMinProtocolVersion`, and
    concurrent-safe `Server.SetRelayURLs`, omits `iroh-relay-v3` unless relay
    URLs are configured, and returns HTTP `426 Upgrade Required` when no common
    protocol version exists. `cmd/iroh-relay` adds `-relay-url` and
    `-min-protocol-version`.
  - Relay handshake and frame readers (`internal/relayproto.FrameReader`,
    `internal/relayclient`, and `relayserver`) reject non-binary WebSocket
    frames with `ErrNonBinaryMessage`.
- QAD client connections in `internal/netreport` refuse all incoming
  bidirectional/unidirectional QUIC streams (`MaxIncomingStreams: -1`,
  `MaxIncomingUniStreams: -1`) and disable QUIC datagrams.
- `blobs.ChunkRangesSeq.IsBlob` guards against `uint64` offset overflow.
- `dnsserver` returns `NOERROR` (NODATA) for existing names queried for
  non-TXT record types or with no TXT records, and `NXDOMAIN` for missing
  names.
- Documented on `iroh.EndpointHooks.AfterHandshake` that NAT traversal probing
  may begin before a rejecting `AfterHandshake` hook closes the connection.
- `gossip` promotes a lazy peer back to eager on broadcast if all neighbors
  were pruned to lazy, and drains finished streams whenever `Disconnect` was
  sent on a peer connection.

### v0.5.3

- `gossip` now closes open topic streams and briefly drains in-flight frames
  before tearing down a retired peer's QUIC connection, so a broadcast sent
  immediately before `Topic.Close()` is delivered rather than dropped by
  `CONNECTION_CLOSE`.

### v0.5.2

- Added `iroh.WithPathFilter`, `iroh.PathFilter`, and `iroh.ErrPathRefused`
  (backed by `internal/qng` `Config.RequirePathFilter` and `Conn.SetPathFilter`)
  to filter dial targets, first paths after handshake authentication, and later
  QUIC paths (multipath, NAT traversal probes, and migration). Refused first
  paths fail with `ErrPathRefused`; refused later paths are dropped after
  decryption without creating migration paths, and connections whose active path
  idles out while refused packets arrive close with `NO_VIABLE_PATH`. This is a
  local policy extension with no wire change.
- `gossip` refreshes and advertises local endpoint addresses as postcard peer
  data matching Rust `iroh-gossip`, learns bounded route hints from peer
  introductions (`PeerDataEvent`) before dialing newly introduced peers (falling
  back to endpoint-ID-only dials for discovery), closes underlying peer
  connections when retiring peers, and emits neighbor join events before
  introduced peer metadata.
- Synced vendored `internal/fuzztape` (zero external dependencies) and expanded
  deterministic/fault-injection fuzzing and regression coverage across
  `internal/qng` (framer differential fuzzing and `MAX_STREAMS` duplicate-FIN),
  `blobs` (`FSStore.GC` interleaving), `internal/gossipproto` (N-node
  HyParView/PlumTree mesh), and `docs` (sync reconciliation fault injection).

### v0.5.0

- Release numbering follows `v0.n.x` to track upstream Rust `iroh 1.n.*`
  (`v0.4.x` was skipped as `go-iroh` moved directly from `1.3` to `1.5` parity;
  verified against `1.2.0`, `1.3.0`, `1.4.2`, and `1.5.0`).
- Upgraded vendored QUIC engine `internal/qng` (`github.com/quic-go/quic-go`)
  from `v0.62.0` to `v0.66.0` (including `qlog` draft-14, `internal/udp/`
  transport refactor, Reno congestion controller, 0-RTT version-bound tickets
  and tokens, and 32-bit `CONNECTION_CLOSE` safety for `js/wasm`) while
  preserving RFC 7250 TLS, multipath, QAD, QNT, and send-path optimizations.
- `gossipproto` accepts the trailing `StreamHeader` flags byte introduced by
  `iroh-gossip 0.103.0`.

- `blobs` rejects non-canonical `RangeSpec` and `RangeSpecSeq` encodings on
  decode (non-increasing or overflowing boundaries/offsets and repeated specs),
  guards `Bitfield.TotalBytes` against out-of-range chunk underflow/overflow,
  and reports `io.ErrUnexpectedEOF` on truncated observe items and varints.
- Added `DownloaderOptions.ALPN` for custom blob ALPNs, `FSStore.Close` with
  `ErrStoreClosed`, leftover temp-file cleanup on `NewFSStore`, and orphan
  outboard cleanup during `FSStore.GC`.
- `netaddr.RelayURL` preserves path prefixes by normalizing special-scheme URLs
  to a trailing `/`, and relay WebSocket and probe clients join relative paths
  (`relay.RelayRelativePath`, `relay.RelayProbeRelativePath`).
- `relayserver` added `WithAccessControl` and `HTTPAccessControl` (sending
  `X-Iroh-Endpoint-Id` alongside the deprecated `X-Iroh-NodeId`), non-keepalive
  `/generate_204` captive-portal handling, and dropping oversized outbound
  datagrams without disconnecting receivers. Empty incoming relay datagrams are
  dropped before queueing.
- QAD probes bind an IPv6 UDP socket and strip brackets from TLS `ServerName`
  for IPv6 literal relay URLs. `WithProxy` propagates to `PkarrPublisher` and
  `PkarrResolver` (which also accept `Proxy` in their configs), and proxy
  validation errors redact credentials.
- Added `Endpoint.NetworkChange` to immediately refresh local direct addresses
  when no relays are configured and trigger a net-report refresh when relays
  are configured.
- `gossip.Discovery` caps stored addresses per peer at 32 (newest first).
  `Topic.Broadcast` and `Topic.BroadcastNeighbors` reject payloads above
  `MaxContentSize` with `ErrMessageTooLarge`.
- Gossip membership adds rejoin-when-alone with backoff (including recent active
  neighbors), early shuffling with exponential backoff, bounded refill backoff
  for short active views, ignoring PlumTree control updates from non-neighbors,
  grace-window protection against immediate pruning of newly grafted peers,
  isolating malformed peer streams without closing the QUIC connection, and
  finishing per-topic send streams (`Sender.FinishTopic`) when a topic no longer
  wants a peer.
- `blobs.FSStore.GC` expands `HashSeq` children even when the same root is also
  tagged `Raw`, and holds the store lock across concurrent `HashSeq` protection
  checks and file removal.
- `relayproto` checks total client frame length before varint decoding;
  `relayserver` closes failed handshakes immediately (`CloseNow`), and
  `internal/socket` relay actors cancel in-flight sends on stop and enforce
  non-home idle cleanup during backoff.

### v0.3.0

- Added arbitrary blob chunk-range encoding, decoding, and downloads through
  `EncodeBlobChunks`, `DecodeBlobChunks`, `DecodeBlobChunksToWriter`,
  `DownloadBlobChunks`, `GetBlobChunksBytes`, `RangeChunksFrom`, and
  `RangeChunksMany`. `ServeBlob` answers selected hash-sequence children and
  emits proofs within 16 KiB verification blocks, matching bao-tree.
- Docs sync opens with Init, matching iroh-docs. Acceptors still handle the
  report-first handshake used by go-iroh v0.2.3 and earlier.
- mDNS announcements put addresses in the additional section and omit empty
  TXT records. Discovery resolves every SRV record for an instance.
- NAT traversal rounds start only on client connections, matching upstream.
- Live docs sync downloads reconciled content when the sending peer reports
  it complete, subject to the configured download policy.
- Remote sync and gossip entries always undergo signature and empty-record
  validation. `Handler.Validate` now adds application policy to those checks.
- Sync context cancellation interrupts stream reads and writes. `LiveSync.Close`
  waits for background work, including `OnSync`; that callback must not call
  `Close` synchronously.
- Added `InsertOutcome.Err` for automatic save failures. Failed saves leave
  entries in memory, but sync fails until persistence succeeds. File saves are
  serialized, and a successful repair signals subscriber recovery.
- Live sync retains download work across bursts, recovers lost store events,
  and coalesces outgoing sync per peer. Provider attribution follows direct
  gossip delivery; content-ready announcements go to neighbors.
- A nil `docs.Handler.Allow` now rejects incoming sync with `AbortNotFound`,
  for both Init and legacy report handshakes. Applications must supply an
  authorization callback before accepting sync.

### v0.2.3

- `endpointticket` now encodes IPv6 as IP and port, matching Rust. IPv6 tickets
  do not round-trip between v0.2.2 and v0.2.3; IPv4 tickets are unaffected
  ([#28](https://github.com/tmc/go-iroh/issues/28)).
- Added HTTP CONNECT proxy support through `WithProxy`, `ProxyURL` and
  `ProxyFromEnvironment` ([#27](https://github.com/tmc/go-iroh/issues/27)).
- Blob downloads now have stall and request-size limits, with corresponding
  options and errors.
- `Endpoint.Accept` handles handshakes concurrently. Gossip bounds per-peer
  queues and retries `Join` until a neighbor is found
  ([#35](https://github.com/tmc/go-iroh/issues/35)).

### v0.2.2

- `docs.MemoryStore` added namespace-scoped message methods and deprecated the
  unscoped methods. Sync now uses the negotiated namespace.
- A nil `docs.Handler.Allow` permits every peer and namespace in v0.2.x.
  v0.3.0 changes the default to reject incoming sync.
- Sync frames are capped at 16 MiB, and entries beyond
  `MaxTimestampFutureShift` are rejected.
- Gossip handles repeated joins and forgets neighbors when a topic closes.

### v0.2.1

- Added `PTOs` and `SpuriousLosses` to `iroh.ConnStats`; this can break
  unkeyed struct literals.
- Wildcard-bound endpoints reply from the address each peer reached. Dials
  now stagger targets by 250 ms, and relay-to-direct upgrades complete faster.

### v0.2.0

- Net reports run by default when relays are configured. `WithoutNetReport`
  disables them; the deprecated `WithNetReport` is a no-op.
- mDNS now answers SRV and TXT queries and uses IPv6 multicast. Path MTU
  discovery is enabled, so oversized datagrams fail instead of fragmenting.
- `relay.Map` supports concurrent use and must not be copied.

### v0.1.1

- Postcard `u8` and `i8` values changed to raw-byte encoding; stored values
  using the old encoding may not decode. Padded varints are now rejected; see
  the compatibility envelope.
- Added `gossip.Event.Dropped`, which can break unkeyed literals, plus stream
  half-close, QLOG, unchecked-ID and relay-server configuration APIs.
