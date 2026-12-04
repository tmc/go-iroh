// Package pqid implements experimental post-quantum endpoint identities for
// go-iroh using NIST FIPS 204 ML-DSA-65 signatures and BLAKE3 self-certifying
// identifiers.
//
// This package is experimental and not yet wire-compatible with upstream Rust
// iroh, which uses 32-byte Ed25519 keys ([github.com/tmc/go-iroh/key]). It is
// kept separate from package key so v1 Ed25519 interoperability remains intact
// while post-quantum peer authentication is tested.
//
// An [EndpointID] is derived from a canonical 1952-byte ML-DSA-65 public key:
//
//	digest = BLAKE3-DeriveKey("iroh pqid v2 mldsa65", pub.Bytes())
//
// On the wire, an EndpointID is 33 bytes: version byte 0x02 followed by the
// 32-byte digest. The explicit version tag prevents confusion with 32-byte v1
// Ed25519 keys. Its canonical text form is "pq2-" followed by 52 lowercase
// unpadded base32hex characters (56 characters total, valid as a DNS label).
//
// TLS 1.3 peer authentication uses RFC 7250 raw public keys with ML-DSA-65
// (empty FIPS 204 context, per draft-ietf-tls-mldsa) and requires hybrid
// post-quantum key exchange (X25519MLKEM768 or SecP384r1MLKEM1024). Non-TLS
// signatures such as relay authentication use non-empty FIPS 204 context
// strings so they can never collide with TLS CertificateVerify transcripts.
package pqid
