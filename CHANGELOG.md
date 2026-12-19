# Changelog

## v0.7.0 - 2026-12-19

- Gossip can filter neighbors by topic with `WithTopicFilter` and remember validated connection addresses for redial. The filter does not authenticate the original author of a forwarded message.
- Endpoints can probe home relays in the background after binding. Use `WithInitialRelayProber` to supply a probe or `WithoutInitialRelayProbe` to disable it. Relay status updates now check that the relay is still home.
- TLS session tickets are isolated by key exchange policy. The same policy applies to relay connections, and `KeyExchangePolicy.CurvePreferences` exposes the group list for Go TLS clients.
- LiveSync treats a nil address resolver sequence as an empty result.
- The compatibility matrix records observations against Rust iroh 1.7.0 on Go v0.6.1. Go continues to reject padded varints accepted by Rust.
