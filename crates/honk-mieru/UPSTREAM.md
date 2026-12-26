# Upstream Mieru Protocol Baseline

This crate implements the client side of the **Mieru v3** proxy protocol in pure Rust, structured 1:1 with `enfein/mieru` to keep upstream protocol upgrades straightforward.

- **Upstream repository**: <https://github.com/enfein/mieru>
- **Pinned tag**: `v3.41.0`
- **Pinned commit**: `adc9a97a613353578f06784b2cd61f3816e4cc69`

## Module Mapping

| `enfein/mieru/v3` source | `crates/honk-mieru` module | Notes |
| --- | --- | --- |
| `pkg/cipher/keygen.go`, `api.go`, `cache.go` | `src/cipher/keygen.rs` | `SHA256(pw \|\| 0x00 \|\| user)`, 2-min time-salt PBKDF2-HMAC-SHA256 (64 iters), epoch cache |
| `pkg/cipher/block_cipher.go` (`cipher.go`) | `src/cipher/block.rs` | XChaCha20-Poly1305, stateful implicit nonce / stateless nonce, 4-byte user hint, `NoncePattern` |
| `pkg/mathext/{bit,numbers}.go` | `src/mathext.rs` | `repeat_u32`, `pdep`, `pext`, `within_range` |
| `pkg/rng/rng.go`, `pkg/common/{ascii,entropy}.go` | `src/rng.rs` | Scale-down RNG, deterministic fixed ints, printable/Common64 rewriters, bit distribution |
| `apis/trafficpattern/config.go`, `pkg/appctl/proto/base.proto` | `src/traffic_pattern.rs` | Minimal proto3 codec, validation, implicit pattern generator (`seed`, `unlockAll`) |
| `pkg/congestion/{cubic,rtt}.go` | `src/congestion/{cubic,rtt}.rs` | CUBIC (`beta=0.7`, `C=0.4`) and SRTT/RTTVAR/RTO tracker |
| `pkg/protocol/metadata.go` | `src/protocol/metadata.rs` | 32-byte `SessionStruct` (types 2–5) and `DataAckStruct` (types 6–11, low entropy extension) |
| `pkg/protocol/low_entropy.go` | `src/protocol/low_entropy.rs` | `LOW_ENTROPY_MODE_{32,40,48,56}`, mask rotation, uniform padding bit validation |
| `pkg/protocol/padding.go` | `src/protocol/padding.rs` | ASCII and entropy-targeting padding generator |
| `pkg/protocol/segment.go` | `src/protocol/segment.rs` | `Segment`, `max_fragment_size`, ordered `SegmentTree` |
| `pkg/protocol/scheduler.go` | `src/protocol/scheduler.rs` | `ScheduleController` (pending count, idle disable, expiry, volume cap) |
| `pkg/protocol/underlay_stream.go` | `src/protocol/underlay_stream.rs` | TCP `StreamUnderlay`, implicit nonce framing, `tcpFragment`, session demux |
| `pkg/protocol/underlay_packet.go` | `src/protocol/underlay_packet.rs` | UDP `PacketUnderlay`, stateless per-packet nonce, peer filtering, idle session cleanup |
| `pkg/protocol/session.go` | `src/protocol/session.rs` | Client `Session` (`AsyncRead + AsyncWrite`), open piggyback, UDP ARQ/ACK/retransmit/heartbeat, 2-stage close & remote-close grace |
| `pkg/protocol/mux.rs` | `src/protocol/mux.rs` | Client `Mux`: endpoint pool, probabilistic reuse, maintenance & joinable teardown |
| `apis/model/{addr,socks}.go`, `apis/internal/{handshake,early_conn}.go`, `apis/common/{packet_over_stream,udp_associate_wrapper}.go` | `src/socks5.rs` | SOCKS5 `CONNECT` & `UDP ASSOCIATE`, `EarlyStream` (0-RTT), `PacketOverStream`, UDP associate framing |
| `apis/client/{client,interface}.go` | `src/client.rs`, `src/connector.rs` | Public client facade & injectable transport/socket/task-spawner traits |

## Upgrading to a Newer `enfein/mieru` Release

1. Review the upstream diff: `git diff v3.41.0..v3.x.y -- docs/protocol.md pkg/cipher pkg/protocol pkg/congestion apis/`
2. Update the matching modules above and bump `UPSTREAM_PROTOCOL_VERSION` in `src/lib.rs` and the pinned version in `ci/run-mieru-interop.sh`.
3. Update `crates/honk-config/src/node/mieru/proto.rs` if `TrafficPattern` or `ClientConfig` protobuf schemas gained new fields or enums.
4. Run `cargo test -p honk-mieru`, `just outbound-ci`, and `just mieru-interop`.
