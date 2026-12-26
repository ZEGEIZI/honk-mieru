# Mieru Fork Maintenance Guide

This repository (`honk-mieru`) tracks upstream [`honk`](https://github.com/Glassyiris/honk) and adds native pure-Rust **Mieru v3** outbound protocol support aligned with [`enfein/mieru`](https://github.com/enfein/mieru) (`v3.41.0`).

The implementation is intentionally isolated behind a standalone crate (`crates/honk-mieru`), dedicated per-crate `mieru` submodules, and a default-on Cargo feature `mieru` (mirroring upstream's `rprx` feature boundary) so that:

1. Merging upstream `honk` updates produces minimal, mechanical merge conflicts.
2. Upgrading Mieru to newer `enfein/mieru` protocol releases follows a clear, file-by-file checklist backed by automated loopback wire-interop tests against the official Go server.

## 1. Upstream `honk` Merge Touchpoint Map

Keep Mieru logic strictly inside the isolated paths below. Never scatter Mieru-specific branches across unrelated upstream modules.

### Isolated Mieru-Owned Paths (Zero Upstream Overlap)

| Path | Ownership |
| --- | --- |
| `crates/honk-mieru/` | Standalone pure-Rust Mieru v3 protocol crate (`#![forbid(unsafe_code)]`, `UPSTREAM.md` baseline) |
| `crates/honk-config/src/node/mieru.rs`, `src/node/mieru/proto.rs` | `MieruConfig` schema, validation, identity, and proto3 `TrafficPattern` / `ClientConfig` decoders |
| `crates/honk-config/src/share_link/mieru.rs` | `mierus://` simple and `mieru://<base64>` full share-link parsers + canonical `mierus://` encoder |
| `crates/honk-config/tests/nodes/mieru.rs` | Config, share-link, identity, and chain eligibility tests |
| `crates/honk-outbound/src/runtime/mieru.rs` | Generation-owned `MieruRuntime` lazy client slot |
| `crates/honk-outbound/src/proxy/mieru/` | `MieruHandler`, `HonkMieruConnector`, `MieruProxyStream`, `MieruUdpTransport`, unit tests |
| `crates/honk-outbound/tests/mieru_feature_boundary.rs` | Feature-off zero-allocation & `MissingProtocolHandler` boundary test |
| `crates/honk-outbound/tests/mieru_interop.rs` | Official Go `enfein/mieru` loopback wire-interop suite |
| `crates/honk-core/src/subscription/clash/mieru.rs` | Mihomo `type: mieru` YAML importer |
| `crates/honk-core/src/subscription/json/sing_box/mieru.rs` | sing-box / `enfein/mbox` `"type": "mieru"` JSON importer |
| `crates/honk-core/src/subscription/tests/mieru.rs` | Subscription importer tests |
| `tools/mieru-peer/`, `ci/run-mieru-interop.sh` | Pinned Go `enfein/mieru` loopback server harness and runner script |

### Minimal Glue Hooks in Upstream Files

When merging upstream `honk`, inspect only these small anchor points if conflicts occur:

1. **Workspace manifest**: `Cargo.toml` (`members`, `[workspace.dependencies]`, `[profile.release.package.honk-mieru]`).
2. **`honk-config`**:
   - `src/types.rs` (`NodeProtocol::Mieru` + `Capabilities`)
   - `src/node.rs`, `src/node/protocol.rs`, `src/node/validation.rs`, `src/node/draft.rs`, `src/node/wire.rs` (`OutboundConfig::Mieru`, flat fields `mieru_*`, chain `is_single_tcp_port()` eligibility)
   - `src/share_link.rs`, `src/share_link/encode.rs` (`mierus://` & `mieru://` dispatch)
   - `tests/nodes.rs` (`mod mieru;`)
3. **`honk-outbound`**:
   - `Cargo.toml` (`default = ["mieru"]`, `mieru = ["dep:honk-mieru"]`)
   - `src/descriptor.rs` (`PROTOCOL_COUNT`, `DESCRIPTORS`, `protocol_index`, `ss_carrier_index`)
   - `src/proxy/mod.rs`, `src/proxy/registered.rs` (`with_mieru!`), `src/proxy/registry.rs` (`builtin_protocol_available`)
   - `src/runtime.rs`, `src/runtime/pooled.rs` (`GenerationRuntime::Mieru`, `ProtocolRuntime::Mieru`, pool dispatch)
   - `src/group/score/pressure.rs` (`udp_carried` match arm)
4. **`honk-core`**:
   - `Cargo.toml` (`default` includes `mieru`, `mieru = ["honk-outbound/mieru"]`, `honk-outbound` `default-features = false`)
   - `src/subscription.rs`, `src/subscription/clash.rs`, `src/subscription/json/sing_box.rs`, `src/subscription/records.rs`, `src/subscription/tests.rs`
   - `src/clash_api.rs` (`NodeProtocol::Mieru => "Mieru"`)
   - `src/native_api/catalog.rs` (`endpoint(false)`), `src/native_api/secrets.rs` (redact `username`/`password`)
5. **Tooling & docs**: `Justfile`, `ci/outbound-ci.sh`, `AGENTS.md`, `doc/*/reference/nodes.md`, `doc/README.md`.
6. `.github/workflows/release.yml`, `.github/workflows/ci.yml` — Keep `mieru` explicit in release feature lists that disable defaults. The CI workflow runs the pinned Go peer and checks the build without Mieru.

### Upstream `honk` Merge Procedure

```bash
git fetch upstream
git merge upstream/main
# Resolve any mechanical match-arm conflicts (typically enum variant lists,
# PROTOCOL_COUNT in descriptor.rs, or Cargo.toml feature lists).
just fmt-check
just outbound-ci
just mieru-interop
env -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY cargo test --workspace --no-fail-fast
```

Note on `descriptor.rs`: if upstream `honk` adds a new `NodeProtocol` variant, increment `PROTOCOL_COUNT` by 1 and keep `NodeProtocol::Mieru` at the final index so upstream indices remain untouched.

## 2. Upgrading `enfein/mieru` Protocol Versions

`crates/honk-mieru/UPSTREAM.md` records the exact upstream `enfein/mieru` tag, commit SHA, and 1:1 module mapping between Go packages and Rust files.

### Step-by-Step Upgrade Checklist

1. **Diff upstream changes** between the pinned baseline in `crates/honk-mieru/UPSTREAM.md` and the target tag:
   ```bash
   git log --stat <old-tag>..<new-tag> -- \
     docs/protocol.md pkg/cipher pkg/protocol pkg/congestion pkg/mathext \
     pkg/rng pkg/common apis/trafficpattern apis/client apis/common \
     pkg/appctl/url.go pkg/appctl/proto
   ```
2. **Port protocol changes 1:1** into `crates/honk-mieru/src/` using the mapping table in `crates/honk-mieru/UPSTREAM.md` (and update `UPSTREAM_PROTOCOL_VERSION` in `crates/honk-mieru/src/lib.rs`).
3. **Sync config / proto3 / share-link changes** (if `TrafficPattern`, `ClientConfig`, or `mierus://` query keys changed) in:
   - `crates/honk-config/src/node/mieru.rs`
   - `crates/honk-config/src/node/mieru/proto.rs`
   - `crates/honk-config/src/share_link/mieru.rs`
   - `crates/honk-core/src/subscription/clash/mieru.rs` and `json/sing_box/mieru.rs`
4. **Bump the official Go interop server pin** in `tools/mieru-peer/go.mod`:
   ```bash
   cd tools/mieru-peer
   go get github.com/enfein/mieru/v3@<new-tag>
   go mod tidy
   ```
5. **Run the full verification matrix**:
   ```bash
   cargo test -p honk-mieru
   just mieru-interop
   just outbound-ci
   ```
6. **Update `crates/honk-mieru/UPSTREAM.md`** with the new tag, commit SHA, and any changed wire invariants.
