# mieru-peer

Pinned upstream `enfein/mieru` (`v3.41.0`) server harness used by
`crates/honk-outbound/tests/mieru_interop.rs` and `ci/run-mieru-interop.sh` to
verify byte-level wire interoperability against the official Go `mita`
`protocol.Mux` + `socks5.Server` stack.

This tool is test-only and is never linked into `honk-core` or `honk-tool`.
When upgrading `crates/honk-mieru` to a newer upstream `enfein/mieru` release,
bump the pinned version in `go.mod`, run `go mod tidy`, and re-run
`just mieru-interop`.
