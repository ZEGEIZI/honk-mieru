#!/bin/sh
# Build the pinned official Go enfein/mieru v3.41.0 server harness and run
# honk-outbound's loopback wire-interop suite against it.
set -eu

cd "$(dirname "$0")/.."

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

echo "==> Building pinned enfein/mieru server harness (tools/mieru-peer)"
(cd tools/mieru-peer && go build -o "$work/mieru-peer" .)

echo "==> Running honk-outbound mieru_interop tests"
set -- cargo test --locked -p honk-outbound --features mieru --test mieru_interop -- --ignored
tests=$("$@" --list --format terse) || exit 2
if ! printf '%s\n' "$tests" | grep -q '^official_.*: test$'; then
    echo "no ignored Mieru peer tests selected" >&2
    exit 2
fi
HONK_MIERU_PEER_BIN="$work/mieru-peer" \
  env -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY "$@" --nocapture
