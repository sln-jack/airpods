#!/usr/bin/env bash
# Run the AAC-ELD handoff test with an isolated graph and no Bluetooth hardware.
set -eu
cd "$(dirname "$0")/.."
cargo test --lib --no-run
tests=()
for test_name in isolated_desk_return isolated_pipewire_and_mock_transport; do
dbus-run-session -- bash -eu -s -- "$test_name" <<'TEST' &
dir=$(mktemp -d)
export XDG_RUNTIME_DIR="$dir" PIPEWIRE_RUNTIME_DIR="$dir" PIPEWIRE_REMOTE=pipewire-0
export XDG_CONFIG_HOME="$dir/config" XDG_DATA_HOME="$dir/data" XDG_STATE_HOME="$dir/state"
export DBUS_SYSTEM_BUS_ADDRESS="$DBUS_SESSION_BUS_ADDRESS"
export AIRPODS_PRIVATE_AUDIO_TEST=1
pids=()
cleanup() {
    for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
    wait || true
    rm -rf -- "$dir"
}
trap cleanup EXIT
pipewire >"$dir/pipewire.log" 2>&1 & pids+=($!)
for _ in {1..100}; do [[ ! -S "$dir/pipewire-0" ]] || break; sleep .05; done
wireplumber -p policy >"$dir/wp.log" 2>&1 & pids+=($!)
timeout 45 cargo test --lib "$1" -- --ignored --nocapture
TEST
tests+=($!)
done
status=0
for test in "${tests[@]}"; do wait "$test" || status=1; done
exit "$status"
