#!/usr/bin/env bash
# Reserve one pair's audio graph for the daemon. WirePlumber 0.5+.
set -eu
if [[ $# != 1 || ! $1 =~ ^([[:xdigit:]]{2}:){5}[[:xdigit:]]{2}$ ]]; then
    echo "usage: $0 AIRPODS_BLUETOOTH_ADDRESS" >&2
    exit 2
fi
address=${1^^}
dir=${XDG_CONFIG_HOME:-$HOME/.config}/wireplumber/wireplumber.conf.d
mkdir -p "$dir"
file="$dir/80-airpods-${address//:/_}.conf"
tmp=$(mktemp "$dir/.airpods.XXXXXXXX")
trap 'rm -f -- "$tmp"' EXIT
cat >"$tmp" <<EOF
# The airpods daemon supplies the playback sink and capture source for this pair.
monitor.bluez.rules = [
  {
    matches = [ { api.bluez5.address = "$address" } ]
    actions = { update-props = { device.disabled = true } }
  }
]
EOF
if [[ ! -f "$file" ]] || ! cmp -s "$tmp" "$file"; then
    mv -- "$tmp" "$file"
    systemctl --user restart wireplumber
fi
