# airpods

Screw you apple, I'll do it myself.

A complete Rust rewrite of the AirPods daemon for Linux, featuring:
- Full protocol support for AirPods (battery, ear detection, noise control)
- BlueZ integration via D-Bus
- L2CAP socket communication
- Session D-Bus service for client control
- PipeWire integration for audio management

## Requirements

### System Dependencies

Install the following packages for your distribution:

**Arch/Manjaro:**
```bash
sudo pacman -S dbus bluez pipewire
```

**Ubuntu/Debian:**
```bash
sudo apt install libdbus-1-dev pkg-config bluez pipewire
```

**Fedora/RHEL:**
```bash
sudo dnf install dbus-devel pkgconf-pkg-config bluez pipewire
```

### Rust Toolchain

Requires Rust 1.70+ with edition 2021:
```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
```

## Building

```bash
cargo build --release
```

The binary will be at `target/release/airpods`.

## Installation

```bash
# Install binary
sudo cp target/release/airpods /usr/local/bin/

# Install systemd service (optional)
mkdir -p ~/.config/systemd/user/
sed 's|@CMAKE_INSTALL_PREFIX@|/usr/local|g' linux/airpods.service.in > ~/.config/systemd/user/airpods.service
systemctl --user daemon-reload
systemctl --user enable --now airpods
```

### WirePlumber

The daemon supplies the stereo AAC-ELD sink (`airpods_output`) and the high-resolution microphone (`airpods_input`). WirePlumber can also expose the same pair as a mono hands-free headset. A saved default pointing to that headset sends music over the call transport and can interrupt audio on another host.

With WirePlumber 0.5+, reserve this pair for the daemon. Substitute its Bluetooth address:

```sh
./scripts/configure-wireplumber.sh AA:BB:CC:DD:EE:FF
```

This installs a per-device rule and restarts the user’s WirePlumber service when the rule changes. Other Bluetooth devices continue to use WirePlumber. BlueZ still handles hands-free signaling for the AirPods. Playback and recording for this pair require the daemon while the rule is installed. Remove the matching `80-airpods-*.conf` file from `~/.config/wireplumber/wireplumber.conf.d/` and restart WirePlumber to return this pair to the system audio graph.

On legacy WirePlumber 0.4, the existing system-wide alternative is `bluez_monitor.enabled = false` in `~/.config/wireplumber/bluetooth.lua.d/51-no-bluez.lua`. This disables WirePlumber Bluetooth audio for every device.

## Usage

### Run the daemon

```bash
airpods daemon
```

The daemon will:
1. Connect to BlueZ via system D-Bus
2. Expose a session D-Bus service at `com.apple.Airpods`
3. Set up audio and the control channel whenever paired AirPods connect
4. Manage L2CAP communication and state

The daemon watches fresh Bluetooth LE advertisements. Opening your paired AirPods nearby, or arriving at the desk already wearing them, can bring Linux onto the Classic link while the iPhone keeps playing. The daemon logs the reason for the join. Both hosts reaching `connected(2)` in the AirPods’ arbitration table confirms shared admission.

If the Bluetooth link timed out while you walked away, the next nearby worn-bud report can reconnect immediately. Desktop Play also requests the connection when AirPods are your saved default, PipeWire has temporarily switched to another sink, and exactly one trusted AirPods pair is available in BlueZ. A new or resumed media stream can trigger this path. Explicit speaker selections and notification streams do not trigger this reconnect.

The daemon learns the buds’ private advertisement identity over the paired Linux connection and saves it in a user-only file under `$XDG_STATE_HOME/airpods` (default `~/.local/state/airpods`). An existing bond without a saved identity can enroll when a nearby advertisement matches exactly one trusted pair’s Apple product ID. That first advertisement identifies a model. Linux directs the connection to the address already in its bond database. With multiple unenrolled pairs of the same model, connect the intended pair once to learn its identity. `airpods up` remains available for manual connection.

### Connect and disconnect

```bash
airpods up      # Connect the paired AirPods
airpods down    # Disconnect them
```

### Multipoint

Automatic switching is enabled by default in `airpods daemon` and the user service. Start the daemon before connecting the AirPods. It uses a primary Apple Device ID if BlueZ already has one. Otherwise, it publishes a supplemental Apple Device ID visible to other Bluetooth peers for the life of the daemon.

The daemon sends the desktop smart-routing announcement seen on macOS and waits for non-silent PCM before starting playback. If Linux is the sole connected host with a bud worn and the buds report an idle audio source for six seconds, it can reconnect once per pair per daemon run. A peer joining, a reported audio source, local playback or recording can suppress the attempt.

When both hosts reach state 2, the daemon sends the AACP priority list (`0x14`) if either entry lacks the listed bit. The last-playing host goes first when known. Look for `Arbitration sent priority list`, followed by a table showing `listed=true` for both devices. A remote media or call source, an ownership-loss message, or remote transport suspension can relinquish Linux playback. During handoff the daemon pauses the individual PipeWire streams feeding the AirPods and sends Pause to their MPRIS players, including players that use audio helper processes. Starting a different player leaves the previous stream paused. Pressing Play on the same player, opening a new media stream or uncorking one can request the AirPods again. Streams tagged as notifications do not request them back during handoff.

Individual stream control uses `pipewire-pulse`, `pactl` and WirePlumber’s `wpexec`. When stream controls are unavailable, the daemon can still hold the AirPods graph until fresh playback. An application with its own video or live clock controls its timeline. An application without MPRIS that keeps the same stream open must signal a pause and resume to the audio server, reopen its stream, or move it to another output to resume.

Run `scripts/test-handoff-audio.sh` on Linux to exercise these transitions with a private PipeWire graph, a mock Bluetooth transport and FFmpeg with ALSA output. [Capture findings and frame numbers](docs/multipoint-captures.md)

### Capture an automatic switching diagnostic

Disconnect the AirPods from the Mac and play audio on the iPhone. From the Linux checkout run:

```bash
cargo build --release
./scripts/test-arbitration.sh
```

The helper runs the local daemon, calls `airpods up` once, and saves the device table, ownership reports, and relays in the log path it prints. Leave playback and the iPhone output picker alone during initial admission and the guarded reconnect. The table records whether the iPhone joined on its own. Press Ctrl-C on Linux when finished. The helper temporarily stops an active user `airpods.service` and restores it on exit.

### Pair AirPods

Put your AirPods in pairing mode (case lid open, hold button until light flashes white), then:

```bash
airpods pair
```

### Check status

```bash
airpods status
```

Shows:
- Connection state
- Device name and model
- Battery levels (left, right, case)
- Charging status
- Ear detection state
- Noise control mode

### Control noise cancellation

```bash
airpods noise off         # Disable
airpods noise anc         # Active Noise Cancellation
airpods noise transparency    # Transparency mode
airpods noise adaptive    # Adaptive (AirPods Pro 2)
```

## D-Bus Interface

The daemon exposes `com.apple.Airpods` on the session bus at `/com/apple/Airpods`.

### Methods

- `Pair()` - Start pairing mode
- `Connect()` - Connect to paired AirPods
- `Disconnect()` - Disconnect
- `SetNoiseControl(mode: String)` - Set noise control mode

### Properties (read-only unless noted)

- `Connected: bool`
- `DeviceName: String`
- `Model: String`
- `NoiseControlMode: String`
- `BatteryLeft: int`
- `BatteryRight: int`
- `BatteryCase: int`
- `ChargingLeft: bool`
- `ChargingRight: bool`
- `ChargingCase: bool`
- `LeftInEar: bool`
- `RightInEar: bool`

### Example: Monitor battery with D-Bus

```bash
dbus-monitor --session "type='signal',interface='com.apple.Airpods'"
```

## Architecture

- **Rust + Tokio** - Async runtime
- **zbus 4** - D-Bus integration with tokio support
- **bluer** - BlueZ Bluetooth stack integration
- **L2CAP sockets** - Direct AirPods protocol communication
- **PipeWire** - Audio routing management

## Protocol

The AirPods use a proprietary protocol over L2CAP PSM (discovered via SDP):
- Handshake with feature negotiation
- Binary packets for battery, ear detection, noise control
- Real-time state updates

This implementation reverse-engineers and fully implements the protocol.

## License

MIT

## Credits

Inspired by the original C++ implementation. Completely rewritten in Rust for improved safety, concurrency, and maintainability.
