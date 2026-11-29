# AirPods Pro 3 multipoint capture findings

The working Mac/iPhone trace shows both hosts connected **before** playback changes hands. In the first two Linux trials the incoming host only reached **connecting** while the old host was still connected. Sending the Mac's host priority list earlier would be a different operation from the one observed.

## Recordings

| Directory | Files | What happened |
| --- | --- | --- |
| `native-handoff-20261126T195246Z` | `macos.pklg`, `iphone.pklg`, `mac-routing.log`, `actions.txt` | Both players were paused at admission. After both links came up, eight audible transfers were recorded, four in each direction. |
| `linux-admission-20261126T235029Z` | `linux.btsnoop`, `iphone.pklg` | Ordinary Linux identity. Linux connected during iPhone playback. Manually selecting the AirPods on iPhone displaced Linux. |
| `multipoint-20261127T000551Z` | `linux.btsnoop`, `iphone.pklg` | Same sequence with the daemon's supplemental Apple Device ID registered. |
| `idle-admission-20261127T002949Z` | `linux.btsnoop`, `iphone.pklg`, `bluetooth-journal.log` | Updated daemon, Linux idle, iPhone playing. Both hosts became connected and listed. Linux dropped about 32 seconds later. |
| `trust-admission-20261127T003423Z` | `linux.btsnoop`, `iphone.pklg`, `changes.log`, `samples.log` | Same build with BlueZ trust enabled. Linux accepted the returning Hands-Free profile and stayed connected through all 70 seconds of observation. |
| `stereo-handoff-20261127T004304Z` | `iphone-fixed.pklg`, `daemon.log`, `transport-state.log`, `linux-profile-before.txt` | Linux stereo playback followed by a single iPhone Play tap while the Linux player continued. |

Frame numbers are one-based and local to each file. PacketLogger writes local wall time into its timestamp field. Use the event order within each file. For cross-host comparisons align the clock conventions first. Subsecond differences across controllers are approximate.

## Where the links diverge

| Recording | Frames | Observation |
| --- | --- | --- |
| Working Mac | 1725, 1726 | Mac requests the host table, then sends `04 00 04 00 44 00 04 00 02 00 02 06`. One millisecond later its daemon logs `score High srMode Enabled` with the same final four bytes. |
| Working Mac | 1939, 1973, 1979, 1983, 1989 | First bud in ear. After 3.072 s iPhone appears as connecting. Both reach state 2. Mac sends opcode `0x14` with the last-playing iPhone first. Both entries acquire flag bit `0x01`. |
| Supplemental identity, iPhone | 733, 745 | The phone is still connected and owns audio when the buds report Linux connecting. **182 ms later**, the phone controller reports disconnect reason `0x14` (remote terminated due to low resources). Baseline iPhone frame 1595 shows the same incoming Linux state. |
| Supplemental identity, Linux | 10, 86–87, 193, 242 | Classic link completes. The buds query Device ID, receiving Linux Foundation first and Apple second. They requested vendor, product, version, vendor source and three vendor attributes. They did not request the primary-record flag. On aligned clocks this reply comes after the phone drops. Linux then sends AVDTP Start and its first media packet. |
| Supplemental identity, Linux | 238, 242, 244 | Buds report source type 0 for Linux, Linux sends its first RTP packet, then the buds report type 2 (media) for Linux. These are successive events on **one controller**. |
| Supplemental identity, Linux | 1697, 1721, 1727 | Selecting AirPods on iPhone produces phone/Linux states 1/2, then 1/0. The Linux controller receives disconnect reason `0x14`. The daemon's socket reset follows the lost link. |

The recorded Linux stream matches the daemon's stereo AAC-ELD packet format and SSRC. The baseline carried 533 packets (1,599 codec units, 15.99 s). The supplemental-identity trial carried 730 (2,190 units, 21.90 s). Every decoded sample in both streams was zero. The historical captures cannot identify which Linux application supplied the PCM or distinguish exact digital silence before encoding from audio that the encoder quantized to silence.

To reproduce the amplitude measurement on Linux with TShark, Python and libfdk-aac installed, run this against the archived captures. The script checks packet sequence, RTP timestamp, all three codec headers and decoder return values.

```sh
python3 scripts/check-captured-media.py \
  linux-admission-20261126T235029Z/linux.btsnoop \
  multipoint-20261127T000551Z/linux.btsnoop
```

## What the Apple hosts send

Both native hosts negotiate Apple FastConnect inside L2CAP Echo (Mac 1446/1461, iPhone 2629/2632). The iPhone does so again when manually reclaiming the buds from Linux (3765/3768). The Linux capture shows ordinary channel setup. The captures establish a protocol difference. Its role in shared admission remains unknown. [FastConnect dissector](https://github.com/pabloaul/apple-wireshark/blob/2e9822247195/plugins/fastconnect/fastconnect.lua)

The Mac also advertises feature bytes beginning `ff 02` at frame 1580. This daemon advertises `d7 00`. Both EarPort and podsd send `ff 00`. The failed Linux trial exchanged AACP features after the iPhone's first disconnection, and none of these sources establishes a particular bit as a prerequisite for retaining two hosts. [EarPort feature packet](https://github.com/Anoryth/earport/blob/aecd3bc056a8/daemon/src/aap_protocol.c#L21-L24) · [podsd feature packet](https://github.com/madeitdisfar/podsd/blob/acf5fcea751cf017ed991cc70ddcdc8b0d555ed0/src/bluetooth/aacp.rs#L1071-L1077)

During native playback transfers, the claimant writes selector 6 value 1 to the buds and sends the peer an ownership-loss dictionary through those same buds. For example, Mac 7325/7326 precede Mac AVDTP Start 7346. The iPhone receives the relay at 7566 and suspends at 7575. All 57 relay submissions across both hosts match the deliveries on the opposite host byte for byte. The observed relay path needs no direct Linux–iPhone pairing. What qualifies a host for native relays is still open. The native trace began with known, same-account devices and contains no first pairing. It does not establish a need to export a Mac key.

EarPort reports testing its switching feature with AirPods Pro 2 and an iPhone. It publishes a supplemental Apple Device ID and reconnects once under certain conditions when a peer fails to join. It suppresses that recovery during local playback or recording. podsd reports shared links on AirPods Pro 3 model A3064 (the local unit reports A3063) with BlueZ's **primary** Device ID configured as Apple. It also reports that its iPhone switches silently, without native smart-routing messages arriving on Linux. The supplemental-record trial tested a different on-wire identity from podsd's configuration. [EarPort model and limitations](https://github.com/Anoryth/earport/blob/aecd3bc056a8/README.md#switching-with-your-apple-devices-experimental) · [EarPort recovery](https://github.com/Anoryth/earport/blob/aecd3bc056a8/daemon/src/tipi.c) · [podsd switching results](https://github.com/madeitdisfar/podsd/blob/acf5fcea751cf017ed991cc70ddcdc8b0d555ed0/README.md#switching-between-devices)

## What the updated daemon can establish

In multipoint mode the daemon samples the PipeWire graph before acquiring the transport. Exact zero PCM leaves it idle. The first non-silent buffer is retained for transport startup. An active stream keeps its transport during quiet passages. The daemon publishes the captured desktop routing score at setup and keeps the recorded two-connected-host condition for writing priority.

The recovery window opens only when a fresh table shows Linux connected alone, the buds have reported an idle source, and at least one bud is reported worn. It waits six seconds because a three-second timer would have fired during the successful native admission. A connecting peer or active source report cancels recovery for that session. An active local transport or mic blocks the reconnect at the deadline. The daemon checks only the first eligible attachment per pair per daemon run and issues at most one reconnect. Automatic codec selection in this mode does not restart WirePlumber or force a disconnect to obtain AAC-ELD.

Offline, the Rust policy replayed the recorded Mac priority write byte for byte and produced zero priority writes in both failed Linux trials. It requested no reconnect in any historical trace, including the Linux traces that reported local media. On an isolated Linux PipeWire server with a private mock BlueZ transport, zero PCM caused zero acquisitions, a tone caused one, a quiet passage retained it, and player exit released it.

## Updated daemon on hardware

At commit `c7c4934`, one Linux connection request got both hosts into state 2, with iPhone owning audio. Linux frame 237 received that table, 238 sent priority with the iPhone first, and 243 confirmed both listed. iPhone frames 343 and 353 independently show the same transition. Linux sent no AVDTP Start or RTP and did not run the recovery reconnect. The user heard a pause on admission. One subsequent iPhone Play tap resumed audio through the AirPods without manual output selection.

The initial hands-free connection succeeded. Linux initiated RFCOMM at frames 69/75, completed the feature exchange, then sent DISC on channel 7 at frame 190. That order matches the daemon calling `bluez::a2dp_only`, which explicitly disconnects the hands-free profile to select its own microphone. The subsequent inbound requests sought to reopen a profile Linux had already closed.

The Linux link lasted 31.991 seconds after both entries became listed. Before it dropped, the AirPods tried to open the Hands-Free Voice Gateway twice (Linux 284 and 312). Linux rejected both (286 and 314). BlueZ logged two service authorization failures with no agent. The AirPods were paired and bonded, with `Trusted: no`. Linux frame 325 then reported remote termination, reason `0x13`. This proves shared admission with a supplemental identity on this pair. Whether the two HFP refusals caused the later disconnect remains open. The phone capture covers admission and the priority acknowledgment. The Linux capture covers the entire link. [BlueZ 5.88 service authorization](https://github.com/bluez/bluez/blob/5.88/src/adapter.c#L8198-L8215)

In the follow-up the AirPods were marked trusted before one Linux connection request. Both entries already carried listed bits when Linux joined, showing that the previous priority write survived its disconnection. On Linux the buds requested the Hands-Free gateway at frame 290 and Linux accepted at 291. The profile exchanged its features at 315/317. Both hosts reported shared admission (Linux 243, iPhone 375). The main Linux link stayed up through all 15 samples across 70 seconds. Linux 2440 closed the separate synchronous voice link 0x0101. Both the retained priority bits and call-type audio activity distinguish this run from the first. The accepted service request directly verifies the effect of BlueZ trust. The user chose to leave trust enabled, and Linux reported paired, trusted and connected after the capture. This trial ended before starting media on Linux.


## Stereo playback and relinquishment

The desktop graph showed two active applications connected to the mono mSBC hands-free sink. Three successive source reports switched from iPhone media to a Linux call about five seconds later. Reserving the sound card for this pair removed the competing headset sink. The running daemon supplies stereo AAC-ELD, leaves hands-free signaling available, and releases its media transport when the peer takes over.

On the updated daemon, iPhone frame 371 reported both hosts connected and listed. Linux played a 48-second stereo signal. The earbuds reported Linux **media**, and the BlueZ transport was active. The user then pressed Play once on iPhone and heard iPhone audio without changing outputs. BlueZ first reported the Linux transport idle at 19:50:27. It stayed idle through the last poll at 19:50:57 while the original player ran to completion. An isolated Linux regression test also verified that a newly started stream could reacquire after relinquishment while the original client was still supplying samples.


The subsequent default-daemon build was tested on a private Linux PipeWire graph. When the mock peer took over, a raw audio writer filled its pipe and blocked. A notification left the transport idle. Stereo sound on a second sink kept flowing. A new media stream reacquired Bluetooth while the first writer remained blocked. A test MPRIS player in the audio client's parent process received Pause and then reclaimed playback on the same stream IDs with Play. A running 44.1 kHz ALSA client with 256-frame periods was moved from a second sink to the AirPods. A second ALSA client delivered media to the AAC-ELD transport alongside it. These results exercise the Linux implementation. The hardware capture above used the preceding build.


## Joining at the desk with the case open or the buds already worn

In the native recording Mac frame 1368 and iPhone frame 2348 are both outbound Classic HCI Create Connection commands addressed to the same AirPods. Mac frames 1326 and 1364 already carry Apple proximity advertisements. The lid byte still reads 0x38 in those frames. The capture establishes who initiated the links, but does not identify Apple's exact trigger. The previous Linux daemon waited for BlueZ to report a connection before doing any work. A trusted bond and a running daemon were insufficient to initiate this sequence.

On November 28 the new presence monitor ran alongside the existing Monolith service. The pair was trusted, Linux was disconnected and a brief LE-only observation saw 30 fresh worn-bud reports for the paired model. At 17:26:33 UTC the monitor matched the existing bond and requested the Classic link. At 17:26:37 the installed daemon observed connection. At 17:26:55 the AirPods reported both hosts connected, the iPhone owning media, and then both priority bits set. The Linux media transport was idle. This verifies a join with the buds already worn. The native lid sequence was replayed offline. Monolith's ordinary SSH account lacked access to the HCI monitor socket for this trial, so the live evidence is the watcher, BlueZ and AACP logs.

On a second walk-back on November 28, the installed daemon had logged a Classic connection timeout at 20:14 UTC. Zen's streams were on the Schiit DAC while WirePlumber still recorded `airpods_output` as the configured default. At 23:08:18 UTC the presence monitor saw the worn buds. Linux connected at 23:08:22. At 23:08:24 both buds reported in-ear, and both the iPhone and Linux appeared connected and listed with the iPhone still marked owner. Both existing Zen streams moved onto the stereo AirPods sink. At 23:15:36 UTC the AirPods reported the Linux host as their media source. This observation establishes reconnection and routing without a lid event. It did not measure the interval from physically reaching the desk to the first advertisement.

In a private PipeWire session on Monolith, the desk DAC was the only available sink. With AirPods recorded as the preferred output, starting ordinary media on that DAC raised the desktop reconnect request. Bringing up the daemon’s AAC-ELD sink then delivered RTP from the same running player to the mock BlueZ transport, with no second Play. A selected speaker default, a stream explicitly targeting the DAC and a notification each left the reconnect watcher idle.
