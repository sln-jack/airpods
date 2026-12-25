use super::*;
use crate::audio::{graph::Graph, players::FallbackMonitor};
use std::os::unix::net::UnixDatagram;
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::time::{sleep, timeout};

struct Player {
    playing: bool,
    pauses: Arc<AtomicUsize>,
}

#[zbus::interface(name = "org.mpris.MediaPlayer2.Player")]
impl Player {
    #[zbus(property)]
    fn playback_status(&self) -> &str {
        if self.playing {
            "Playing"
        } else {
            "Paused"
        }
    }
    #[zbus(property)]
    fn can_pause(&self) -> bool {
        true
    }
    async fn pause(
        &mut self,
        #[zbus(signal_context)] ctxt: zbus::SignalContext<'_>,
    ) -> zbus::fdo::Result<()> {
        self.playing = false;
        self.pauses.fetch_add(1, Ordering::SeqCst);
        Ok(self.playback_status_changed(&ctxt).await?)
    }
    async fn play(
        &mut self,
        #[zbus(signal_context)] ctxt: zbus::SignalContext<'_>,
    ) -> zbus::fdo::Result<()> {
        self.playing = true;
        Ok(self.playback_status_changed(&ctxt).await?)
    }
}

#[derive(Default)]
struct Calls {
    acquire: AtomicUsize,
    release: AtomicUsize,
    peer: Mutex<Option<UnixDatagram>>,
}
struct Mock(Arc<Calls>);

#[zbus::interface(name = "org.bluez.MediaTransport1")]
impl Mock {
    fn acquire(&self) -> (OwnedFd, u16, u16) {
        let (ours, peer) = UnixDatagram::pair().unwrap();
        peer.set_nonblocking(true).unwrap();
        *self.0.peer.lock().unwrap() = Some(peer);
        self.0.acquire.fetch_add(1, Ordering::SeqCst);
        (std::os::fd::OwnedFd::from(ours).into(), 1024, 1024)
    }
    fn release(&self) {
        self.0.release.fetch_add(1, Ordering::SeqCst);
    }
    #[zbus(property)]
    fn state(&self) -> &str {
        "idle"
    }
    #[zbus(property)]
    fn volume(&self) -> u16 {
        127
    }
    #[zbus(property)]
    fn set_volume(&self, _value: u16) {}
}

async fn transport_server(calls: &Arc<Calls>) -> Connection {
    let path = "/test/transport";
    zbus::connection::Builder::session()
        .unwrap()
        .name("org.bluez")
        .unwrap()
        .serve_at(path, Mock(calls.clone()))
        .unwrap()
        .build()
        .await
        .unwrap()
}

fn stereo_tone() -> Vec<u8> {
    (0..48000)
        .flat_map(|i| {
            let s = (if i % 120 < 60 { 4000i16 } else { -4000i16 }).to_le_bytes();
            [s[0], s[1], s[0], s[1]]
        })
        .collect()
}

fn raw_player(role: &str) -> tokio::process::Child {
    tokio::process::Command::new("pw-cat")
        .args([
            "--playback",
            "--raw",
            "--rate",
            "48000",
            "--channels",
            "2",
            "--format",
            "s16",
        ])
        .args([
            "--properties",
            &format!("{{ media.role = {role} }}"),
            "--target",
            "airpods_output",
            "-",
        ])
        .stdin(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap()
}

async fn play_alsa(sink: &str) {
    let device = format!("pipewire:NODE={sink},PERIOD_BYTES=1024,BUFFER_BYTES=4096");
    let output = tokio::process::Command::new("ffmpeg")
        .args([
            "-nostdin",
            "-hide_banner",
            "-loglevel",
            "error",
            "-f",
            "lavfi",
            "-i",
            "sine=frequency=440:sample_rate=44100",
        ])
        .args(["-t", "1", "-ac", "2", "-f", "alsa", &device])
        .kill_on_drop(true)
        .output();
    let out = timeout(Duration::from_secs(6), output)
        .await
        .expect("44.1 kHz ALSA playback stalled")
        .unwrap();
    assert!(
        out.status.success() && out.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[ignore = "requires the private PipeWire and D-Bus session in scripts/test-handoff-audio.sh"]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn isolated_pipewire_and_mock_transport() {
    assert_eq!(
        std::env::var("AIRPODS_PRIVATE_AUDIO_TEST").as_deref(),
        Ok("1")
    );
    let calls = Arc::new(Calls::default());
    let _server = transport_server(&calls).await;
    let path = "/test/transport";
    let conn = Connection::session().await.unwrap();
    let shared = Arc::new(Shared {
        multipoint: true,
        ..Shared::default()
    });
    let transport = shared.clone();
    let task = tokio::spawn(async move {
        play(conn, path.try_into().unwrap(), &transport)
            .await
            .unwrap();
    });
    timeout(Duration::from_secs(5), async {
        loop {
            let res = tokio::process::Command::new("pw-dump")
                .output()
                .await
                .unwrap();
            if String::from_utf8_lossy(&res.stdout).contains("airpods_output") {
                break;
            }
            sleep(Duration::from_millis(30)).await;
        }
    })
    .await
    .expect("sink must register");
    let mut player = raw_player("Music");
    let mut stdin = player.stdin.take().unwrap();
    // Exceeds the capacity of the stdin pipe. Completion requires a consuming graph.
    let zeros = vec![0; 48000 * 4 * 2];
    timeout(Duration::from_secs(8), stdin.write_all(&zeros))
        .await
        .expect("zero PCM must flow")
        .unwrap();
    let links = tokio::process::Command::new("pw-link")
        .arg("-l")
        .output()
        .await
        .unwrap();
    assert!(String::from_utf8_lossy(&links.stdout).contains("airpods_output"));
    assert_eq!(
        calls.acquire.load(Ordering::SeqCst),
        0,
        "zero PCM acquired Bluetooth"
    );
    let tone = stereo_tone();
    timeout(Duration::from_secs(5), stdin.write_all(&tone))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        calls.acquire.load(Ordering::SeqCst),
        1,
        "tone must acquire once"
    );
    let mut packet = [0; 1024];
    let n = calls
        .peer
        .lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .recv(&mut packet)
        .unwrap();
    assert!(n > 24);
    assert_eq!(&packet[..4], &[0x80, 96, 0, 0]);
    timeout(Duration::from_secs(6), stdin.write_all(&zeros))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        calls.release.load(Ordering::SeqCst),
        0,
        "quiet passage released Bluetooth"
    );
    // Keep the original client feeding nonzero media after the iPhone takes over.
    shared.peer_takeover.send_replace(1);
    timeout(Duration::from_secs(3), async {
        while calls.release.load(Ordering::SeqCst) == 0 {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("peer takeover releases promptly");
    let held_pcm = tone.repeat(4);
    // Fill the sender's pipe first. A running stereo sink consumes the next
    // 100 ms of PCM comfortably inside 600 ms.
    let short_pcm = &tone[..19200];
    let _ = timeout(Duration::from_millis(250), stdin.write_all(&held_pcm)).await;
    assert!(
        timeout(Duration::from_millis(600), stdin.write_all(short_pcm))
            .await
            .is_err(),
        "a raw producer kept advancing while the phone had the AirPods"
    );
    // A separate output and its media are independent of the AirPods clock.
    null_sink("other_output").await;
    play_alsa("other_output").await;
    assert_eq!(calls.acquire.load(Ordering::SeqCst), 1);
    let mut alert = raw_player("Notification");
    assert!(
        timeout(
            Duration::from_millis(500),
            alert.stdin.as_mut().unwrap().write_all(&held_pcm)
        )
        .await
        .is_err(),
        "notification restarted the graph"
    );
    alert.kill().await.unwrap();
    assert_eq!(
        calls.acquire.load(Ordering::SeqCst),
        1,
        "old audio reclaimed the phone"
    );

    // An entirely new Play can rearm while the original stream is still running.
    let mut second = raw_player("Music");
    timeout(
        Duration::from_secs(4),
        second.stdin.as_mut().unwrap().write_all(&tone),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        calls.acquire.load(Ordering::SeqCst),
        2,
        "new playback did not acquire"
    );
    assert!(
        timeout(Duration::from_millis(600), stdin.write_all(short_pcm))
            .await
            .is_err(),
        "starting a second application also resumed the old raw stream"
    );
    // The player lives in this process. The native stream belongs to a child
    // and carries its PID on the PipeWire client rather than the stream.
    let pauses = Arc::new(AtomicUsize::new(0));
    let name = "org.mpris.MediaPlayer2.handofftest";
    let mpris_path = "/org/mpris/MediaPlayer2";
    let _mpris = zbus::connection::Builder::session()
        .unwrap()
        .name(name)
        .unwrap()
        .serve_at(
            mpris_path,
            Player {
                playing: true,
                pauses: pauses.clone(),
            },
        )
        .unwrap()
        .build()
        .await
        .unwrap();
    shared.peer_takeover.send_replace(2);
    timeout(Duration::from_secs(3), async {
        while pauses.load(Ordering::SeqCst) == 0 {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the media owner of the child stream must receive Pause");
    assert_eq!(calls.release.load(Ordering::SeqCst), 2);
    assert!(
        timeout(Duration::from_millis(600), stdin.write_all(short_pcm))
            .await
            .is_err()
    );
    // The application resumes on exactly the same stream IDs, with no cork or graph change.
    let controller = Connection::session().await.unwrap();
    controller
        .call_method(
            Some(name),
            mpris_path,
            Some("org.mpris.MediaPlayer2.Player"),
            "Play",
            &(),
        )
        .await
        .unwrap();
    timeout(Duration::from_secs(5), stdin.write_all(&tone))
        .await
        .expect("explicit Play must restart the retained stream")
        .unwrap();
    assert_eq!(calls.acquire.load(Ordering::SeqCst), 3);
    drop(second.stdin.take());
    drop(stdin);
    timeout(Duration::from_secs(5), player.wait())
        .await
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(5), second.wait())
        .await
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(5), async {
        while calls.release.load(Ordering::SeqCst) < 3 {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("stopped clients must release");
    // An ALSA client using 256-frame periods at 44.1 kHz exercises the same
    // negotiation as the long-lived desktop client in the captured graph.
    // Move an already-running ALSA stream onto the sink as happened with
    // gridview, then start a second media client alongside it.
    set_default("other_output").await;
    let mut background = tokio::process::Command::new("ffmpeg")
        .args([
            "-nostdin",
            "-loglevel",
            "error",
            "-f",
            "lavfi",
            "-i",
            "anullsrc=r=44100:cl=stereo",
        ])
        .args(["-f", "alsa", "pipewire:PERIOD_BYTES=1024,BUFFER_BYTES=4096"])
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut graph = Graph::connect().await.unwrap();
    let id = timeout(Duration::from_secs(4), async {
        loop {
            let id = graph
                .model()
                .streams()
                .find(|(_, n)| n.running && n.prop("node.name") == Some("alsa_playback.ffmpeg"))
                .map(|(id, _)| id.to_string());
            if let Some(id) = id {
                break id;
            }
            graph.changed().await.unwrap();
        }
    })
    .await
    .expect("background ALSA stream must register");
    command("pw-metadata", &["-n", "default", &id, "target.object", "airpods_output"]).await;
    play_alsa("airpods_output").await;
    assert_eq!(
        calls.acquire.load(Ordering::SeqCst),
        4,
        "ALSA media never reached the transport"
    );
    background.kill().await.unwrap();

    // A held stream has to run again on the fallback once the AirPods are gone.
    let mut stranded = raw_player("Music");
    let mut stdin = stranded.stdin.take().unwrap();
    timeout(Duration::from_secs(4), stdin.write_all(&tone))
        .await
        .unwrap()
        .unwrap();
    shared.peer_takeover.send_replace(3);
    let _ = timeout(Duration::from_millis(500), stdin.write_all(&held_pcm)).await;
    assert!(
        timeout(Duration::from_millis(600), stdin.write_all(short_pcm))
            .await
            .is_err(),
        "the stream was not held"
    );
    task.abort();
    timeout(Duration::from_secs(4), stdin.write_all(&tone))
        .await
        .expect("a held stream stayed paused after the AirPods disappeared")
        .unwrap();
}

async fn command(tool: &str, args: &[&str]) -> String {
    let out = Command::new(tool).args(args).output().await.unwrap();
    assert!(
        out.status.success(),
        "{tool}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

async fn null_sink(name: &str) {
    let props = format!(
        "{{ factory.name=support.null-audio-sink node.name={name} media.class=Audio/Sink \
         audio.position=[FL FR] object.linger=true }}"
    );
    command("pw-cli", &["create-node", "adapter", &props]).await;
}

async fn set_default(sink: &str) {
    let value = format!(r#"{{"name":"{sink}"}}"#);
    let key = "default.configured.audio.sink";
    command("pw-metadata", &["-n", "default", "0", key, &value, "Spa:String:JSON"]).await;
}

async fn wait_for_default(sink: &str) {
    let value = format!(r#"{{"name":"{sink}"}}"#);
    let mut graph = Graph::connect().await.unwrap();
    timeout(Duration::from_secs(4), async {
        while graph.model().metadata(0, "default.audio.sink") != Some(&value) {
            graph.changed().await.unwrap();
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{sink} never became the default"));
}

fn file_player(args: &[&str]) -> tokio::process::Child {
    use std::io::{Seek, Write};
    let mut media = tempfile::tempfile().unwrap();
    media.write_all(&stereo_tone().repeat(20)).unwrap();
    media.rewind().unwrap();
    Command::new("pw-cat")
        .args(["--playback", "--raw", "--rate=48000", "--channels=2", "--format=s16"])
        .args(args)
        .arg("-")
        .stdin(media)
        .kill_on_drop(true)
        .spawn()
        .unwrap()
}

#[ignore = "requires the private PipeWire and D-Bus session in scripts/test-handoff-audio.sh"]
#[tokio::test]
async fn isolated_desk_return() {
    assert_eq!(
        std::env::var("AIRPODS_PRIVATE_AUDIO_TEST").as_deref(),
        Ok("1")
    );
    null_sink("desk_dac").await;
    set_default("desk_dac").await;
    wait_for_default("desk_dac").await;
    let mut monitor = FallbackMonitor::subscribe().await.unwrap();
    let mut speaker_music = file_player(&[]);
    assert!(
        timeout(Duration::from_millis(400), monitor.next_play())
            .await
            .is_err(),
        "user-selected speakers requested Bluetooth"
    );
    speaker_music.kill().await.unwrap();
    // WirePlumber remembers the selected device after it goes out of range.
    set_default("airpods_output").await;
    wait_for_default("desk_dac").await;
    let mut alert = file_player(&["--media-role=event"]);
    let mut pinned = file_player(&["--target=desk_dac"]);
    assert!(
        timeout(Duration::from_millis(500), monitor.next_play())
            .await
            .is_err(),
        "a notification or an explicitly selected sink requested Bluetooth"
    );
    alert.kill().await.unwrap();
    pinned.kill().await.unwrap();
    let mut music = file_player(&["--media-role=music"]);
    timeout(Duration::from_secs(4), monitor.next_play())
        .await
        .expect("a fresh Play on the fallback DAC must request the buds")
        .unwrap();
    // Bring up the daemon's real AAC-ELD sink on a mock BlueZ transport.
    // Only the one media stream is left and it is already playing.
    let calls = Arc::new(Calls::default());
    let _server = transport_server(&calls).await;
    let conn = Connection::session().await.unwrap();
    let task = tokio::spawn(async move {
        let shared = Shared {
            multipoint: true,
            ..Shared::default()
        };
        play(conn, "/test/transport".try_into().unwrap(), &shared)
            .await
            .unwrap();
    });
    let mut packet = [0; 1024];
    timeout(Duration::from_secs(6), async {
        loop {
            let n = calls
                .peer
                .lock()
                .unwrap()
                .as_ref()
                .and_then(|s| s.recv(&mut packet).ok());
            if n.is_some_and(|n| n > 24) {
                break;
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("running default media must reach the Bluetooth transport without a second Play");
    assert_eq!(&packet[..2], &[0x80, 96]);
    wait_for_default("airpods_output").await;
    task.abort();
    assert!(
        timeout(Duration::from_secs(1), monitor.next_play())
            .await
            .is_err(),
        "falling back to the speakers was mistaken for a fresh Play"
    );
    music.kill().await.unwrap();
}
