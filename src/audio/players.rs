//! Track playback routed to the AirPods across a handoff. Subscribe before
//! releasing the transport so a quick second Play is visible in the baseline.
mod fallback;
pub(crate) use fallback::FallbackMonitor;

use anyhow::{Context, Result};
use futures::{stream::FuturesUnordered, StreamExt};
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::Write;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::watch;
use zbus::fdo::{DBusProxy, PropertiesProxy};
use zbus::{Connection, Proxy};

#[derive(Clone, Deserialize)]
struct Input {
    index: u32,
    sink: u32,
    client: Option<Value>,
    corked: bool,
    #[serde(default)]
    mute: bool,
    properties: HashMap<String, Value>,
}

fn number(value: &Value) -> Option<u32> {
    value
        .as_str()
        .and_then(|s| s.parse().ok())
        .or_else(|| value.as_u64()?.try_into().ok())
}

impl Input {
    fn serial(&self) -> Option<u32> {
        self.properties.get("object.serial").and_then(number)
    }

    fn process_id(&self, clients: &HashMap<u32, u32>) -> Option<u32> {
        self.properties
            .get("application.process.id")
            .and_then(number)
            .or_else(|| {
                clients
                    .get(&self.client.as_ref().and_then(number)?)
                    .copied()
            })
    }

    fn can_reclaim(&self) -> bool {
        !self.corked
            && !matches!(
                self.properties.get("media.role").and_then(Value::as_str),
                Some(
                    "event" | "Event" | "notification" | "Notification" | "animation" | "Animation"
                )
            )
    }
}

async fn list<T: serde::de::DeserializeOwned>(kind: &str) -> Result<Vec<T>> {
    let output = tokio::time::timeout(
        Duration::from_secs(2),
        Command::new("pactl")
            .args(["-f", "json", "list", kind])
            .kill_on_drop(true)
            .output(),
    )
    .await??;
    anyhow::ensure!(output.status.success(), "pactl list {kind} failed");
    Ok(serde_json::from_slice(&output.stdout)?)
}

#[derive(Default, Clone)]
struct Snapshot {
    available: bool,
    inputs: Vec<Input>,
    play: u64,
}

pub(crate) struct Inputs {
    state: watch::Sender<Snapshot>,
    paused: watch::Sender<BTreeSet<u32>>,
    task: tokio::task::JoinHandle<()>,
    players: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for Inputs {
    fn drop(&mut self) {
        self.task.abort();
        if let Some(task) = self.players.take() {
            task.abort();
        }
    }
}

async fn stream_policy(session: String) -> Result<()> {
    let mut script = tempfile::Builder::new()
        .prefix("airpods-")
        .suffix(".lua")
        .tempfile()?;
    script.write_all(include_bytes!("hold-streams.lua"))?;
    let status = Command::new("wpexec")
        .arg(script.path())
        .arg(serde_json::json!({ "session": session }).to_string())
        .status()
        .await?;
    anyhow::ensure!(status.success(), "wpexec exited with {status}");
    Ok(())
}

impl Inputs {
    pub fn monitor(sink: &super::sink::Sink) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let session = format!(
            "{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        sink.set_policy_property(c"airpods.handoff.session", &session);
        tokio::spawn(async move {
            if let Err(e) = stream_policy(session).await {
                tracing::warn!("Per-stream PipeWire pause unavailable: {e}");
            }
        });
        let (state, _) = watch::channel(Snapshot::default());
        let (paused, _) = watch::channel(BTreeSet::new());
        let (tx, held) = (state.clone(), paused.clone());
        let task = tokio::spawn(async move {
            loop {
                if let Err(e) = observe(&tx, &held).await {
                    tracing::debug!("AirPods stream observation unavailable: {e}");
                }
                tx.send_modify(|s| s.available = false);
                held.send_modify(BTreeSet::clear);
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        });
        Self {
            state,
            paused,
            task,
            players: None,
        }
    }

    pub fn paused_streams(&self) -> watch::Receiver<BTreeSet<u32>> {
        self.paused.subscribe()
    }

    pub fn available(&self) -> bool {
        self.state.borrow().available
    }

    pub fn after_takeover(&mut self) -> impl std::future::Future<Output = ()> + Send + 'static {
        let mut state = self.state.subscribe();
        let baseline = state.borrow_and_update().clone();
        let play = baseline.play;
        if let Some(previous) = self.players.take() {
            previous.abort();
        }
        let (tx, paused) = (self.state.clone(), self.paused.clone());
        self.players = Some(tokio::spawn(async move {
            let mut rx = tx.subscribe();
            let initial = if baseline.available {
                baseline.inputs
            } else {
                let Ok(snapshot) = rx.wait_for(|s| s.available).await else {
                    return;
                };
                snapshot.inputs.clone()
            };
            paused.send_modify(|held| {
                held.extend(
                    initial
                        .iter()
                        .filter(|i| !i.corked)
                        .filter_map(Input::serial),
                )
            });
            if let Err(e) = watch_players(&initial, &tx, &paused).await {
                tracing::debug!("AirPods media player controls unavailable: {e}");
            }
        }));
        async move {
            let _ = state.wait_for(|s| s.play != play).await;
        }
    }
}

async fn observe(
    tx: &watch::Sender<Snapshot>,
    paused: &watch::Sender<BTreeSet<u32>>,
) -> Result<()> {
    let mut child = Command::new("pactl")
        .arg("subscribe")
        .env("LC_ALL", "C")
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut events = BufReader::new(child.stdout.take().unwrap()).lines();
    #[derive(Deserialize)]
    struct Output {
        name: String,
        index: u32,
    }
    let sink = list::<Output>("sinks")
        .await?
        .into_iter()
        .find(|s| s.name == "airpods_output")
        .context("missing AirPods sink")?
        .index;
    loop {
        let inputs: Vec<_> = list::<Input>("sink-inputs")
            .await?
            .into_iter()
            .filter(|i| i.sink == sink)
            .collect();
        paused.send_if_modified(|held| {
            let count = held.len();
            held.retain(|id| inputs.iter().any(|i| !i.corked && i.serial() == Some(*id)));
            held.len() != count
        });
        tx.send_modify(|s| {
            if s.available
                && inputs.iter().filter(|i| i.can_reclaim()).any(|i| {
                    !s.inputs
                        .iter()
                        .any(|old| old.index == i.index && old.can_reclaim())
                })
            {
                s.play = s.play.wrapping_add(1);
            }
            s.inputs = inputs;
            s.available = true;
        });
        loop {
            let event = events
                .next_line()
                .await?
                .context("pactl subscription ended")?;
            if event.contains(" on sink-input #") {
                break;
            }
        }
    }
}

// Helper processes such as browser audio services can own the stream while
// their parent owns MPRIS. Match actual ancestors, never a shared app name.
fn ancestors(mut pid: u32) -> HashSet<u32> {
    let mut chain = HashSet::new();
    while pid > 1 && chain.insert(pid) {
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
            break;
        };
        let Some(parent) = stat
            .rsplit_once(") ")
            .and_then(|(_, fields)| fields.split_whitespace().nth(1))
            .and_then(|ppid| ppid.parse().ok())
        else {
            break;
        };
        pid = parent;
    }
    chain
}

async fn client_pids() -> HashMap<u32, u32> {
    #[derive(Deserialize)]
    struct Client {
        index: u32,
        properties: HashMap<String, Value>,
    }
    list::<Client>("clients")
        .await
        .unwrap_or_default()
        .into_iter()
        .filter_map(|c| {
            Some((
                c.index,
                c.properties
                    .get("application.process.id")
                    .and_then(number)?,
            ))
        })
        .collect()
}

async fn watch_players(
    inputs: &[Input],
    state: &watch::Sender<Snapshot>,
    paused: &watch::Sender<BTreeSet<u32>>,
) -> Result<()> {
    let Some(first) = inputs.first() else {
        return Ok(());
    };
    let current = list::<Input>("sink-inputs").await?;
    let clients = client_pids().await;
    let mut owners = HashMap::<u32, HashSet<u32>>::new();
    let mut other_outputs = HashSet::new();
    for input in current.iter().filter(|i| !i.corked) {
        let pid = input.process_id(&clients);
        let Some(pid) = pid else { continue };
        if input.sink != first.sink {
            other_outputs.extend(ancestors(pid));
        } else if inputs
            .iter()
            .any(|old| old.index == input.index && !old.corked)
        {
            for ancestor in ancestors(pid) {
                owners.entry(ancestor).or_default().insert(input.index);
            }
        }
    }
    if owners.is_empty() {
        return Ok(());
    }
    let conn = Connection::session().await?;
    let bus = DBusProxy::new(&conn).await?;
    let mut players = FuturesUnordered::new();
    let mut seen = HashSet::new();
    for name in bus.list_names().await? {
        if !name.starts_with("org.mpris.MediaPlayer2.") {
            continue;
        }
        let Ok(owner) = bus.get_name_owner(name.as_ref()).await else {
            continue;
        };
        if !seen.insert(owner.clone()) {
            continue;
        }
        let Ok(pid) = bus
            .get_connection_unix_process_id(owner.as_ref().into())
            .await
        else {
            continue;
        };
        if let Some(streams) = owners.get(&pid) {
            let owner = owner.to_string();
            let conn = &conn;
            let exclusive = !other_outputs.contains(&pid);
            players.push(async move {
                if pause_until_play(conn, owner, streams, state, exclusive).await? {
                    let snapshot = state.borrow().clone();
                    paused.send_modify(|held| {
                        for input in snapshot
                            .inputs
                            .iter()
                            .filter(|i| streams.contains(&i.index))
                        {
                            if let Some(serial) = input.serial() {
                                held.remove(&serial);
                            }
                        }
                    });
                    state.send_modify(|s| s.play = s.play.wrapping_add(1));
                }
                Ok::<(), anyhow::Error>(())
            });
        }
    }
    while let Some(result) = players.next().await {
        if let Err(e) = result {
            tracing::debug!("MPRIS player unavailable during handoff: {e}");
        }
    }
    Ok(())
}

async fn pause_until_play(
    conn: &Connection,
    owner: String,
    inputs: &HashSet<u32>,
    state: &watch::Sender<Snapshot>,
    exclusive: bool,
) -> Result<bool> {
    const PATH: &str = "/org/mpris/MediaPlayer2";
    const PLAYER: &str = "org.mpris.MediaPlayer2.Player";
    let props = PropertiesProxy::builder(conn)
        .destination(owner.as_str())?
        .path(PATH)?
        .build()
        .await?;
    let mut changes = props.receive_properties_changed().await?;
    let player = zbus::proxy::Builder::<Proxy>::new(conn)
        .destination(owner.as_str())?
        .path(PATH)?
        .interface(PLAYER)?
        .cache_properties(zbus::proxy::CacheProperties::No)
        .build()
        .await?;
    let mut was_paused = player.get_property::<String>("PlaybackStatus").await? != "Playing";
    if exclusive
        && !was_paused
        && player
            .get_property::<bool>("CanPause")
            .await
            .unwrap_or(true)
    {
        player.call::<_, _, ()>("Pause", &()).await?;
        was_paused = player.get_property::<String>("PlaybackStatus").await? != "Playing";
    }
    while let Some(change) = changes.next().await {
        let args = change.args()?;
        if args.interface_name().as_str() != PLAYER {
            continue;
        }
        let status = match args
            .changed_properties()
            .get("PlaybackStatus")
            .and_then(|v| <&str>::try_from(v).ok())
        {
            Some(status) => status.to_owned(),
            None if args.invalidated_properties().contains(&"PlaybackStatus") => {
                player.get_property::<String>("PlaybackStatus").await?
            }
            None => continue,
        };
        if was_paused
            && status == "Playing"
            && state
                .borrow()
                .inputs
                .iter()
                .any(|i| inputs.contains(&i.index))
            && player.get_property::<String>("PlaybackStatus").await? == "Playing"
        {
            return Ok(true);
        }
        was_paused = status != "Playing";
    }
    Ok(false)
}
