//! Track playback routed to the AirPods across a handoff. Subscribe before
//! releasing the transport so a quick second Play is visible in the baseline.
mod fallback;
pub(crate) use fallback::FallbackMonitor;

use super::graph::{Graph, Model, Node};
use anyhow::Result;
use futures::{stream::FuturesUnordered, StreamExt};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::time::Duration;
use tokio::sync::watch;
use zbus::fdo::{DBusProxy, PropertiesProxy};
use zbus::{Connection, Proxy};

const SINK: &str = "airpods_output";

/// Running streams that feed the AirPods sink.
fn inputs(model: &Model) -> impl Iterator<Item = (u32, &Node)> {
    let sink = model.sink(SINK);
    model
        .streams()
        .filter(move |(id, n)| n.running && model.outputs(*id).any(|output| Some(output) == sink))
}

fn serials(model: &Model) -> BTreeSet<u64> {
    inputs(model).map(|(_, n)| n.serial()).collect()
}

#[derive(Default, Clone)]
struct Snapshot {
    /// None while PipeWire can't be observed.
    model: Option<Model>,
    play: u64,
}

pub(crate) struct Inputs {
    state: watch::Sender<Snapshot>,
    paused: watch::Sender<BTreeSet<u64>>,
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

impl Inputs {
    pub fn monitor() -> Self {
        let (state, _) = watch::channel(Snapshot::default());
        let (paused, _) = watch::channel(BTreeSet::new());
        let (tx, held) = (state.clone(), paused.clone());
        let task = tokio::spawn(async move {
            loop {
                if let Err(e) = observe(&tx, &held).await {
                    tracing::debug!("AirPods stream observation unavailable: {e:#}");
                }
                tx.send_modify(|s| s.model = None);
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

    pub fn available(&self) -> bool {
        self.state.borrow().model.is_some()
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
            let initial = match baseline.model {
                Some(model) => serials(&model),
                None => match rx.wait_for(|s| s.model.is_some()).await {
                    Ok(snapshot) => snapshot.model.as_ref().map(serials).unwrap_or_default(),
                    Err(_) => return,
                },
            };
            paused.send_modify(|held| held.extend(&initial));
            if let Err(e) = watch_players(&initial, &tx, &paused).await {
                tracing::debug!("AirPods media player controls unavailable: {e}");
            }
        }));
        async move {
            let _ = state.wait_for(|s| s.play != play).await;
        }
    }
}

async fn observe(tx: &watch::Sender<Snapshot>, paused: &watch::Sender<BTreeSet<u64>>) -> Result<()> {
    let mut graph = Graph::connect().await?;
    let mut wanted = paused.subscribe();
    loop {
        let model = graph.model().clone();
        let sink = model.sink(SINK);
        let current = serials(&model);
        paused.send_if_modified(|held| {
            let count = held.len();
            held.retain(|serial| current.contains(serial));
            held.len() != count
        });
        // A stream that also plays elsewhere has to keep running.
        let exclusive: BTreeSet<_> = inputs(&model)
            .filter(|(id, _)| model.outputs(*id).all(|output| Some(output) == sink))
            .map(|(_, n)| n.serial())
            .collect();
        graph.hold(wanted.borrow_and_update().intersection(&exclusive).copied().collect());
        tx.send_modify(|s| {
            if let Some(old) = &s.model {
                let old = serials(old);
                if inputs(&model).any(|(_, n)| n.is_media() && !old.contains(&n.serial())) {
                    s.play = s.play.wrapping_add(1);
                }
            }
            s.model = Some(model);
        });
        tokio::select! {
            result = graph.changed() => result?,
            result = wanted.changed() => result?,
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

async fn watch_players(
    initial: &BTreeSet<u64>,
    state: &watch::Sender<Snapshot>,
    paused: &watch::Sender<BTreeSet<u64>>,
) -> Result<()> {
    let mut owners = HashMap::<u32, HashSet<u64>>::new();
    let mut other_outputs = HashSet::new();
    if let Some(model) = &state.borrow().model {
        let current = serials(model);
        for (_, node) in model.streams().filter(|(_, n)| n.running) {
            let Some(pid) = model.process_id(node) else { continue };
            let serial = node.serial();
            if !current.contains(&serial) {
                other_outputs.extend(ancestors(pid));
            } else if initial.contains(&serial) {
                for ancestor in ancestors(pid) {
                    owners.entry(ancestor).or_default().insert(serial);
                }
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
                    paused.send_modify(|held| held.retain(|serial| !streams.contains(serial)));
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
    streams: &HashSet<u64>,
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
                .model
                .as_ref()
                .is_some_and(|m| inputs(m).any(|(_, n)| streams.contains(&n.serial())))
            && player.get_property::<String>("PlaybackStatus").await? == "Playing"
        {
            return Ok(true);
        }
        was_paused = status != "Playing";
    }
    Ok(false)
}
