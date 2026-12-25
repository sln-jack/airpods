//! A Play on the default output can be the first evidence that Linux needs
//! the AirPods. WirePlumber temporarily substitutes another sink while away.
use super::{ancestors, SINK};
use crate::audio::graph::{Graph, Model, Node};
use anyhow::Result;
use futures::StreamExt;
use std::collections::{HashMap, HashSet};
use zbus::{fdo::DBusProxy, zvariant::OwnedValue, Connection, MatchRule, Message, MessageStream};

/// The sink standing in for the AirPods while they are the saved default.
fn fallback_sink(model: &Model) -> Option<u32> {
    let default = |key| {
        let value: serde_json::Value = serde_json::from_str(model.metadata(0, key)?).ok()?;
        Some(value["name"].as_str()?.to_owned())
    };
    if default("default.configured.audio.sink")? != SINK {
        return None;
    }
    let fallback = default("default.audio.sink")?;
    if fallback == SINK {
        return None;
    }
    model.sink(&fallback)
}

/// Both stream properties and per-stream metadata can explicitly pin a
/// client to speakers. Global default changes must respect either choice.
fn follows_default(model: &Model, id: u32, node: &Node) -> bool {
    const UNSET: [&str; 3] = ["", "-1", "4294967295"];
    [
        node.prop("target.object"),
        node.prop("node.target"),
        model.metadata(id, "target.object"),
        model.metadata(id, "target.node"),
    ]
    .into_iter()
    .flatten()
    .all(|target| target == SINK || UNSET.contains(&target))
}

fn playing(model: &Model) -> HashSet<u64> {
    model
        .streams()
        .filter(|(id, n)| n.running && !n.mute && n.is_media() && model.outputs(*id).next().is_some())
        .map(|(_, n)| n.serial())
        .collect()
}

async fn playing_pid(conn: &Connection, msg: &Message) -> Option<u32> {
    let (_, changed, _): (String, HashMap<String, OwnedValue>, Vec<String>) =
        msg.body().deserialize().ok()?;
    if changed
        .get("PlaybackStatus")
        .and_then(|v| <&str>::try_from(v).ok())
        != Some("Playing")
    {
        return None;
    }
    let header = msg.header();
    let sender = header.sender()?;
    let bus = DBusProxy::new(conn).await.ok()?;
    bus.get_connection_unix_process_id(sender.as_ref().into())
        .await
        .ok()
}

async fn media_signals() -> Result<(Connection, MessageStream)> {
    let conn = Connection::session().await?;
    let rule = MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .path("/org/mpris/MediaPlayer2")?
        .interface("org.freedesktop.DBus.Properties")?
        .member("PropertiesChanged")?
        .arg(0, "org.mpris.MediaPlayer2.Player")?
        .build();
    let signals = MessageStream::for_match_rule(rule, &conn, Some(32)).await?;
    Ok((conn, signals))
}

pub(crate) struct FallbackMonitor {
    graph: Graph,
    media: Option<(Connection, MessageStream)>,
    /// Streams already playing.
    previous: HashSet<u64>,
    /// Streams whose sink was taken away. The session manager restarts them on
    /// another one without anyone pressing Play.
    moving: HashSet<u64>,
}

impl FallbackMonitor {
    pub(crate) async fn subscribe() -> Result<Self> {
        let mut graph = Graph::connect().await?;
        let media = media_signals().await.ok();
        let previous = playing(&graph.model());
        Ok(Self { graph, media, previous, moving: HashSet::new() })
    }

    pub(crate) async fn next_play(&mut self) -> Result<()> {
        loop {
            let player = tokio::select! {
                result = self.graph.changed() => {
                    result?;
                    None
                }
                // Some players keep a running stream open across Pause and Play.
                signal = async { self.media.as_mut().unwrap().1.next().await }, if self.media.is_some() => {
                    let Some(Ok(msg)) = signal else { self.media = None; continue };
                    let Some(pid) = playing_pid(&self.media.as_ref().unwrap().0, &msg).await else { continue };
                    Some(pid)
                }
            };
            if self.wants_airpods(player) {
                return Ok(());
            }
        }
    }

    /// Whether a stream on the fallback sink has started since the last call.
    /// `player` just reported Play, so its streams count as fresh.
    fn wants_airpods(&mut self, player: Option<u32>) -> bool {
        let model = self.graph.model();
        if let Some(pid) = player {
            for (_, node) in model.streams() {
                if model.process_id(node).is_some_and(|owner| ancestors(owner).contains(&pid)) {
                    self.previous.remove(&node.serial());
                    self.moving.remove(&node.serial());
                }
            }
        }
        let playing = playing(&model);
        let fallback = fallback_sink(&model);
        let wanted = model.streams().any(|(id, node)| {
            let serial = node.serial();
            playing.contains(&serial)
                && !self.previous.contains(&serial)
                && !self.moving.contains(&serial)
                && model.outputs(id).any(|output| Some(output) == fallback)
                && follows_default(&model, id, node)
        });
        self.moving = model
            .streams()
            .filter(|(id, node)| {
                let serial = node.serial();
                let unlinked = model.outputs(*id).next().is_none();
                !playing.contains(&serial)
                    && (self.moving.contains(&serial) || (unlinked && self.previous.contains(&serial)))
            })
            .map(|(_, node)| node.serial())
            .collect();
        self.previous = playing;
        wanted
    }
}
