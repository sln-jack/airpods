//! A Play on the default output can be the first evidence that Linux needs
//! the AirPods. WirePlumber temporarily substitutes another sink while away.
use super::{ancestors, client_pids, list, number, Input};
use anyhow::{Context, Result};
use futures::StreamExt;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use zbus::{fdo::DBusProxy, zvariant::OwnedValue, Connection, MatchRule, Message, MessageStream};

const SINK: &str = "airpods_output";

fn follows_airpods_default(graph: &[Value], inputs: &[Input]) -> bool {
    let Some(metadata) = graph
        .iter()
        .find(|o| {
            o["type"] == "PipeWire:Interface:Metadata" && o["props"]["metadata.name"] == "default"
        })
        .and_then(|o| o["metadata"].as_array())
    else {
        return false;
    };
    let default = |key: &str| {
        metadata
            .iter()
            .find(|m| m["subject"] == 0 && m["key"] == key)
            .and_then(|m| m["value"]["name"].as_str())
    };
    if default("default.configured.audio.sink") != Some(SINK) {
        return false;
    }
    let Some(fallback) = default("default.audio.sink") else {
        return false;
    };
    if fallback == SINK {
        return false;
    }
    let Some(output) = graph
        .iter()
        .map(|o| &o["info"]["props"])
        .find(|p| p["media.class"] == "Audio/Sink" && p["node.name"] == fallback)
        .and_then(|p| number(&p["object.serial"]))
    else {
        return false;
    };
    // Both stream properties and per-stream metadata can explicitly pin a
    // client to speakers. Global default changes must respect either choice.
    let default_target = |v: &Value| {
        v.is_null() || v == "-1" || v == -1 || number(v) == Some(u32::MAX) || v == "" || v == SINK
    };
    inputs.iter().any(|i| {
        if i.sink != output || !i.can_reclaim() || i.mute {
            return false;
        }
        let Some(serial) = i.serial() else {
            return false;
        };
        let Some(node) = graph.iter().find(|o| {
            o["type"] == "PipeWire:Interface:Node"
                && number(&o["info"]["props"]["object.serial"]) == Some(serial)
        }) else {
            return false;
        };
        let props = &node["info"]["props"];
        default_target(&props["target.object"])
            && default_target(&props["node.target"])
            && metadata
                .iter()
                .filter(|m| {
                    m["subject"] == node["id"]
                        && (m["key"] == "target.object" || m["key"] == "target.node")
                })
                .all(|m| default_target(&m["value"]))
    })
}

async fn default_wants_airpods(inputs: &[Input]) -> Result<bool> {
    if inputs.is_empty() {
        return Ok(false);
    }
    let output = tokio::time::timeout(
        Duration::from_secs(2),
        Command::new("pw-dump").kill_on_drop(true).output(),
    )
    .await??;
    anyhow::ensure!(output.status.success(), "pw-dump failed");
    let graph: Vec<Value> = serde_json::from_slice(&output.stdout)?;
    Ok(follows_airpods_default(&graph, inputs))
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
    _subscription: tokio::process::Child,
    events: tokio::io::Lines<BufReader<tokio::process::ChildStdout>>,
    media: Option<(Connection, MessageStream)>,
    previous: HashSet<u32>,
    awaiting_route: HashMap<u32, Instant>,
}

impl FallbackMonitor {
    pub(crate) async fn subscribe() -> Result<Self> {
        let mut sub = Command::new("pactl")
            .arg("subscribe")
            .env("LC_ALL", "C")
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        let events = BufReader::new(sub.stdout.take().unwrap()).lines();
        let media = media_signals().await.ok();
        let previous = list::<Input>("sink-inputs")
            .await?
            .iter()
            .filter(|i| i.can_reclaim() && !i.mute)
            .map(|i| i.index)
            .collect();
        Ok(Self {
            _subscription: sub,
            events,
            media,
            previous,
            awaiting_route: HashMap::new(),
        })
    }

    pub(crate) async fn next_play(&mut self) -> Result<()> {
        loop {
            let player = tokio::select! {
                line = self.events.next_line() => {
                    if !line?.context("pactl subscription ended")?.contains(" on sink-input #") { continue; }
                    None
                }
                // Pulse announces a stream before WirePlumber has linked it. Some
                // native clients emit no second sink-input event when routing settles.
                _ = tokio::time::sleep(Duration::from_millis(75)), if !self.awaiting_route.is_empty() => None,
                // Some players keep an uncorked stream open across Pause and Play.
                signal = async { self.media.as_mut().unwrap().1.next().await }, if self.media.is_some() => {
                    let Some(Ok(msg)) = signal else { self.media = None; continue };
                    let Some(pid) = playing_pid(&self.media.as_ref().unwrap().0, &msg).await else { continue };
                    Some(pid)
                }
            };
            let active: Vec<_> = list::<Input>("sink-inputs")
                .await?
                .into_iter()
                .filter(|i| i.can_reclaim() && !i.mute)
                .collect();
            let ids: HashSet<_> = active.iter().map(|i| i.index).collect();
            let now = Instant::now();
            self.awaiting_route
                .retain(|id, until| ids.contains(id) && *until > now);
            let mut candidates = Vec::new();
            let clients = if player.is_some() {
                client_pids().await
            } else {
                HashMap::new()
            };
            for i in active {
                let owner_played = player.is_some_and(|pid| {
                    i.process_id(&clients)
                        .is_some_and(|owner| ancestors(owner).contains(&pid))
                });
                if owner_played || !self.previous.contains(&i.index) {
                    self.awaiting_route
                        .insert(i.index, now + Duration::from_secs(2));
                }
                if i.sink != u32::MAX && self.awaiting_route.remove(&i.index).is_some() {
                    candidates.push(i);
                }
            }
            self.previous = ids;
            if default_wants_airpods(&candidates).await? {
                return Ok(());
            }
        }
    }
}
