//! Join the trusted Classic bond on a nearby advertisement or explicit desktop playback.
use aes::{
    cipher::{BlockEncrypt, KeyInit},
    Aes128,
};
use anyhow::{Context, Result};
use bluer::{Adapter, Address};
use futures::StreamExt;
use std::sync::Arc;
use std::{
    collections::HashMap,
    io::Write,
    path::PathBuf,
    time::{Duration, Instant},
};
use tokio::{sync::Semaphore, task::JoinSet};
use tracing::{info, warn};
use zbus::{
    zvariant::{OwnedObjectPath, OwnedValue},
    Connection, MatchRule, Message, MessageStream,
};

const NEAR_DBM: i16 = -70;
const ABSENCE: Duration = Duration::from_secs(60);
const RETRY: Duration = Duration::from_secs(12);
// The buds advertise about every 100 ms with the case open and every 300 ms
// while worn, so a short burst each period sees them without holding the radio.
const SCAN_PERIOD: Duration = Duration::from_secs(1);
const SCAN_BURST: Duration = Duration::from_millis(300);

fn key_path(adapter: Address, peer: Address) -> Result<PathBuf> {
    let base = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state")))
        .context("no user state directory")?;
    Ok(base
        .join("airpods")
        .join(adapter.to_string())
        .join(format!("{peer}.irk")))
}

pub fn remember(adapter: Address, peer: Address, key: &[u8; 16]) -> Result<()> {
    anyhow::ensure!(*key != [0; 16], "empty proximity identity");
    let path = key_path(adapter, peer)?;
    if std::fs::read(&path).ok().as_deref() == Some(key) {
        return Ok(());
    }
    let dir = path.parent().unwrap();
    std::fs::create_dir_all(dir)?;
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    file.write_all(key)?;
    file.persist(path)?;
    info!("Learned the proximity identity for paired AirPods {peer}");
    Ok(())
}

fn resolves(key: &[u8; 16], source: Address) -> bool {
    let bytes = source.0;
    if bytes[0] >> 6 != 1 {
        return false;
    }
    // BlueZ displays prand then hash in network order. The buds send the
    // identity key in Bluetooth octet order. ah uses the low 24 AES bits.
    let mut key = *key;
    key.reverse();
    let mut block = [0u8; 16];
    block[13..].copy_from_slice(&bytes[..3]);
    Aes128::new((&key).into()).encrypt_block((&mut block).into());
    block[13..] == bytes[3..]
}

#[derive(Clone, Copy)]
struct Advert {
    model: u16,
    in_case: bool,
    worn: bool,
    open: bool,
    lid: u8,
}

impl Advert {
    fn parse(mut apple: &[u8]) -> Option<Self> {
        // A manufacturer record can contain more than one Continuity TLV.
        while apple.len() >= 2 {
            let (kind, size) = (apple[0], apple[1] as usize);
            let body = apple.get(2..2 + size)?;
            if kind == 7 && size == 25 {
                return Some(Self {
                    model: u16::from_le_bytes([body[1], body[2]]),
                    in_case: body[3] & 0x14 != 0,
                    worn: body[3] & 0x0a != 0,
                    open: body[6] & 8 == 0,
                    lid: body[6] & 7,
                });
            }
            apple = &apple[2 + size..];
        }
        None
    }
}

struct Pair {
    addr: Address,
    model: Option<u16>,
    key: Option<[u8; 16]>,
}

fn identify(pairs: &[Pair], source: Address, model: u16) -> Option<(&Pair, bool)> {
    if let Some(pair) = pairs
        .iter()
        .find(|p| p.addr == source || p.key.is_some_and(|k| resolves(&k, source)))
    {
        return Some((pair, false));
    }
    // Older installations have no saved IRK. The model is only a wake-up
    // hint; the outgoing connection always targets the trusted Classic bond.
    let mut candidates = pairs.iter().filter(|p| p.model == Some(model));
    let pair = candidates.next()?;
    (pair.key.is_none() && candidates.next().is_none()).then_some((pair, true))
}

#[derive(Default)]
struct Episode {
    last_seen: Option<Instant>,
    lids: HashMap<Address, (bool, u8)>,
    attempts: u8,
    last_attempt: Option<Instant>,
    joined: bool,
}

impl Episode {
    fn disconnected(&mut self, reason: &str) {
        // Radio link loss ends this visit even if we were gone less than a minute.
        // A local or remote disconnect during handoff is not evidence of absence.
        if reason == "org.bluez.Reason.Timeout" {
            *self = Self::default();
        }
    }

    fn should_join(&mut self, source: Address, ad: Advert, now: Instant, connected: bool) -> bool {
        if self
            .last_seen
            .is_some_and(|t| now.duration_since(t) >= ABSENCE)
        {
            *self = Self::default();
        }
        self.last_seen = Some(now);
        if ad.in_case {
            let previous = self.lids.insert(source, (ad.open, ad.lid));
            if ad.open && previous.is_some_and(|old| old != (true, ad.lid)) {
                self.joined = false;
                self.attempts = 0;
            }
        }
        self.joined |= connected;
        if self.joined
            || !(ad.worn || ad.in_case && ad.open)
            || self.attempts >= 2
            || self
                .last_attempt
                .is_some_and(|t| now.duration_since(t) < RETRY)
        {
            return false;
        }
        self.attempts += 1;
        self.last_attempt = Some(now);
        true
    }
}

async fn pairs(adapter: &Adapter, local: Address) -> Result<Vec<Pair>> {
    let mut pairs = Vec::new();
    for peer in super::find_paired_airpods(adapter).await? {
        let device = adapter.device(peer.address)?;
        if !device.is_trusted().await? || device.is_blocked().await? {
            continue;
        }
        let model = device
            .modalias()
            .await?
            .filter(|id| id.source == "bluetooth" && id.vendor == 0x004c)
            .and_then(|id| id.product.try_into().ok());
        let key = std::fs::read(key_path(local, peer.address)?)
            .ok()
            .and_then(|v| v.try_into().ok());
        pairs.push(Pair {
            addr: peer.address,
            model,
            key,
        });
    }
    Ok(pairs)
}

type Props = HashMap<String, OwnedValue>;

fn report(message: &Message, device_prefix: &str) -> Option<(Address, Advert)> {
    let header = message.header();
    let (path, mut props) = match header.member()?.as_str() {
        "PropertiesChanged" => {
            let (iface, props, _): (String, Props, Vec<String>) =
                message.body().deserialize().ok()?;
            if iface != "org.bluez.Device1" {
                return None;
            }
            (header.path()?.to_string(), props)
        }
        "InterfacesAdded" => {
            let (path, mut ifaces): (OwnedObjectPath, HashMap<String, Props>) =
                message.body().deserialize().ok()?;
            (path.to_string(), ifaces.remove("org.bluez.Device1")?)
        }
        _ => return None,
    };
    let addr = path
        .strip_prefix(device_prefix)?
        .replace('_', ":")
        .parse()
        .ok()?;
    let manufacturers: HashMap<u16, OwnedValue> =
        props.remove("ManufacturerData")?.try_into().ok()?;
    let apple: Vec<u8> = manufacturers
        .into_iter()
        .find(|(company, _)| *company == 0x004c)?
        .1
        .try_into()
        .ok()?;
    Some((addr, Advert::parse(&apple)?))
}

async fn scan(
    adapter: &Adapter,
    local: Address,
    episodes: &mut HashMap<Address, Episode>,
    gate: &Arc<Semaphore>,
) -> Result<()> {
    let mut known = pairs(adapter, local).await?;
    if known.is_empty() {
        tokio::time::sleep(Duration::from_secs(10)).await;
        return Ok(());
    }
    let bus = Connection::system().await?;
    let rule = |iface, member| {
        MatchRule::builder()
            .msg_type(zbus::message::Type::Signal)
            .sender("org.bluez")
            .unwrap()
            .interface(iface)
            .unwrap()
            .member(member)
            .unwrap()
            .build()
    };
    let mut changes = MessageStream::for_match_rule(
        rule("org.freedesktop.DBus.Properties", "PropertiesChanged"),
        &bus,
        Some(256),
    )
    .await?;
    let mut additions = MessageStream::for_match_rule(
        rule("org.freedesktop.DBus.ObjectManager", "InterfacesAdded"),
        &bus,
        Some(64),
    )
    .await?;
    let mut disconnects =
        MessageStream::for_match_rule(rule("org.bluez.Device1", "Disconnected"), &bus, Some(32))
            .await?;
    let adapter_path = format!("/org/bluez/{}", adapter.name());
    let prefix = format!("{adapter_path}/dev_");
    let mut burst = tokio::time::interval(SCAN_PERIOD);
    burst.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let burst_end = tokio::time::sleep(Duration::ZERO);
    tokio::pin!(burst_end);
    let mut scanning = false;
    let mut refresh = tokio::time::interval(Duration::from_secs(15));
    refresh.tick().await;
    let mut connecting = JoinSet::new();
    info!(
        "Watching nearby case and in-ear advertisements for {} trusted AirPods pair(s)",
        known.len()
    );
    loop {
        let message = tokio::select! {
            msg = changes.next() => msg.context("BlueZ property signals ended")??,
            msg = additions.next() => msg.context("BlueZ discovery signals ended")??,
            _ = burst.tick(), if !scanning => {
                if !any_connected(adapter, &known).await? {
                    discovery(&bus, &adapter_path, true).await?;
                    scanning = true;
                    burst_end.as_mut().reset(tokio::time::Instant::now() + SCAN_BURST);
                }
                continue;
            }
            _ = &mut burst_end, if scanning => {
                discovery(&bus, &adapter_path, false).await?;
                scanning = false;
                continue;
            }
            msg = disconnects.next() => {
                let msg = msg.context("BlueZ disconnect signals ended")??;
                let header = msg.header();
                if let Some(addr) = header.path().and_then(|p| p.as_str().strip_prefix(&prefix))
                    .and_then(|a| a.replace('_', ":").parse::<Address>().ok()) {
                    if let Ok((reason, _)) = msg.body().deserialize::<(String,String)>() {
                        if let Some(episode) = episodes.get_mut(&addr) {
                            episode.disconnected(&reason);
                        }
                    }
                }
                continue;
            }
            _ = refresh.tick() => {
                known = pairs(adapter, local).await?;
                episodes.retain(|addr,_| known.iter().any(|p| p.addr == *addr));
                if known.is_empty() { return Ok(()); }
                continue;
            }
            Some(result) = connecting.join_next() => {
                if let Ok((addr, true)) = result { episodes.entry(addr).or_default().joined = true; }
                continue;
            }
        };
        let Some((source, ad)) = report(&message, &prefix) else {
            continue;
        };
        let Some((pair, bootstrap)) = identify(&known, source, ad.model) else {
            continue;
        };
        let radio = adapter.device(source)?;
        if !radio
            .rssi()
            .await
            .ok()
            .flatten()
            .is_some_and(|r| r >= NEAR_DBM)
        {
            continue;
        }
        let peer = adapter.device(pair.addr)?;
        let Ok(connected) = peer.is_connected().await else {
            continue;
        };
        if !connecting.is_empty()
            || !episodes.entry(pair.addr).or_default().should_join(
                source,
                ad,
                Instant::now(),
                connected,
            )
        {
            continue;
        }
        let reason = match (ad.worn, bootstrap) {
            (true, true) => "worn, matching existing bond",
            (true, false) => "worn, paired BLE identity",
            (false, true) => "case open, matching existing bond",
            (false, false) => "case open, paired BLE identity",
        };
        let (adapter, addr, gate) = (adapter.clone(), pair.addr, gate.clone());
        connecting.spawn(async move { (addr, join(&adapter, addr, reason, &gate).await) });
    }
}

async fn any_connected(adapter: &Adapter, pairs: &[Pair]) -> Result<bool> {
    for pair in pairs {
        if adapter.device(pair.addr)?.is_connected().await? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// BlueZ ties discovery to the calling bus connection and stops it when that
/// connection closes, so an early return never leaves the radio scanning.
async fn discovery(bus: &Connection, adapter_path: &str, on: bool) -> Result<()> {
    let iface = Some("org.bluez.Adapter1");
    if on {
        let filter: HashMap<&str, zbus::zvariant::Value> = HashMap::from([
            ("Transport", "le".into()),
            ("DuplicateData", true.into()),
            ("RSSI", NEAR_DBM.into()),
        ]);
        bus.call_method(
            Some("org.bluez"),
            adapter_path,
            iface,
            "SetDiscoveryFilter",
            &(filter,),
        )
        .await?;
        bus.call_method(
            Some("org.bluez"),
            adapter_path,
            iface,
            "StartDiscovery",
            &(),
        )
        .await?;
    } else {
        bus.call_method(Some("org.bluez"), adapter_path, iface, "StopDiscovery", &())
            .await?;
    }
    Ok(())
}

async fn join(adapter: &Adapter, addr: Address, reason: &str, gate: &Semaphore) -> bool {
    let Ok(_permit) = gate.try_acquire() else {
        return false;
    };
    let Ok(peer) = adapter.device(addr) else {
        return false;
    };
    if !peer.is_paired().await.unwrap_or(false)
        || !peer.is_trusted().await.unwrap_or(false)
        || peer.is_blocked().await.unwrap_or(true)
        || !matches!(super::find_connected_airpods(adapter).await, Ok(None))
    {
        return false;
    }
    info!("Joining paired AirPods {addr} ({reason})");
    match peer.connect().await {
        Ok(()) => true,
        Err(e) => {
            warn!("Connection to paired AirPods {addr}: {e}");
            false
        }
    }
}

async fn watch_desktop(adapter: &Adapter, local: Address, gate: &Semaphore) {
    loop {
        if let Err(e) = desktop_session(adapter, local, gate).await {
            tracing::debug!("Could not watch desktop Play: {e:#}");
            tokio::time::sleep(Duration::from_secs(3)).await;
        }
    }
}

async fn desktop_session(adapter: &Adapter, local: Address, gate: &Semaphore) -> Result<()> {
    let mut monitor = crate::audio::players::FallbackMonitor::subscribe().await?;
    loop {
        monitor.next_play().await?;
        if let [pair] = pairs(adapter, local).await?.as_slice() {
            join(
                adapter,
                pair.addr,
                "desktop Play, AirPods are the saved output",
                gate,
            )
            .await;
        }
    }
}

pub async fn watch(adapter: Adapter, local: Address) {
    let gate = Arc::new(Semaphore::new(1));
    tokio::join!(
        watch_radio(&adapter, local, &gate),
        watch_desktop(&adapter, local, &gate)
    );
}

async fn watch_radio(adapter: &Adapter, local: Address, gate: &Arc<Semaphore>) {
    let mut episodes = HashMap::new();
    loop {
        if let Err(e) = scan(adapter, local, &mut episodes, gate).await {
            warn!("AirPods presence monitor: {e:#}. Retrying in five seconds");
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report_frame(status: u8, lid: u8, connection: u8) -> Vec<u8> {
        // Only the fields used by admission. The encrypted battery block is omitted from fixtures.
        let mut data = vec![0; 27];
        data[..11].copy_from_slice(&[7, 25, 7, 0x27, 0x20, status, 0, 0, lid, 0, connection]);
        data
    }

    #[test]
    fn native_opening_and_already_worn() {
        let source = Address([0; 6]);
        let now = Instant::now();
        let mut window = Episode::default();
        let closed = Advert::parse(&report_frame(0x14, 0x38, 0)).unwrap(); // Mac frame 1326
        let open = Advert::parse(&report_frame(0x71, 0x31, 4)).unwrap(); // iPhone frame 2213
        let worn = Advert::parse(&report_frame(0x0b, 0x10, 8)).unwrap(); // iPhone frame 2650
        assert!(!window.should_join(source, closed, now, false));
        assert!(window.should_join(source, open, now, false));
        assert!(!window.should_join(source, worn, now, false));
        assert!(window.should_join(source, worn, now + RETRY, false));
        assert!(!window.should_join(source, worn, now + 2 * RETRY, false));
        assert!(!window.should_join(source, worn, now + 3 * RETRY, true));
        assert!(!window.should_join(source, worn, now + 4 * RETRY, false));
        assert!(window.should_join(source, worn, now + 4 * RETRY + ABSENCE, false));
        assert!(Episode::default().should_join(source, worn, now, false));
        assert!(Advert::parse(&[7, 25, 7, 0x27, 0x20]).is_none());
        assert!(Advert::parse(&[7, 17, 6, 0]).is_none());
    }

    #[test]
    fn short_walk_back_in_ears_after_link_timeout() {
        let addr = Address([0; 6]);
        let worn = Advert::parse(&report_frame(0x0b, 0x10, 8)).unwrap();
        let now = Instant::now();
        let mut episode = Episode::default();
        assert!(!episode.should_join(addr, worn, now, true));
        episode.disconnected("org.bluez.Reason.Local");
        assert!(!episode.should_join(addr, worn, now + Duration::from_secs(2), false));
        episode.disconnected("org.bluez.Reason.Timeout");
        assert!(episode.should_join(addr, worn, now + Duration::from_secs(4), false));
    }

    #[test]
    fn recognise_the_bond_and_bound_first_enrollment() {
        let addr = Address([1, 2, 3, 4, 5, 6]);
        let source = Address([0x70, 0x81, 0x94, 0x0d, 0xfb, 0xaa]); // Bluetooth Core ah sample
        let mut key: [u8; 16] = hex::decode("ec0234a357c8ad05341010a60a397d9b")
            .unwrap()
            .try_into()
            .unwrap();
        key.reverse();
        assert!(resolves(&key, source));
        let mut pairs = vec![Pair {
            addr,
            model: Some(0x2027),
            key: None,
        }];
        assert!(identify(&pairs, source, 0x2027).unwrap().1);
        assert!(identify(&pairs, source, 0x2026).is_none());
        pairs.push(Pair {
            addr: Address([8; 6]),
            model: Some(0x2027),
            key: None,
        });
        assert!(identify(&pairs, source, 0x2027).is_none());
        pairs[0].key = Some(key);
        assert_eq!(
            identify(&pairs, source, 0x2027).map(|(p, boot)| (p.addr, boot)),
            Some((addr, false))
        );
        assert!(identify(&pairs, Address([7; 6]), 0x2027).is_none());
        assert!(!identify(&pairs, addr, 0x2027).unwrap().1);
    }

    #[test]
    fn read_single_proximity_identity_and_reject_truncated_reply() {
        let mut packet = vec![4, 0, 4, 0, 0x31, 0, 1, 1, 0, 16, 0];
        packet.extend([0x42; 16]);
        assert_eq!(
            crate::protocol::parse::proximity_irk(&packet),
            Some([0x42; 16])
        );
        assert_eq!(crate::protocol::parse::proximity_irk(&packet[..26]), None);
        packet[6] = 2;
        assert_eq!(crate::protocol::parse::proximity_irk(&packet), None);
    }
}
