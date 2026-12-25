//! Live view of the PipeWire objects that decide where playback goes, and
//! control over individual playback streams.

use super::pw::{self, Dict};
use anyhow::{Context, Result};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::CStr;
use std::os::raw::{c_char, c_int, c_void};
use tokio::sync::watch;

#[repr(C)]
struct Hook([*mut c_void; 6]);

#[repr(C)]
struct CoreEvents {
    version: u32,
    info: Option<unsafe extern "C" fn()>,
    done: Option<unsafe extern "C" fn(*mut c_void, u32, c_int)>,
    ping: Option<unsafe extern "C" fn()>,
    error: Option<unsafe extern "C" fn(*mut c_void, u32, c_int, c_int, *const c_char)>,
    remove_id: Option<unsafe extern "C" fn()>,
    bound_id: Option<unsafe extern "C" fn()>,
    add_mem: Option<unsafe extern "C" fn()>,
    remove_mem: Option<unsafe extern "C" fn()>,
    bound_props: Option<unsafe extern "C" fn()>,
}

#[repr(C)]
struct RegistryEvents {
    version: u32,
    global: unsafe extern "C" fn(*mut c_void, u32, u32, *const c_char, u32, *const Dict),
    global_remove: unsafe extern "C" fn(*mut c_void, u32),
}

#[repr(C)]
struct NodeInfo {
    id: u32,
    max_input_ports: u32,
    max_output_ports: u32,
    change_mask: u64,
    n_input_ports: u32,
    n_output_ports: u32,
    state: c_int,
    error: *const c_char,
    props: *const Dict,
}

#[repr(C)]
struct NodeEvents {
    version: u32,
    info: unsafe extern "C" fn(*mut c_void, *const NodeInfo),
    param: unsafe extern "C" fn(*mut c_void, c_int, u32, u32, u32, *const u32),
}

#[repr(C)]
struct MetadataEvents {
    version: u32,
    property: unsafe extern "C" fn(*mut c_void, u32, *const c_char, *const c_char, *const c_char) -> c_int,
}

extern "C" {
    fn pw_context_new(main_loop: *mut c_void, props: *mut c_void, user_data_size: usize) -> *mut c_void;
    fn pw_context_connect(context: *mut c_void, props: *mut c_void, user_data_size: usize) -> *mut c_void;
    fn pw_context_destroy(context: *mut c_void);
    fn pw_core_disconnect(core: *mut c_void) -> c_int;
    fn pw_core_add_listener(core: *mut c_void, hook: *mut Hook, events: *const CoreEvents, data: *mut c_void) -> c_int;
    fn pw_core_get_registry(core: *mut c_void, version: u32, user_data_size: usize) -> *mut c_void;
    fn pw_core_sync(core: *mut c_void, id: u32, seq: c_int) -> c_int;
    fn pw_registry_add_listener(registry: *mut c_void, hook: *mut Hook, events: *const RegistryEvents, data: *mut c_void) -> c_int;
    fn pw_registry_bind(registry: *mut c_void, id: u32, type_: *const c_char, version: u32, user_data_size: usize) -> *mut c_void;
    fn pw_proxy_get_user_data(proxy: *mut c_void) -> *mut c_void;
    fn pw_proxy_add_object_listener(proxy: *mut c_void, hook: *mut Hook, events: *const c_void, data: *mut c_void);
    fn pw_proxy_destroy(proxy: *mut c_void);
    fn pw_node_subscribe_params(node: *mut c_void, ids: *const u32, n_ids: u32) -> c_int;
    fn pw_node_send_command(node: *mut c_void, command: *const u32) -> c_int;
}

const CORE_ID: u32 = 0;
const CORE_EVENTS_VERSION: u32 = 1;
const REGISTRY_VERSION: u32 = 3;
const NODE_CHANGE_STATE: u64 = 1 << 2;
const NODE_CHANGE_PROPS: u64 = 1 << 3;
const NODE_STATE_RUNNING: c_int = 3;
const COMMAND_NODE: u32 = 0x30002;
const COMMAND_PAUSE: u32 = 1;
const COMMAND_START: u32 = 2;
const FLUSH_TIMEOUT_SECS: c_int = 1;

static CORE_EVENTS: CoreEvents = CoreEvents {
    version: CORE_EVENTS_VERSION,
    info: None,
    done: Some(on_done),
    ping: None,
    error: Some(on_error),
    remove_id: None,
    bound_id: None,
    add_mem: None,
    remove_mem: None,
    bound_props: None,
};
static REGISTRY_EVENTS: RegistryEvents = RegistryEvents { version: 0, global: on_global, global_remove: on_global_remove };
static NODE_EVENTS: NodeEvents = NodeEvents { version: 0, info: on_node_info, param: on_node_param };
static METADATA_EVENTS: MetadataEvents = MetadataEvents { version: 0, property: on_metadata };

type Props = HashMap<String, String>;

#[derive(Clone, Default)]
pub(crate) struct Node {
    pub props: Props,
    pub running: bool,
    pub mute: bool,
}

impl Node {
    pub fn prop(&self, key: &str) -> Option<&str> {
        self.props.get(key).map(String::as_str)
    }

    fn number<T: std::str::FromStr>(&self, key: &str) -> Option<T> {
        self.prop(key)?.parse().ok()
    }

    /// Unlike the global id, never reused.
    pub fn serial(&self) -> u64 {
        self.number("object.serial").unwrap_or_default()
    }

    fn is_stream(&self) -> bool {
        self.prop("media.class") == Some("Stream/Output/Audio")
    }

    pub fn is_media(&self) -> bool {
        !matches!(
            self.prop("media.role"),
            Some("event" | "Event" | "notification" | "Notification" | "animation" | "Animation")
        )
    }
}

/// Objects are keyed by global id.
#[derive(Clone, Default)]
pub(crate) struct Model {
    /// Playback streams and sinks.
    nodes: BTreeMap<u32, Node>,
    /// Output and input node of each link.
    links: HashMap<u32, (u32, u32)>,
    client_pids: HashMap<u32, u32>,
    /// The "default" metadata, by subject and key.
    metadata: BTreeMap<(u32, String), String>,
    ready: bool,
    closed: bool,
}

impl Model {
    pub fn streams(&self) -> impl Iterator<Item = (u32, &Node)> {
        self.nodes.iter().filter(|(_, n)| n.is_stream()).map(|(id, n)| (*id, n))
    }

    pub fn sink(&self, name: &str) -> Option<u32> {
        self.nodes
            .iter()
            .filter(|(_, n)| !n.is_stream() && n.prop("node.name") == Some(name))
            .max_by_key(|(_, n)| n.serial())
            .map(|(id, _)| *id)
    }

    /// Nodes that `stream` is linked to.
    pub fn outputs(&self, stream: u32) -> impl Iterator<Item = u32> + '_ {
        self.links.values().filter(move |(output, _)| *output == stream).map(|(_, input)| *input)
    }

    pub fn process_id(&self, node: &Node) -> Option<u32> {
        node.number("application.process.id")
            .or_else(|| self.client_pids.get(&node.number("client.id")?).copied())
    }

    pub fn metadata(&self, subject: u32, key: &str) -> Option<&str> {
        self.metadata.get(&(subject, key.to_owned())).map(String::as_str)
    }
}

/// Touched only by the loop thread, or while holding the loop lock.
struct Observer {
    thread_loop: *mut c_void,
    core: *mut c_void,
    registry: *mut c_void,
    core_hook: Hook,
    registry_hook: Hook,
    proxies: HashMap<u32, *mut c_void>,
    model: watch::Sender<Model>,
    globals_sync: Option<c_int>,
    state_sync: Option<c_int>,
    last_done: c_int,
}

/// Lives in the proxy's own user data, so it is valid for as long as events are.
#[repr(C)]
struct Bound {
    hook: Hook,
    observer: *mut Observer,
    id: u32,
}

impl Observer {
    unsafe fn bind(&mut self, id: u32, type_: *const c_char, version: u32, events: *const c_void) -> Option<*mut c_void> {
        let proxy = pw_registry_bind(self.registry, id, type_, version, std::mem::size_of::<Bound>());
        if proxy.is_null() {
            return None;
        }
        let bound = pw_proxy_get_user_data(proxy).cast::<Bound>();
        (*bound).observer = self;
        (*bound).id = id;
        pw_proxy_add_object_listener(proxy, &mut (*bound).hook, events, bound.cast());
        self.proxies.insert(id, proxy);
        Some(proxy)
    }
}

pub(crate) struct Graph {
    thread_loop: *mut c_void,
    context: *mut c_void,
    observer: Box<Observer>,
    model: watch::Receiver<Model>,
    /// Serials of the streams told to pause.
    held: BTreeSet<u64>,
}

unsafe impl Send for Graph {}
unsafe impl Sync for Graph {}

impl Graph {
    /// Returns once every existing object is in the model.
    pub async fn connect() -> Result<Self> {
        let mut graph = unsafe { Self::start() }.context("connecting to PipeWire")?;
        graph.model.wait_for(|m| m.ready || m.closed).await?;
        graph.ensure_open()?;
        Ok(graph)
    }

    unsafe fn start() -> Option<Self> {
        pw::pw_init(std::ptr::null_mut(), std::ptr::null_mut());
        let thread_loop = pw::pw_thread_loop_new(c"airpods-graph".as_ptr(), std::ptr::null());
        if thread_loop.is_null() {
            return None;
        }
        let context = pw_context_new(pw::pw_thread_loop_get_loop(thread_loop), std::ptr::null_mut(), 0);
        if context.is_null() {
            pw::pw_thread_loop_destroy(thread_loop);
            return None;
        }
        let core = pw_context_connect(context, std::ptr::null_mut(), 0);
        if core.is_null() {
            pw_context_destroy(context);
            pw::pw_thread_loop_destroy(thread_loop);
            return None;
        }
        let (tx, model) = watch::channel(Model::default());
        let mut observer = Box::new(Observer {
            thread_loop,
            core,
            registry: pw_core_get_registry(core, REGISTRY_VERSION, 0),
            core_hook: Hook([std::ptr::null_mut(); 6]),
            registry_hook: Hook([std::ptr::null_mut(); 6]),
            proxies: HashMap::new(),
            model: tx,
            globals_sync: None,
            state_sync: None,
            last_done: 0,
        });
        let o: *mut Observer = &mut *observer;
        pw_core_add_listener(core, &mut (*o).core_hook, &CORE_EVENTS, o.cast());
        pw_registry_add_listener((*o).registry, &mut (*o).registry_hook, &REGISTRY_EVENTS, o.cast());
        (*o).globals_sync = Some(pw_core_sync(core, CORE_ID, 0));
        let graph = Graph { thread_loop, context, observer, model, held: BTreeSet::new() };
        (pw::pw_thread_loop_start(thread_loop) >= 0).then_some(graph)
    }

    fn ensure_open(&self) -> Result<()> {
        anyhow::ensure!(!self.model.borrow().closed, "PipeWire connection lost");
        Ok(())
    }

    /// The current model. [`changed`](Self::changed) then waits for a newer one.
    pub fn model(&mut self) -> watch::Ref<'_, Model> {
        self.model.borrow_and_update()
    }

    pub async fn changed(&mut self) -> Result<()> {
        self.model.changed().await?;
        self.ensure_open()
    }

    /// Pause exactly the streams with these serials, restarting any others
    /// paused earlier.
    pub fn hold(&mut self, serials: BTreeSet<u64>) {
        if serials == self.held {
            return;
        }
        unsafe {
            pw::pw_thread_loop_lock(self.thread_loop);
            {
                let model = self.model.borrow();
                for (id, node) in model.streams().filter(|(_, n)| n.running) {
                    let serial = node.serial();
                    let command = match (self.held.contains(&serial), serials.contains(&serial)) {
                        (false, true) => COMMAND_PAUSE,
                        (true, false) => COMMAND_START,
                        _ => continue,
                    };
                    if let Some(&proxy) = self.observer.proxies.get(&id) {
                        let pod = [8, pw::POD_OBJECT, COMMAND_NODE, command];
                        pw_node_send_command(proxy, pod.as_ptr());
                    }
                }
            }
            pw::pw_thread_loop_unlock(self.thread_loop);
        }
        self.held = serials;
    }
}

impl Drop for Graph {
    fn drop(&mut self) {
        let release = !self.held.is_empty();
        self.hold(BTreeSet::new());
        unsafe {
            if release {
                // Disconnecting discards unsent messages.
                pw::pw_thread_loop_lock(self.thread_loop);
                let o: *mut Observer = &mut *self.observer;
                let sync = pw_core_sync((*o).core, CORE_ID, 0);
                while std::ptr::addr_of!((*o).last_done).read_volatile() != sync
                    && !self.model.borrow().closed
                    && pw::pw_thread_loop_timed_wait(self.thread_loop, FLUSH_TIMEOUT_SECS) == 0
                {}
                pw::pw_thread_loop_unlock(self.thread_loop);
            }
            pw::pw_thread_loop_stop(self.thread_loop);
            pw_core_disconnect(self.observer.core);
            pw_context_destroy(self.context);
            pw::pw_thread_loop_destroy(self.thread_loop);
        }
    }
}

unsafe fn string(s: *const c_char) -> Option<String> {
    (!s.is_null()).then(|| CStr::from_ptr(s).to_string_lossy().into_owned())
}

unsafe fn props(dict: *const Dict) -> Props {
    if dict.is_null() || (*dict).count == 0 {
        return Props::new();
    }
    std::slice::from_raw_parts((*dict).items, (*dict).count as usize)
        .iter()
        .filter_map(|item| Some((string(item.key)?, string(item.value)?)))
        .collect()
}

unsafe extern "C" fn on_done(data: *mut c_void, id: u32, seq: c_int) {
    let o = &mut *data.cast::<Observer>();
    if id != CORE_ID {
        return;
    }
    o.last_done = seq;
    // The first sync delivers the globals, the second the state of those bound.
    if Some(seq) == o.globals_sync {
        o.globals_sync = None;
        o.state_sync = Some(pw_core_sync(o.core, CORE_ID, 0));
    } else if Some(seq) == o.state_sync {
        o.state_sync = None;
        o.model.send_modify(|m| m.ready = true);
    }
    pw::pw_thread_loop_signal(o.thread_loop, false);
}

unsafe extern "C" fn on_error(data: *mut c_void, id: u32, _seq: c_int, res: c_int, message: *const c_char) {
    let o = &mut *data.cast::<Observer>();
    tracing::debug!("PipeWire object {id}: {}", string(message).unwrap_or_default());
    if id == CORE_ID && res == -libc::EPIPE {
        o.model.send_modify(|m| m.closed = true);
        pw::pw_thread_loop_signal(o.thread_loop, false);
    }
}

unsafe extern "C" fn on_global(data: *mut c_void, id: u32, _permissions: u32, type_: *const c_char, version: u32, dict: *const Dict) {
    let o = &mut *data.cast::<Observer>();
    let props = props(dict);
    let number = |key: &str| props.get(key).and_then(|v| v.parse::<u32>().ok());
    match CStr::from_ptr(type_).to_bytes() {
        b"PipeWire:Interface:Node" => {
            let node = Node { props, ..Node::default() };
            let stream = node.is_stream();
            if !stream && node.prop("media.class") != Some("Audio/Sink") {
                return;
            }
            o.model.send_modify(|m| {
                m.nodes.insert(id, node);
            });
            if stream {
                if let Some(proxy) = o.bind(id, type_, version, (&NODE_EVENTS as *const NodeEvents).cast()) {
                    pw_node_subscribe_params(proxy, &pw::PARAM_PROPS, 1);
                }
            }
        }
        b"PipeWire:Interface:Link" => {
            if let (Some(output), Some(input)) = (number("link.output.node"), number("link.input.node")) {
                o.model.send_modify(|m| {
                    m.links.insert(id, (output, input));
                });
            }
        }
        b"PipeWire:Interface:Client" => {
            if let Some(pid) = number("pipewire.sec.pid") {
                o.model.send_modify(|m| {
                    m.client_pids.insert(id, pid);
                });
            }
        }
        b"PipeWire:Interface:Metadata" if props.get("metadata.name").is_some_and(|n| n == "default") => {
            o.bind(id, type_, version, (&METADATA_EVENTS as *const MetadataEvents).cast());
        }
        _ => {}
    }
}

unsafe extern "C" fn on_global_remove(data: *mut c_void, id: u32) {
    let o = &mut *data.cast::<Observer>();
    if let Some(proxy) = o.proxies.remove(&id) {
        pw_proxy_destroy(proxy);
    }
    o.model.send_if_modified(|m| {
        m.nodes.remove(&id).is_some() | m.links.remove(&id).is_some() | m.client_pids.remove(&id).is_some()
    });
}

unsafe extern "C" fn on_node_info(data: *mut c_void, info: *const NodeInfo) {
    let (bound, info) = (&*data.cast::<Bound>(), &*info);
    (*bound.observer).model.send_if_modified(|m| {
        let Some(node) = m.nodes.get_mut(&bound.id) else { return false };
        if info.change_mask & NODE_CHANGE_PROPS != 0 {
            node.props.extend(props(info.props));
        }
        if info.change_mask & NODE_CHANGE_STATE != 0 {
            node.running = info.state == NODE_STATE_RUNNING;
        }
        info.change_mask & (NODE_CHANGE_PROPS | NODE_CHANGE_STATE) != 0
    });
}

unsafe extern "C" fn on_node_param(data: *mut c_void, _seq: c_int, id: u32, _index: u32, _next: u32, param: *const u32) {
    let bound = &*data.cast::<Bound>();
    if id != pw::PARAM_PROPS || param.is_null() {
        return;
    }
    let (_, Some(mute)) = pw::parse_props(param) else { return };
    (*bound.observer).model.send_if_modified(|m| {
        m.nodes.get_mut(&bound.id).is_some_and(|node| std::mem::replace(&mut node.mute, mute) != mute)
    });
}

/// A null key clears the subject, and a null value clears the key.
unsafe extern "C" fn on_metadata(data: *mut c_void, subject: u32, key: *const c_char, _type: *const c_char, value: *const c_char) -> c_int {
    let bound = &*data.cast::<Bound>();
    let (key, value) = (string(key), string(value));
    (*bound.observer).model.send_modify(|m| match (key, value) {
        (Some(key), Some(value)) => {
            m.metadata.insert((subject, key), value);
        }
        (Some(key), None) => {
            m.metadata.remove(&(subject, key));
        }
        (None, _) => m.metadata.retain(|(s, _), _| *s != subject),
    });
    0
}
