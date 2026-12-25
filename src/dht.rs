//! Minimal mainline DHT (BEP 5) node built on `std::net::UdpSocket`.
//!
//! Supports the four KRPC queries (`ping`, `find_node`, `get_peers`,
//! `announce_peer`), stores announced peers in memory, resolves compact node
//! and peer lists, and performs periodic lookups for torrents registered in
//! the runtime registry (or requested explicitly via `request_peers`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::bencode::{self, Value};
use crate::sha1::Sha1;
use crate::shared::NetRuntime;
use crate::util::random_bytes;

const K: usize = 8;
const MAX_NODES: usize = 128;
const MAX_PEERS_PER_HASH: usize = 200;
const PEER_TTL: Duration = Duration::from_secs(30 * 60);
const LOOKUP_INTERVAL: Duration = Duration::from_secs(10);
const ANNOUNCE_INTERVAL: Duration = Duration::from_secs(60);
const BOOTSTRAP_REFRESH: Duration = Duration::from_secs(60);
const RECV_POLL: Duration = Duration::from_millis(40);

#[derive(Debug, Clone, PartialEq, Eq)]
struct NodeInfo {
    id: [u8; 20],
    addr: SocketAddr,
}

#[derive(Debug, Clone)]
struct PeerEntry {
    addr: SocketAddr,
    seen: Instant,
}

#[derive(Debug, Default)]
struct LookupState {
    last_lookup: Option<Instant>,
    last_announce: Option<Instant>,
    tokens: BTreeMap<SocketAddr, Vec<u8>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PendingKind {
    Ping,
    FindNode,
    GetPeers,
    Announce,
}

struct Pending {
    kind: PendingKind,
    addr: SocketAddr,
    info_hash: Option<[u8; 20]>,
}

struct DhtState {
    nodes: Vec<NodeInfo>,
    peers: HashMap<[u8; 20], Vec<PeerEntry>>,
    lookups: HashMap<[u8; 20], LookupState>,
    explicit_wanted: HashSet<[u8; 20]>,
    pending: HashMap<Vec<u8>, Pending>,
    tx_counter: u32,
    last_bootstrap: Option<Instant>,
    token_secret: [u8; 20],
}

struct Inner {
    node_id: [u8; 20],
    net: Arc<NetRuntime>,
    bootstrap: Vec<SocketAddr>,
    state: Mutex<DhtState>,
    stop: AtomicBool,
    local_addr: Option<SocketAddr>,
}

pub struct Dht {
    inner: Arc<Inner>,
    join: Mutex<Option<JoinHandle<()>>>,
}

impl Dht {
    /// Starts the DHT node on UDP `0.0.0.0:udp_port` (0 = ephemeral).
    pub fn start(
        net: Arc<NetRuntime>,
        udp_port: u16,
        bootstrap: Vec<SocketAddr>,
    ) -> Result<Self, String> {
        let (socket, guard) = net
            .kill
            .bind_udp(SocketAddr::from(([0u8, 0, 0, 0], udp_port)))
            .map_err(|e| format!("DHT: не удалось занять UDP-порт {udp_port}: {e}"))?;
        let _ = socket.set_read_timeout(Some(RECV_POLL));
        let local_addr = socket.local_addr().ok();
        let mut node_id = [0u8; 20];
        random_bytes(&mut node_id);
        let mut token_secret = [0u8; 20];
        random_bytes(&mut token_secret);
        let mut bootstrap: Vec<SocketAddr> = bootstrap
            .into_iter()
            .filter(|addr| addr.port() != 0 && !addr.ip().is_unspecified())
            .collect();
        bootstrap.sort_unstable();
        bootstrap.dedup();
        bootstrap.truncate(16);

        let inner = Arc::new(Inner {
            node_id,
            net,
            bootstrap,
            state: Mutex::new(DhtState {
                nodes: Vec::new(),
                peers: HashMap::new(),
                lookups: HashMap::new(),
                explicit_wanted: HashSet::new(),
                pending: HashMap::new(),
                tx_counter: 0,
                last_bootstrap: None,
                token_secret,
            }),
            stop: AtomicBool::new(false),
            local_addr,
        });
        let thread_inner = Arc::clone(&inner);
        let join = thread::Builder::new()
            .name("dht".into())
            .spawn(move || {
                let _guard = guard;
                dht_loop(thread_inner, socket);
            })
            .map_err(|e| format!("DHT: не удалось запустить поток: {e}"))?;
        Ok(Self {
            inner,
            join: Mutex::new(Some(join)),
        })
    }

    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.inner.local_addr
    }

    /// Explicitly subscribes to lookups for `info_hash` (also picked up from
    /// the runtime registry automatically).
    pub fn request_peers(&self, info_hash: [u8; 20]) {
        let mut state = lock(&self.inner.state);
        state.explicit_wanted.insert(info_hash);
    }

    /// Known peers for `info_hash` (pruned by TTL).
    pub fn peers_for(&self, info_hash: &[u8; 20]) -> Vec<SocketAddr> {
        let mut state = lock(&self.inner.state);
        let now = Instant::now();
        let Some(entries) = state.peers.get_mut(info_hash) else {
            return Vec::new();
        };
        entries.retain(|entry| now.duration_since(entry.seen) <= PEER_TTL);
        entries.iter().map(|entry| entry.addr).collect()
    }

    /// Number of nodes currently in the routing table (diagnostics/tests).
    pub fn node_count(&self) -> usize {
        lock(&self.inner.state).nodes.len()
    }

    pub fn shutdown(&self) {
        self.inner.stop.store(true, Ordering::SeqCst);
        let join = lock(&self.join).take();
        if let Some(join) = join {
            let _ = join.join();
        }
    }
}

impl Drop for Dht {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Resolves `host:port` strings used by the `[network] dht_bootstrap` array.
pub fn resolve_bootstrap(entries: &[String]) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    for entry in entries {
        let text = entry.trim();
        if text.is_empty() {
            continue;
        }
        match text.to_socket_addrs() {
            Ok(addrs) => {
                for addr in addrs {
                    if addr.is_ipv4() {
                        out.push(addr);
                    }
                }
            }
            Err(_) => continue,
        }
    }
    out.sort_unstable();
    out.dedup();
    out.truncate(16);
    out
}

// ---------------------------------------------------------------------------
// Compact encodings and KRPC helpers
// ---------------------------------------------------------------------------

fn xor_distance(a: &[u8; 20], b: &[u8; 20]) -> [u8; 20] {
    let mut out = [0u8; 20];
    for i in 0..20 {
        out[i] = a[i] ^ b[i];
    }
    out
}

fn closest_nodes(nodes: &[NodeInfo], target: &[u8; 20], limit: usize) -> Vec<NodeInfo> {
    let mut sorted: Vec<NodeInfo> = nodes.to_vec();
    sorted.sort_by_key(|node| xor_distance(&node.id, target));
    sorted.truncate(limit);
    sorted
}

fn encode_compact_nodes(nodes: &[NodeInfo]) -> Vec<u8> {
    let mut out = Vec::with_capacity(nodes.len() * 26);
    for node in nodes {
        if let IpAddr::V4(ip) = node.addr.ip() {
            out.extend_from_slice(&node.id);
            out.extend_from_slice(&ip.octets());
            out.extend_from_slice(&node.addr.port().to_be_bytes());
        }
    }
    out
}

fn parse_compact_nodes(data: &[u8]) -> Result<Vec<NodeInfo>, String> {
    if !data.len().is_multiple_of(26) {
        return Err(format!(
            "DHT: длина compact nodes {} не кратна 26",
            data.len()
        ));
    }
    let mut out = Vec::new();
    for entry in data.as_chunks::<26>().0 {
        let mut id = [0u8; 20];
        id.copy_from_slice(&entry[..20]);
        let ip = Ipv4Addr::new(entry[20], entry[21], entry[22], entry[23]);
        let port = u16::from_be_bytes([entry[24], entry[25]]);
        if port == 0 || ip.is_unspecified() {
            continue;
        }
        out.push(NodeInfo {
            id,
            addr: SocketAddr::new(IpAddr::V4(ip), port),
        });
    }
    Ok(out)
}

fn parse_compact_peers(data: &[u8], v6: bool) -> Vec<SocketAddr> {
    let width = if v6 { 18 } else { 6 };
    let mut out = Vec::new();
    for entry in data.chunks_exact(width) {
        let port = u16::from_be_bytes([entry[width - 2], entry[width - 1]]);
        if port == 0 {
            continue;
        }
        let ip = if v6 {
            let mut raw = [0u8; 16];
            raw.copy_from_slice(&entry[..16]);
            IpAddr::V6(Ipv6Addr::from(raw))
        } else {
            IpAddr::V4(Ipv4Addr::new(entry[0], entry[1], entry[2], entry[3]))
        };
        out.push(SocketAddr::new(ip, port));
    }
    out
}

fn parse_values(value: Option<&Value>) -> Vec<SocketAddr> {
    let Some(value) = value else {
        return Vec::new();
    };
    let mut out = Vec::new();
    match value {
        Value::Bytes(data) => {
            if data.len() % 18 == 0 && data.len() % 6 != 0 {
                out.extend(parse_compact_peers(data, true));
            } else if data.len() % 6 == 0 {
                out.extend(parse_compact_peers(data, false));
            }
        }
        Value::List(items) => {
            for item in items {
                let Some(data) = item.as_bytes() else {
                    continue;
                };
                if data.len() == 18 {
                    out.extend(parse_compact_peers(data, true));
                } else if data.len() % 6 == 0 {
                    out.extend(parse_compact_peers(data, false));
                }
            }
        }
        _ => {}
    }
    out
}

fn make_token(secret: &[u8; 20], addr: SocketAddr) -> Vec<u8> {
    let mut h = Sha1::new();
    h.update(secret);
    match addr.ip() {
        IpAddr::V4(ip) => h.update(&ip.octets()),
        IpAddr::V6(ip) => h.update(&ip.octets()),
    }
    h.finalize()[..8].to_vec()
}

fn token_valid(secret: &[u8; 20], addr: SocketAddr, token: &[u8]) -> bool {
    let expected = make_token(secret, addr);
    token.len() == expected.len() && token == expected.as_slice()
}

fn encode_query(t: &[u8], q: &str, args: Value) -> Vec<u8> {
    bencode::encode(&bencode::dict(&[
        (b"a".as_slice(), args),
        (b"q".as_slice(), bencode::bytes(q.as_bytes())),
        (b"t".as_slice(), bencode::bytes(t)),
        (b"y".as_slice(), bencode::bytes(b"q")),
    ]))
}

fn encode_response(t: &[u8], r: Value) -> Vec<u8> {
    bencode::encode(&bencode::dict(&[
        (b"r".as_slice(), r),
        (b"t".as_slice(), bencode::bytes(t)),
        (b"y".as_slice(), bencode::bytes(b"r")),
    ]))
}

fn encode_error(t: &[u8], code: i64, message: &str) -> Vec<u8> {
    bencode::encode(&bencode::dict(&[
        (
            b"e".as_slice(),
            Value::List(vec![Value::Int(code), bencode::bytes(message.as_bytes())]),
        ),
        (b"t".as_slice(), bencode::bytes(t)),
        (b"y".as_slice(), bencode::bytes(b"e")),
    ]))
}

fn value_dict(entries: &[(&[u8], Value)]) -> Value {
    Value::Dict(
        entries
            .iter()
            .map(|(k, v)| (k.to_vec(), v.clone()))
            .collect(),
    )
}

fn add_node(state: &mut DhtState, own_id: &[u8; 20], node: NodeInfo) {
    if &node.id == own_id || node.addr.port() == 0 || node.addr.ip().is_unspecified() {
        return;
    }
    if let Some(existing) = state.nodes.iter_mut().find(|n| n.id == node.id) {
        existing.addr = node.addr;
        return;
    }
    if let Some(existing) = state.nodes.iter_mut().find(|n| n.addr == node.addr) {
        existing.id = node.id;
        return;
    }
    if state.nodes.len() < MAX_NODES {
        state.nodes.push(node);
    }
}

fn add_peer_entry(state: &mut DhtState, info_hash: [u8; 20], addr: SocketAddr) -> bool {
    if addr.port() == 0 || addr.ip().is_unspecified() {
        return false;
    }
    let now = Instant::now();
    let entries = state.peers.entry(info_hash).or_default();
    if let Some(existing) = entries.iter_mut().find(|entry| entry.addr == addr) {
        existing.seen = now;
        return false;
    }
    entries.push(PeerEntry { addr, seen: now });
    if entries.len() > MAX_PEERS_PER_HASH {
        let drain = entries.len() - MAX_PEERS_PER_HASH;
        entries.drain(..drain);
    }
    true
}

fn issue_query(
    inner: &Arc<Inner>,
    socket: &UdpSocket,
    addr: SocketAddr,
    q: &str,
    kind: PendingKind,
    info_hash: Option<[u8; 20]>,
    extra: &[(&[u8], Value)],
) {
    let (txid, message) = {
        let mut state = lock(&inner.state);
        state.tx_counter = state.tx_counter.wrapping_add(1);
        if state.tx_counter == 0 {
            state.tx_counter = 1;
        }
        let txid = state.tx_counter.to_be_bytes().to_vec();
        let mut entries: Vec<(&[u8], Value)> =
            vec![(b"id".as_slice(), bencode::bytes(inner.node_id))];
        entries.extend_from_slice(extra);
        let args = value_dict(&entries);
        let message = encode_query(&txid, q, args);
        state.pending.insert(
            txid.clone(),
            Pending {
                kind,
                addr,
                info_hash,
            },
        );
        // Bound the pending table if responses never arrive.
        if state.pending.len() > 512 {
            let stale: Vec<Vec<u8>> = state
                .pending
                .iter()
                .filter(|(_, p)| p.kind == PendingKind::Ping)
                .map(|(t, _)| t.clone())
                .take(state.pending.len() - 512)
                .collect();
            for t in stale {
                state.pending.remove(&t);
            }
        }
        (txid, message)
    };
    let _ = txid;
    let _ = socket.send_to(&message, addr);
}

// ---------------------------------------------------------------------------
// Packet handling
// ---------------------------------------------------------------------------

fn handle_packet(inner: &Arc<Inner>, socket: &UdpSocket, data: &[u8], from: SocketAddr) {
    let Ok(root) = bencode::parse(data) else {
        return;
    };
    if root.as_dict().is_none() {
        return;
    }
    let Some(txid) = root.get(b"t").and_then(Value::as_bytes).map(|b| b.to_vec()) else {
        return;
    };
    let y = root.get(b"y").and_then(Value::as_str).unwrap_or("");
    match y {
        "q" => handle_query(inner, socket, &root, &txid, from),
        "r" => handle_response(inner, &root, &txid, from),
        "e" => {
            lock(&inner.state).pending.remove(&txid);
        }
        _ => {}
    }
}

fn handle_query(
    inner: &Arc<Inner>,
    socket: &UdpSocket,
    root: &Value,
    txid: &[u8],
    from: SocketAddr,
) {
    let Some(q) = root.get(b"q").and_then(Value::as_str) else {
        return;
    };
    let Some(args) = root.get(b"a") else {
        let _ = socket.send_to(&encode_error(txid, 203, "missing arguments"), from);
        return;
    };
    let sender_id = args
        .get(b"id")
        .and_then(Value::as_bytes)
        .filter(|b| b.len() == 20)
        .map(|b| {
            let mut id = [0u8; 20];
            id.copy_from_slice(b);
            id
        });
    if let Some(id) = sender_id {
        let mut state = lock(&inner.state);
        add_node(&mut state, &inner.node_id, NodeInfo { id, addr: from });
    }

    let response = match q {
        "ping" => encode_response(txid, value_dict(&[(b"id", bencode::bytes(inner.node_id))])),
        "find_node" => {
            let target = args
                .get(b"target")
                .and_then(Value::as_bytes)
                .filter(|b| b.len() == 20)
                .map(|b| {
                    let mut target = [0u8; 20];
                    target.copy_from_slice(b);
                    target
                });
            let Some(target) = target else {
                let _ = socket.send_to(&encode_error(txid, 203, "bad target"), from);
                return;
            };
            let closest = {
                let state = lock(&inner.state);
                closest_nodes(&state.nodes, &target, K)
            };
            encode_response(
                txid,
                value_dict(&[
                    (b"id", bencode::bytes(inner.node_id)),
                    (b"nodes", bencode::bytes(encode_compact_nodes(&closest))),
                ]),
            )
        }
        "get_peers" => {
            let Some(info_hash) = args
                .get(b"info_hash")
                .and_then(Value::as_bytes)
                .filter(|b| b.len() == 20)
                .map(|b| {
                    let mut h = [0u8; 20];
                    h.copy_from_slice(b);
                    h
                })
            else {
                let _ = socket.send_to(&encode_error(txid, 203, "bad info_hash"), from);
                return;
            };
            let token = make_token(&lock(&inner.state).token_secret, from);
            let (values, nodes) = {
                let mut state = lock(&inner.state);
                let now = Instant::now();
                if let Some(entries) = state.peers.get_mut(&info_hash) {
                    entries.retain(|entry| now.duration_since(entry.seen) <= PEER_TTL);
                }
                let values: Vec<Value> = state
                    .peers
                    .get(&info_hash)
                    .map(|entries| {
                        entries
                            .iter()
                            .filter(|entry| entry.addr.is_ipv4())
                            .take(50)
                            .filter_map(|entry| match entry.addr.ip() {
                                IpAddr::V4(ip) => {
                                    let mut raw = Vec::with_capacity(6);
                                    raw.extend_from_slice(&ip.octets());
                                    raw.extend_from_slice(&entry.addr.port().to_be_bytes());
                                    Some(bencode::bytes(raw))
                                }
                                IpAddr::V6(_) => None,
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                let nodes = closest_nodes(&state.nodes, &info_hash, K);
                (values, nodes)
            };
            let mut entries: Vec<(&[u8], Value)> = vec![
                (b"id".as_slice(), bencode::bytes(inner.node_id)),
                (b"token".as_slice(), bencode::bytes(token)),
            ];
            if !values.is_empty() {
                entries.push((b"values".as_slice(), Value::List(values)));
            }
            if !nodes.is_empty() {
                entries.push((
                    b"nodes".as_slice(),
                    bencode::bytes(encode_compact_nodes(&nodes)),
                ));
            }
            encode_response(txid, value_dict(&entries))
        }
        "announce_peer" => {
            let info_hash = args
                .get(b"info_hash")
                .and_then(Value::as_bytes)
                .filter(|b| b.len() == 20)
                .map(|b| {
                    let mut h = [0u8; 20];
                    h.copy_from_slice(b);
                    h
                });
            let port = args.get(b"port").and_then(Value::as_int).unwrap_or(0);
            let implied = args
                .get(b"implied_port")
                .and_then(Value::as_int)
                .unwrap_or(0);
            let token = args.get(b"token").and_then(Value::as_bytes).unwrap_or(&[]);
            let valid = {
                let secret = lock(&inner.state).token_secret;
                token_valid(&secret, from, token)
            };
            if !valid {
                let _ = socket.send_to(&encode_error(txid, 203, "invalid token"), from);
                return;
            }
            let Some(info_hash) = info_hash else {
                let _ = socket.send_to(&encode_error(txid, 203, "bad info_hash"), from);
                return;
            };
            let peer_port = if implied != 0 {
                from.port()
            } else if (1..=65535).contains(&port) {
                port as u16
            } else {
                let _ = socket.send_to(&encode_error(txid, 203, "bad port"), from);
                return;
            };
            let peer_addr = SocketAddr::new(from.ip(), peer_port);
            {
                let mut state = lock(&inner.state);
                add_peer_entry(&mut state, info_hash, peer_addr);
            }
            if let Some(shared) = inner.net.registry.get(&info_hash) {
                shared.add_peer(peer_addr);
            }
            encode_response(txid, value_dict(&[(b"id", bencode::bytes(inner.node_id))]))
        }
        _ => encode_error(txid, 204, "method unknown"),
    };
    let _ = socket.send_to(&response, from);
}

fn handle_response(inner: &Arc<Inner>, root: &Value, txid: &[u8], from: SocketAddr) {
    let pending = lock(&inner.state).pending.remove(txid);
    let Some(pending) = pending else {
        return;
    };
    let Some(r) = root.get(b"r") else {
        return;
    };
    if let Some(id_bytes) = r
        .get(b"id")
        .and_then(Value::as_bytes)
        .filter(|b| b.len() == 20)
    {
        let mut id = [0u8; 20];
        id.copy_from_slice(id_bytes);
        let mut state = lock(&inner.state);
        add_node(&mut state, &inner.node_id, NodeInfo { id, addr: from });
    }

    if let Some(nodes_bytes) = r.get(b"nodes").and_then(Value::as_bytes) {
        if let Ok(nodes) = parse_compact_nodes(nodes_bytes) {
            let mut state = lock(&inner.state);
            for node in nodes {
                add_node(&mut state, &inner.node_id, node);
            }
        }
    }

    if let Some(info_hash) = pending.info_hash {
        let mut new_peers: Vec<SocketAddr> = parse_values(r.get(b"values"));
        new_peers.sort_unstable();
        new_peers.dedup();
        if !new_peers.is_empty() {
            let mut state = lock(&inner.state);
            let mut fresh = Vec::new();
            for addr in new_peers {
                if add_peer_entry(&mut state, info_hash, addr) {
                    fresh.push(addr);
                }
            }
            drop(state);
            if !fresh.is_empty() {
                if let Some(shared) = inner.net.registry.get(&info_hash) {
                    shared.add_peers(fresh);
                }
            }
        }
        if let Some(token) = r.get(b"token").and_then(Value::as_bytes) {
            let mut state = lock(&inner.state);
            let lookup = state.lookups.entry(info_hash).or_default();
            if lookup.tokens.len() >= 32 {
                if let Some(first) = lookup.tokens.keys().next().copied() {
                    lookup.tokens.remove(&first);
                }
            }
            lookup.tokens.insert(pending.addr, token.to_vec());
        }
    }
    let _ = pending.kind;
}

// ---------------------------------------------------------------------------
// Main loop
// ---------------------------------------------------------------------------

fn dht_loop(inner: Arc<Inner>, socket: UdpSocket) {
    let mut buf = [0u8; 4096];
    // `Killswitch::activate` flips registered UDP sockets to nonblocking so
    // blocking receives do not stall an emergency stop. Restore blocking mode
    // once the killswitch is cleared so the loop sleeps in the kernel again
    // instead of spinning on WouldBlock.
    let mut socket_nonblocking = false;
    loop {
        if inner.stop.load(Ordering::Relaxed) || inner.net.stop.load(Ordering::Relaxed) {
            break;
        }
        if inner.net.kill.is_active() || !inner.net.dht_enabled() {
            socket_nonblocking = true;
            thread::sleep(RECV_POLL);
            continue;
        }
        if socket_nonblocking {
            let _ = socket.set_nonblocking(false);
            let _ = socket.set_read_timeout(Some(RECV_POLL));
            socket_nonblocking = false;
        }
        match socket.recv_from(&mut buf) {
            Ok((n, from)) => {
                if inner.net.kill.is_active() || !inner.net.dht_enabled() {
                    continue;
                }
                handle_packet(&inner, &socket, &buf[..n], from);
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                // A killswitch activation racing with the check above may
                // have just made the socket nonblocking; do not busy-loop.
                if e.kind() == std::io::ErrorKind::WouldBlock {
                    socket_nonblocking = true;
                    thread::sleep(Duration::from_millis(5));
                }
            }
            Err(_) => {
                thread::sleep(RECV_POLL);
                continue;
            }
        }
        if inner.stop.load(Ordering::Relaxed) || inner.net.stop.load(Ordering::Relaxed) {
            break;
        }
        if inner.net.kill.is_active() || !inner.net.dht_enabled() {
            socket_nonblocking = true;
            continue;
        }
        tick(&inner, &socket);
    }
}

fn tick(inner: &Arc<Inner>, socket: &UdpSocket) {
    let now = Instant::now();
    let wanted: Vec<[u8; 20]> = {
        let mut state = lock(&inner.state);
        let mut wanted: HashSet<[u8; 20]> = inner.net.registry.hashes().into_iter().collect();
        wanted.extend(state.explicit_wanted.iter().copied());
        let wanted_vec: Vec<[u8; 20]> = wanted.iter().copied().take(64).collect();
        state.lookups.retain(|hash, _| wanted.contains(hash));
        wanted_vec
    };

    // Bootstrap: find_node for our own id against bootstrap nodes.
    let need_bootstrap = {
        let state = lock(&inner.state);
        match state.last_bootstrap {
            None => true,
            Some(last) => now.duration_since(last) >= BOOTSTRAP_REFRESH,
        }
    };
    if need_bootstrap && !inner.bootstrap.is_empty() {
        {
            let mut state = lock(&inner.state);
            state.last_bootstrap = Some(now);
        }
        let target = inner.node_id;
        for addr in inner.bootstrap.iter().take(K) {
            issue_query(
                inner,
                socket,
                *addr,
                "find_node",
                PendingKind::FindNode,
                None,
                &[(b"target".as_slice(), bencode::bytes(target))],
            );
        }
    }

    for info_hash in wanted {
        // Periodic get_peers lookups.
        let due_lookup = {
            let mut state = lock(&inner.state);
            let lookup = state.lookups.entry(info_hash).or_default();
            let due = lookup
                .last_lookup
                .is_none_or(|last| now.duration_since(last) >= LOOKUP_INTERVAL);
            if due {
                lookup.last_lookup = Some(now);
            }
            due
        };
        if due_lookup {
            let targets: Vec<SocketAddr> = {
                let state = lock(&inner.state);
                let mut addrs: Vec<SocketAddr> = closest_nodes(&state.nodes, &info_hash, K)
                    .into_iter()
                    .map(|node| node.addr)
                    .collect();
                if addrs.is_empty() {
                    addrs = inner.bootstrap.clone();
                }
                addrs.truncate(K);
                addrs
            };
            for addr in targets {
                issue_query(
                    inner,
                    socket,
                    addr,
                    "get_peers",
                    PendingKind::GetPeers,
                    Some(info_hash),
                    &[(b"info_hash".as_slice(), bencode::bytes(info_hash))],
                );
            }
        }

        // Periodic announce_peer for tokens collected from get_peers replies.
        let announce_port = inner.net.listen_port();
        if announce_port != 0 {
            let due_announce = {
                let mut state = lock(&inner.state);
                let lookup = state.lookups.entry(info_hash).or_default();
                let due = lookup
                    .last_announce
                    .is_none_or(|last| now.duration_since(last) >= ANNOUNCE_INTERVAL);
                if due {
                    lookup.last_announce = Some(now);
                }
                due
            };
            if due_announce {
                let tokens: Vec<(SocketAddr, Vec<u8>)> = {
                    let state = lock(&inner.state);
                    state
                        .lookups
                        .get(&info_hash)
                        .map(|lookup| {
                            lookup
                                .tokens
                                .iter()
                                .take(K)
                                .map(|(addr, token)| (*addr, token.clone()))
                                .collect()
                        })
                        .unwrap_or_default()
                };
                for (addr, token) in tokens {
                    issue_query(
                        inner,
                        socket,
                        addr,
                        "announce_peer",
                        PendingKind::Announce,
                        Some(info_hash),
                        &[
                            (b"implied_port".as_slice(), Value::Int(0)),
                            (b"info_hash".as_slice(), bencode::bytes(info_hash)),
                            (b"port".as_slice(), Value::Int(i64::from(announce_port))),
                            (b"token".as_slice(), bencode::bytes(token)),
                        ],
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::killswitch::Killswitch;
    use crate::settings::Settings;
    use std::sync::atomic::AtomicBool;

    fn free_udp_port() -> u16 {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.local_addr().unwrap().port()
    }

    fn test_net() -> Arc<NetRuntime> {
        let settings = Settings {
            enable_dht: true,
            listen_port: 0,
            ..Settings::default()
        };
        NetRuntime::new(
            &settings,
            Arc::new(Killswitch::new()),
            Arc::new(AtomicBool::new(false)),
        )
    }

    fn recv_dht(socket: &UdpSocket) -> Value {
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut buf = [0u8; 4096];
        let (n, _) = socket.recv_from(&mut buf).unwrap();
        bencode::parse(&buf[..n]).unwrap()
    }

    #[test]
    fn compact_encodings_roundtrip_and_tokens_validate() {
        let id = [0x11u8; 20];
        let nodes = vec![NodeInfo {
            id,
            addr: "127.0.0.1:6881".parse().unwrap(),
        }];
        let raw = encode_compact_nodes(&nodes);
        assert_eq!(raw.len(), 26);
        assert_eq!(parse_compact_nodes(&raw).unwrap(), nodes);
        assert!(parse_compact_nodes(&raw[..25]).is_err());

        let peers = parse_values(Some(&Value::List(vec![bencode::bytes([
            127, 0, 0, 1, 0x1a, 0xe1,
        ])])));
        assert_eq!(peers, vec!["127.0.0.1:6881".parse().unwrap()]);

        let secret = [7u8; 20];
        let addr: SocketAddr = "192.0.2.10:1234".parse().unwrap();
        let token = make_token(&secret, addr);
        assert_eq!(token.len(), 8);
        assert!(token_valid(&secret, addr, &token));
        assert!(!token_valid(
            &secret,
            "192.0.2.11:1234".parse().unwrap(),
            &token
        ));
        assert!(!token_valid(&secret, addr, &token[..4]));
    }

    #[test]
    fn responds_to_ping_find_node_get_peers_announce_and_errors() {
        let port = free_udp_port();
        let net = test_net();
        let dht = Dht::start(Arc::clone(&net), port, vec![]).unwrap();
        let local = dht.local_addr().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let client_id = [0x22u8; 20];

        // ping -> r.id
        let ping = encode_query(
            b"aa",
            "ping",
            value_dict(&[(b"id", bencode::bytes(client_id))]),
        );
        client.send_to(&ping, local).unwrap();
        let resp = recv_dht(&client);
        assert_eq!(resp.get(b"y").and_then(Value::as_str), Some("r"));
        assert_eq!(resp.get(b"t").and_then(Value::as_bytes), Some(&b"aa"[..]));
        assert_eq!(
            resp.get(b"r")
                .and_then(|r| r.get(b"id"))
                .and_then(Value::as_bytes),
            Some(&dht.inner.node_id[..])
        );
        assert!(dht.node_count() >= 1);

        // find_node -> valid compact nodes
        let target = [0x33u8; 20];
        let find = encode_query(
            b"bb",
            "find_node",
            value_dict(&[
                (b"id", bencode::bytes(client_id)),
                (b"target", bencode::bytes(target)),
            ]),
        );
        client.send_to(&find, local).unwrap();
        let resp = recv_dht(&client);
        let nodes_raw = resp
            .get(b"r")
            .and_then(|r| r.get(b"nodes"))
            .and_then(Value::as_bytes)
            .unwrap();
        assert_eq!(nodes_raw.len() % 26, 0);
        assert!(!nodes_raw.is_empty());

        // get_peers -> token, no values yet
        let info_hash = [0x44u8; 20];
        let get = encode_query(
            b"cc",
            "get_peers",
            value_dict(&[
                (b"id", bencode::bytes(client_id)),
                (b"info_hash", bencode::bytes(info_hash)),
            ]),
        );
        client.send_to(&get, local).unwrap();
        let resp = recv_dht(&client);
        let token = resp
            .get(b"r")
            .and_then(|r| r.get(b"token"))
            .and_then(Value::as_bytes)
            .unwrap()
            .to_vec();
        assert_eq!(token.len(), 8);
        assert!(resp.get(b"r").and_then(|r| r.get(b"values")).is_none());

        // announce_peer with bad token -> error; good token -> r
        let bad_announce = encode_query(
            b"dd",
            "announce_peer",
            value_dict(&[
                (b"id", bencode::bytes(client_id)),
                (b"implied_port", Value::Int(0)),
                (b"info_hash", bencode::bytes(info_hash)),
                (b"port", Value::Int(6881)),
                (b"token", bencode::bytes(b"bogus")),
            ]),
        );
        client.send_to(&bad_announce, local).unwrap();
        let resp = recv_dht(&client);
        assert_eq!(resp.get(b"y").and_then(Value::as_str), Some("e"));

        let announce = encode_query(
            b"ee",
            "announce_peer",
            value_dict(&[
                (b"id", bencode::bytes(client_id)),
                (b"implied_port", Value::Int(0)),
                (b"info_hash", bencode::bytes(info_hash)),
                (b"port", Value::Int(6882)),
                (b"token", bencode::bytes(token)),
            ]),
        );
        client.send_to(&announce, local).unwrap();
        let resp = recv_dht(&client);
        assert_eq!(resp.get(b"y").and_then(Value::as_str), Some("r"));
        assert_eq!(
            dht.peers_for(&info_hash),
            vec!["127.0.0.1:6882".parse().unwrap()]
        );

        // Now get_peers returns compact values containing the announced peer.
        client.send_to(&get, local).unwrap();
        let resp = recv_dht(&client);
        let values = resp
            .get(b"r")
            .and_then(|r| r.get(b"values"))
            .and_then(Value::as_list)
            .unwrap();
        assert_eq!(values.len(), 1);
        let peers = parse_values(Some(&Value::List(values.to_vec())));
        assert_eq!(peers, vec!["127.0.0.1:6882".parse().unwrap()]);

        // Unknown method -> error.
        let unknown = encode_query(
            b"ff",
            "wat",
            value_dict(&[(b"id", bencode::bytes(client_id))]),
        );
        client.send_to(&unknown, local).unwrap();
        let resp = recv_dht(&client);
        assert_eq!(resp.get(b"y").and_then(Value::as_str), Some("e"));

        dht.shutdown();
    }

    #[test]
    fn node_discovers_announced_peer_via_bootstrap() {
        // Node A receives an announce from a manual peer C.
        let port_a = free_udp_port();
        let net_a = test_net();
        let dht_a = Dht::start(Arc::clone(&net_a), port_a, vec![]).unwrap();
        let addr_a = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            dht_a.local_addr().unwrap().port(),
        );
        let info_hash = [0x77u8; 20];

        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let client_id = [0x99u8; 20];
        let get = encode_query(
            b"01",
            "get_peers",
            value_dict(&[
                (b"id", bencode::bytes(client_id)),
                (b"info_hash", bencode::bytes(info_hash)),
            ]),
        );
        client.send_to(&get, addr_a).unwrap();
        let resp = recv_dht(&client);
        let token = resp
            .get(b"r")
            .and_then(|r| r.get(b"token"))
            .and_then(Value::as_bytes)
            .unwrap()
            .to_vec();
        let announce = encode_query(
            b"02",
            "announce_peer",
            value_dict(&[
                (b"id", bencode::bytes(client_id)),
                (b"implied_port", Value::Int(0)),
                (b"info_hash", bencode::bytes(info_hash)),
                (b"port", Value::Int(51413)),
                (b"token", bencode::bytes(token)),
            ]),
        );
        client.send_to(&announce, addr_a).unwrap();
        let resp = recv_dht(&client);
        assert_eq!(resp.get(b"y").and_then(Value::as_str), Some("r"));

        // Node B bootstraps from A and asks for the same info_hash.
        let port_b = free_udp_port();
        let net_b = test_net();
        let dht_b = Dht::start(Arc::clone(&net_b), port_b, vec![addr_a]).unwrap();
        dht_b.request_peers(info_hash);
        let expected: SocketAddr = "127.0.0.1:51413".parse().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut found = false;
        while Instant::now() < deadline {
            if dht_b.peers_for(&info_hash).contains(&expected) {
                found = true;
                break;
            }
            thread::sleep(Duration::from_millis(30));
        }
        assert!(found, "DHT B не нашёл анонсированного пира через bootstrap");
        assert!(dht_b.node_count() >= 1);

        dht_b.shutdown();
        dht_a.shutdown();
    }

    #[test]
    fn killswitch_stops_dht_traffic() {
        let port = free_udp_port();
        let net = test_net();
        let dht = Dht::start(Arc::clone(&net), port, vec![]).unwrap();
        let local = dht.local_addr().unwrap();
        net.kill.activate();
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client
            .set_read_timeout(Some(Duration::from_millis(250)))
            .unwrap();
        let ping = encode_query(
            b"zz",
            "ping",
            value_dict(&[(b"id", bencode::bytes([1u8; 20]))]),
        );
        client.send_to(&ping, local).unwrap();
        let mut buf = [0u8; 1024];
        assert!(client.recv_from(&mut buf).is_err());
        // Pending queries from tick are not sent either (no packets received).
        assert!(client.recv_from(&mut buf).is_err());

        // Clearing the killswitch resumes answering DHT queries.
        net.kill.clear();
        client.send_to(&ping, local).unwrap();
        let mut buf = [0u8; 1024];
        let (n, _) = client.recv_from(&mut buf).unwrap();
        let reply = bencode::parse(&buf[..n]).unwrap();
        assert_eq!(reply.get(b"y").and_then(Value::as_str), Some("r"));
        dht.shutdown();
    }
}
