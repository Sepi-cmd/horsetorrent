//! Emergency network killswitch.
//!
//! * `active` is a single `AtomicBool`: every network loop checks it.
//! * Every outgoing TCP socket is registered here. `activate()` sets the flag
//!   and calls `shutdown(Both)` on all live sockets immediately.
//! * While active, `connect()` refuses to create new sockets, so trackers,
//!   announces and peer reconnects are all blocked until `clear()` is called.

use std::collections::BTreeMap;
use std::io::{self, ErrorKind};
use std::net::{Shutdown, SocketAddr, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub struct Killswitch {
    active: AtomicBool,
    connections: Mutex<BTreeMap<u64, TcpStream>>,
    udp_sockets: Mutex<BTreeMap<u64, UdpSocket>>,
    next_id: AtomicU64,
}

/// Keeps a registered socket in the killswitch until the owner drops it.
pub struct ConnectionGuard {
    id: u64,
    kill: Arc<Killswitch>,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        let mut connections = lock(&self.kill.connections);
        connections.remove(&self.id);
    }
}

/// Guard for a registered UDP socket. UDP is connectionless, so activation
/// flips the socket to nonblocking mode; protocol loops check `is_active()`
/// and stop within one short poll interval.
pub struct UdpGuard {
    id: u64,
    kill: Arc<Killswitch>,
}

impl Drop for UdpGuard {
    fn drop(&mut self) {
        let mut sockets = lock(&self.kill.udp_sockets);
        sockets.remove(&self.id);
    }
}

impl Killswitch {
    pub fn new() -> Self {
        Self {
            active: AtomicBool::new(false),
            connections: Mutex::new(BTreeMap::new()),
            udp_sockets: Mutex::new(BTreeMap::new()),
            next_id: AtomicU64::new(1),
        }
    }

    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::SeqCst)
    }

    /// Activates the killswitch. Returns `true` if it was not active before.
    pub fn activate(&self) -> bool {
        let was_active = self.active.swap(true, Ordering::SeqCst);
        let sockets: Vec<TcpStream> = {
            let mut connections = lock(&self.connections);
            std::mem::take(&mut *connections).into_values().collect()
        };
        for socket in sockets {
            let _ = socket.shutdown(Shutdown::Both);
        }
        let udp: Vec<UdpSocket> = {
            let udp = lock(&self.udp_sockets);
            udp.values()
                .filter_map(|socket| socket.try_clone().ok())
                .collect()
        };
        for socket in udp {
            let _ = socket.set_nonblocking(true);
        }
        !was_active
    }

    /// Explicitly disarms the killswitch. Returns `true` if it was active.
    pub fn clear(&self) -> bool {
        self.active.swap(false, Ordering::SeqCst)
    }

    /// Number of currently registered live TCP sockets (diagnostics/tests).
    pub fn tcp_count(&self) -> usize {
        lock(&self.connections).len()
    }

    /// Number of currently registered UDP sockets (diagnostics/tests).
    pub fn udp_count(&self) -> usize {
        lock(&self.udp_sockets).len()
    }

    /// Connects and registers the socket. The check after insertion closes
    /// the race where `activate()` ran while this connection was in progress.
    pub fn connect(
        self: &Arc<Self>,
        addr: SocketAddr,
        timeout: Duration,
    ) -> io::Result<(TcpStream, ConnectionGuard)> {
        if self.is_active() {
            return Err(killed_error());
        }
        let stream = TcpStream::connect_timeout(&addr, timeout)?;
        let _ = stream.set_nodelay(true);
        self.register(stream)
    }

    /// Registers an already connected or accepted TCP socket. If the
    /// killswitch is active the socket is shut down and an error returned.
    pub fn register(
        self: &Arc<Self>,
        stream: TcpStream,
    ) -> io::Result<(TcpStream, ConnectionGuard)> {
        if self.is_active() {
            let _ = stream.shutdown(Shutdown::Both);
            return Err(killed_error());
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut connections = lock(&self.connections);
        if self.is_active() {
            let _ = stream.shutdown(Shutdown::Both);
            return Err(killed_error());
        }
        let registered = stream.try_clone()?;
        connections.insert(id, registered);
        if self.is_active() {
            if let Some(socket) = connections.remove(&id) {
                let _ = socket.shutdown(Shutdown::Both);
            }
            let _ = stream.shutdown(Shutdown::Both);
            return Err(killed_error());
        }
        drop(connections);
        Ok((
            stream,
            ConnectionGuard {
                id,
                kill: Arc::clone(self),
            },
        ))
    }

    /// Binds a UDP socket unless the killswitch is active, and registers it.
    pub fn bind_udp(self: &Arc<Self>, addr: SocketAddr) -> io::Result<(UdpSocket, UdpGuard)> {
        if self.is_active() {
            return Err(killed_error());
        }
        let socket = UdpSocket::bind(addr)?;
        self.register_udp(socket)
    }

    /// Registers an existing UDP socket with the killswitch.
    pub fn register_udp(self: &Arc<Self>, socket: UdpSocket) -> io::Result<(UdpSocket, UdpGuard)> {
        if self.is_active() {
            return Err(killed_error());
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut sockets = lock(&self.udp_sockets);
        if self.is_active() {
            return Err(killed_error());
        }
        let registered = socket.try_clone()?;
        sockets.insert(id, registered);
        if self.is_active() {
            if let Some(socket) = sockets.remove(&id) {
                let _ = socket.set_nonblocking(true);
            }
            let _ = socket.set_nonblocking(true);
            return Err(killed_error());
        }
        drop(sockets);
        Ok((
            socket,
            UdpGuard {
                id,
                kill: Arc::clone(self),
            },
        ))
    }
}

impl Default for Killswitch {
    fn default() -> Self {
        Self::new()
    }
}

pub fn killed_error() -> io::Error {
    io::Error::new(ErrorKind::Interrupted, "killswitch активен")
}

pub fn is_killed_error(error: &io::Error) -> bool {
    error.kind() == ErrorKind::Interrupted
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::net::TcpListener;
    use std::sync::mpsc;
    use std::thread;

    #[test]
    fn activation_shuts_down_live_sockets_and_blocks_new_ones() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = mpsc::channel::<()>();

        let server = thread::spawn(move || {
            let (mut accepted, _) = listener.accept().unwrap();
            tx.send(()).unwrap();
            let mut byte = [0u8; 1];
            // Returns 0 (EOF) or an error as soon as the client side is shut down.
            let _ = accepted.read(&mut byte);
        });

        let kill = Arc::new(Killswitch::new());
        let (client, guard) = kill.connect(addr, Duration::from_secs(2)).unwrap();
        rx.recv().unwrap();
        assert!(!kill.is_active());
        assert!(kill.activate());
        assert!(kill.is_active());
        assert!(!kill.activate(), "повторная активация не должна быть новой");

        server.join().unwrap();

        let err = match kill.connect(addr, Duration::from_millis(200)) {
            Ok(_) => panic!("соединение должно блокироваться killswitch"),
            Err(err) => err,
        };
        assert!(is_killed_error(&err));
        assert!(kill.clear());
        assert!(!kill.is_active());

        drop(client);
        drop(guard);
    }
}
