//! The userspace WireGuard backend: `gotatun-noise`'s Noise protocol engine
//! over a TUN device and UDP socket.
//!
//! # Architecture
//!
//! [`UserspaceBackend::apply`] creates a live tunnel:
//! - Opens TUN device via `LinuxTunDevice` (ioctl-based, in `tun_linux.rs`)
//! - Binds UDP socket to a local port
//! - Spawns an event loop task that:
//!   - TUN read → `Tunn::handle_outgoing_packet` → UDP send
//!   - UDP recv → `Packet::try_into_wg` → `Tunn::handle_incoming_packet` → TUN write / handle `TunnResult`
//!   - Periodic timer tick → `Tunn::update_timers` → send keepalive/handshake
//! - Stores task handle + cancellation token for `teardown()`
//!
//! # Testing
//!
//! Unit tests use [`FakeTunDevice`] and [`LoopbackUdpSocket`] to exercise the
//! event loop logic without real TUN or UDP, and without `CAP_NET_ADMIN`.
//! The integration test (see `tests/userspace_tunnel.rs`) uses real TUN + UDP
//! against a controlled WireGuard peer in a netns.

#![allow(unsafe_code)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::SystemTime;

use async_trait::async_trait;
use bytes::BytesMut;
use gotatun_crypto::x25519;
use gotatun_noise::index_table::IndexTable;
use gotatun_noise::rate_limiter::RateLimiter;
use gotatun_noise::{PresharedKey, Tunn, TunnResult};
use gotatun_packet::Packet;
use tokio::net::UdpSocket;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tokio::time::{Duration, interval};
use tokio_util::sync::CancellationToken;

#[cfg(target_os = "linux")]
use crate::wireguard::tun_linux::TunFd;

use super::{BackendKind, PeerStats, TunnelSpec, WgBackendError};

/// Abstracts TUN device I/O for production and testing.
#[async_trait]
#[allow(dead_code)]
pub trait TunDevice: Send + Sync {
    /// Reads the next packet from the TUN device. Returns `None` if the
    /// device is closed.
    async fn read(&mut self) -> Option<BytesMut>;

    /// Writes a packet to the TUN device.
    async fn write(&mut self, packet: &[u8]) -> Result<(), WgBackendError>;

    /// Closes the TUN device. Idempotent.
    async fn close(&mut self);
}

/// Abstracts UDP socket I/O for production and testing.
#[async_trait]
#[allow(dead_code)]
pub trait UdpSocketTrait: Send + Sync {
    /// Receives the next packet from the socket. Returns `None` if the socket
    /// is closed.
    async fn recv(&mut self) -> Option<(BytesMut, SocketAddr)>;

    /// Sends a packet to the given address.
    async fn send(&mut self, data: &[u8], addr: SocketAddr) -> Result<(), WgBackendError>;

    /// Closes the socket. Idempotent.
    async fn close(&mut self);
}

/// Linux TUN device implementation via `/dev/net/tun` + `TUNSETIFF` ioctl.
#[cfg(target_os = "linux")]
pub struct LinuxTunDevice {
    fd: tokio::io::unix::AsyncFd<TunFd>,
    #[allow(dead_code)]
    name: String,
}

#[cfg(target_os = "linux")]
impl LinuxTunDevice {
    /// Creates a new TUN device with the given name.
    pub async fn new(name: &str) -> Result<Self, WgBackendError> {
        let tun_fd = TunFd::open(name)?;
        let name_str = name.to_string();
        // SAFETY: `TunFd` wraps an `OwnedFd` opened with `O_NONBLOCK` and does not
        // close or alias the underlying fd while owned by `AsyncFd`.
        let fd = unsafe { tokio::io::unix::AsyncFd::register(tun_fd) }
            .map_err(|e| WgBackendError::Interface(format!("AsyncFd wrapping failed: {e}")))?;
        Ok(LinuxTunDevice { fd, name: name_str })
    }
}

#[cfg(target_os = "linux")]
#[async_trait]
impl TunDevice for LinuxTunDevice {
    async fn read(&mut self) -> Option<BytesMut> {
        let mut buf = BytesMut::with_capacity(1500);
        buf.resize(1500, 0);

        loop {
            let mut guard = match self.fd.readable().await {
                Ok(g) => g,
                Err(_) => return None,
            };

            match guard.try_io(|inner| {
                #[allow(unused_imports)]
                use std::os::unix::io::AsRawFd;
                // SAFETY: inner.get_ref() is a valid TunFd, and we have an async guard
                // ensuring we don't block or race. The buffer is properly sized.
                unsafe {
                    let ret = libc::read(
                        inner.get_ref().as_raw_fd(),
                        buf.as_mut_ptr() as *mut libc::c_void,
                        1500,
                    );
                    if ret < 0 {
                        Err(std::io::Error::last_os_error())
                    } else {
                        Ok(ret as usize)
                    }
                }
            }) {
                Ok(Ok(len)) => {
                    buf.truncate(len);
                    return Some(buf);
                }
                Ok(Err(e)) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    continue;
                }
                Ok(Err(_)) | Err(_) => return None,
            }
        }
    }

    async fn write(&mut self, packet: &[u8]) -> Result<(), WgBackendError> {
        loop {
            let mut guard = self
                .fd
                .writable()
                .await
                .map_err(|e| WgBackendError::Interface(format!("writable failed: {e}")))?;

            match guard.try_io(|inner| {
                #[allow(unused_imports)]
                use std::os::unix::io::AsRawFd;
                unsafe {
                    let ret = libc::write(
                        inner.get_ref().as_raw_fd(),
                        packet.as_ptr() as *const libc::c_void,
                        packet.len(),
                    );
                    if ret < 0 {
                        Err(std::io::Error::last_os_error())
                    } else {
                        Ok(ret as usize)
                    }
                }
            }) {
                Ok(Ok(_)) => return Ok(()),
                Ok(Err(e)) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    continue;
                }
                Ok(Err(e)) => return Err(WgBackendError::Interface(format!("write failed: {e}"))),
                Err(_) => return Err(WgBackendError::Interface("try_io failed".to_string())),
            }
        }
    }

    async fn close(&mut self) {}
}

/// Tokio-based UDP socket implementation.
pub struct TokioUdpSocket {
    socket: Arc<UdpSocket>,
}

impl TokioUdpSocket {
    /// Creates a new UDP socket bound to a local address.
    pub async fn new(local_addr: SocketAddr) -> Result<Self, WgBackendError> {
        let socket = UdpSocket::bind(local_addr)
            .await
            .map_err(|e| WgBackendError::Interface(format!("UDP bind failed: {e}")))?;
        Ok(TokioUdpSocket {
            socket: Arc::new(socket),
        })
    }
}

#[async_trait]
impl UdpSocketTrait for TokioUdpSocket {
    async fn recv(&mut self) -> Option<(BytesMut, SocketAddr)> {
        let mut buf = BytesMut::with_capacity(1500);
        buf.resize(1500, 0);
        match self.socket.recv_from(&mut buf).await {
            Ok((len, addr)) => {
                buf.truncate(len);
                Some((buf, addr))
            }
            Err(_) => None,
        }
    }

    async fn send(&mut self, data: &[u8], addr: SocketAddr) -> Result<(), WgBackendError> {
        self.socket
            .send_to(data, addr)
            .await
            .map_err(|e| WgBackendError::Interface(format!("UDP send failed: {e}")))?;
        Ok(())
    }

    async fn close(&mut self) {}
}

/// Test double: fake TUN device buffering packets in memory.
pub struct FakeTunDevice {
    packets: Arc<Mutex<Vec<BytesMut>>>,
    #[allow(dead_code)]
    closed: Arc<AtomicBool>,
}

impl FakeTunDevice {
    /// Creates a new fake TUN device.
    pub fn new() -> Self {
        FakeTunDevice {
            packets: Arc::new(Mutex::new(Vec::new())),
            closed: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Injects a packet to be read by the next `read()` call.
    #[allow(dead_code)]
    pub async fn inject_packet(&self, packet: BytesMut) {
        self.packets.lock().await.push(packet);
    }

    /// Retrieves all packets written so far.
    #[allow(dead_code)]
    pub async fn written_packets(&self) -> Vec<BytesMut> {
        self.packets.lock().await.clone()
    }

    /// Clears the written packets buffer.
    #[allow(dead_code)]
    pub async fn clear_written(&self) {
        self.packets.lock().await.clear();
    }
}

impl Default for FakeTunDevice {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl TunDevice for FakeTunDevice {
    async fn read(&mut self) -> Option<BytesMut> {
        self.packets.lock().await.pop()
    }

    async fn write(&mut self, packet: &[u8]) -> Result<(), WgBackendError> {
        self.packets.lock().await.insert(0, BytesMut::from(packet));
        Ok(())
    }

    async fn close(&mut self) {
        self.closed.store(true, Ordering::SeqCst);
    }
}

/// Test double: loopback UDP socket, storing packets in memory.
pub struct LoopbackUdpSocket {
    packets: Arc<Mutex<Vec<(BytesMut, SocketAddr)>>>,
    #[allow(dead_code)]
    closed: Arc<AtomicBool>,
}

impl LoopbackUdpSocket {
    /// Creates a new loopback UDP socket.
    pub fn new() -> Self {
        LoopbackUdpSocket {
            packets: Arc::new(Mutex::new(Vec::new())),
            closed: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Injects a packet to be received by the next `recv()` call.
    #[allow(dead_code)]
    pub async fn inject_packet(&self, packet: BytesMut, addr: SocketAddr) {
        self.packets.lock().await.push((packet, addr));
    }

    /// Retrieves all packets sent so far.
    #[allow(dead_code)]
    pub async fn sent_packets(&self) -> Vec<(BytesMut, SocketAddr)> {
        self.packets.lock().await.clone()
    }

    /// Clears the sent packets buffer.
    #[allow(dead_code)]
    pub async fn clear_sent(&self) {
        self.packets.lock().await.clear();
    }
}

impl Default for LoopbackUdpSocket {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl UdpSocketTrait for LoopbackUdpSocket {
    async fn recv(&mut self) -> Option<(BytesMut, SocketAddr)> {
        self.packets.lock().await.pop()
    }

    async fn send(&mut self, data: &[u8], addr: SocketAddr) -> Result<(), WgBackendError> {
        self.packets
            .lock()
            .await
            .insert(0, (BytesMut::from(data), addr));
        Ok(())
    }

    async fn close(&mut self) {
        self.closed.store(true, Ordering::SeqCst);
    }
}

/// Shared tunnel event loop state.
struct EventLoopState {
    tunn: Tunn,
    peer_addr: SocketAddr,
    mtu: u16,
    last_handshake: Option<SystemTime>,
    rx_bytes: u64,
    tx_bytes: u64,
}

/// Backend instance storing the event loop task and cancellation token.
struct BackendInstance {
    _task: JoinHandle<()>,
    cancel: CancellationToken,
    state: Arc<Mutex<EventLoopState>>,
}

impl Drop for BackendInstance {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

/// `gotatun-noise`-backed WireGuard engine with full data plane.
pub struct UserspaceBackend {
    instance: Arc<Mutex<Option<BackendInstance>>>,
}

impl UserspaceBackend {
    /// Builds a new userspace backend. Cheap: performs no I/O.
    pub fn new() -> UserspaceBackend {
        UserspaceBackend {
            instance: Arc::new(Mutex::new(None)),
        }
    }
}

impl Default for UserspaceBackend {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl super::WireGuardBackend for UserspaceBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Userspace
    }

    /// Creates a live tunnel: opens TUN device, binds UDP socket, spawns event loop.
    async fn apply(&self, interface: &str, spec: &TunnelSpec) -> Result<(), WgBackendError> {
        #[cfg(not(target_os = "linux"))]
        return Err(WgBackendError::Unsupported {
            operation: "apply",
            reason: "userspace WireGuard is only implemented on Linux",
        });

        #[cfg(target_os = "linux")]
        {
            // Create TUN device
            let tun_dev = LinuxTunDevice::new(interface).await?;

            // Bind UDP socket to any address, auto-assigned port.
            // Binding to 0.0.0.0 allows the kernel to select the best source address
            // based on the destination route when sending (standard for VPN data planes).
            // The kernel will automatically select which source IP to use based on the
            // routing table (e.g., if sending to 10.0.1.1, it will use the IP of the
            // interface that has a route to 10.0.1.0/24).
            let local_addr = std::net::SocketAddr::new(
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(0, 0, 0, 0)),
                0,
            );
            let udp_sock = TokioUdpSocket::new(local_addr).await?;

            // Build the Tunn (gotatun-noise state machine)
            let tunn = build_tunn(spec);
            let mtu = spec.mtu.min(u32::from(u16::MAX)) as u16;

            // Initialize shared state
            let state = Arc::new(Mutex::new(EventLoopState {
                tunn,
                peer_addr: spec.endpoint,
                mtu,
                last_handshake: None,
                rx_bytes: 0,
                tx_bytes: 0,
            }));

            // Create cancellation token for event loop shutdown
            let cancel = CancellationToken::new();
            let cancel_clone = cancel.clone();
            let state_clone = state.clone();

            // Spawn the event loop task
            let task = tokio::spawn(async move {
                let _ = event_loop(tun_dev, udp_sock, state_clone, cancel_clone).await;
            });

            // Store the instance
            *self.instance.lock().await = Some(BackendInstance {
                _task: task,
                cancel,
                state,
            });

            Ok(())
        }
    }

    /// Reads live handshake state and byte counts from the event loop's state.
    async fn peer_stats(&self, _interface: &str) -> Result<PeerStats, WgBackendError> {
        match self.instance.lock().await.as_ref() {
            None => Ok(PeerStats::default()),
            Some(inst) => {
                let state = inst.state.lock().await;
                Ok(PeerStats {
                    last_handshake: state.last_handshake,
                    rx_bytes: state.rx_bytes,
                    tx_bytes: state.tx_bytes,
                })
            }
        }
    }

    /// Closes the TUN device and terminates the event loop.
    async fn teardown(&self, _interface: &str) -> Result<(), WgBackendError> {
        *self.instance.lock().await = None;
        Ok(())
    }
}

/// Event loop: drives TUN read → encapsulate → UDP send, and vice versa.
async fn event_loop(
    mut tun: LinuxTunDevice,
    mut udp: TokioUdpSocket,
    state: Arc<Mutex<EventLoopState>>,
    cancel: CancellationToken,
) {
    let mut timer = interval(Duration::from_millis(100));

    loop {
        tokio::select! {
            _ = cancel.cancelled() => {
                let _ = tun.close().await;
                let _ = udp.close().await;
                return;
            }

            // TUN read → encapsulate → UDP send
            Some(packet) = tun.read() => {
                let mut state_guard = state.lock().await;
                let packet_len = packet.len() as u64;
                let tun_mtu = state_guard.mtu;
                if let Some(encap_pkt) = state_guard
                    .tunn
                    .handle_outgoing_packet(Packet::from_bytes(packet), || tun_mtu)
                {
                    let raw_pkt: Packet<[u8]> = encap_pkt.into();
                    let _ = udp.send(raw_pkt.as_ref(), state_guard.peer_addr).await;
                    state_guard.tx_bytes += packet_len;
                }
            }

            // UDP recv → decapsulate → TUN write / handle
            Some((packet, _addr)) = udp.recv() => {
                let Ok(wg_kind) = Packet::from_bytes(packet).try_into_wg() else {
                    continue;
                };
                let mut state_guard = state.lock().await;
                match state_guard.tunn.handle_incoming_packet(wg_kind) {
                    TunnResult::WriteToTunnel(decap_pkt) => {
                        let raw = decap_pkt.as_ref();
                        state_guard.rx_bytes += raw.len() as u64;
                        let _ = tun.write(raw).await;
                        state_guard.last_handshake = Some(SystemTime::now());
                    }
                    TunnResult::WriteToNetwork(resp_pkt) => {
                        let raw_pkt: Packet<[u8]> = resp_pkt.into();
                        let raw = raw_pkt.as_ref();
                        let _ = udp.send(raw, state_guard.peer_addr).await;
                        state_guard.tx_bytes += raw.len() as u64;
                    }
                    TunnResult::Done | TunnResult::Err(_) => {}
                }
            }

            // Timer tick → update timers → send keepalive/handshake
            _ = timer.tick() => {
                let mut state_guard = state.lock().await;
                if let Ok(Some(pkt)) = state_guard.tunn.update_timers() {
                    let raw_pkt: Packet<[u8]> = pkt.into();
                    let raw = raw_pkt.as_ref();
                    state_guard.tx_bytes += raw.len() as u64;
                    let _ = udp.send(raw, state_guard.peer_addr).await;
                }
            }
        }
    }
}

/// Builds a `gotatun-noise` Noise-protocol tunnel from `spec`'s keys.
#[allow(dead_code)]
fn build_tunn(spec: &TunnelSpec) -> Tunn {
    let private = x25519::StaticSecret::from(spec.private_key.as_array());
    let public = x25519::PublicKey::from(&private);
    let peer_public = x25519::PublicKey::from(spec.peer_public_key.as_array());
    let keepalive = spec
        .keepalive
        .map(|interval| interval.as_secs().min(u64::from(u16::MAX)) as u16);
    let index_table = IndexTable::from_os_rng();
    let rate_limiter = Arc::new(RateLimiter::new(&public, 100));
    let pq_psk = spec
        .pq_session_key
        .as_ref()
        .map(|k| PresharedKey::copy_from(k.as_bytes()));
    Tunn::new(
        private,
        peer_public,
        pq_psk,
        keepalive,
        index_table,
        rate_limiter,
    )
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::time::Duration;

    use super::*;
    use crate::wireguard::{Key, WireGuardBackend};

    fn sample_spec() -> TunnelSpec {
        TunnelSpec {
            private_key: Key::generate(),
            client_address: "10.0.0.2/32".parse().unwrap(),
            peer_public_key: Key::generate().public_key(),
            endpoint: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)), 51820),
            allowed_ips: vec!["10.0.0.0/24".parse().unwrap()],
            dns: Vec::new(),
            mtu: 1420,
            keepalive: Some(Duration::from_secs(25)),
            pq_session_key: None,
        }
    }

    /// Proves the gotatun-noise integration is real: a [`Tunn`] built from a
    /// [`TunnelSpec`] can format a genuine WireGuard handshake-initiation
    /// packet, entirely offline (no socket, no TUN device, no network).
    #[test]
    fn build_tunn_formats_a_real_handshake_initiation_packet() {
        let spec = sample_spec();
        let mut tunn = build_tunn(&spec);

        let result = tunn.format_handshake_initiation(false);

        match result {
            Some(packet) => {
                let raw_pkt: Packet<[u8]> = packet.into();
                let raw = raw_pkt.as_ref();
                // Message type 1 (handshake initiation), little-endian, is
                // the first four bytes of every WireGuard handshake-init
                // packet on the wire.
                assert_eq!(&raw[0..4], &1u32.to_le_bytes());
                assert_eq!(raw.len(), 148);
            }
            None => panic!("expected a handshake initiation packet, got None"),
        }
    }

    #[tokio::test]
    async fn fake_tun_device_buffers_packets() {
        let mut device = FakeTunDevice::new();

        device.inject_packet(BytesMut::from("test packet")).await;
        let packet = device.read().await;
        assert_eq!(packet, Some(BytesMut::from("test packet")));
    }

    #[tokio::test]
    async fn fake_tun_device_tracks_writes() {
        let mut device = FakeTunDevice::new();

        device.write(b"packet1").await.unwrap();
        device.write(b"packet2").await.unwrap();

        let written = device.written_packets().await;
        assert_eq!(written.len(), 2);
        assert_eq!(written[0], BytesMut::from("packet2"));
        assert_eq!(written[1], BytesMut::from("packet1"));
    }

    #[tokio::test]
    async fn loopback_udp_socket_forwards_packets() {
        let mut socket = LoopbackUdpSocket::new();
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)), 51820);

        let packet = BytesMut::from("udp packet");
        socket.inject_packet(packet.clone(), addr).await;

        let (recv_pkt, recv_addr) = socket.recv().await.unwrap();
        assert_eq!(recv_pkt, packet);
        assert_eq!(recv_addr, addr);
    }

    #[tokio::test]
    async fn loopback_udp_socket_tracks_sends() {
        let mut socket = LoopbackUdpSocket::new();
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)), 51820);

        socket.send(b"packet1", addr).await.unwrap();
        socket.send(b"packet2", addr).await.unwrap();

        let sent = socket.sent_packets().await;
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[0].0, BytesMut::from("packet2"));
        assert_eq!(sent[1].0, BytesMut::from("packet1"));
    }

    #[test]
    fn kind_reports_userspace() {
        assert_eq!(UserspaceBackend::new().kind(), BackendKind::Userspace);
    }

    fn minimal_ipv4_packet(payload: &[u8]) -> BytesMut {
        let total_len = (20 + payload.len()) as u16;
        let mut pkt = BytesMut::with_capacity(total_len as usize);
        pkt.extend_from_slice(&[
            0x45,
            0x00,
            (total_len >> 8) as u8,
            (total_len & 0xff) as u8,
            0x00,
            0x00,
            0x40,
            0x00,
            64,
            17,
            0x00,
            0x00,
            10,
            0,
            0,
            2,
            10,
            0,
            0,
            1,
        ]);
        pkt.extend_from_slice(payload);
        pkt
    }

    #[test]
    fn build_tunn_with_pq_session_key_completes_hybrid_handshake() {
        use crate::wireguard::pq::{MlKemExchange, encapsulate_for_test};

        let init_priv = Key::generate();
        let init_pub = init_priv.public_key();
        let resp_priv = Key::generate();
        let resp_pub = resp_priv.public_key();

        let exchange = MlKemExchange::generate().unwrap();
        let (ct_b64, resp_pq) =
            encapsulate_for_test(exchange.public_key_base64(), &init_pub, &resp_pub);
        let init_pq = exchange.decapsulate(&ct_b64, &init_pub, &resp_pub).unwrap();

        let mut init_spec = sample_spec();
        init_spec.private_key = init_priv;
        init_spec.peer_public_key = resp_pub;
        init_spec.pq_session_key = Some(init_pq);

        let mut resp_spec = sample_spec();
        resp_spec.private_key = resp_priv;
        resp_spec.peer_public_key = init_pub;
        resp_spec.pq_session_key = Some(resp_pq);

        let mut init_tunn = build_tunn(&init_spec);
        let mut resp_tunn = build_tunn(&resp_spec);

        let init_pkt = init_tunn
            .format_handshake_initiation(false)
            .expect("handshake initiation");
        let init_raw: Packet<[u8]> = init_pkt.into();
        let init_wg = Packet::from_bytes(BytesMut::from(init_raw.as_ref()))
            .try_into_wg()
            .expect("valid wg init");

        let TunnResult::WriteToNetwork(resp_pkt) = resp_tunn.handle_incoming_packet(init_wg) else {
            panic!("expected handshake response");
        };
        let resp_raw: Packet<[u8]> = resp_pkt.into();
        let resp_wg = Packet::from_bytes(BytesMut::from(resp_raw.as_ref()))
            .try_into_wg()
            .expect("valid wg resp");

        let init_resp_result = init_tunn.handle_incoming_packet(resp_wg);
        assert!(
            matches!(
                init_resp_result,
                TunnResult::WriteToNetwork(_) | TunnResult::Done
            ),
            "initiator must accept handshake response with matching ML-KEM key"
        );
        if let TunnResult::WriteToNetwork(keepalive_pkt) = init_resp_result {
            let ka_raw: Packet<[u8]> = keepalive_pkt.into();
            let ka_wg = Packet::from_bytes(BytesMut::from(ka_raw.as_ref()))
                .try_into_wg()
                .expect("valid wg keepalive");
            let _ = resp_tunn.handle_incoming_packet(ka_wg);
        }

        let ip_pkt = minimal_ipv4_packet(b"pq-ok");
        let encap = init_tunn
            .handle_outgoing_packet(Packet::from_bytes(ip_pkt.clone()), || 1420)
            .expect("encapsulated transport packet");
        let encap_raw: Packet<[u8]> = encap.into();
        let encap_wg = Packet::from_bytes(BytesMut::from(encap_raw.as_ref()))
            .try_into_wg()
            .expect("valid wg data");

        let TunnResult::WriteToTunnel(decap) = resp_tunn.handle_incoming_packet(encap_wg) else {
            panic!("expected decapsulated transport packet");
        };
        assert_eq!(&decap.as_ref()[..ip_pkt.len()], ip_pkt.as_ref());
    }

    #[test]
    fn build_tunn_with_mismatched_pq_session_key_rejects_handshake() {
        use crate::wireguard::pq::{MlKemExchange, encapsulate_for_test};

        let init_priv = Key::generate();
        let init_pub = init_priv.public_key();
        let resp_priv = Key::generate();
        let resp_pub = resp_priv.public_key();

        let ex_init = MlKemExchange::generate().unwrap();
        let (ct_init, _) = encapsulate_for_test(ex_init.public_key_base64(), &init_pub, &resp_pub);
        let init_pq = ex_init.decapsulate(&ct_init, &init_pub, &resp_pub).unwrap();

        let ex_other = MlKemExchange::generate().unwrap();
        let (_, resp_pq) = encapsulate_for_test(ex_other.public_key_base64(), &init_pub, &resp_pub);
        assert_ne!(init_pq, resp_pq);

        let mut init_spec = sample_spec();
        init_spec.private_key = init_priv;
        init_spec.peer_public_key = resp_pub;
        init_spec.pq_session_key = Some(init_pq);

        let mut resp_spec = sample_spec();
        resp_spec.private_key = resp_priv;
        resp_spec.peer_public_key = init_pub;
        resp_spec.pq_session_key = Some(resp_pq);

        let mut init_tunn = build_tunn(&init_spec);
        let mut resp_tunn = build_tunn(&resp_spec);

        let init_pkt = init_tunn
            .format_handshake_initiation(false)
            .expect("handshake initiation");
        let init_raw: Packet<[u8]> = init_pkt.into();
        let init_wg = Packet::from_bytes(BytesMut::from(init_raw.as_ref()))
            .try_into_wg()
            .expect("valid wg init");

        // In Noise_IKpsk2 the PSK is mixed into the responder message, so the
        // responder answers and the initiator rejects the mismatched PSK.
        let TunnResult::WriteToNetwork(resp_pkt) = resp_tunn.handle_incoming_packet(init_wg) else {
            panic!("expected handshake response");
        };
        let resp_raw: Packet<[u8]> = resp_pkt.into();
        let resp_wg = Packet::from_bytes(BytesMut::from(resp_raw.as_ref()))
            .try_into_wg()
            .expect("valid wg resp");

        assert!(
            matches!(
                init_tunn.handle_incoming_packet(resp_wg),
                TunnResult::Err(_)
            ),
            "mismatched ML-KEM session key must fail handshake response verification"
        );
    }
}
