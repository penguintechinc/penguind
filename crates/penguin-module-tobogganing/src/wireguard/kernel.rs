//! The real WireGuard backend: Linux kernel WireGuard over netlink, using
//! `netlink-sys` and `netlink-packet-{core,generic,route,wireguard}` directly
//! (zero `unsafe` code).
//!
//! Every method speaks real Linux netlink:
//! - [`KernelBackend::apply`] looks up the generic netlink `"wireguard"`
//!   family, creates the interface via `RTM_NEWLINK` if it does not exist,
//!   reads its link index via `RTM_GETLINK`, flushes stale addresses, sets
//!   MTU + `IFF_UP` via `RTM_SETLINK`, assigns the client address via
//!   `RTM_NEWADDR`, configures the private key and single peer with
//!   `ReplacePeers` + `ReplaceAllowedIps` via `WG_CMD_SET_DEVICE`, and
//!   optionally applies DNS via `resolvconf -a`.
//! - [`KernelBackend::peer_stats`] queries `WG_CMD_GET_DEVICE` and normalizes
//!   the kernel's zero `timespec64` sentinel back to `None`.
//! - [`KernelBackend::teardown`] removes the interface via `RTM_DELLINK`.

use std::io::Write;
use std::net::IpAddr;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use netlink_packet_core::{
    ErrorMessage, NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP, NLM_F_EXCL, NLM_F_REPLACE, NLM_F_REQUEST,
    NetlinkDeserializable, NetlinkMessage, NetlinkPayload, NetlinkSerializable,
};
use netlink_packet_generic::ctrl::nlas::GenlCtrlAttrs;
use netlink_packet_generic::ctrl::{GenlCtrl, GenlCtrlCmd};
use netlink_packet_generic::{GenlFamily, GenlMessage};
use netlink_packet_route::address::{AddressAttribute, AddressMessage};
use netlink_packet_route::link::{InfoKind, LinkAttribute, LinkFlags, LinkInfo, LinkMessage};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
use netlink_packet_wireguard::{
    WireguardAddressFamily, WireguardAllowedIp, WireguardAllowedIpAttr, WireguardAttribute,
    WireguardCmd, WireguardDeviceFlags, WireguardMessage, WireguardPeer, WireguardPeerAttribute,
    WireguardPeerFlags, WireguardTimeSpec,
};
use netlink_sys::constants::{NETLINK_GENERIC, NETLINK_ROUTE};
use netlink_sys::{Socket, SocketAddr};

use super::{BackendKind, IpAddrMask, PeerStats, TunnelSpec, WgBackendError};

const SOCKET_BUFFER_LEN: usize = 16384;
const IFACE_ORDER_PATH: &str = "/etc/resolvconf/interface-order";

/// WireGuard-over-netlink backend. Holds no state — opens a fresh netlink
/// socket per operation.
#[derive(Debug, Default, Clone, Copy)]
pub struct KernelBackend;

impl KernelBackend {
    /// Builds a new kernel backend. Cheap: performs no I/O.
    pub fn new() -> KernelBackend {
        KernelBackend
    }
}

#[derive(Debug, thiserror::Error)]
enum NetlinkError {
    #[error("netlink socket error: {0}")]
    Socket(String),
    #[error("netlink send was truncated ({sent} of {expected} bytes)")]
    ShortSend { sent: usize, expected: usize },
    #[error("netlink decode error: {0}")]
    Decode(#[from] netlink_packet_core::DecodeError),
    #[error("netlink error response: {0}")]
    Payload(ErrorMessage),
    #[error("unexpected netlink response payload")]
    UnexpectedPayload,
    #[error("missing expected netlink attribute: {0}")]
    MissingAttribute(&'static str),
    #[error("interface already exists")]
    AlreadyExists,
    #[error("interface or family not found")]
    NotFound,
}

impl From<NetlinkError> for WgBackendError {
    fn from(err: NetlinkError) -> Self {
        WgBackendError::Interface(err.to_string())
    }
}

#[async_trait]
impl super::WireGuardBackend for KernelBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Kernel
    }

    /// Creates `interface` if absent, then fully applies `spec` (MTU, `UP`,
    /// address, private key, single peer with `ReplacePeers` and
    /// `ReplaceAllowedIps`, and optional DNS via `resolvconf`).
    async fn apply(&self, interface: &str, spec: &TunnelSpec) -> Result<(), WgBackendError> {
        let index = match get_interface_index(interface) {
            Ok(Some(idx)) => idx,
            Ok(None) | Err(NetlinkError::NotFound) => {
                create_interface(interface)?;
                get_interface_index(interface)?.ok_or_else(|| {
                    WgBackendError::Interface(format!(
                        "interface {interface:?} not found after RTM_NEWLINK"
                    ))
                })?
            }
            Err(err) => return Err(err.into()),
        };

        flush_addresses(index)?;
        set_link_mtu_and_up(index, spec.mtu)?;
        add_address(index, &spec.client_address)?;

        let family_id = lookup_wireguard_family_id()?;
        let set_msg = build_set_device_message(family_id, interface, spec);
        send_netlink_request(set_msg, NETLINK_GENERIC)?;

        if !spec.dns.is_empty() {
            configure_dns(interface, &spec.dns)?;
        }

        Ok(())
    }

    /// Reads the live device back over generic netlink and returns the first
    /// peer's stats. An absent interface or a device with no peers yet
    /// returns [`PeerStats::default`].
    async fn peer_stats(&self, interface: &str) -> Result<PeerStats, WgBackendError> {
        let family_id = match lookup_wireguard_family_id() {
            Ok(id) => id,
            Err(NetlinkError::NotFound) => return Ok(PeerStats::default()),
            Err(err) => return Err(err.into()),
        };

        let get_msg = build_get_device_message(family_id, interface);
        let responses = match send_netlink_request(get_msg, NETLINK_GENERIC) {
            Ok(res) => res,
            Err(NetlinkError::NotFound) => return Ok(PeerStats::default()),
            Err(err) => return Err(err.into()),
        };

        Ok(parse_first_peer_stats(&responses))
    }

    /// Removes `interface` via `RTM_DELLINK`. Idempotent: tearing down an
    /// already-absent interface succeeds.
    async fn teardown(&self, interface: &str) -> Result<(), WgBackendError> {
        match get_interface_index(interface) {
            Ok(None) | Err(NetlinkError::NotFound) => return Ok(()),
            Ok(Some(_)) => {}
            Err(err) => return Err(err.into()),
        }

        let del_msg = build_del_link_message(interface);
        match send_netlink_request(del_msg, NETLINK_ROUTE) {
            Ok(_) | Err(NetlinkError::NotFound) => Ok(()),
            Err(err) => Err(err.into()),
        }
    }
}

fn lookup_wireguard_family_id() -> Result<u16, NetlinkError> {
    let req = build_get_family_message(WireguardMessage::family_name());
    let responses = send_netlink_request(req, NETLINK_GENERIC)?;
    parse_family_id(&responses)
}

fn create_interface(ifname: &str) -> Result<(), NetlinkError> {
    let req = build_new_link_message(ifname);
    match send_netlink_request(req, NETLINK_ROUTE) {
        Ok(_) | Err(NetlinkError::AlreadyExists) => Ok(()),
        Err(err) => Err(err),
    }
}

fn get_interface_index(ifname: &str) -> Result<Option<u32>, NetlinkError> {
    let req = build_get_link_message(ifname);
    let responses = send_netlink_request(req, NETLINK_ROUTE)?;
    Ok(parse_link_index(&responses))
}

fn flush_addresses(index: u32) -> Result<(), NetlinkError> {
    let req = build_get_addresses_message(index);
    let responses = send_netlink_request(req, NETLINK_ROUTE)?;
    for msg in responses {
        if let NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewAddress(addr_msg)) = msg.payload
            && addr_msg.header.index == index
        {
            let del = build_del_address_message(addr_msg);
            send_netlink_request(del, NETLINK_ROUTE)?;
        }
    }
    Ok(())
}

fn set_link_mtu_and_up(index: u32, mtu: u32) -> Result<(), NetlinkError> {
    let req = build_set_link_message(index, mtu);
    send_netlink_request(req, NETLINK_ROUTE)?;
    Ok(())
}

fn add_address(index: u32, address: &IpAddrMask) -> Result<(), NetlinkError> {
    let req = build_new_address_message(index, address);
    send_netlink_request(req, NETLINK_ROUTE)?;
    Ok(())
}

fn build_get_family_message(family_name: &str) -> NetlinkMessage<GenlMessage<GenlCtrl>> {
    let mut genl = GenlMessage::from_payload(GenlCtrl {
        cmd: GenlCtrlCmd::GetFamily,
        nlas: vec![GenlCtrlAttrs::FamilyName(family_name.to_string())],
    });
    genl.finalize();
    let mut msg = NetlinkMessage::from(genl);
    msg.header.flags = NLM_F_REQUEST | NLM_F_ACK;
    msg.finalize();
    msg
}

fn parse_family_id(
    responses: &[NetlinkMessage<GenlMessage<GenlCtrl>>],
) -> Result<u16, NetlinkError> {
    for msg in responses {
        if let NetlinkPayload::InnerMessage(genl) = &msg.payload
            && genl.payload.cmd == GenlCtrlCmd::NewFamily
        {
            for attr in &genl.payload.nlas {
                if let GenlCtrlAttrs::FamilyId(id) = attr {
                    return Ok(*id);
                }
            }
            return Err(NetlinkError::MissingAttribute("CTRL_ATTR_FAMILY_ID"));
        }
    }
    Err(NetlinkError::UnexpectedPayload)
}

fn build_get_device_message(
    family_id: u16,
    ifname: &str,
) -> NetlinkMessage<GenlMessage<WireguardMessage>> {
    let mut genl = GenlMessage::from_payload(WireguardMessage {
        cmd: WireguardCmd::GetDevice,
        attributes: vec![WireguardAttribute::IfName(ifname.to_string())],
    });
    genl.set_resolved_family_id(family_id);
    genl.finalize();
    let mut msg = NetlinkMessage::from(genl);
    msg.header.flags = NLM_F_REQUEST | NLM_F_DUMP;
    msg.finalize();
    msg
}

fn build_set_device_message(
    family_id: u16,
    ifname: &str,
    spec: &TunnelSpec,
) -> NetlinkMessage<GenlMessage<WireguardMessage>> {
    let mut peer_attrs = vec![
        WireguardPeerAttribute::PublicKey(spec.peer_public_key.as_array()),
        WireguardPeerAttribute::Endpoint(spec.endpoint),
        WireguardPeerAttribute::Flags(WireguardPeerFlags::ReplaceAllowedIps),
        WireguardPeerAttribute::AllowedIps(spec.allowed_ips.iter().map(allowed_ip_nla).collect()),
    ];
    if let Some(pq_key) = &spec.pq_session_key {
        peer_attrs.push(WireguardPeerAttribute::PresharedKey(*pq_key.as_bytes()));
    }
    if let Some(keepalive) = spec.keepalive {
        let seconds = keepalive.as_secs().min(u64::from(u16::MAX)) as u16;
        peer_attrs.push(WireguardPeerAttribute::PersistentKeepalive(seconds));
    }

    let mut genl = GenlMessage::from_payload(WireguardMessage {
        cmd: WireguardCmd::SetDevice,
        attributes: vec![
            WireguardAttribute::IfName(ifname.to_string()),
            WireguardAttribute::PrivateKey(spec.private_key.as_array()),
            // 0 lets the kernel pick a random UDP source port.
            WireguardAttribute::ListenPort(0),
            WireguardAttribute::Flags(WireguardDeviceFlags::ReplacePeers),
            WireguardAttribute::Peers(vec![WireguardPeer(peer_attrs)]),
        ],
    });
    genl.set_resolved_family_id(family_id);
    genl.finalize();
    let mut msg = NetlinkMessage::from(genl);
    msg.header.flags = NLM_F_REQUEST | NLM_F_ACK;
    msg.finalize();
    msg
}

fn allowed_ip_nla(mask: &IpAddrMask) -> WireguardAllowedIp {
    let family = match mask.address {
        IpAddr::V4(_) => WireguardAddressFamily::Ipv4,
        IpAddr::V6(_) => WireguardAddressFamily::Ipv6,
    };
    WireguardAllowedIp(vec![
        WireguardAllowedIpAttr::Family(family),
        WireguardAllowedIpAttr::IpAddr(mask.address),
        WireguardAllowedIpAttr::Cidr(mask.cidr),
    ])
}

fn parse_first_peer_stats(
    responses: &[NetlinkMessage<GenlMessage<WireguardMessage>>],
) -> PeerStats {
    for msg in responses {
        if let NetlinkPayload::InnerMessage(genl) = &msg.payload {
            for attr in &genl.payload.attributes {
                if let WireguardAttribute::Peers(peers) = attr
                    && let Some(peer) = peers.first()
                {
                    let mut stats = PeerStats::default();
                    for peer_attr in &peer.0 {
                        match peer_attr {
                            WireguardPeerAttribute::LastHandshake(ts) => {
                                stats.last_handshake =
                                    normalize_never_handshaked(timespec_to_system_time(*ts));
                            }
                            WireguardPeerAttribute::RxBytes(rx) => stats.rx_bytes = *rx,
                            WireguardPeerAttribute::TxBytes(tx) => stats.tx_bytes = *tx,
                            _ => {}
                        }
                    }
                    return stats;
                }
            }
        }
    }
    PeerStats::default()
}

fn timespec_to_system_time(ts: WireguardTimeSpec) -> Option<SystemTime> {
    if ts.seconds < 0 || ts.nano_seconds < 0 {
        return None;
    }
    let secs = u64::try_from(ts.seconds).ok()?;
    let nanos = u32::try_from(ts.nano_seconds).ok()?;
    SystemTime::UNIX_EPOCH.checked_add(Duration::new(secs, nanos))
}

fn build_new_link_message(ifname: &str) -> NetlinkMessage<RouteNetlinkMessage> {
    let mut link = LinkMessage::default();
    link.header.flags = LinkFlags::Up;
    link.header.change_mask = LinkFlags::Up;
    link.attributes
        .push(LinkAttribute::IfName(ifname.to_string()));
    link.attributes
        .push(LinkAttribute::LinkInfo(vec![LinkInfo::Kind(
            InfoKind::Wireguard,
        )]));

    let mut msg = NetlinkMessage::from(RouteNetlinkMessage::NewLink(link));
    msg.header.flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;
    msg.finalize();
    msg
}

fn build_get_link_message(ifname: &str) -> NetlinkMessage<RouteNetlinkMessage> {
    let mut link = LinkMessage::default();
    link.attributes
        .push(LinkAttribute::IfName(ifname.to_string()));
    link.attributes
        .push(LinkAttribute::LinkInfo(vec![LinkInfo::Kind(
            InfoKind::Wireguard,
        )]));

    let mut msg = NetlinkMessage::from(RouteNetlinkMessage::GetLink(link));
    msg.header.flags = NLM_F_REQUEST | NLM_F_ACK;
    msg.finalize();
    msg
}

fn parse_link_index(responses: &[NetlinkMessage<RouteNetlinkMessage>]) -> Option<u32> {
    for msg in responses {
        if let NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewLink(link)) = &msg.payload {
            return Some(link.header.index);
        }
    }
    None
}

fn build_set_link_message(index: u32, mtu: u32) -> NetlinkMessage<RouteNetlinkMessage> {
    let mut link = LinkMessage::default();
    link.header.index = index;
    link.header.flags = LinkFlags::Up;
    link.header.change_mask = LinkFlags::Up;
    link.attributes.push(LinkAttribute::Mtu(mtu));

    let mut msg = NetlinkMessage::from(RouteNetlinkMessage::SetLink(link));
    msg.header.flags = NLM_F_REQUEST | NLM_F_ACK;
    msg.finalize();
    msg
}

fn build_del_link_message(ifname: &str) -> NetlinkMessage<RouteNetlinkMessage> {
    let mut link = LinkMessage::default();
    link.attributes
        .push(LinkAttribute::IfName(ifname.to_string()));
    link.attributes
        .push(LinkAttribute::LinkInfo(vec![LinkInfo::Kind(
            InfoKind::Wireguard,
        )]));

    let mut msg = NetlinkMessage::from(RouteNetlinkMessage::DelLink(link));
    msg.header.flags = NLM_F_REQUEST | NLM_F_ACK;
    msg.finalize();
    msg
}

fn build_get_addresses_message(index: u32) -> NetlinkMessage<RouteNetlinkMessage> {
    let mut addr = AddressMessage::default();
    addr.header.index = index;

    let mut msg = NetlinkMessage::from(RouteNetlinkMessage::GetAddress(addr));
    msg.header.flags = NLM_F_REQUEST | NLM_F_DUMP;
    msg.finalize();
    msg
}

fn build_del_address_message(addr: AddressMessage) -> NetlinkMessage<RouteNetlinkMessage> {
    let mut msg = NetlinkMessage::from(RouteNetlinkMessage::DelAddress(addr));
    msg.header.flags = NLM_F_REQUEST | NLM_F_ACK;
    msg.finalize();
    msg
}

fn build_new_address_message(
    index: u32,
    address: &IpAddrMask,
) -> NetlinkMessage<RouteNetlinkMessage> {
    let mut addr = AddressMessage::default();
    addr.header.family = AddressFamily::from(address.address);
    addr.header.prefix_len = address.cidr;
    addr.header.index = index;

    if address.address.is_multicast() {
        if let IpAddr::V6(v6) = address.address {
            addr.attributes.push(AddressAttribute::Multicast(v6));
        }
    } else {
        addr.attributes
            .push(AddressAttribute::Address(address.address));
        addr.attributes
            .push(AddressAttribute::Local(address.address));
        if let IpAddr::V4(bcast) = address.broadcast() {
            addr.attributes.push(AddressAttribute::Broadcast(bcast));
        }
    }

    let mut msg = NetlinkMessage::from(RouteNetlinkMessage::NewAddress(addr));
    msg.header.flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE;
    msg.finalize();
    msg
}

fn send_netlink_request<I>(
    request: NetlinkMessage<I>,
    protocol: isize,
) -> Result<Vec<NetlinkMessage<I>>, NetlinkError>
where
    I: NetlinkSerializable + NetlinkDeserializable + std::fmt::Debug,
{
    let len = request.buffer_len();
    let mut tx_buf = vec![0u8; len];
    request.serialize(&mut tx_buf);

    let mut socket = Socket::new(protocol).map_err(|err| NetlinkError::Socket(err.to_string()))?;
    socket
        .bind_auto()
        .map_err(|err| NetlinkError::Socket(err.to_string()))?;
    socket
        .connect(&SocketAddr::new(0, 0))
        .map_err(|err| NetlinkError::Socket(err.to_string()))?;

    let sent = socket
        .send(&tx_buf, 0)
        .map_err(|err| NetlinkError::Socket(err.to_string()))?;
    if sent != len {
        return Err(NetlinkError::ShortSend {
            sent,
            expected: len,
        });
    }

    let mut responses = Vec::new();
    let mut rx_buf = vec![0u8; SOCKET_BUFFER_LEN];
    loop {
        let received = socket
            .recv(&mut &mut rx_buf[..], 0)
            .map_err(|err| NetlinkError::Socket(err.to_string()))?;
        let mut offset = 0;
        while offset < received {
            let msg = NetlinkMessage::<I>::deserialize(&rx_buf[offset..received])?;
            let msg_len = msg.header.length as usize;
            match msg.payload {
                NetlinkPayload::Error(err) if err.code.is_none() => return Ok(responses),
                NetlinkPayload::Done(_) => return Ok(responses),
                NetlinkPayload::Error(err) => return Err(classify_error_message(err)),
                _ => responses.push(msg),
            }
            if msg_len == 0 || offset.saturating_add(msg_len) > received {
                break;
            }
            offset += msg_len;
        }
    }
}

fn classify_error_message(err: ErrorMessage) -> NetlinkError {
    match err.to_io().raw_os_error() {
        Some(libc::EEXIST) => NetlinkError::AlreadyExists,
        Some(libc::ENOENT | libc::ENODEV) => NetlinkError::NotFound,
        _ => NetlinkError::Payload(err),
    }
}

/// Applies `dns` as the interface's DNS servers via `resolvconf -a`.
/// Matches the previous behavior: no search domains, so `-x` is passed to
/// prefer these nameservers.
fn configure_dns(ifname: &str, dns: &[IpAddr]) -> Result<(), WgBackendError> {
    let resolved_ifname = construct_resolvconf_ifname(ifname);
    let mut child = Command::new("resolvconf")
        .args(["-a", &resolved_ifname, "-m", "0", "-x"])
        .stdin(Stdio::piped())
        .spawn()
        .map_err(|err| {
            WgBackendError::Interface(format!(
                "configure DNS: failed to execute resolvconf command: {err}"
            ))
        })?;

    if let Some(mut stdin) = child.stdin.take() {
        for entry in dns {
            writeln!(stdin, "nameserver {entry}").map_err(|err| {
                WgBackendError::Interface(format!("configure DNS: failed to write stdin: {err}"))
            })?;
        }
    }

    let status = child.wait().map_err(|err| {
        WgBackendError::Interface(format!(
            "configure DNS: failed to wait for resolvconf: {err}"
        ))
    })?;
    if !status.success() {
        return Err(WgBackendError::Interface(format!(
            "configure DNS: resolvconf exited with {status}"
        )));
    }
    Ok(())
}

/// Matches Debian `resolvconf`'s interface-order prefixing when `resolvconf`
/// is a standalone binary rather than a symlink to `resolvectl`.
fn construct_resolvconf_ifname(base_ifname: &str) -> String {
    let iface_order = Path::new(IFACE_ORDER_PATH);
    if !iface_order.exists() {
        return base_ifname.to_string();
    }
    let Some(resolvconf_path) = find_on_path("resolvconf") else {
        return base_ifname.to_string();
    };
    let Ok(metadata) = std::fs::symlink_metadata(resolvconf_path) else {
        return base_ifname.to_string();
    };
    if metadata.file_type().is_symlink() {
        return base_ifname.to_string();
    }
    let Ok(contents) = std::fs::read_to_string(iface_order) else {
        return base_ifname.to_string();
    };
    for line in contents.lines() {
        let trimmed = line.trim();
        if let Some(prefix) = trimmed.strip_suffix('*')
            && !prefix.is_empty()
            && prefix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return format!("{prefix}.{base_ifname}");
        }
    }
    base_ifname.to_string()
}

fn find_on_path(binary: &str) -> Option<std::path::PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(binary);
        if candidate.exists() {
            return Some(candidate);
        }
    }
    None
}

/// Maps the kernel's `Some(UNIX_EPOCH)` sentinel back to `None`.
///
/// The kernel's netlink reply always carries a `WGPEER_A_LAST_HANDSHAKE_TIME`
/// attribute for every peer, using an all-zero `timespec64` as its "never
/// handshaked" sentinel. Left uncorrected, [`PeerStats::last_handshake`]'s
/// documented "`None` if it never has [handshaked]" contract would be false
/// for every kernel-backed peer immediately after `apply`.
fn normalize_never_handshaked(last_handshake: Option<SystemTime>) -> Option<SystemTime> {
    if last_handshake == Some(SystemTime::UNIX_EPOCH) {
        return None;
    }
    last_handshake
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::num::NonZeroI32;

    use super::*;
    use crate::wireguard::Key;

    fn sample_spec() -> TunnelSpec {
        TunnelSpec {
            private_key: Key::new([0x11; 32]),
            client_address: "10.0.0.2/32".parse().unwrap(),
            peer_public_key: Key::new([0x22; 32]),
            endpoint: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)), 51820),
            allowed_ips: vec!["10.0.0.0/24".parse().unwrap(), "fd00::/64".parse().unwrap()],
            dns: Vec::new(),
            mtu: 1420,
            keepalive: Some(Duration::from_secs(25)),
            pq_session_key: None,
        }
    }

    fn roundtrip<I>(msg: &NetlinkMessage<I>) -> NetlinkMessage<I>
    where
        I: NetlinkSerializable + NetlinkDeserializable + std::fmt::Debug,
    {
        let mut buf = vec![0u8; msg.buffer_len()];
        msg.serialize(&mut buf);
        NetlinkMessage::<I>::deserialize(&buf).expect("roundtrip deserialize")
    }

    #[test]
    fn epoch_sentinel_normalizes_to_never_handshaked() {
        assert_eq!(
            normalize_never_handshaked(Some(SystemTime::UNIX_EPOCH)),
            None
        );
    }

    #[test]
    fn absent_value_stays_absent() {
        assert_eq!(normalize_never_handshaked(None), None);
    }

    #[test]
    fn a_real_handshake_time_passes_through_unchanged() {
        let real_handshake = SystemTime::UNIX_EPOCH + Duration::from_secs(1);
        assert_eq!(
            normalize_never_handshaked(Some(real_handshake)),
            Some(real_handshake)
        );
    }

    #[test]
    fn get_family_roundtrips_and_parses_family_id() {
        let req = build_get_family_message("wireguard");
        assert_eq!(req.header.flags, NLM_F_REQUEST | NLM_F_ACK);
        let decoded = roundtrip(&req);
        match decoded.payload {
            NetlinkPayload::InnerMessage(genl) => {
                assert_eq!(genl.payload.cmd, GenlCtrlCmd::GetFamily);
                assert!(matches!(
                    genl.payload.nlas.first(),
                    Some(GenlCtrlAttrs::FamilyName(name)) if name == "wireguard"
                ));
            }
            other => panic!("unexpected payload: {other:?}"),
        }

        let mut reply_genl = GenlMessage::from_payload(GenlCtrl {
            cmd: GenlCtrlCmd::NewFamily,
            nlas: vec![
                GenlCtrlAttrs::FamilyName("wireguard".to_string()),
                GenlCtrlAttrs::FamilyId(0x23),
            ],
        });
        reply_genl.finalize();
        let mut reply = NetlinkMessage::from(reply_genl);
        reply.finalize();
        assert_eq!(parse_family_id(&[reply]).unwrap(), 0x23);

        let missing = GenlMessage::from_payload(GenlCtrl {
            cmd: GenlCtrlCmd::NewFamily,
            nlas: vec![GenlCtrlAttrs::FamilyName("wireguard".to_string())],
        });
        let mut missing_msg = NetlinkMessage::from(missing);
        missing_msg.finalize();
        assert!(matches!(
            parse_family_id(&[missing_msg]),
            Err(NetlinkError::MissingAttribute("CTRL_ATTR_FAMILY_ID"))
        ));
    }

    #[test]
    fn get_device_roundtrips_and_parses_peer_stats() {
        let req = build_get_device_message(0x23, "wg0");
        assert_eq!(req.header.flags, NLM_F_REQUEST | NLM_F_DUMP);
        let decoded = roundtrip(&req);
        assert_eq!(decoded.header.message_type, 0x23);
        match decoded.payload {
            NetlinkPayload::InnerMessage(genl) => {
                assert_eq!(genl.payload.cmd, WireguardCmd::GetDevice);
                assert!(matches!(
                    genl.payload.attributes.first(),
                    Some(WireguardAttribute::IfName(name)) if name == "wg0"
                ));
            }
            other => panic!("unexpected payload: {other:?}"),
        }

        let mut never_genl = GenlMessage::from_payload(WireguardMessage {
            cmd: WireguardCmd::GetDevice,
            attributes: vec![WireguardAttribute::Peers(vec![WireguardPeer(vec![
                WireguardPeerAttribute::LastHandshake(WireguardTimeSpec {
                    seconds: 0,
                    nano_seconds: 0,
                }),
                WireguardPeerAttribute::RxBytes(10),
                WireguardPeerAttribute::TxBytes(20),
            ])])],
        });
        never_genl.set_resolved_family_id(0x23);
        never_genl.finalize();
        let mut never_msg = NetlinkMessage::from(never_genl);
        never_msg.finalize();
        let decoded_never = roundtrip(&never_msg);
        assert_eq!(
            parse_first_peer_stats(&[decoded_never]),
            PeerStats {
                last_handshake: None,
                rx_bytes: 10,
                tx_bytes: 20,
            }
        );

        let mut real_genl = GenlMessage::from_payload(WireguardMessage {
            cmd: WireguardCmd::GetDevice,
            attributes: vec![WireguardAttribute::Peers(vec![WireguardPeer(vec![
                WireguardPeerAttribute::LastHandshake(WireguardTimeSpec {
                    seconds: 1_700_000_000,
                    nano_seconds: 500,
                }),
                WireguardPeerAttribute::RxBytes(4096),
                WireguardPeerAttribute::TxBytes(2048),
            ])])],
        });
        real_genl.set_resolved_family_id(0x23);
        real_genl.finalize();
        let mut real_msg = NetlinkMessage::from(real_genl);
        real_msg.finalize();
        let decoded_real = roundtrip(&real_msg);
        assert_eq!(
            parse_first_peer_stats(&[decoded_real]),
            PeerStats {
                last_handshake: Some(SystemTime::UNIX_EPOCH + Duration::new(1_700_000_000, 500)),
                rx_bytes: 4096,
                tx_bytes: 2048,
            }
        );
    }

    #[test]
    fn set_device_sets_replace_flags_and_roundtrips() {
        let spec = sample_spec();
        let req = build_set_device_message(0x23, "wg0", &spec);
        assert_eq!(req.header.flags, NLM_F_REQUEST | NLM_F_ACK);
        let decoded = roundtrip(&req);
        assert_eq!(decoded.header.message_type, 0x23);

        let NetlinkPayload::InnerMessage(genl) = decoded.payload else {
            panic!("expected InnerMessage");
        };
        assert_eq!(genl.payload.cmd, WireguardCmd::SetDevice);
        assert!(
            genl.payload
                .attributes
                .contains(&WireguardAttribute::IfName("wg0".to_string()))
        );
        assert!(
            genl.payload
                .attributes
                .contains(&WireguardAttribute::PrivateKey([0x11; 32]))
        );
        assert!(
            genl.payload
                .attributes
                .contains(&WireguardAttribute::ListenPort(0))
        );
        assert!(genl.payload.attributes.contains(&WireguardAttribute::Flags(
            WireguardDeviceFlags::ReplacePeers
        )));

        let peers = genl
            .payload
            .attributes
            .iter()
            .find_map(|attr| match attr {
                WireguardAttribute::Peers(p) => Some(p),
                _ => None,
            })
            .expect("peers attr present");
        assert_eq!(peers.len(), 1);
        let peer_attrs = &peers[0].0;
        assert!(peer_attrs.contains(&WireguardPeerAttribute::PublicKey([0x22; 32])));
        assert!(peer_attrs.contains(&WireguardPeerAttribute::Endpoint(spec.endpoint)));
        assert!(peer_attrs.contains(&WireguardPeerAttribute::Flags(
            WireguardPeerFlags::ReplaceAllowedIps
        )));
        assert!(peer_attrs.contains(&WireguardPeerAttribute::PersistentKeepalive(25)));
        let allowed = peer_attrs
            .iter()
            .find_map(|attr| match attr {
                WireguardPeerAttribute::AllowedIps(ips) => Some(ips),
                _ => None,
            })
            .expect("allowed ips present");
        assert_eq!(allowed.len(), 2);
        assert!(
            !peer_attrs
                .iter()
                .any(|attr| matches!(attr, WireguardPeerAttribute::PresharedKey(_))),
            "classical spec must not attach PresharedKey"
        );
    }

    #[test]
    fn set_device_attaches_pq_session_key_and_roundtrips() {
        use crate::wireguard::pq::{MlKemExchange, encapsulate_for_test};

        let mut spec = sample_spec();
        let client_pk = spec.private_key.public_key();
        let exchange = MlKemExchange::generate().unwrap();
        let (ct_b64, expected_key) = encapsulate_for_test(
            exchange.public_key_base64(),
            &client_pk,
            &spec.peer_public_key,
        );
        let derived = exchange
            .decapsulate(&ct_b64, &client_pk, &spec.peer_public_key)
            .unwrap();
        assert_eq!(derived, expected_key);
        let expected_bytes = *expected_key.as_bytes();
        spec.pq_session_key = Some(derived);

        let req = build_set_device_message(0x23, "wg0", &spec);
        let decoded = roundtrip(&req);
        let NetlinkPayload::InnerMessage(genl) = decoded.payload else {
            panic!("expected InnerMessage");
        };
        let peers = genl
            .payload
            .attributes
            .iter()
            .find_map(|attr| match attr {
                WireguardAttribute::Peers(p) => Some(p),
                _ => None,
            })
            .expect("peers attr present");
        assert!(
            peers[0]
                .0
                .contains(&WireguardPeerAttribute::PresharedKey(expected_bytes)),
            "PQ session key must roundtrip through WGPEER_A_PRESHARED_KEY"
        );
    }

    #[test]
    fn route_link_and_address_messages_roundtrip() {
        let new_link = build_new_link_message("wg0");
        assert_eq!(
            new_link.header.flags,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL
        );
        let decoded_new = roundtrip(&new_link);
        match decoded_new.payload {
            NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewLink(link)) => {
                assert!(link.header.flags.contains(LinkFlags::Up));
                assert!(
                    link.attributes
                        .contains(&LinkAttribute::IfName("wg0".to_string()))
                );
                assert!(
                    link.attributes
                        .contains(&LinkAttribute::LinkInfo(vec![LinkInfo::Kind(
                            InfoKind::Wireguard
                        )]))
                );
            }
            other => panic!("unexpected NewLink payload: {other:?}"),
        }

        let set_link = build_set_link_message(7, 1420);
        let decoded_set = roundtrip(&set_link);
        match decoded_set.payload {
            NetlinkPayload::InnerMessage(RouteNetlinkMessage::SetLink(link)) => {
                assert_eq!(link.header.index, 7);
                assert!(link.header.flags.contains(LinkFlags::Up));
                assert!(link.attributes.contains(&LinkAttribute::Mtu(1420)));
            }
            other => panic!("unexpected SetLink payload: {other:?}"),
        }

        let v4_mask: IpAddrMask = "10.0.0.2/24".parse().unwrap();
        let new_v4 = build_new_address_message(7, &v4_mask);
        let decoded_v4 = roundtrip(&new_v4);
        match decoded_v4.payload {
            NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewAddress(addr)) => {
                assert_eq!(addr.header.index, 7);
                assert_eq!(addr.header.prefix_len, 24);
                assert_eq!(addr.header.family, AddressFamily::Inet);
                assert!(
                    addr.attributes
                        .contains(&AddressAttribute::Address(v4_mask.address))
                );
                assert!(
                    addr.attributes
                        .contains(&AddressAttribute::Local(v4_mask.address))
                );
                assert!(
                    addr.attributes
                        .contains(&AddressAttribute::Broadcast(Ipv4Addr::new(10, 0, 0, 255)))
                );
            }
            other => panic!("unexpected NewAddress v4 payload: {other:?}"),
        }

        let v6_mask: IpAddrMask = "fd00::2/64".parse().unwrap();
        let new_v6 = build_new_address_message(7, &v6_mask);
        let decoded_v6 = roundtrip(&new_v6);
        match decoded_v6.payload {
            NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewAddress(addr)) => {
                assert_eq!(addr.header.index, 7);
                assert_eq!(addr.header.prefix_len, 64);
                assert_eq!(addr.header.family, AddressFamily::Inet6);
                assert!(
                    addr.attributes
                        .contains(&AddressAttribute::Address(IpAddr::V6(Ipv6Addr::new(
                            0xfd00, 0, 0, 0, 0, 0, 0, 2
                        ))))
                );
            }
            other => panic!("unexpected NewAddress v6 payload: {other:?}"),
        }

        let del_link = build_del_link_message("wg0");
        let decoded_del = roundtrip(&del_link);
        assert!(matches!(
            decoded_del.payload,
            NetlinkPayload::InnerMessage(RouteNetlinkMessage::DelLink(_))
        ));
    }

    #[test]
    fn classify_error_message_maps_common_errnos() {
        let mut eexist = ErrorMessage::default();
        eexist.code = NonZeroI32::new(-libc::EEXIST);
        assert!(matches!(
            classify_error_message(eexist),
            NetlinkError::AlreadyExists
        ));

        let mut enoent = ErrorMessage::default();
        enoent.code = NonZeroI32::new(-libc::ENOENT);
        assert!(matches!(
            classify_error_message(enoent),
            NetlinkError::NotFound
        ));

        let mut enodev = ErrorMessage::default();
        enodev.code = NonZeroI32::new(-libc::ENODEV);
        assert!(matches!(
            classify_error_message(enodev),
            NetlinkError::NotFound
        ));

        let mut eperm = ErrorMessage::default();
        eperm.code = NonZeroI32::new(-libc::EPERM);
        assert!(matches!(
            classify_error_message(eperm),
            NetlinkError::Payload(_)
        ));
    }

    #[test]
    fn negative_timespec_maps_to_none() {
        assert_eq!(
            timespec_to_system_time(WireguardTimeSpec {
                seconds: -1,
                nano_seconds: 0
            }),
            None
        );
    }
}
