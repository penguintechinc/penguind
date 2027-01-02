//! WireGuard value types shared by both the kernel and userspace backends.
//!
//! Replaces the `Key` and `IpAddrMask` types previously re-exported from
//! `defguard_wireguard_rs`, keeping zero `unsafe` code and reusing
//! `gotatun_crypto::x25519` (backed by `x25519-dalek`) and `base64`.

use std::error::Error;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use gotatun_crypto::x25519::{PublicKey, StaticSecret};

/// Length of a WireGuard Curve25519 key in bytes.
pub const KEY_LEN: usize = 32;

/// Error returned when decoding a [`Key`] from hex, base64, or raw bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyParseError {
    /// Decoded byte length was not [`KEY_LEN`].
    InvalidLength(usize),
    /// Hex string contained a non-hex ASCII byte at `index`.
    InvalidHexByte { index: usize, byte: u8 },
    /// Base64 decoding failed.
    InvalidBase64(String),
}

impl fmt::Display for KeyParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyParseError::InvalidLength(len) => {
                write!(f, "invalid WireGuard key length {len}, expected {KEY_LEN}")
            }
            KeyParseError::InvalidHexByte { index, byte } => {
                write!(f, "invalid hex byte 0x{byte:02x} at index {index}")
            }
            KeyParseError::InvalidBase64(err) => write!(f, "invalid base64 key: {err}"),
        }
    }
}

impl Error for KeyParseError {}

/// WireGuard 32-byte Curve25519 key.
#[derive(Clone, Default, PartialEq, Eq, Hash)]
pub struct Key([u8; KEY_LEN]);

impl Key {
    /// Wraps raw key bytes.
    #[allow(dead_code)]
    #[must_use]
    pub fn new(buf: [u8; KEY_LEN]) -> Self {
        Self(buf)
    }

    /// Returns a copy of the underlying 32-byte array.
    #[must_use]
    pub fn as_array(&self) -> [u8; KEY_LEN] {
        self.0
    }

    /// Borrows the underlying key bytes.
    #[allow(dead_code)]
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        self.0.as_slice()
    }

    /// Encodes the key as 64 lowercase hexadecimal characters.
    #[must_use]
    pub fn to_lower_hex(&self) -> String {
        let mut hex = String::with_capacity(KEY_LEN * 2);
        for byte in self.0 {
            hex.push(nibble_to_lower_hex(byte >> 4));
            hex.push(nibble_to_lower_hex(byte & 0x0f));
        }
        hex
    }

    /// Decodes a key from 64 hexadecimal ASCII characters.
    pub fn decode<T: AsRef<[u8]>>(hex: T) -> Result<Self, KeyParseError> {
        let raw = hex.as_ref();
        if raw.len() != KEY_LEN * 2 {
            return Err(KeyParseError::InvalidLength(raw.len()));
        }
        let mut out = [0u8; KEY_LEN];
        for (index, pair) in raw.chunks_exact(2).enumerate() {
            let high = hex_value(pair[0]).ok_or(KeyParseError::InvalidHexByte {
                index: index * 2,
                byte: pair[0],
            })?;
            let low = hex_value(pair[1]).ok_or(KeyParseError::InvalidHexByte {
                index: index * 2 + 1,
                byte: pair[1],
            })?;
            out[index] = (high << 4) | low;
        }
        Ok(Self(out))
    }

    /// Generates a fresh WireGuard private key using the OS CSPRNG.
    #[must_use]
    pub fn generate() -> Self {
        Self(StaticSecret::random().to_bytes())
    }

    /// Derives the corresponding public key from this private key.
    #[must_use]
    pub fn public_key(&self) -> Self {
        let secret = StaticSecret::from(self.0);
        Self(PublicKey::from(&secret).to_bytes())
    }
}

impl TryFrom<&str> for Key {
    type Error = KeyParseError;

    /// Parses a key from either 64-character hex or standard base64.
    fn try_from(value: &str) -> Result<Self, Self::Error> {
        if value.len() == KEY_LEN * 2 {
            Key::decode(value)
        } else {
            let decoded = BASE64_STANDARD
                .decode(value)
                .map_err(|err| KeyParseError::InvalidBase64(err.to_string()))?;
            Key::try_from(decoded.as_slice())
        }
    }
}

impl TryFrom<&[u8]> for Key {
    type Error = KeyParseError;

    fn try_from(value: &[u8]) -> Result<Self, Self::Error> {
        let buf: [u8; KEY_LEN] = value
            .try_into()
            .map_err(|_| KeyParseError::InvalidLength(value.len()))?;
        Ok(Self(buf))
    }
}

impl FromStr for Key {
    type Err = KeyParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        value.try_into()
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_lower_hex())
    }
}

impl fmt::Display for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&BASE64_STANDARD.encode(self.0))
    }
}

fn nibble_to_lower_hex(nibble: u8) -> char {
    match nibble {
        0..=9 => (b'0' + nibble) as char,
        _ => (b'a' + (nibble - 10)) as char,
    }
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Error returned when parsing an [`IpAddrMask`] string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpAddrParseError;

impl fmt::Display for IpAddrParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IP address/mask parse error")
    }
}

impl Error for IpAddrParseError {}

/// An IPv4 or IPv6 address paired with its CIDR prefix length.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct IpAddrMask {
    /// Host or network IP address.
    pub address: IpAddr,
    /// Prefix length (`0..=32` for IPv4, `0..=128` for IPv6).
    pub cidr: u8,
}

impl IpAddrMask {
    /// Constructs a new address/prefix pair.
    #[allow(dead_code)]
    #[must_use]
    pub fn new(address: IpAddr, cidr: u8) -> Self {
        Self { address, cidr }
    }

    /// Constructs a host route (`/32` for IPv4, `/128` for IPv6).
    #[must_use]
    pub fn host(address: IpAddr) -> Self {
        let cidr = max_cidr(address);
        Self { address, cidr }
    }

    /// Returns the broadcast address for IPv4 (or highest address in prefix for IPv6).
    #[must_use]
    pub fn broadcast(&self) -> IpAddr {
        match self.address {
            IpAddr::V4(ip) => {
                let host_bits = if self.cidr >= 32 {
                    0
                } else {
                    u32::MAX >> self.cidr
                };
                IpAddr::V4(Ipv4Addr::from(u32::from(ip) | host_bits))
            }
            IpAddr::V6(ip) => {
                let host_bits = if self.cidr >= 128 {
                    0
                } else {
                    u128::MAX >> self.cidr
                };
                IpAddr::V6(Ipv6Addr::from(u128::from(ip) | host_bits))
            }
        }
    }

    /// Returns the subnet mask corresponding to `self.cidr`.
    #[allow(dead_code)]
    #[must_use]
    pub fn mask(&self) -> IpAddr {
        match self.address {
            IpAddr::V4(_) => {
                let mask = if self.cidr == 0 {
                    0
                } else {
                    u32::MAX << (32 - self.cidr.min(32))
                };
                IpAddr::V4(Ipv4Addr::from(mask))
            }
            IpAddr::V6(_) => {
                let mask = if self.cidr == 0 {
                    0
                } else {
                    u128::MAX << (128 - self.cidr.min(128))
                };
                IpAddr::V6(Ipv6Addr::from(mask))
            }
        }
    }

    /// Returns `true` when the prefix identifies a single host address.
    #[allow(dead_code)]
    #[must_use]
    pub fn is_host(&self) -> bool {
        self.cidr == max_cidr(self.address)
    }
}

impl fmt::Display for IpAddrMask {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.address, self.cidr)
    }
}

impl FromStr for IpAddrMask {
    type Err = IpAddrParseError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        if let Some((ip_part, cidr_part)) = raw.split_once('/') {
            let address: IpAddr = ip_part.parse().map_err(|_| IpAddrParseError)?;
            let cidr: u8 = cidr_part.parse().map_err(|_| IpAddrParseError)?;
            if cidr > max_cidr(address) {
                return Err(IpAddrParseError);
            }
            Ok(Self { address, cidr })
        } else {
            let address: IpAddr = raw.parse().map_err(|_| IpAddrParseError)?;
            Ok(Self::host(address))
        }
    }
}

fn max_cidr(address: IpAddr) -> u8 {
    match address {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY_B64: &str = "AAECAwQFBgcICQoLDA0OD/Dh0sO0pZaHeGlaSzwtHg8=";
    const KEY_HEX: &str = "000102030405060708090a0b0c0d0e0ff0e1d2c3b4a5968778695a4b3c2d1e0f";
    const KEY_BYTES: [u8; KEY_LEN] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87, 0x78, 0x69, 0x5a, 0x4b, 0x3c, 0x2d,
        0x1e, 0x0f,
    ];

    #[test]
    fn key_decodes_hex_and_base64_identically() {
        let from_hex = Key::decode(KEY_HEX).unwrap();
        let from_b64: Key = KEY_B64.try_into().unwrap();
        let from_str: Key = KEY_B64.parse().unwrap();
        let from_hex_str: Key = KEY_HEX.to_ascii_uppercase().as_str().try_into().unwrap();

        assert_eq!(from_hex.as_array(), KEY_BYTES);
        assert_eq!(from_hex.as_slice(), &KEY_BYTES);
        assert_eq!(from_hex, from_b64);
        assert_eq!(from_b64, from_str);
        assert_eq!(from_hex, from_hex_str);
        assert_eq!(from_hex.to_lower_hex(), KEY_HEX);
        assert_eq!(format!("{from_hex:?}"), KEY_HEX);
        assert_eq!(from_hex.to_string(), KEY_B64);
    }

    #[test]
    fn key_rejects_invalid_inputs() {
        assert!(matches!(
            Key::decode("abcd"),
            Err(KeyParseError::InvalidLength(4))
        ));
        let mut bad_hex = KEY_HEX.to_string();
        bad_hex.replace_range(2..3, "z");
        assert!(matches!(
            Key::decode(&bad_hex),
            Err(KeyParseError::InvalidHexByte {
                index: 2,
                byte: b'z'
            })
        ));
        assert!(matches!(
            Key::try_from("not!valid!base64"),
            Err(KeyParseError::InvalidBase64(_))
        ));
        assert!(matches!(
            Key::try_from("AQID"),
            Err(KeyParseError::InvalidLength(3))
        ));
        assert!(matches!(
            Key::try_from([0u8; 31].as_slice()),
            Err(KeyParseError::InvalidLength(31))
        ));
    }

    #[test]
    fn key_generate_and_public_key_are_deterministic_and_distinct() {
        let priv_key = Key::generate();
        let pub_a = priv_key.public_key();
        let pub_b = priv_key.public_key();
        assert_eq!(pub_a, pub_b);
        assert_ne!(priv_key, pub_a);
        assert_ne!(priv_key, Key::default());
    }

    #[test]
    fn ip_addr_mask_parses_v4_and_v6_and_rejects_out_of_range() {
        let v4: IpAddrMask = "192.168.0.1/24".parse().unwrap();
        assert_eq!(v4.address, IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1)));
        assert_eq!(v4.cidr, 24);
        assert_eq!(v4.to_string(), "192.168.0.1/24");
        assert!(!v4.is_host());

        let v4_host: IpAddrMask = "10.0.0.2".parse().unwrap();
        assert_eq!(v4_host.cidr, 32);
        assert!(v4_host.is_host());

        let v6: IpAddrMask = "2001:db8::1/64".parse().unwrap();
        assert_eq!(v6.cidr, 64);
        assert!(!v6.is_host());

        let v6_host: IpAddrMask = "::1".parse().unwrap();
        assert_eq!(v6_host.cidr, 128);
        assert!(v6_host.is_host());

        assert_eq!(
            "192.168.0.1/33".parse::<IpAddrMask>(),
            Err(IpAddrParseError)
        );
        assert_eq!(
            "2001:db8::1/129".parse::<IpAddrMask>(),
            Err(IpAddrParseError)
        );
        assert_eq!("999.0.0.1/24".parse::<IpAddrMask>(), Err(IpAddrParseError));
        assert_eq!("10.0.0.0/abc".parse::<IpAddrMask>(), Err(IpAddrParseError));
    }

    #[test]
    fn ip_addr_mask_broadcast_and_mask_match_prefix() {
        let v4: IpAddrMask = "192.168.0.1/24".parse().unwrap();
        assert_eq!(v4.broadcast(), IpAddr::V4(Ipv4Addr::new(192, 168, 0, 255)));
        assert_eq!(v4.mask(), IpAddr::V4(Ipv4Addr::new(255, 255, 255, 0)));

        let v4_zero: IpAddrMask = "0.0.0.0/0".parse().unwrap();
        assert_eq!(
            v4_zero.broadcast(),
            IpAddr::V4(Ipv4Addr::new(255, 255, 255, 255))
        );
        assert_eq!(v4_zero.mask(), IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)));

        let v4_host: IpAddrMask = "10.0.0.2/32".parse().unwrap();
        assert_eq!(v4_host.broadcast(), IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
        assert_eq!(
            v4_host.mask(),
            IpAddr::V4(Ipv4Addr::new(255, 255, 255, 255))
        );

        let v6: IpAddrMask = "2001:db8::1428:57ab/96".parse().unwrap();
        assert_eq!(
            v6.broadcast(),
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0xffff, 0xffff))
        );
        assert_eq!(
            v6.mask(),
            IpAddr::V6(Ipv6Addr::new(
                0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0, 0
            ))
        );

        let v6_zero: IpAddrMask = "::/0".parse().unwrap();
        assert_eq!(v6_zero.mask(), IpAddr::V6(Ipv6Addr::UNSPECIFIED));
    }
}
