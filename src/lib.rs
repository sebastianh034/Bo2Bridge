//! Translates Black Ops 2 network messages between PC clients and an Xbox 360 host.
//!
//! Layers, outside in:
//! `envelope` -> `netchan` (or `oob`) -> `compress` -> `client_msg` / `server_msg`.

pub mod bridge;
pub mod client_msg;
pub mod compress;
pub mod crc;
pub mod envelope;
pub mod huffman;
pub mod msg;
pub mod netchan;
pub mod oob;
pub mod pcap;
pub mod scan;
pub mod server_msg;

use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Platform {
    /// Steam and Microsoft Store builds. Little-endian on the wire.
    Pc,
    /// Xbox 360 builds. Big-endian on the wire.
    Xbox,
}

impl Platform {
    pub fn big_endian(self) -> bool {
        self == Platform::Xbox
    }
    pub fn other(self) -> Platform {
        match self {
            Platform::Pc => Platform::Xbox,
            Platform::Xbox => Platform::Pc,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// Ran past the end of a packet.
    Truncated,
    /// The bytes don't follow the format.
    Malformed(String),
    /// Valid, but this version can't translate it yet.
    Unsupported(String),
}

pub type Result<T> = std::result::Result<T, Error>;

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Truncated => write!(f, "packet ended early"),
            Error::Malformed(s) => write!(f, "malformed: {s}"),
            Error::Unsupported(s) => write!(f, "not translated yet: {s}"),
        }
    }
}
impl std::error::Error for Error {}

/// PC protocol, final Steam (2015) and Microsoft Store builds.
pub const PROTOCOL_PC: u32 = 0x82B;
/// Xbox 360 protocol in the September 2013 build. NOT confirmed for TU18: capture a join to check.
pub const PROTOCOL_XBOX_2013: u32 = 0x829;
