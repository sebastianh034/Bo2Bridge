//! The few bytes each platform wraps around a game packet.
//!
//! PC:   u16 id, u8 route, packet, u16 checksum      (little-endian)
//! 360:  u16 length, u16 id, u8 route, packet        (big-endian)
//!
//! On PC this sits INSIDE Demonware's encrypted socket layer, so these bytes are only
//! visible to a hook in the game, not to a packet capture.

use crate::{crc::packet_checksum, msg::{Reader, Writer}, Error, Platform, Result};

pub const SERVER_ID: u16 = 0x457;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    pub id: u16,
    /// High nibble: destination endpoint. Low nibble: source. 0-3 are clients, 4 is the host.
    pub route: u8,
    pub packet: Vec<u8>,
}

impl Envelope {
    pub fn parse(data: &[u8], p: Platform) -> Result<Self> {
        let mut body = data;
        if p == Platform::Pc {
            let (rest, sum) = data.split_at_checked(data.len().wrapping_sub(2)).ok_or(Error::Truncated)?;
            if rest.len() < 3 {
                return Err(Error::Truncated);
            }
            if u16::from_le_bytes([sum[0], sum[1]]) != packet_checksum(&rest[3..]) {
                return Err(Error::Malformed("bad packet checksum".into()));
            }
            body = rest;
        }
        let mut r = Reader::new(body, p);
        if p == Platform::Xbox {
            let len = r.u16()? as usize;
            if len != 0 && len != r.remaining() {
                return Err(Error::Malformed(format!("length says {len}, packet has {}", r.remaining())));
            }
        }
        let (id, route) = (r.u16()?, r.u8()?);
        if route & 15 > 4 || route >> 4 > 4 {
            return Err(Error::Malformed(format!("bad route {route:#04x}")));
        }
        Ok(Envelope { id, route, packet: r.rest().to_vec() })
    }

    pub fn build(&self, p: Platform) -> Vec<u8> {
        let mut w = Writer::new(p);
        if p == Platform::Xbox {
            w.u16(self.packet.len() as u16 + 3);
        }
        w.u16(self.id);
        w.u8(self.route);
        w.bytes(&self.packet);
        if p == Platform::Pc {
            w.u16(packet_checksum(&self.packet));
        }
        w.finish()
    }
}
