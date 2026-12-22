//! Pulls UDP payloads out of a Wireshark capture (.pcap or .pcapng).

use crate::{Error, Result};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Udp {
    pub src: String,
    pub dst: String,
    pub data: Vec<u8>,
}

pub fn read(file: &[u8]) -> Result<Vec<Udp>> {
    let u32at = |b: &[u8], i: usize, big: bool| -> Option<u32> {
        let v = b.get(i..i + 4)?.try_into().ok()?;
        Some(if big { u32::from_be_bytes(v) } else { u32::from_le_bytes(v) })
    };
    let magic = file.get(..4).ok_or(Error::Truncated)?;
    let mut out = Vec::new();
    if magic == [0x0A, 0x0D, 0x0D, 0x0A] {
        let (mut at, mut big, mut links) = (0, false, Vec::new());
        while at + 12 <= file.len() {
            if file[at..at + 4] == *magic {
                big = file[at + 8] == 0x1A;
                links.clear();
            }
            let (Some(kind), Some(len)) = (u32at(file, at, big), u32at(file, at + 4, big)) else { break };
            let len = len as usize;
            if len < 12 || len > file.len() - at {
                break;
            }
            let block = &file[at + 8..at + len - 4];
            match kind {
                1 if block.len() >= 2 => links.push(if big { block[1] } else { block[0] } as u32),
                6 => {
                    let iface = u32at(block, 0, big).unwrap_or(0) as usize;
                    let cap = u32at(block, 12, big).unwrap_or(0) as usize;
                    if let (Some(&link), Some(frame)) = (links.get(iface), block.get(20..20 + cap)) {
                        out.extend(udp(frame, link));
                    }
                }
                _ => {}
            }
            at += len;
        }
        return Ok(out);
    }
    let big = match magic {
        [0xD4, 0xC3, 0xB2, 0xA1] | [0x4D, 0x3C, 0xB2, 0xA1] => false,
        [0xA1, 0xB2, 0xC3, 0xD4] | [0xA1, 0xB2, 0x3C, 0x4D] => true,
        _ => return Err(Error::Malformed("not a .pcap or .pcapng file".into())),
    };
    let link = u32at(file, 20, big).ok_or(Error::Truncated)?;
    let mut at = 24;
    while let Some(cap) = u32at(file, at + 8, big) {
        let Some(frame) = file.get(at + 16..at + 16 + cap as usize) else { break };
        out.extend(udp(frame, link));
        at += 16 + cap as usize;
    }
    Ok(out)
}

fn udp(frame: &[u8], link: u32) -> Option<Udp> {
    let ip = match link {
        1 => match frame.get(12..14)? {
            [0x08, 0x00] => frame.get(14..)?,
            [0x81, 0x00] if frame.get(16..18)? == [0x08, 0x00] => frame.get(18..)?,
            _ => return None,
        },
        0 => frame.get(4..)?, // loopback
        101 | 12 => frame,
        113 => frame.get(16..)?,
        _ => return None,
    };
    let head = (*ip.first()? & 15) as usize * 4;
    if ip[0] >> 4 != 4 || *ip.get(9)? != 17 {
        return None;
    }
    let u = ip.get(head..)?;
    let port = |i: usize| Some(u16::from_be_bytes(u.get(i..i + 2)?.try_into().ok()?));
    let addr = |i: usize, p: u16| format!("{}.{}.{}.{}:{p}", ip[i], ip[i + 1], ip[i + 2], ip[i + 3]);
    let len = port(4)? as usize;
    if ip.len() < 20 || len < 8 {
        return None;
    }
    Some(Udp { src: addr(12, port(0)?), dst: addr(16, port(2)?), data: u.get(8..len)?.to_vec() })
}
