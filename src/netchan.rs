//! Sequenced packets, fragments and fragment acknowledgements.
//!
//! Translated messages change size, so fragments can't be passed through one by one.
//! The bridge reassembles each message, translates it, and splits it again.

use crate::{msg::{Reader, Writer}, Error, Platform, Result};

pub const FRAGMENT: usize = 0x4D0;
const FRAGMENTED: u32 = 0x8000_0000;
const RELIABLE: u32 = 0x4000_0000;
const ACK: u32 = 0x2000_0000;
const SEQ: u32 = 0x1FFF_FFFF;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fragment {
    pub seq: u32,
    pub reliable: bool,
    pub index: u8,
    pub last: u8,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ack {
    pub seq: u32,
    pub index: u8,
    pub last: u8,
    pub len: u16,
    pub mask: [u32; 4],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Starts with FF FF FF FF; holds what follows.
    Oob(Vec<u8>),
    Message { seq: u32, data: Vec<u8> },
    Fragment(Fragment),
    Ack(Ack),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Packet {
    /// Only PC clients send this. Hosts and the 360 never do.
    pub qport: Option<u16>,
    pub kind: Kind,
}

impl Packet {
    pub fn parse(data: &[u8], p: Platform, from_client: bool) -> Result<Self> {
        let mut r = Reader::new(data, p);
        let head = r.u32()?;
        if head == u32::MAX {
            return Ok(Packet { qport: None, kind: Kind::Oob(r.rest().to_vec()) });
        }
        let qport = if p == Platform::Pc && from_client { Some(r.u16()?) } else { None };
        if head & FRAGMENTED == 0 {
            return Ok(Packet { qport, kind: Kind::Message { seq: head, data: r.rest().to_vec() } });
        }
        let seq = head & SEQ;
        let (index, last, size, len) = (r.u8()?, r.u8()?, r.u16()?, r.u16()?);
        if size as usize != FRAGMENT {
            return Err(Error::Malformed(format!("fragment size {size}")));
        }
        if last > 127 || index > last {
            return Err(Error::Malformed(format!("fragment {index} of {last}")));
        }
        let kind = if head & ACK != 0 {
            Kind::Ack(Ack { seq, index, last, len, mask: [r.u32()?, r.u32()?, r.u32()?, r.u32()?] })
        } else {
            let data = r.rest().to_vec();
            if data.len() != len as usize || data.len() > FRAGMENT || (index < last && data.len() != FRAGMENT) {
                return Err(Error::Malformed("fragment length".into()));
            }
            Kind::Fragment(Fragment { seq, reliable: head & RELIABLE != 0, index, last, data })
        };
        Ok(Packet { qport, kind })
    }

    pub fn build(&self, p: Platform) -> Vec<u8> {
        let mut w = Writer::new(p);
        let head = |w: &mut Writer, v: u32| {
            w.u32(v);
            if let (Platform::Pc, Some(q)) = (p, self.qport) {
                w.u16(q);
            }
        };
        match &self.kind {
            Kind::Oob(d) => {
                w.u32(u32::MAX);
                w.bytes(d);
            }
            Kind::Message { seq, data } => {
                head(&mut w, *seq);
                w.bytes(data);
            }
            Kind::Fragment(f) => {
                head(&mut w, f.seq | FRAGMENTED | if f.reliable { RELIABLE } else { 0 });
                w.u8(f.index);
                w.u8(f.last);
                w.u16(FRAGMENT as u16);
                w.u16(f.data.len() as u16);
                w.bytes(&f.data);
            }
            Kind::Ack(a) => {
                head(&mut w, a.seq | FRAGMENTED | ACK);
                w.u8(a.index);
                w.u8(a.last);
                w.u16(FRAGMENT as u16);
                w.u16(a.len);
                a.mask.iter().for_each(|&m| w.u32(m));
            }
        }
        w.finish()
    }
}

/// Splits a message for sending. Messages under one fragment go out whole.
pub fn split(seq: u32, data: &[u8], reliable: bool) -> Result<Vec<Kind>> {
    if data.len() < FRAGMENT {
        return Ok(vec![Kind::Message { seq, data: data.to_vec() }]);
    }
    let n = data.len().div_ceil(FRAGMENT);
    if n > 128 {
        return Err(Error::Malformed("message too large to send".into()));
    }
    Ok(data
        .chunks(FRAGMENT)
        .enumerate()
        .map(|(i, c)| {
            Kind::Fragment(Fragment { seq, reliable, index: i as u8, last: n as u8 - 1, data: c.to_vec() })
        })
        .collect())
}

/// Rebuilds messages from fragments and answers the reliable ones.
#[derive(Default)]
pub struct Assembler {
    done: u32,
    seq: u32,
    mask: [u32; 4],
    parts: Vec<Option<Vec<u8>>>,
}

impl Assembler {
    /// Notes a whole message. False means it is a repeat or out of date.
    pub fn accept(&mut self, seq: u32) -> bool {
        let fresh = seq > self.done;
        if fresh {
            self.done = seq;
        }
        fresh
    }

    /// Returns the acknowledgement to send back, if one is due, and the message once complete.
    pub fn push(&mut self, f: Fragment) -> (Option<Ack>, Option<Vec<u8>>) {
        let ack = |mask| {
            f.reliable.then(|| Ack { seq: f.seq, index: f.index, last: f.last, len: f.data.len() as u16, mask })
        };
        if f.seq <= self.done {
            // Finished already, but the sender missed our last acknowledgement.
            return (if f.seq == self.done { ack([u32::MAX; 4]) } else { None }, None);
        }
        if f.seq < self.seq {
            return (None, None);
        }
        if f.seq > self.seq || self.parts.len() != f.last as usize + 1 {
            self.seq = f.seq;
            self.mask = [0; 4];
            self.parts = vec![None; f.last as usize + 1];
        }
        self.mask[f.index as usize >> 5] |= 1 << (f.index & 31);
        let ack = ack(self.mask);
        self.parts[f.index as usize] = Some(f.data);
        if self.parts.iter().any(Option::is_none) {
            return (ack, None);
        }
        self.done = self.seq;
        (ack, Some(self.parts.drain(..).flatten().flatten().collect()))
    }
}

/// Reliable fragments waiting for the receiver to acknowledge them.
#[derive(Default)]
pub struct Resender {
    seq: u32,
    waiting: Vec<Fragment>,
}

impl Resender {
    pub fn track(&mut self, kinds: &[Kind]) {
        let frags: Vec<_> = kinds
            .iter()
            .filter_map(|k| match k {
                Kind::Fragment(f) if f.reliable => Some(f.clone()),
                _ => None,
            })
            .collect();
        if let Some(f) = frags.first() {
            self.seq = f.seq;
            self.waiting = frags;
        }
    }
    pub fn acked(&mut self, a: &Ack) {
        if a.seq == self.seq {
            self.waiting.retain(|f| a.mask[f.index as usize >> 5] >> (f.index & 31) & 1 == 0);
        }
    }
    /// Fragments to send again. Call on a timer.
    pub fn due(&self) -> Vec<Kind> {
        self.waiting.iter().take(8).cloned().map(Kind::Fragment).collect()
    }
}
