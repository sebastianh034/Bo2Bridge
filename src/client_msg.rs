//! Client to host messages: acknowledgements, text commands and player input.

use crate::{msg::{Reader, Writer}, Error, Platform, Result};

/// serverId byte + two acknowledgement numbers, sent uncompressed.
pub const HEADER: usize = 9;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub server_id: u8,
    pub message_ack: u32,
    pub command_ack: u32,
}

impl Header {
    pub fn read(r: &mut Reader) -> Result<Self> {
        Ok(Header { server_id: r.u8()?, message_ack: r.u32()?, command_ack: r.u32()? })
    }
    pub fn write(&self, w: &mut Writer) {
        w.u8(self.server_id);
        w.u32(self.message_ack);
        w.u32(self.command_ack);
    }
}

/// Input is XORed with a key both sides can work out: the map's checksum feed, the
/// acknowledged message, and the text of the acknowledged host command.
pub fn input_key(checksum_feed: u32, message_ack: u32, command: &[u8]) -> u32 {
    checksum_feed ^ message_ack ^ hash_command(command)
}

/// The game's `Com_HashKey` over at most 32 characters.
pub fn hash_command(s: &[u8]) -> u32 {
    let h = s.iter().take(32).take_while(|&&c| c != 0).enumerate().fold(0u32, |h, (i, &c)| {
        h.wrapping_add((i as u32 + 119).wrapping_mul(c as i8 as i32 as u32))
    });
    let x = ((h as i32 >> 10) as u32 ^ h) as i32;
    (x >> 10) as u32 ^ h
}

/// The parts of an input command that decide how the next one is laid out.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Input {
    pub time: u32,
    pub buttons: [u32; 2],
}

/// Translates a decompressed client message body. `key` is only needed for input, so
/// a message holding just text commands works without one.
/// Returns the new body and the text commands it carried.
pub fn translate(body: &[u8], from: Platform, key: Option<u32>) -> Result<(Vec<u8>, Vec<Vec<u8>>)> {
    let (mut r, mut w) = (Reader::new(body, from), Writer::new(from.other()));
    let mut texts = Vec::new();
    loop {
        let op = r.bits(3)?;
        w.bits(op, 3);
        match op {
            2 => {
                w.u32(r.u32()?);
                let s = r.string()?;
                w.string(&s);
                texts.push(s);
            }
            0 | 1 => {
                let key = key.ok_or_else(|| {
                    Error::Unsupported("player input before the map's checksum feed is known".into())
                })?;
                movement(&mut r, &mut w, key, from)?;
                let end = r.bits(3)?;
                if end != 3 {
                    return Err(Error::Malformed(format!("marker {end} after input; wrong key?")));
                }
                w.bits(3, 3);
                return Ok((w.finish(), texts));
            }
            3 => return Ok((w.finish(), texts)),
            _ => return Err(Error::Malformed(format!("client op {op}"))),
        }
    }
}

fn movement(r: &mut Reader, w: &mut Writer, key: u32, from: Platform) -> Result<()> {
    let count = r.u8()?;
    if count == 0 || count > 32 {
        return Err(Error::Malformed(format!("{count} input commands")));
    }
    w.u8(count);
    let mut prev = Input::default(); // the game's baseline is zero for these fields
    for _ in 0..count {
        prev = input(r, w, key, prev, from)?;
    }
    let floats = |r: &mut Reader, w: &mut Writer, n| -> Result<()> {
        for _ in 0..n {
            w.u32(r.u32()?);
        }
        Ok(())
    };
    floats(r, w, 4)?; // predicted position, then its time
    if copy_bit(r, w)? {
        floats(r, w, 3)?; // vehicle position
        if copy_bit(r, w)? {
            floats(r, w, 9)?; // vehicle angles and velocities
        }
    }
    Ok(())
}

fn copy_bit(r: &mut Reader, w: &mut Writer) -> Result<bool> {
    let b = r.bit()?;
    w.bit(b);
    Ok(b)
}
fn copy_u8(r: &mut Reader, w: &mut Writer) -> Result<()> {
    if copy_bit(r, w)? {
        w.u8(r.u8()?);
    }
    Ok(())
}
fn copy_u16(r: &mut Reader, w: &mut Writer) -> Result<()> {
    if copy_bit(r, w)? {
        w.u16(r.u16()?);
    }
    Ok(())
}
fn copy_bits(r: &mut Reader, w: &mut Writer, n: u32) -> Result<Option<u32>> {
    if !copy_bit(r, w)? {
        return Ok(None);
    }
    let v = r.bits(n)?;
    w.bits(v, n);
    Ok(Some(v))
}

/// Both platforms use the same key, so XORed values are copied as they are and only
/// the ones that steer the layout are decoded.
fn input(r: &mut Reader, w: &mut Writer, key: u32, prev: Input, from: Platform) -> Result<Input> {
    let mut now = prev;
    now.time = if copy_bit(r, w)? {
        let d = r.u8()?;
        w.u8(d);
        prev.time.wrapping_add(d as u32)
    } else {
        let t = r.u32()?;
        w.u32(t);
        t
    };
    let mut keyed_bit = |r: &mut Reader, k: u32| -> Result<bool> {
        let b = r.bits(1)?;
        w.bits(b, 1);
        Ok((b ^ k) & 1 != 0)
    };
    if !keyed_bit(r, key)? {
        return Ok(now); // same as the last command
    }
    now.buttons[0] &= 0x7FFF_FFFF;
    let full = keyed_bit(r, key)?;
    let time_key = key ^ now.time;
    let attack = keyed_bit(r, if full { key } else { time_key })?;

    copy_u16(r, w)?; // pitch, yaw
    copy_u16(r, w)?;
    for _ in 0..4 {
        copy_u8(r, w)?; // forward, right, pitch and yaw movement
    }
    match from {
        // PC only: which input device was used last. The 360 has no such field.
        Platform::Pc => {
            if r.bit()? {
                r.u16()?;
            }
        }
        Platform::Xbox => w.bit(false),
    }
    copy_u16(r, w)?; // roll, or damage kick
    copy_u16(r, w)?;
    if full {
        copy_u16(r, w)?; // roll angle
        for b in &mut now.buttons {
            if let Some(v) = copy_bits(r, w, 32)? {
                *b = v ^ time_key;
            }
        }
        if attack {
            now.buttons[0] |= 0x8000_0000;
        }
        for _ in 0..3 {
            copy_bits(r, w, 26)?; // weapon, offhand, last alt-mode weapon
        }
        if now.buttons[0] >> 15 & 1 != 0 {
            for _ in 0..3 {
                copy_u8(r, w)?; // map location picked for a scorestreak
            }
        }
        if copy_bit(r, w)? {
            copy_bits(r, w, 10)?; // melee target and distance
            copy_bits(r, w, 8)?;
        }
        if now.buttons[1] >> 12 & 1 != 0 {
            copy_bits(r, w, 16)?; // airburst distance
        }
    } else if attack {
        now.buttons[0] |= 0x8000_0000;
    }
    Ok(now)
}
