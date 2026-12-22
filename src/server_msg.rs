//! Host to client messages. Text commands are translated; game state (1) and snapshots
//! are the next stage and are reported as not translated.

use crate::{msg::{Reader, Writer}, Error, Platform, Result};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Command {
    pub seq: u32,
    pub text: Vec<u8>,
}

#[derive(Debug)]
pub struct Translated {
    /// Commands read before the end, or before the first op that isn't translated.
    pub commands: Vec<Command>,
    pub body: Result<Vec<u8>>,
}

pub fn translate(body: &[u8], from: Platform) -> Translated {
    let (mut r, mut w) = (Reader::new(body, from), Writer::new(from.other()));
    let mut commands = Vec::new();
    let mut run = || -> Result<()> {
        loop {
            let at = r.pos();
            let op = r.u8()?;
            w.u8(op);
            match op {
                10 => {
                    let c = Command { seq: r.u32()?, text: r.string()? };
                    w.u32(c.seq);
                    w.string(&c.text);
                    commands.push(c);
                }
                14 => return Ok(()),
                1 => return Err(Error::Unsupported("game state (map load data)".into())),
                _ => return Err(Error::Unsupported(format!("host op {op} at byte {at} (snapshot data)"))),
            }
        }
    };
    let result = run();
    Translated { commands, body: result.map(|_| w.finish()) }
}
