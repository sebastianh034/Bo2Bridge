//! Connectionless packets: lobby join, connect, and plain text replies.

use crate::{msg::{Reader, Writer}, Error, Platform, Result};

/// Values a host checks before letting anyone in.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Identity {
    pub protocol: u32,
    /// `netfieldchk`. Differs per platform even when the field tables match.
    pub checksum: u32,
    pub changelist: Option<u32>,
    pub playlist: Option<u32>,
    /// 36 byte console address as hex. The 360 sends one when connecting; PC doesn't.
    pub xnaddr: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Party {
    pub size: u8,
    pub id: u32,
    pub skill: u32, // raw float bits
}

/// The lobby join request, e.g. `2joinParty`.
#[derive(Clone, Debug, PartialEq)]
pub struct JoinParty {
    pub command: Vec<u8>,
    pub protocol: u32,
    pub checksum: u32,
    pub playlist_version: u32,
    pub lan_key: u64,
    pub playlist: u8,
    pub ping: u16,
    pub changelist: u32,
    pub parties: Vec<Party>,
    pub players: Vec<u64>,
}

pub fn command(oob: &[u8]) -> &[u8] {
    let end = oob.iter().position(|&c| matches!(c, 0 | b'\n' | b' ')).unwrap_or(oob.len());
    &oob[..end]
}

pub fn is_join_party(cmd: &[u8]) -> bool {
    let name = cmd.iter().position(|c| !c.is_ascii_digit()).map_or(&[][..], |i| &cmd[i..]);
    name.eq_ignore_ascii_case(b"joinParty")
}

impl JoinParty {
    pub fn parse(oob: &[u8], p: Platform) -> Result<Self> {
        let mut r = Reader::new(oob, p);
        let command = r.string()?;
        let (protocol, checksum, playlist_version) = (r.u32()?, r.u32()?, r.u32()?);
        let (lan_key, playlist, ping, changelist) = (r.u64()?, r.u8()?, r.u16()?, r.u32()?);
        let count = r.u8()?;
        if count > 18 {
            return Err(Error::Malformed(format!("{count} parties in one join")));
        }
        let parties = (0..count)
            .map(|_| Ok(Party { size: r.u8()?, id: r.u32()?, skill: r.u32()? }))
            .collect::<Result<_>>()?;
        let mut players = Vec::new();
        while r.bit()? {
            if players.len() == 18 {
                return Err(Error::Malformed("too many players in one join".into()));
            }
            players.push(r.u64()?);
        }
        Ok(JoinParty {
            command, protocol, checksum, playlist_version, lan_key, playlist, ping, changelist, parties, players,
        })
    }

    pub fn build(&self, p: Platform) -> Vec<u8> {
        let mut w = Writer::new(p);
        w.string(&self.command);
        w.u32(self.protocol);
        w.u32(self.checksum);
        w.u32(self.playlist_version);
        w.u64(self.lan_key);
        w.u8(self.playlist);
        w.u16(self.ping);
        w.u32(self.changelist);
        w.u8(self.parties.len() as u8);
        for q in &self.parties {
            w.u8(q.size);
            w.u32(q.id);
            w.u32(q.skill);
        }
        for &x in &self.players {
            w.bit(true);
            w.u64(x);
        }
        w.bit(false);
        w.finish()
    }
}

/// Key/value pairs of an info string: `\key\value\key\value`.
pub fn info_pairs(s: &str) -> Vec<(String, String)> {
    let mut it = s.trim_start_matches('\\').split('\\');
    let mut out = Vec::new();
    while let (Some(k), Some(v)) = (it.next(), it.next()) {
        out.push((k.to_string(), v.to_string()));
    }
    out
}

/// Rewrites the `connect "..."` command a PC client sends so a 360 host accepts it.
/// Also returns the client's qport.
pub fn connect_to_xbox(oob: &[u8], id: &Identity) -> Result<(Vec<u8>, Option<u16>)> {
    let bad = || Error::Malformed("connect command".into());
    let text = oob.strip_prefix(b"connect \"").ok_or_else(bad)?;
    let end = text.iter().rposition(|&c| c == b'"').ok_or_else(bad)?;
    // Names can hold non-UTF-8 bytes, so map bytes to chars one to one and back.
    let info: String = text[..end].iter().map(|&b| b as char).collect();
    let mut qport = None;
    let mut pairs: Vec<_> = info_pairs(&info)
        .into_iter()
        .filter(|(k, v)| {
            if k == "qport" {
                qport = v.parse::<i32>().ok().map(|q| q as u16);
            }
            !matches!(k.as_str(), "qport" | "protocol" | "netfieldchk") && !(k == "xnaddr" && id.xnaddr.is_some())
        })
        .collect();
    pairs.push(("protocol".into(), id.protocol.to_string()));
    // The game prints and parses this as a signed number.
    pairs.push(("netfieldchk".into(), (id.checksum as i32).to_string()));
    if let Some(x) = &id.xnaddr {
        pairs.push(("xnaddr".into(), x.clone()));
    }
    let mut out = b"connect \"".to_vec();
    for (k, v) in pairs {
        out.extend(format!("\\{k}\\{v}").chars().map(|c| c as u8));
    }
    out.extend_from_slice(b"\"\0");
    Ok((out, qport))
}

/// True when nothing binary follows, so the packet is the same on both platforms.
pub fn is_text(oob: &[u8]) -> bool {
    let end = oob.iter().position(|&c| c == 0).unwrap_or(oob.len());
    oob[end..].iter().all(|&c| c == 0)
        && end > 0
        && oob[..end].iter().all(|&c| c >= 32 || matches!(c, b'\n' | b'\r' | b'\t' | 0x15))
}
