//! One PC client talking to one Xbox 360 host. No sockets here: packets go in, packets
//! come out, so any transport can drive it.

use crate::{
    client_msg::{self, Header, HEADER},
    compress,
    envelope::Envelope,
    huffman::Huffman,
    msg::{Reader, Writer},
    netchan::{split, Assembler, Kind, Packet, Resender},
    oob::{self, Identity, JoinParty},
    server_msg, Error, Platform, Result,
};
use Platform::{Pc, Xbox};

#[derive(Default)]
pub struct Output {
    pub to_pc: Vec<Vec<u8>>,
    pub to_xbox: Vec<Vec<u8>>,
    /// What happened, for the log.
    pub notes: Vec<String>,
}

pub struct Bridge {
    huff: Huffman,
    identity: Identity,
    qport: Option<u16>,
    /// Set by hand until game state decoding exists.
    pub checksum_feed: Option<u32>,
    host_commands: Vec<Vec<u8>>, // ring of 128, like the game's
    from_pc: Assembler,
    from_xbox: Assembler,
    to_pc: Resender,
    to_xbox: Resender,
    pc_route: u8,
    xbox_route: u8,
}

impl Bridge {
    pub fn new(huff: Huffman, identity: Identity) -> Self {
        Bridge {
            huff,
            identity,
            qport: None,
            checksum_feed: None,
            host_commands: vec![Vec::new(); 128],
            from_pc: Assembler::default(),
            from_xbox: Assembler::default(),
            to_pc: Resender::default(),
            to_xbox: Resender::default(),
            pc_route: 0x40, // client 0 to host
            xbox_route: 0x04,
        }
    }

    /// Takes one packet. An error means it was dropped; earlier output is kept.
    pub fn handle(&mut self, data: &[u8], from: Platform) -> Output {
        let mut out = Output::default();
        if let Err(e) = self.run(data, from, &mut out) {
            out.notes.push(format!("dropped a packet from {}: {e}", name(from)));
        }
        out
    }

    /// Reliable fragments nobody has acknowledged. Call about ten times a second.
    pub fn tick(&mut self) -> Output {
        let mut out = Output::default();
        for k in self.to_pc.due() {
            self.send(k, Pc, &mut out);
        }
        for k in self.to_xbox.due() {
            self.send(k, Xbox, &mut out);
        }
        out
    }

    fn send(&self, kind: Kind, to: Platform, out: &mut Output) {
        // Hosts never write a qport, and the 360 never reads one.
        let packet = Packet { qport: None, kind }.build(to);
        let route = if to == Xbox { self.pc_route } else { self.xbox_route };
        let bytes = Envelope { id: crate::envelope::SERVER_ID, route, packet }.build(to);
        if to == Pc { &mut out.to_pc } else { &mut out.to_xbox }.push(bytes);
    }

    fn run(&mut self, data: &[u8], from: Platform, out: &mut Output) -> Result<()> {
        let env = Envelope::parse(data, from)?;
        let packet = Packet::parse(&env.packet, from, from == Pc)?;
        if from == Pc {
            self.pc_route = env.route;
        } else {
            self.xbox_route = env.route;
        }
        let (assembler, resender) = match from {
            Pc => (&mut self.from_pc, &mut self.to_pc),
            Xbox => (&mut self.from_xbox, &mut self.to_xbox),
        };
        let (seq, data, reliable) = match packet.kind {
            Kind::Oob(d) => {
                let d = self.oob(&d, from, out)?;
                self.send(Kind::Oob(d), from.other(), out);
                return Ok(());
            }
            Kind::Ack(a) => {
                resender.acked(&a);
                return Ok(());
            }
            Kind::Message { seq, data } => {
                if !assembler.accept(seq) {
                    return Ok(());
                }
                (seq, data, false)
            }
            Kind::Fragment(f) => {
                let (seq, reliable) = (f.seq, f.reliable);
                let (ack, whole) = assembler.push(f);
                if let Some(a) = ack {
                    self.send(Kind::Ack(a), from, out);
                }
                match whole {
                    Some(d) => (seq, d, reliable),
                    None => return Ok(()),
                }
            }
        };
        let data = match from {
            Pc => self.client_message(&data)?,
            Xbox => self.host_message(&data)?,
        };
        let kinds = split(seq, &data, reliable)?;
        match from {
            Pc => self.to_xbox.track(&kinds),
            Xbox => self.to_pc.track(&kinds),
        }
        for k in kinds {
            self.send(k, from.other(), out);
        }
        Ok(())
    }

    fn oob(&mut self, data: &[u8], from: Platform, out: &mut Output) -> Result<Vec<u8>> {
        let cmd = oob::command(data);
        let label = String::from_utf8_lossy(cmd).into_owned();
        if from == Pc && oob::is_join_party(cmd) {
            let mut j = JoinParty::parse(data, Pc)?;
            out.notes.push(format!(
                "{label}: protocol {:#x} -> {:#x}, checksum {:#010x} -> {:#010x}",
                j.protocol, self.identity.protocol, j.checksum, self.identity.checksum
            ));
            j.protocol = self.identity.protocol;
            j.checksum = self.identity.checksum;
            j.changelist = self.identity.changelist.unwrap_or(j.changelist);
            j.playlist_version = self.identity.playlist.unwrap_or(j.playlist_version);
            return Ok(j.build(Xbox));
        }
        if from == Pc && cmd == b"connect" {
            let (data, qport) = oob::connect_to_xbox(data, &self.identity)?;
            self.qport = qport;
            // A new connection restarts both sequences.
            self.from_pc = Assembler::default();
            self.from_xbox = Assembler::default();
            self.to_pc = Resender::default();
            self.to_xbox = Resender::default();
            self.host_commands.iter_mut().for_each(Vec::clear);
            out.notes.push(format!("connect rewritten, qport {qport:?} removed"));
            return Ok(data);
        }
        if oob::is_text(data) {
            out.notes.push(format!("{label}: text, passed from {}", name(from)));
            return Ok(data.to_vec());
        }
        Err(Error::Unsupported(format!("lobby packet '{label}'")))
    }

    fn client_message(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        let head = Header::read(&mut Reader::new(data, Pc))?;
        let body = compress::decompress(&data[HEADER..], &self.huff)?;
        let command = &self.host_commands[head.command_ack as usize & 127];
        let key = self.checksum_feed.map(|c| client_msg::input_key(c, head.message_ack, command));
        let (body, _) = client_msg::translate(&body, Pc, key)?;
        let mut w = Writer::new(Xbox);
        head.write(&mut w);
        w.bytes(&compress::compress(&body, &self.huff));
        Ok(w.finish())
    }

    fn host_message(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        let body = compress::decompress(data, &self.huff)?;
        let t = server_msg::translate(&body, Xbox);
        for c in t.commands {
            self.host_commands[c.seq as usize & 127] = c.text;
        }
        Ok(compress::compress(&t.body?, &self.huff))
    }
}

fn name(p: Platform) -> &'static str {
    match p {
        Pc => "PC",
        Xbox => "360",
    }
}
