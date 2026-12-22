use bo2bridge::{
    bridge::Bridge,
    client_msg::{self, hash_command, input_key, Header},
    compress, crc,
    envelope::Envelope,
    huffman::Huffman,
    msg::{Reader, Writer},
    netchan::{split, Ack, Assembler, Kind, Packet, FRAGMENT},
    oob::{self, Identity, JoinParty, Party},
    server_msg,
    Error,
    Platform::{self, Pc, Xbox},
};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u32 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (self.0 >> 33) as u32
    }
    fn chance(&mut self, n: u32) -> bool {
        self.next() % n == 0
    }
}

fn weights() -> [i32; 256] {
    let mut r = Rng(9);
    std::array::from_fn(|i| if i == 0 { 270_000 } else { 200 + (r.next() % 60_000) as i32 })
}
fn huff() -> Huffman {
    Huffman::new(&weights())
}
fn identity() -> Identity {
    Identity { protocol: 0x829, checksum: 0xDEAD_BEEF, ..Default::default() }
}

/// A whole input command, written the way the game's MSG_WriteDeltaUsercmdKey does.
#[derive(Clone, Copy, Default, PartialEq, Debug)]
struct Cmd {
    time: u32,
    buttons: [u32; 2],
    angles: [u16; 3],
    weapons: [u32; 3],
    moves: [u8; 4],
    last_input: u16,
    kick: [u16; 2],
    location: [u8; 3],
    melee: Option<(u32, u32)>,
    airburst: u32,
}

fn d8(w: &mut Writer, k: u32, a: u8, b: u8) {
    w.bit(a != b);
    if a != b {
        w.u8(b ^ k as u8);
    }
}
fn d16(w: &mut Writer, k: u32, a: u16, b: u16) {
    w.bit(a != b);
    if a != b {
        w.u16(b ^ k as u16);
    }
}
fn dn(w: &mut Writer, k: u32, a: u32, b: u32, n: u32) {
    w.bit(a != b);
    if a != b {
        w.bits(b ^ k, n);
    }
}

fn write_cmd(w: &mut Writer, key: u32, a: &Cmd, b: &Cmd, p: Platform) {
    let dt = b.time.wrapping_sub(a.time);
    w.bit(dt < 256);
    if dt < 256 {
        w.u8(dt as u8);
    } else {
        w.u32(b.time);
    }
    let low = |c: &Cmd| [c.buttons[0] & 0x7FFF_FFFF, c.buttons[1]];
    let small = low(a) == low(b) && a.weapons == b.weapons && a.angles[2] == b.angles[2] && b.melee.is_none();
    let attack = b.buttons[0] >> 31;
    let k2 = key ^ b.time;
    if small && a.angles[..2] == b.angles[..2] && a.buttons[0] >> 31 == attack && a.moves == b.moves {
        w.bits(key, 1);
        return;
    }
    w.bits(key ^ 1, 1);
    w.bits(key ^ !small as u32, 1);
    let k = if small { k2 } else { key };
    w.bits(k ^ attack, 1);
    d16(w, k, a.angles[0], b.angles[0]);
    d16(w, k, a.angles[1], b.angles[1]);
    for i in 0..4 {
        d8(w, k, a.moves[i], b.moves[i]);
    }
    if p == Pc {
        d16(w, k, a.last_input, b.last_input);
    }
    d16(w, k, a.kick[0], b.kick[0]);
    d16(w, k, a.kick[1], b.kick[1]);
    if small {
        return;
    }
    d16(w, k2, a.angles[2], b.angles[2]);
    dn(w, k2, a.buttons[0], b.buttons[0], 32);
    dn(w, k2, a.buttons[1], b.buttons[1], 32);
    for i in 0..3 {
        dn(w, k2, a.weapons[i], b.weapons[i], 26);
    }
    if b.buttons[0] >> 15 & 1 != 0 {
        for i in 0..3 {
            d8(w, k2, a.location[i], b.location[i]);
        }
    }
    w.bit(b.melee.is_some());
    if let Some((e, d)) = b.melee {
        let (e0, d0) = a.melee.unwrap_or_default();
        dn(w, k2, e0, e, 10);
        dn(w, k2, d0, d, 8);
    }
    if b.buttons[1] >> 12 & 1 != 0 {
        dn(w, k2, a.airburst, b.airburst, 16);
    }
}

fn random_cmds(r: &mut Rng, n: usize) -> Vec<Cmd> {
    let mut c = Cmd { time: r.next() % 3_000_000, ..Default::default() };
    (0..n)
        .map(|_| {
            c.time += r.next() % 300;
            if r.chance(2) {
                c.angles[r.next() as usize % 2] = r.next() as u16;
            }
            if r.chance(3) {
                c.moves[r.next() as usize % 4] = r.next() as u8;
            }
            if r.chance(3) {
                c.last_input = r.next() as u16;
            }
            if r.chance(4) {
                c.kick[r.next() as usize % 2] = r.next() as u16;
            }
            if r.chance(3) {
                c.buttons[r.next() as usize % 2] ^= 1 << (r.next() % 32);
            }
            if r.chance(4) {
                c.buttons[0] ^= 1 << 15;
                c.location[r.next() as usize % 3] = r.next() as u8;
            }
            if r.chance(4) {
                c.buttons[1] ^= 1 << 12;
                c.airburst = r.next() & 0xFFFF;
            }
            if r.chance(5) {
                c.weapons[r.next() as usize % 3] = r.next() & 0x3FF_FFFF;
            }
            c.melee = r.chance(6).then(|| (r.next() & 1023, r.next() & 255));
            c
        })
        .collect()
}

fn client_body(p: Platform, key: u32, cmds: &[Cmd], texts: &[&[u8]], vehicle: u8) -> Vec<u8> {
    let mut w = Writer::new(p);
    for (i, t) in texts.iter().enumerate() {
        w.bits(2, 3);
        w.u32(100 + i as u32);
        w.string(t);
    }
    if !cmds.is_empty() {
        w.bits(0, 3);
        w.u8(cmds.len() as u8);
        let mut prev = Cmd::default();
        for c in cmds {
            write_cmd(&mut w, key, &prev, c, p);
            prev = *c;
        }
        for v in [1.5f32, -2000.25, 64.0] {
            w.u32(v.to_bits());
        }
        w.u32(123_456);
        w.bit(vehicle > 0);
        if vehicle > 0 {
            (0..3).for_each(|i| w.u32(0x4000_0001 + i));
            w.bit(vehicle > 1);
            if vehicle > 1 {
                (0..9).for_each(|i| w.u32(0x4100_0203 + i));
            }
        }
    }
    w.bits(3, 3);
    w.finish()
}

#[test]
fn input_translates_to_exactly_what_the_other_platform_writes() {
    let mut r = Rng(42);
    for round in 0..20_000 {
        let key = r.next() ^ r.next() << 5;
        let n = 1 + r.next() as usize % 32;
        let mut cmds = random_cmds(&mut r, n);
        let texts: &[&[u8]] = if round % 3 == 0 { &[b"mr 12 3 allies", b"score"] } else { &[] };
        let pc = client_body(Pc, key, &cmds, texts, (round % 3) as u8);
        let xbox = client_body(Xbox, key, &cmds, texts, (round % 3) as u8);
        let (got, t) = client_msg::translate(&pc, Pc, Some(key)).unwrap();
        assert_eq!(got, xbox, "PC to 360, round {round}");
        assert_eq!(t.len(), texts.len());
        // Going back, the PC-only field has nothing to fill it and stays zero.
        cmds.iter_mut().for_each(|c| c.last_input = 0);
        let (got, _) = client_msg::translate(&xbox, Xbox, Some(key)).unwrap();
        assert_eq!(got, client_body(Pc, key, &cmds, texts, (round % 3) as u8), "360 to PC, round {round}");
    }
}

#[test]
fn damaged_input_never_panics() {
    let mut r = Rng(7);
    for _ in 0..50_000 {
        let cmds = random_cmds(&mut r, 5);
        let mut b = client_body(Pc, 99, &cmds, &[], 2);
        for _ in 0..3 {
            let i = r.next() as usize % b.len();
            b[i] ^= 1 << (r.next() % 8);
        }
        b.truncate(1 + r.next() as usize % b.len());
        let _ = client_msg::translate(&b, Pc, Some(99));
        let _ = client_msg::translate(&b, Xbox, Some(99));
        let _ = server_msg::translate(&b, Xbox);
        for p in [Pc, Xbox] {
            let _ = Envelope::parse(&b, p);
            let _ = Packet::parse(&b, p, true);
            let _ = JoinParty::parse(&b, p);
        }
        let _ = bo2bridge::pcap::read(&b);
        let mut bridge = Bridge::new(huff(), identity());
        let wrapped = Envelope { id: 0x457, route: 0x40, packet: b }.build(Pc);
        bridge.handle(&wrapped, Pc);
    }
}

#[test]
fn bits_and_bytes_interleave() {
    let mut w = Writer::new(Pc);
    w.bits(0b101, 3);
    w.u16(0x1234);
    w.bits(0b11, 2); // goes back into the first byte
    let b = w.finish();
    assert_eq!(b, [0b11101, 0x34, 0x12]);
    let mut r = Reader::new(&b, Pc);
    assert_eq!((r.bits(3), r.u16(), r.bits(2)), (Ok(5), Ok(0x1234), Ok(3)));
}

#[test]
fn checksums() {
    assert_eq!(crc::crc32(b"123456789", 0), 0xCBF4_3926); // the standard CRC-32 check value
    assert_eq!(crc::crc32(b"6789", crc::crc32(b"12345", 0)), 0xCBF4_3926);
    assert_eq!(crc::packet_checksum(&[0x12, 0x34, 0x56]), !0x128A);
    // 'a' * 119 + 'b' * 120, folded twice
    let h = 97 * 119 + 98 * 120u32;
    let x = h >> 10 ^ h;
    assert_eq!(hash_command(b"ab"), x >> 10 ^ h);
}

#[test]
fn huffman_round_trips() {
    let (h, mut r) = (huff(), Rng(3));
    for n in 0..600 {
        let d: Vec<u8> = (0..n).map(|_| if r.chance(2) { 0 } else { r.next() as u8 }).collect();
        let out = compress::decompress(&compress::compress(&d, &h), &h).unwrap();
        assert!(out.starts_with(&d) && out.len() <= d.len() + 7);
    }
}

#[test]
fn envelopes() {
    let e = Envelope { id: 0x457, route: 0x40, packet: vec![1, 2, 3] };
    assert_eq!(e.build(Xbox), [0, 6, 4, 0x57, 0x40, 1, 2, 3]);
    let pc = e.build(Pc);
    assert_eq!(pc[..6], [0x57, 4, 0x40, 1, 2, 3]);
    for p in [Pc, Xbox] {
        assert_eq!(Envelope::parse(&e.build(p), p).unwrap(), e);
    }
    let mut bad = pc.clone();
    bad[4] ^= 1;
    assert!(Envelope::parse(&bad, Pc).is_err());
}

#[test]
fn fragments_survive_loss_and_reordering() {
    let msg: Vec<u8> = (0..FRAGMENT * 5 + 77).map(|i| (i * 7) as u8).collect();
    let mut kinds = split(9, &msg, true).unwrap();
    assert_eq!(kinds.len(), 6);
    kinds.reverse();
    let mut a = Assembler::default();
    let mut done = None;
    for k in kinds.iter().chain(&kinds) {
        let packet = Packet { qport: None, kind: k.clone() };
        let Kind::Fragment(f) = Packet::parse(&packet.build(Xbox), Xbox, false).unwrap().kind else { panic!() };
        let (ack, whole) = a.push(f);
        assert!(ack.is_some());
        if let Some(m) = whole {
            assert!(done.replace(m).is_none(), "delivered twice");
        }
    }
    assert_eq!(done.unwrap(), msg);
    assert_eq!(split(1, &msg[..FRAGMENT], false).unwrap().len(), 1);
    assert!(matches!(split(1, &msg[..FRAGMENT], false).unwrap()[0], Kind::Fragment(_)));
}

fn join() -> JoinParty {
    JoinParty {
        command: b"2joinParty".to_vec(),
        protocol: 0x82B,
        checksum: 0x1111_2222,
        playlist_version: 40,
        lan_key: 0x0102_0304_0506_0708,
        playlist: 255,
        ping: 30,
        changelist: 55,
        parties: vec![Party { size: 2, id: 77, skill: 1.25f32.to_bits() }],
        players: vec![0x0009_0000_1234_5678, 0x0009_0000_8765_4321],
    }
}

fn wrap(kind: Kind, qport: Option<u16>, p: Platform) -> Vec<u8> {
    let route = if p == Pc { 0x40 } else { 0x04 };
    Envelope { id: 0x457, route, packet: Packet { qport, kind }.build(p) }.build(p)
}
fn unwrap(b: &[u8], p: Platform, from_client: bool) -> Kind {
    Packet::parse(&Envelope::parse(b, p).unwrap().packet, p, from_client).unwrap().kind
}

#[test]
fn a_full_join_through_the_bridge() {
    let h = huff();
    let mut b = Bridge::new(h.clone(), identity());

    // Lobby join: the host sees its own protocol and checksum, everything else unchanged.
    let out = b.handle(&wrap(Kind::Oob(join().build(Pc)), None, Pc), Pc);
    let Kind::Oob(d) = unwrap(&out.to_xbox[0], Xbox, true) else { panic!() };
    assert_eq!(
        JoinParty::parse(&d, Xbox).unwrap(),
        JoinParty { protocol: 0x829, checksum: 0xDEAD_BEEF, ..join() }
    );

    // Match connect.
    let connect = b"connect \"\\name\\Se\xE9bas\\protocol\\2091\\netfieldchk\\5\\sessionmode\\0\\challenge\\77\\qport\\4242\\migrating\\0\"\0";
    let out = b.handle(&wrap(Kind::Oob(connect.to_vec()), None, Pc), Pc);
    let Kind::Oob(d) = unwrap(&out.to_xbox[0], Xbox, true) else { panic!() };
    assert_eq!(
        d,
        b"connect \"\\name\\Se\xE9bas\\sessionmode\\0\\challenge\\77\\migrating\\0\\protocol\\2089\\netfieldchk\\-559038737\"\0"
    );

    // Text replies pass; unknown binary ones are refused, not forwarded broken.
    let out = b.handle(&wrap(Kind::Oob(b"connectResponse".to_vec()), None, Xbox), Xbox);
    assert_eq!(unwrap(&out.to_pc[0], Pc, false), Kind::Oob(b"connectResponse".to_vec()));
    let out = b.handle(&wrap(Kind::Oob(b"0partystate\0\x01\x02\x03".to_vec()), None, Xbox), Xbox);
    assert!(out.to_pc.is_empty() && out.notes[0].contains("not translated yet"));

    // Host command, then input keyed with that command.
    let body = |p| {
        let mut w = Writer::new(p);
        w.u8(10);
        w.u32(6);
        w.string(b"d 5 hello");
        w.u8(14);
        w.finish()
    };
    let out = b.handle(&wrap(Kind::Message { seq: 3, data: compress::compress(&body(Xbox), &h) }, None, Xbox), Xbox);
    let Kind::Message { seq: 3, data } = unwrap(&out.to_pc[0], Pc, false) else { panic!() };
    assert!(compress::decompress(&data, &h).unwrap().starts_with(&body(Pc)));

    let cmds = random_cmds(&mut Rng(5), 6);
    let head = Header { server_id: 1, message_ack: 3, command_ack: 6 };
    let key = input_key(0xABCD_1234, 3, b"d 5 hello");
    let message = |p| {
        let mut w = Writer::new(p);
        head.write(&mut w);
        w.bytes(&compress::compress(&client_body(p, key, &cmds, &[], 0), &h));
        w.finish()
    };
    let packet = wrap(Kind::Message { seq: 1, data: message(Pc) }, Some(4242), Pc);
    let out = b.handle(&packet, Pc);
    assert!(out.to_xbox.is_empty() && out.notes[0].contains("checksum feed"));

    b.checksum_feed = Some(0xABCD_1234);
    let packet = wrap(Kind::Message { seq: 2, data: message(Pc) }, Some(4242), Pc);
    let out = b.handle(&packet, Pc);
    let Kind::Message { seq: 2, data } = unwrap(&out.to_xbox[0], Xbox, true) else { panic!("{:?}", out.notes) };
    assert_eq!(Header::read(&mut Reader::new(&data, Xbox)).unwrap(), head);
    let got = compress::decompress(&data[9..], &h).unwrap();
    assert!(got.starts_with(&client_body(Xbox, key, &cmds, &[], 0)));
    assert!(b.handle(&packet, Pc).to_xbox.is_empty(), "a repeated packet is ignored");
}

#[test]
fn reliable_fragments_are_acknowledged_and_resent() {
    let h = huff();
    let mut b = Bridge::new(h.clone(), identity());
    let mut r = Rng(1);
    let big = |p, texts: &[Vec<u8>]| {
        let mut w = Writer::new(p);
        for (i, t) in texts.iter().enumerate() {
            w.u8(10);
            w.u32(i as u32 + 1);
            w.string(t);
        }
        w.u8(14);
        w.finish()
    };
    let texts: Vec<Vec<u8>> = (0..12).map(|_| (0..600).map(|_| 33 + (r.next() % 90) as u8).collect()).collect();
    let mut sent = Vec::new();
    for k in split(5, &compress::compress(&big(Xbox, &texts), &h), true).unwrap() {
        let out = b.handle(&wrap(k, None, Xbox), Xbox);
        assert!(matches!(unwrap(&out.to_xbox[0], Xbox, true), Kind::Ack(_)));
        sent.extend(out.to_pc);
    }
    assert!(sent.len() > 3);
    assert_eq!(b.tick().to_pc.len(), sent.len().min(8));
    let mut a = Assembler::default();
    let mut whole = None;
    for s in &sent {
        let Kind::Fragment(f) = unwrap(s, Pc, false) else { panic!() };
        let (ack, m) = a.push(f);
        let ack: Ack = ack.unwrap();
        b.handle(&wrap(Kind::Ack(ack), Some(1), Pc), Pc);
        whole = whole.or(m);
    }
    assert!(b.tick().to_pc.is_empty());
    let got = compress::decompress(&whole.unwrap(), &h).unwrap();
    assert!(got.starts_with(&big(Pc, &texts)));
}

#[test]
fn unsupported_messages_say_so() {
    let t = server_msg::translate(&[10, 0, 0, 0, 1, b'x', 0, 1], Xbox);
    assert_eq!(t.commands.len(), 1);
    assert!(matches!(t.body, Err(Error::Unsupported(_))));
    assert!(oob::is_text(b"print\nhello\0") && !oob::is_text(b"a\0b"));
}
