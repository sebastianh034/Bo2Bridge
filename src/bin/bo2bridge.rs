use bo2bridge::{
    bridge::{Bridge, Output},
    client_msg, compress,
    envelope::Envelope,
    huffman::Huffman,
    netchan::{Kind, Packet},
    oob::{self, Identity, JoinParty},
    pcap,
    scan::{compare, Image},
    server_msg, Platform, PROTOCOL_XBOX_2013,
};
use std::{
    collections::HashMap,
    env, fs,
    net::{SocketAddr, UdpSocket},
    process::exit,
    time::{Duration, Instant},
};

type Res<T> = Result<T, Box<dyn std::error::Error>>;

const HELP: &str = "\
bo2bridge: Black Ops 2 PC to Xbox 360 message translator

  scan <game.exe> [weights.txt]     find field tables and Huffman weights in your game file
  compare <pc.exe> <xbox.exe>       list every difference between the two builds' tables
  inspect <capture.pcapng> [weights.txt]
                                    decode captured 360 traffic; shows its protocol and checksum
  relay key=value ...               translate live traffic
      listen=127.0.0.1:28960        where the PC hook sends plain packets
      host=192.168.1.50:31000       the 360 side
      weights=weights.txt           from scan
      checksum=0x12345678           from inspect
      protocol=0x829                from inspect (default is the 2013 build's)
      changelist= playlist= xnaddr= feed=     optional
";

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    let r = match a[..] {
        ["scan", file] => scan(file, None),
        ["scan", file, out] => scan(file, Some(out)),
        ["compare", x, y] => cmp(x, y),
        ["inspect", file] => inspect(file, None),
        ["inspect", file, w] => inspect(file, Some(w)),
        ["relay", ref rest @ ..] if !rest.is_empty() => relay(rest),
        _ => {
            print!("{HELP}");
            return;
        }
    };
    if let Err(e) = r {
        eprintln!("error: {e}");
        exit(1);
    }
}

fn weights(path: &str) -> Res<[i32; 256]> {
    let v: Vec<i32> = fs::read_to_string(path)?.split_whitespace().map(str::parse).collect::<Result<_, _>>()?;
    v.try_into().map_err(|v: Vec<i32>| format!("{path} has {} weights, needs 256", v.len()).into())
}

fn number(s: &str) -> Res<u32> {
    Ok(match s.strip_prefix("0x") {
        Some(h) => u32::from_str_radix(h, 16)?,
        None => s.parse::<i64>()? as u32,
    })
}

fn scan(file: &str, out: Option<&str>) -> Res<()> {
    let img = Image::load(fs::read(file)?)?;
    println!("{}", if img.big { "Xbox 360 image" } else if img.wide { "64-bit Windows build" } else { "32-bit Windows build" });
    let tables = img.tables();
    println!("{} possible field tables", tables.len());
    for t in &tables {
        println!("  {:#x}  {:3} fields  {} .. {}", t.addr, t.fields.len(), t.fields[0].name, t.fields.last().unwrap().name);
    }
    let w = img.weights();
    println!("{} possible Huffman tables", w.len());
    for (addr, w) in w.iter().take(5) {
        println!("  {addr:#x}  first weight {}, {} ties", w[0], Huffman::ties(w));
    }
    if let (Some(out), Some((addr, w))) = (out, w.first()) {
        let text: Vec<String> = w.chunks(8).map(|c| c.iter().map(i32::to_string).collect::<Vec<_>>().join(" ")).collect();
        fs::write(out, text.join("\n"))?;
        println!("wrote {addr:#x} to {out}; run inspect on a capture to prove it is the right one");
    }
    Ok(())
}

fn cmp(x: &str, y: &str) -> Res<()> {
    let (a, b) = (Image::load(fs::read(x)?)?, Image::load(fs::read(y)?)?);
    compare(&a.tables(), &b.tables()).iter().for_each(|l| println!("{l}"));
    let (wa, wb) = (a.weights(), b.weights());
    match wa.iter().find(|(_, w)| wb.iter().any(|(_, v)| v == w)) {
        Some((addr, _)) => println!("Huffman weights: identical (at {addr:#x} in the first file)"),
        None => println!("Huffman weights: no shared table found"),
    }
    Ok(())
}

fn inspect(file: &str, w: Option<&str>) -> Res<()> {
    let huff = w.map(weights).transpose()?.map(|w| Huffman::new(&w));
    let (mut decoded, mut failed) = (0, 0);
    let mut seen: HashMap<(u32, u32), usize> = HashMap::new();
    for u in pcap::read(&fs::read(file)?)? {
        let Ok(env) = Envelope::parse(&u.data, Platform::Xbox) else { continue };
        if env.id != bo2bridge::envelope::SERVER_ID {
            continue;
        }
        let from_client = env.route & 15 < 4;
        let Ok(p) = Packet::parse(&env.packet, Platform::Xbox, from_client) else { continue };
        let line = match p.kind {
            Kind::Oob(d) => {
                let cmd = oob::command(&d);
                let label = String::from_utf8_lossy(cmd).into_owned();
                match oob::is_join_party(cmd).then(|| JoinParty::parse(&d, Platform::Xbox)) {
                    Some(Ok(j)) => {
                        *seen.entry((j.protocol, j.checksum)).or_default() += 1;
                        format!("{label}: protocol {:#x}, checksum {:#010x}, changelist {}, playlist {}", j.protocol, j.checksum, j.changelist, j.playlist_version)
                    }
                    Some(Err(e)) => format!("{label}: {e}"),
                    None if oob::is_text(&d) => String::from_utf8_lossy(&d).trim_end_matches('\0').replace('\n', " | "),
                    None => format!("{label}: {} bytes, binary", d.len()),
                }
            }
            Kind::Message { seq, data } => {
                let Some(h) = &huff else { continue };
                let result = if from_client {
                    data.get(client_msg::HEADER..)
                        .ok_or(bo2bridge::Error::Truncated)
                        .and_then(|b| compress::decompress(b, h))
                        // No key here, so reaching player input counts as readable.
                        .and_then(|b| client_msg::translate(&b, Platform::Xbox, None).map(|_| ()))
                } else {
                    compress::decompress(&data, h).and_then(|b| server_msg::translate(&b, Platform::Xbox).body.map(|_| ()))
                };
                match result {
                    Ok(()) => {
                        decoded += 1;
                        format!("message {seq}: decoded")
                    }
                    Err(bo2bridge::Error::Unsupported(what)) => format!("message {seq}: {what}"),
                    Err(e) => {
                        failed += 1;
                        format!("message {seq}: {e}")
                    }
                }
            }
            Kind::Fragment(f) => format!("fragment {}/{} of {}", f.index + 1, f.last as u16 + 1, f.seq),
            Kind::Ack(_) => continue,
        };
        println!("{} -> {}  {line}", u.src, u.dst);
    }
    println!();
    if seen.is_empty() {
        println!("No join request found. Capture the moment one 360 copy joins another's System Link lobby.");
    }
    for ((p, c), n) in seen {
        println!("360 identity (seen {n}x):  protocol={p:#x} checksum={c:#010x}");
    }
    if huff.is_some() {
        println!("{decoded} messages fully decoded, {failed} unreadable. Many unreadable means the weights are wrong.");
    }
    Ok(())
}

fn relay(args: &[&str]) -> Res<()> {
    let known = ["listen", "host", "weights", "checksum", "protocol", "changelist", "playlist", "xnaddr", "feed"];
    let mut o = HashMap::new();
    for a in args {
        let (k, v) = a.split_once('=').ok_or(format!("expected key=value, got {a}"))?;
        if !known.contains(&k) {
            return Err(format!("unknown setting {k}").into());
        }
        o.insert(k, v);
    }
    let need = |k: &str| o.get(k).copied().ok_or(format!("relay needs {k}="));
    let num = |k: &str| o.get(k).map(|v| number(v)).transpose();
    let host: SocketAddr = need("host")?.parse()?;
    let identity = Identity {
        protocol: num("protocol")?.unwrap_or(PROTOCOL_XBOX_2013),
        checksum: number(need("checksum")?)?,
        changelist: num("changelist")?,
        playlist: num("playlist")?,
        xnaddr: o.get("xnaddr").map(|s| s.to_string()),
    };
    let huff = Huffman::new(&weights(need("weights")?)?);
    let feed = num("feed")?;
    let pc = UdpSocket::bind(o.get("listen").copied().unwrap_or("127.0.0.1:28960"))?;
    pc.set_nonblocking(true)?;
    println!("listening for the PC side on {}, 360 side is {host}", pc.local_addr()?);

    // One socket and one bridge per PC client, so the host can tell them apart.
    let mut clients: HashMap<SocketAddr, (UdpSocket, Bridge)> = HashMap::new();
    let mut buf = [0u8; 2048];
    let mut last_tick = Instant::now();
    let deliver = |out: Output, pc: &UdpSocket, client: SocketAddr, up: &UdpSocket| {
        out.notes.iter().for_each(|n| println!("[{client}] {n}"));
        for d in out.to_pc {
            let _ = pc.send_to(&d, client);
        }
        for d in out.to_xbox {
            let _ = up.send_to(&d, host);
        }
    };
    loop {
        let mut idle = true;
        while let Ok((n, client)) = pc.recv_from(&mut buf) {
            idle = false;
            if !clients.contains_key(&client) {
                if clients.len() == 17 {
                    continue;
                }
                let any = if host.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
                let up = UdpSocket::bind(any)?;
                up.set_nonblocking(true)?;
                let mut b = Bridge::new(huff.clone(), identity.clone());
                b.checksum_feed = feed;
                println!("[{client}] new client");
                clients.insert(client, (up, b));
            }
            let (up, b) = clients.get_mut(&client).unwrap();
            deliver(b.handle(&buf[..n], Platform::Pc), &pc, client, up);
        }
        for (&client, (up, b)) in &mut clients {
            while let Ok((n, src)) = up.recv_from(&mut buf) {
                idle = false;
                if src.ip() == host.ip() {
                    deliver(b.handle(&buf[..n], Platform::Xbox), &pc, client, up);
                }
            }
        }
        if last_tick.elapsed() >= Duration::from_millis(100) {
            last_tick = Instant::now();
            for (&client, (up, b)) in &mut clients {
                deliver(b.tick(), &pc, client, up);
            }
        }
        if idle {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}
