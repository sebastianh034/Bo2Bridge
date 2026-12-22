# bo2bridge

Translates Black Ops 2 messages between PC clients and an Xbox 360 host. Rust, no dependencies.

    cargo build --release
    cargo test --release
    python tests/tools.py target/release/bo2bridge      (add .exe on Windows)

## Get your real values first

1. Find the tables in your own game files. Unpack the 360 one first: `xextool -b default_mp.exe default_mp.xex`

       bo2bridge scan t6mp.exe weights.txt
       bo2bridge compare t6mp.exe default_mp.exe

   `compare` should say every table is identical. Any DIFFERENT line is a field the snapshot stage must convert.

2. Capture two copies of bo2-360-nx joining over System Link (Wireshark, `udp portrange 31000-31001`).

       bo2bridge inspect join.pcapng weights.txt

   This prints TU18's protocol and checksum. If host messages decode, the Huffman weights are right.

3. Run it: `bo2bridge relay host=IP:31000 weights=weights.txt protocol=... checksum=...`

## The PC side needs a hook

PC sends game traffic through Demonware's encrypted sockets, so `relay` can't read it off the network.
Something in the PC game has to hand over the packet at `Sys_SendPacket` / `Sys_GetPacket`, before encryption:

    u16 id (0x457) | u8 route | packet | u16 checksum       little-endian

Use it only on a private setup. Hooking the game risks an anti-cheat ban.

## Status

| Part | State |
|---|---|
| Byte order, bit packing, Huffman | Done |
| Packet wrapper, qport, checksum | Done |
| Fragments, acknowledgements, resends | Done |
| Lobby `joinParty` request, `connect`, text replies | Done |
| Host text commands | Done |
| Player input | Done, but needs `feed=` until game state is decoded |
| Other lobby packets (`partystate`, member join) | Next. Refused and logged |
| Game state, snapshots | After that. Refused and logged |
| zlib-compressed messages | Refused and logged |

Anything untranslated is dropped with a log line, never forwarded half-converted.

## Not proven yet

- Nothing here has run against a real game. Tests use made-up data and formats read from a public decompilation.
- The 360 formats come from a September 2013 build, the PC ones mostly from a March 2013 server.
- `scan` finds the Huffman table by its shape. `inspect` on a real capture is what proves it.

## Layout

| File | Job |
|---|---|
| `bridge.rs` | One PC client to one 360 host. Start here |
| `envelope.rs`, `netchan.rs`, `oob.rs` | Packet layers |
| `msg.rs`, `huffman.rs`, `compress.rs` | Message encoding |
| `client_msg.rs`, `server_msg.rs` | Message contents |
| `scan.rs`, `pcap.rs` | Reading your game files and captures |
