//! The two checksums the game uses.

/// CRC-32 (0xEDB88320), chained: pass the previous result as `seed`, starting at 0.
/// The game builds `netfieldchk` with this.
pub fn crc32(data: &[u8], seed: u32) -> u32 {
    let mut c = !seed;
    for &b in data {
        c ^= b as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { c >> 1 ^ 0xEDB8_8320 } else { c >> 1 };
        }
    }
    !c
}

/// Ones' complement sum of big-endian words. PC appends it to every packet.
/// An odd last byte is added as is, not shifted, as the game does.
pub fn packet_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut words = data.chunks_exact(2);
    for w in &mut words {
        sum += u16::from_be_bytes([w[0], w[1]]) as u32;
    }
    if let [last] = words.remainder() {
        sum += *last as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}
