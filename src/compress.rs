//! Message body compression: one tag byte, then the data.

use crate::{huffman::Huffman, Error, Result};

pub const LIMIT: usize = 0x10000;

pub fn decompress(data: &[u8], huff: &Huffman) -> Result<Vec<u8>> {
    match data.split_first() {
        None => Err(Error::Truncated),
        Some((0, raw)) => Ok(raw.to_vec()),
        Some((1, coded)) => huff.decode(coded, LIMIT),
        Some((2, _)) => Err(Error::Unsupported("zlib message (the game's msg_zlibCompress setting)".into())),
        Some((t, _)) => Err(Error::Malformed(format!("unknown compression tag {t}"))),
    }
}

/// Falls back to raw when Huffman would be larger, as the game does.
pub fn compress(data: &[u8], huff: &Huffman) -> Vec<u8> {
    let coded = huff.encode(data);
    let (tag, body) = if coded.len() > data.len() { (0, data.to_vec()) } else { (1, coded) };
    let mut out = vec![tag];
    out.extend(body);
    out
}
