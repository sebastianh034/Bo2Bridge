//! Finds the network field tables and Huffman weights in a game executable you own.
//! Takes a Windows .exe, or a decrypted 360 image (`xextool -b default_mp.exe default_mp.xex`).

use crate::{Error, Result};

pub struct Image {
    data: Vec<u8>,
    base: u64,
    /// (address, file offset, length)
    sections: Vec<(u64, usize, usize)>,
    pub big: bool,
    pub wide: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    pub name: String,
    pub bits: i32,
    pub hints: u8,
}

#[derive(Clone, Debug)]
pub struct Table {
    pub addr: u64,
    pub fields: Vec<Field>,
}

impl Image {
    pub fn load(data: Vec<u8>) -> Result<Self> {
        let le16 = |i: usize| data.get(i..i + 2).map(|b| u16::from_le_bytes([b[0], b[1]]) as usize);
        let le32 = |i: usize| data.get(i..i + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()) as usize);
        if data.starts_with(b"XEX2") {
            return Err(Error::Malformed(
                "this .xex is still packed. Extract it first: xextool -b default_mp.exe default_mp.xex".into(),
            ));
        }
        let parse = |in_memory: bool| -> Option<Image> {
            let pe = le32(0x3C)?;
            if data.get(..2)? != b"MZ" || data.get(pe..pe + 4)? != b"PE\0\0" {
                return None;
            }
            let (machine, n, opt) = (le16(pe + 4)?, le16(pe + 6)?, le16(pe + 20)?);
            let wide = le16(pe + 24)? == 0x20B;
            let big = machine == 0x1F2;
            let base = if wide {
                u64::from_le_bytes(data.get(pe + 48..pe + 56)?.try_into().ok()?)
            } else {
                le32(pe + 52)? as u64
            };
            let mut sections = Vec::new();
            for i in 0..n {
                let s = pe + 24 + opt + i * 40;
                let (vsize, va, raw, off) = (le32(s + 8)?, le32(s + 12)?, le32(s + 16)?, le32(s + 20)?);
                let (off, len) = if big && in_memory { (va, vsize) } else { (off, raw) };
                let len = len.min(data.len().saturating_sub(off));
                sections.push((base + va as u64, off, len));
            }
            Some(Image { data: Vec::new(), base, sections, big, wide })
        };
        let mut img = parse(true).ok_or_else(|| Error::Malformed("not a Windows or extracted 360 executable".into()))?;
        let on_disk = parse(false);
        img.data = data;
        // 360 extractors differ: most write the file as laid out in memory, some don't.
        // Keep whichever reading finds tables.
        if img.big && img.tables().is_empty() {
            img.sections = on_disk.unwrap().sections;
        }
        Ok(img)
    }

    fn offset(&self, addr: u64) -> Option<usize> {
        if addr < self.base {
            return None;
        }
        self.sections
            .iter()
            .find(|&&(a, _, l)| addr >= a && addr < a + l as u64)
            .map(|&(a, o, _)| o + (addr - a) as usize)
    }
    fn u32(&self, at: usize) -> Option<u32> {
        let b = self.data.get(at..at + 4)?.try_into().ok()?;
        Some(if self.big { u32::from_be_bytes(b) } else { u32::from_le_bytes(b) })
    }
    fn ptr(&self, at: usize) -> Option<u64> {
        if self.wide {
            Some(u64::from_le_bytes(self.data.get(at..at + 8)?.try_into().ok()?))
        } else {
            self.u32(at).map(u64::from)
        }
    }
    fn name(&self, addr: u64) -> Option<String> {
        let s = self.data.get(self.offset(addr)?..)?;
        let end = s.iter().take(64).position(|&c| c == 0)?;
        let ok = end > 0
            && (s[0].is_ascii_alphabetic() || s[0] == b'_')
            && s[..end].iter().all(|c| c.is_ascii_alphanumeric() || b"_.[]>-()".contains(c));
        ok.then(|| String::from_utf8_lossy(&s[..end]).into_owned())
    }

    /// Record: name pointer, offset, size, bits, hints (byte). Dev builds add two pointers.
    fn field(&self, at: usize) -> Option<Field> {
        let p = if self.wide { 8 } else { 4 };
        let name = self.name(self.ptr(at)?)?;
        let (offset, size, bits) = (self.u32(at + p)?, self.u32(at + p + 4)?, self.u32(at + p + 8)? as i32);
        let hints = self.u32(at + p + 12)?;
        let hints = if self.big { hints >> 24 } else { hints & 0xFF } as u8;
        (offset < 0x4000 && size <= 64 && (-256..=64).contains(&bits)).then_some(Field { name, bits, hints })
    }

    /// Runs of at least seven records, the size of the smallest real table.
    pub fn tables(&self) -> Vec<Table> {
        let strides: &[usize] = if self.wide { &[24, 40] } else { &[20, 28] };
        let mut out: Vec<Table> = Vec::new();
        for &(addr, off, len) in &self.sections {
            for &stride in strides {
                let (mut at, end) = (off, off + len);
                while at + stride <= end {
                    let mut fields = Vec::new();
                    while let Some(f) = self.field(at + fields.len() * stride) {
                        fields.push(f);
                        if at + fields.len() * stride >= end {
                            break;
                        }
                    }
                    if fields.len() >= 7 && fields.iter().any(|f| f.bits != 0) {
                        let n = fields.len();
                        out.push(Table { addr: addr + (at - off) as u64, fields });
                        at += n * stride;
                    } else {
                        at += 4;
                    }
                }
            }
        }
        out
    }

    /// Possible Huffman tables: 256 plausible, varied weights in a row. Best guess first.
    pub fn weights(&self) -> Vec<(u64, [i32; 256])> {
        let mut found: Vec<(usize, u64, [i32; 256])> = Vec::new();
        for &(addr, off, len) in &self.sections {
            let mut run = 0; // consecutive in-range words ending here
            for i in 0..len / 4 {
                let v = self.u32(off + i * 4).unwrap_or(u32::MAX);
                run = if v < 0x0400_0000 { run + 1 } else { 0 };
                if run < 256 {
                    continue;
                }
                let start = i - 255;
                let w: [i32; 256] = std::array::from_fn(|k| self.u32(off + (start + k) * 4).unwrap() as i32);
                // Zero is by far the commonest byte in this traffic, so it carries the largest weight.
                let max = *w.iter().max().unwrap();
                if w[0] != max || max < 1000 || w.iter().filter(|&&x| x == 0).count() > 8 {
                    continue;
                }
                let mut s = w.to_vec();
                s.sort_unstable();
                s.dedup();
                if s.len() >= 100 {
                    found.push((s.len(), addr + start as u64 * 4, w));
                }
            }
        }
        found.sort_by(|a, b| b.0.cmp(&a.0));
        found.into_iter().map(|(_, a, w)| (a, w)).collect()
    }
}

/// Pairs tables by field names and lists every difference.
pub fn compare(a: &[Table], b: &[Table]) -> Vec<String> {
    let mut out = Vec::new();
    let mut used = vec![false; b.len()];
    for t in a {
        let score = |u: &Table| {
            t.fields.iter().zip(&u.fields).filter(|(x, y)| x == y).count() * 2
                + t.fields.iter().filter(|x| u.fields.iter().any(|y| x.name == y.name)).count()
        };
        let best = (0..b.len()).filter(|&i| !used[i]).max_by_key(|&i| (score(&b[i]), std::cmp::Reverse(i)));
        let Some(i) = best.filter(|&i| score(&b[i]) >= t.fields.len()) else {
            out.push(format!("{:#x}: {} fields starting '{}', no match", t.addr, t.fields.len(), t.fields[0].name));
            continue;
        };
        used[i] = true;
        let u = &b[i];
        if t.fields == u.fields {
            out.push(format!("{:#x} = {:#x}: {} fields, identical", t.addr, u.addr, t.fields.len()));
            continue;
        }
        out.push(format!("{:#x} ~ {:#x}: DIFFERENT ({} vs {} fields)", t.addr, u.addr, t.fields.len(), u.fields.len()));
        let show = |f: Option<&Field>| f.map_or("nothing".into(), |f| format!("{} bits={} hints={}", f.name, f.bits, f.hints));
        for k in 0..t.fields.len().max(u.fields.len()) {
            let (x, y) = (t.fields.get(k), u.fields.get(k));
            if x != y {
                out.push(format!("    [{k}] {}  |  {}", show(x), show(y)));
            }
        }
    }
    out
}
