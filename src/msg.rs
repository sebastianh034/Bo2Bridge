//! The game's message buffer. Bits and whole bytes share one stream: a bit write
//! claims a fresh byte when it needs one, and byte writes go after it. So bits and
//! bytes interleave, and a message can't be byte-swapped without parsing it.

use crate::{Error, Platform, Result};

pub struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
    bit: usize,
    big: bool,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8], platform: Platform) -> Self {
        Reader { data, pos: 0, bit: 0, big: platform.big_endian() }
    }
    pub fn pos(&self) -> usize {
        self.pos
    }
    pub fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }
    pub fn rest(&mut self) -> &'a [u8] {
        let r = &self.data[self.pos..];
        self.pos = self.data.len();
        r
    }
    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.remaining() < n {
            return Err(Error::Truncated);
        }
        let r = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(r)
    }
    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.bytes(1)?[0])
    }
    pub fn u16(&mut self) -> Result<u16> {
        let b: [u8; 2] = self.bytes(2)?.try_into().unwrap();
        Ok(if self.big { u16::from_be_bytes(b) } else { u16::from_le_bytes(b) })
    }
    pub fn u32(&mut self) -> Result<u32> {
        let b: [u8; 4] = self.bytes(4)?.try_into().unwrap();
        Ok(if self.big { u32::from_be_bytes(b) } else { u32::from_le_bytes(b) })
    }
    pub fn u64(&mut self) -> Result<u64> {
        let b: [u8; 8] = self.bytes(8)?.try_into().unwrap();
        Ok(if self.big { u64::from_be_bytes(b) } else { u64::from_le_bytes(b) })
    }
    pub fn bits(&mut self, n: u32) -> Result<u32> {
        let mut v = 0;
        for i in 0..n {
            if self.bit & 7 == 0 {
                if self.remaining() == 0 {
                    return Err(Error::Truncated);
                }
                self.bit = self.pos * 8;
                self.pos += 1;
            }
            v |= ((self.data[self.bit >> 3] >> (self.bit & 7)) as u32 & 1) << i;
            self.bit += 1;
        }
        Ok(v)
    }
    pub fn bit(&mut self) -> Result<bool> {
        Ok(self.bits(1)? != 0)
    }
    /// NUL-terminated string, without the NUL.
    pub fn string(&mut self) -> Result<Vec<u8>> {
        let mut s = Vec::new();
        loop {
            match self.u8()? {
                0 => return Ok(s),
                c => s.push(c),
            }
        }
    }
}

pub struct Writer {
    data: Vec<u8>,
    bit: usize,
    big: bool,
}

impl Writer {
    pub fn new(platform: Platform) -> Self {
        Writer { data: Vec::new(), bit: 0, big: platform.big_endian() }
    }
    pub fn finish(self) -> Vec<u8> {
        self.data
    }
    pub fn bytes(&mut self, b: &[u8]) {
        self.data.extend_from_slice(b);
    }
    pub fn u8(&mut self, v: u8) {
        self.data.push(v);
    }
    pub fn u16(&mut self, v: u16) {
        let b = if self.big { v.to_be_bytes() } else { v.to_le_bytes() };
        self.bytes(&b);
    }
    pub fn u32(&mut self, v: u32) {
        let b = if self.big { v.to_be_bytes() } else { v.to_le_bytes() };
        self.bytes(&b);
    }
    pub fn u64(&mut self, v: u64) {
        let b = if self.big { v.to_be_bytes() } else { v.to_le_bytes() };
        self.bytes(&b);
    }
    pub fn bits(&mut self, v: u32, n: u32) {
        for i in 0..n {
            if self.bit & 7 == 0 {
                self.bit = self.data.len() * 8;
                self.data.push(0);
            }
            if v >> i & 1 != 0 {
                self.data[self.bit >> 3] |= 1 << (self.bit & 7);
            }
            self.bit += 1;
        }
    }
    pub fn bit(&mut self, v: bool) {
        self.bits(v as u32, 1);
    }
    pub fn string(&mut self, s: &[u8]) {
        self.bytes(s);
        self.u8(0);
    }
}
