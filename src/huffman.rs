//! The game's static Huffman coder. The tree comes from a table of 256 byte weights
//! stored in the game's executable; `bo2bridge scan` finds it in your copy.
//!
//! Ties between equal weights are broken by whatever order the C runtime's unstable
//! `qsort` leaves them in, so `msvc_sort` repeats that algorithm step for step.

use crate::{Error, Result};

const ESCAPE: usize = 256; // a zero-weight leaf the game adds; no byte maps to it
const NONE: usize = usize::MAX;

#[derive(Clone)]
struct Node {
    weight: i32,
    left: usize,
    right: usize,
    symbol: usize,
}

#[derive(Clone)]
pub struct Huffman {
    nodes: Vec<Node>,
    root: usize,
    codes: Vec<Vec<bool>>,
}

impl Huffman {
    pub fn new(weights: &[i32; 256]) -> Self {
        let mut nodes: Vec<Node> = (0..256)
            .map(|s| Node { weight: weights[s], left: NONE, right: NONE, symbol: s })
            .collect();
        nodes.push(Node { weight: 0, left: NONE, right: NONE, symbol: ESCAPE });

        let mut heap: Vec<usize> = (0..256).collect();
        msvc_sort(&mut heap, &nodes);
        let join = |nodes: &mut Vec<Node>, l: usize, r: usize| {
            let weight = nodes[l].weight.wrapping_add(nodes[r].weight);
            nodes.push(Node { weight, left: l, right: r, symbol: NONE });
            nodes.len() - 1
        };
        heap[0] = join(&mut nodes, ESCAPE, heap[0]);
        for head in 0..255 {
            msvc_sort(&mut heap[head..], &nodes);
            heap[head + 1] = join(&mut nodes, heap[head], heap[head + 1]);
        }
        let root = heap[255];

        let mut codes = vec![Vec::new(); 257];
        let mut stack = vec![(root, Vec::new())];
        while let Some((n, code)) = stack.pop() {
            if nodes[n].symbol != NONE {
                codes[nodes[n].symbol] = code;
                continue;
            }
            for (child, bit) in [(nodes[n].left, false), (nodes[n].right, true)] {
                let mut c: Vec<bool> = code.clone();
                c.push(bit);
                stack.push((child, c));
            }
        }
        Huffman { nodes, root, codes }
    }

    pub fn encode(&self, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len());
        let mut bit = 0usize;
        for &b in data {
            for &on in &self.codes[b as usize] {
                if bit & 7 == 0 {
                    out.push(0);
                }
                *out.last_mut().unwrap() |= (on as u8) << (bit & 7);
                bit += 1;
            }
        }
        out
    }

    /// Decodes until the input's bits run out. The game doesn't send a length, so up to
    /// seven padding bits can decode into extra bytes; readers stop at the end marker.
    pub fn decode(&self, data: &[u8], limit: usize) -> Result<Vec<u8>> {
        let end = data.len() * 8;
        let (mut bit, mut out) = (0, Vec::new());
        while bit < end {
            let mut n = self.root;
            while self.nodes[n].symbol == NONE {
                if bit >= end {
                    return Ok(out); // only padding left
                }
                let on = data[bit >> 3] >> (bit & 7) & 1 != 0;
                n = if on { self.nodes[n].right } else { self.nodes[n].left };
                bit += 1;
            }
            if out.len() == limit {
                return Err(Error::Malformed("message expands past 64 KiB".into()));
            }
            out.push(self.nodes[n].symbol as u8);
        }
        Ok(out)
    }

    /// The bit code for one byte, as text.
    pub fn code(&self, byte: u8) -> String {
        self.codes[byte as usize].iter().map(|&b| if b { '1' } else { '0' }).collect()
    }

    /// How many byte values share a weight with another. More ties means more reliance
    /// on the sort order matching the game's.
    pub fn ties(weights: &[i32; 256]) -> usize {
        let mut s = weights.to_vec();
        s.sort_unstable();
        s.windows(2).filter(|w| w[0] == w[1]).count()
    }
}

fn msvc_sort(a: &mut [usize], nodes: &[Node]) {
    let cmp = |x: usize, y: usize| nodes[x].weight.wrapping_sub(nodes[y].weight);
    if a.len() < 2 {
        return;
    }
    let mut stack: Vec<(isize, isize)> = Vec::new();
    let (mut lo, mut hi) = (0isize, a.len() as isize - 1);
    macro_rules! c {
        ($x:expr, $y:expr) => {
            cmp(a[$x as usize], a[$y as usize])
        };
    }
    loop {
        let size = hi - lo + 1;
        let mut next = None;
        if size <= 8 {
            // selection sort: move the largest to the end
            let mut end = hi;
            while end > lo {
                let mut max = lo;
                for p in lo + 1..=end {
                    if c!(p, max) > 0 {
                        max = p;
                    }
                }
                a.swap(max as usize, end as usize);
                end -= 1;
            }
        } else {
            let mut mid = lo + size / 2;
            if c!(lo, mid) > 0 {
                a.swap(lo as usize, mid as usize);
            }
            if c!(lo, hi) > 0 {
                a.swap(lo as usize, hi as usize);
            }
            if c!(mid, hi) > 0 {
                a.swap(mid as usize, hi as usize);
            }
            let (mut l, mut h) = (lo, hi);
            loop {
                if mid > l {
                    loop {
                        l += 1;
                        if !(l < mid && c!(l, mid) <= 0) {
                            break;
                        }
                    }
                }
                if mid <= l {
                    loop {
                        l += 1;
                        if !(l <= hi && c!(l, mid) <= 0) {
                            break;
                        }
                    }
                }
                loop {
                    h -= 1;
                    if !(h > mid && c!(h, mid) > 0) {
                        break;
                    }
                }
                if h < l {
                    break;
                }
                a.swap(l as usize, h as usize);
                if mid == h {
                    mid = l;
                }
            }
            h += 1;
            if mid < h {
                loop {
                    h -= 1;
                    if !(h > mid && c!(h, mid) == 0) {
                        break;
                    }
                }
            }
            if mid >= h {
                loop {
                    h -= 1;
                    if !(h > lo && c!(h, mid) == 0) {
                        break;
                    }
                }
            }
            let (left, right) = ((lo, h), (l, hi));
            if h - lo >= hi - l {
                if lo < h {
                    stack.push(left);
                }
                if l < hi {
                    next = Some(right);
                }
            } else {
                if l < hi {
                    stack.push(right);
                }
                if lo < h {
                    next = Some(left);
                }
            }
        }
        match next.or_else(|| stack.pop()) {
            Some(r) => (lo, hi) = r,
            None => return,
        }
    }
}
