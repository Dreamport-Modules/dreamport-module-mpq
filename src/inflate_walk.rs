//! DreamportInflateWalk.cs (the contract's Decode): raw deflate decoded by hand into an output of fixed size, saying where
//! its final block ends. `strict` answers as the DeflateStream DreamportInflate.cs uses does: it refuses the incomplete codes
//! zlib refuses, and input that ends before the stream does ends the bytes written instead of refusing them.

use std::sync::OnceLock;

const MAX_BITS: usize = 15;

static FIXED: OnceLock<(Code, Code)> = OnceLock::new();

const LENGTH_BASE: [i32; 29] = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
const LENGTH_EXTRA: [u32; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
const DISTANCE_BASE: [i32; 30] = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
const DISTANCE_EXTRA: [u32; 30] = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];
const CODE_LENGTH_ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

enum Stop {
    Broken,
    Short,
}

use Stop::{Broken, Short};

struct Code {
    count: [i32; MAX_BITS + 1],
    symbol: Vec<i32>,
}

#[derive(PartialEq)]
enum Kind {
    Fixed,
    CodeLengths,
    Lengths,
}

impl Code {
    fn new(lengths: &[i32], kind: Kind, strict: bool) -> Result<Code, Stop> {
        let mut count = [0i32; MAX_BITS + 1];
        for &l in lengths {
            count[l as usize] += 1;
        }
        let mut left = 1i32;
        let mut max = 0;
        for len in 1..=MAX_BITS {
            left = (left << 1) - count[len];
            if left < 0 {
                return Err(Broken);
            }
            if count[len] > 0 {
                max = len;
            }
        }
        let incomplete = left > 0 && max > 0;
        if strict && incomplete && kind != Kind::Fixed && (kind == Kind::CodeLengths || max != 1) {
            return Err(Broken);
        }
        let mut offs = [0i32; MAX_BITS + 2];
        for len in 1..=MAX_BITS {
            offs[len + 1] = offs[len] + count[len];
        }
        let mut symbol = vec![0i32; lengths.len()];
        for (s, &l) in lengths.iter().enumerate() {
            if l != 0 {
                symbol[offs[l as usize] as usize] = s as i32;
                offs[l as usize] += 1;
            }
        }
        Ok(Code { count, symbol })
    }
}

struct Walk<'a> {
    input: &'a [u8],
    at: usize,
    end: usize,
    out: &'a mut [u8],
    bits: u64,
    count: u32,
    wrote: usize,
}

impl Walk<'_> {
    fn bits(&mut self, need: u32) -> Result<i32, Stop> {
        let mut value = self.bits;
        while self.count < need {
            if self.at >= self.end {
                return Err(Short);
            }
            value |= (self.input[self.at] as u64) << self.count;
            self.at += 1;
            self.count += 8;
        }
        self.bits = value >> need;
        self.count -= need;
        Ok((value & ((1u64 << need) - 1)) as i32)
    }

    fn decode(&mut self, code: &Code) -> Result<i32, Stop> {
        let (mut bits, mut first, mut index) = (0i32, 0i32, 0i32);
        for len in 1..=MAX_BITS {
            bits |= self.bits(1)?;
            let count = code.count[len];
            if bits - count < first {
                return Ok(code.symbol[(index + (bits - first)) as usize]);
            }
            index += count;
            first = (first + count) << 1;
            bits <<= 1;
        }
        Err(Broken)
    }

    fn stored(&mut self, strict: bool) -> Result<(), Stop> {
        self.bits = 0;
        self.count = 0;
        if self.end - self.at < 4 {
            return Err(Short);
        }
        let len = self.input[self.at] as usize | (self.input[self.at + 1] as usize) << 8;
        let nlen = self.input[self.at + 2] as usize | (self.input[self.at + 3] as usize) << 8;
        self.at += 4;
        if len != (!nlen & 0xFFFF) {
            return Err(Broken);
        }
        let (have, space) = (self.end - self.at, self.out.len() - self.wrote);
        let copied = if len <= have && len <= space {
            len
        } else if strict && have <= space {
            have
        } else {
            return Err(Broken);
        };
        self.out[self.wrote..self.wrote + copied].copy_from_slice(&self.input[self.at..self.at + copied]);
        self.at += copied;
        self.wrote += copied;
        if copied < len {
            return Err(Short);
        }
        Ok(())
    }

    fn codes(&mut self, lengths: &Code, distances: &Code) -> Result<(), Stop> {
        loop {
            let symbol = self.decode(lengths)?;
            if symbol < 256 {
                if self.wrote >= self.out.len() {
                    return Err(Broken);
                }
                self.out[self.wrote] = symbol as u8;
                self.wrote += 1;
                continue;
            }
            if symbol == 256 {
                return Ok(());
            }
            let symbol = (symbol - 257) as usize;
            if symbol >= LENGTH_BASE.len() {
                return Err(Broken);
            }
            let len = (LENGTH_BASE[symbol] + self.bits(LENGTH_EXTRA[symbol])?) as usize;
            let d = self.decode(distances)? as usize;
            if d >= DISTANCE_BASE.len() {
                return Err(Broken);
            }
            let distance = (DISTANCE_BASE[d] + self.bits(DISTANCE_EXTRA[d])?) as usize;
            if distance > self.wrote || self.out.len() - self.wrote < len {
                return Err(Broken);
            }
            for _ in 0..len {
                self.out[self.wrote] = self.out[self.wrote - distance];
                self.wrote += 1;
            }
        }
    }
}

/// The bytes written, or -1; `end` is the index just past the byte that holds the final block's last bit.
pub fn into(input: &[u8], offset: usize, count: usize, output: &mut [u8], strict: bool, end: &mut usize) -> i64 {
    let mut walk = Walk { input, at: offset, end: offset + count, out: output, bits: 0, count: 0, wrote: 0 };
    match blocks(&mut walk, strict) {
        Ok(()) => {
            *end = walk.at;
            walk.wrote as i64
        }
        Err(Short) if strict => walk.wrote as i64,
        Err(_) => -1,
    }
}

fn blocks(walk: &mut Walk, strict: bool) -> Result<(), Stop> {
    loop {
        let last = walk.bits(1)?;
        match walk.bits(2)? {
            0 => walk.stored(strict)?,
            1 => {
                let (lengths, distances) = fixed();
                walk.codes(lengths, distances)?;
            }
            2 => dynamic(walk, strict)?,
            _ => return Err(Broken),
        }
        if last != 0 {
            return Ok(());
        }
    }
}

fn dynamic(walk: &mut Walk, strict: bool) -> Result<(), Stop> {
    let nlen = walk.bits(5)? as usize + 257;
    let ndist = walk.bits(5)? as usize + 1;
    let ncode = walk.bits(4)? as usize + 4;
    if nlen > 286 || ndist > 30 {
        return Err(Broken);
    }

    let mut lengths = [0i32; 19];
    for &at in CODE_LENGTH_ORDER.iter().take(ncode) {
        lengths[at] = walk.bits(3)?;
    }
    let lencode = Code::new(&lengths, Kind::CodeLengths, strict)?;

    let mut all = vec![0i32; nlen + ndist];
    let mut i = 0;
    while i < all.len() {
        let symbol = walk.decode(&lencode)?;
        if symbol < 16 {
            all[i] = symbol;
            i += 1;
            continue;
        }
        let (repeat, value) = match symbol {
            16 => {
                if i == 0 {
                    return Err(Broken);
                }
                (3 + walk.bits(2)? as usize, all[i - 1])
            }
            17 => (3 + walk.bits(3)? as usize, 0),
            _ => (11 + walk.bits(7)? as usize, 0),
        };
        if i + repeat > all.len() {
            return Err(Broken);
        }
        all[i..i + repeat].fill(value);
        i += repeat;
    }
    if all[256] == 0 {
        return Err(Broken);
    }
    let lengths = Code::new(&all[..nlen], Kind::Lengths, strict)?;
    let distances = Code::new(&all[nlen..], Kind::Lengths, strict)?;
    walk.codes(&lengths, &distances)
}

fn fixed() -> &'static (Code, Code) {
    FIXED.get_or_init(|| {
        let lengths: Vec<i32> = (0..288).map(|s| if s < 144 { 8 } else if s < 256 { 9 } else if s < 280 { 7 } else { 8 }).collect();
        match (Code::new(&lengths, Kind::Fixed, false), Code::new(&[5i32; 30], Kind::Fixed, false)) {
            (Ok(l), Ok(d)) => (l, d),
            _ => unreachable!(),
        }
    })
}
