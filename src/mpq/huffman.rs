//! MpqHuffman.cs: a canonical Huffman code from its lengths (shorter codes first, then by symbol), decoded a bit at a
//! time, most significant first.

use super::bits::{Bits, Broken};

pub struct Huffman {
    count: Vec<i32>,
    symbol: Vec<i32>,
    most: usize,
}

impl Huffman {
    pub fn new(lengths: &[usize], most: usize) -> Result<Huffman, Broken> {
        let mut count = vec![0i32; most + 1];
        for &l in lengths {
            count[l] += 1;
        }
        let mut left: i64 = 1;
        for len in 1..=most {
            left = (left << 1) - count[len] as i64;
            if left < 0 {
                return Err(Broken);
            }
        }
        let mut offsets = vec![0i32; most + 2];
        for len in 1..=most {
            offsets[len + 1] = offsets[len] + count[len];
        }
        let mut symbol = vec![0i32; lengths.len()];
        for (s, &l) in lengths.iter().enumerate() {
            symbol[offsets[l] as usize] = s as i32;
            offsets[l] += 1;
        }
        Ok(Huffman { count, symbol, most })
    }

    pub fn decode(&self, bits: &mut Bits) -> Result<usize, Broken> {
        let (mut code, mut first, mut index) = (0i32, 0i32, 0i32);
        for len in 1..=self.most {
            code |= bits.bit()? as i32;
            let count = self.count[len];
            if code - count < first {
                return Ok(self.symbol[(index + (code - first)) as usize] as usize);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(Broken)
    }
}
