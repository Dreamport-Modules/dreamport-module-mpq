//! A solid's stream (ABI v4, solids): an encrypted MPQ file in one piece too large for one block, kept as it lies and
//! decrypted as its bytes arrive. The state is the cipher, up to three bytes of a word not yet whole, and the bytes of the
//! last call not yet given back; never the whole file. The last part of a word, once the file's size has arrived, is left
//! as it is, as the C# reader leaves it.

use crate::mpq::crypt::Cipher;

pub const CORRUPT: i64 = -1;
pub const TOO_LARGE: i64 = -3;

const MOST_HELD: usize = 64 << 20;

pub struct Stream {
    cipher: Cipher,
    size: u64,
    taken: u64,
    carry: Vec<u8>,
    held: Vec<u8>,
    given: usize,
}

impl Stream {
    pub fn new(key: u32, size: u64) -> Stream {
        Stream { cipher: Cipher::new(key), size, taken: 0, carry: Vec::with_capacity(4), held: Vec::new(), given: 0 }
    }

    /// Takes all of `input` and gives back as many decrypted bytes as `output` holds.
    pub fn next(&mut self, input: &[u8], output: &mut [u8]) -> Result<usize, i64> {
        if self.taken + input.len() as u64 > self.size {
            return Err(CORRUPT);
        }
        self.held.drain(..self.given);
        self.given = 0;
        if self.held.len() + input.len() + 4 > MOST_HELD {
            return Err(TOO_LARGE);
        }
        self.held.try_reserve(input.len() + 4).map_err(|_| TOO_LARGE)?;
        self.taken += input.len() as u64;

        let mut rest = input;
        while !rest.is_empty() {
            if self.carry.is_empty() && rest.len() >= 4 {
                let whole = rest.len() / 4 * 4;
                for word in rest[..whole].chunks_exact(4) {
                    let plain = self.cipher.word(u32::from_le_bytes([word[0], word[1], word[2], word[3]]));
                    self.held.extend_from_slice(&plain.to_le_bytes());
                }
                rest = &rest[whole..];
                continue;
            }
            self.carry.push(rest[0]);
            rest = &rest[1..];
            if self.carry.len() == 4 {
                let plain = self.cipher.word(u32::from_le_bytes([self.carry[0], self.carry[1], self.carry[2], self.carry[3]]));
                self.held.extend_from_slice(&plain.to_le_bytes());
                self.carry.clear();
            }
        }
        if self.taken == self.size {
            self.held.extend_from_slice(&self.carry);
            self.carry.clear();
        }

        let n = (self.held.len() - self.given).min(output.len());
        output[..n].copy_from_slice(&self.held[self.given..self.given + n]);
        self.given += n;
        Ok(n)
    }
}
