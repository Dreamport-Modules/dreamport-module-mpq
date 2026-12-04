//! MpqCrypt.cs: the one table of 0x500 words behind both the name hashes and the cipher.

use std::sync::OnceLock;

pub const TABLE_OFFSET: usize = 0;
pub const NAME_A: usize = 1;
pub const NAME_B: usize = 2;
pub const FILE_KEY: usize = 3;

static TABLE: OnceLock<[u32; 0x500]> = OnceLock::new();

fn table() -> &'static [u32; 0x500] {
    TABLE.get_or_init(|| {
        let mut t = [0u32; 0x500];
        let mut seed: u32 = 0x0010_0001;
        for first in 0..0x100 {
            let mut at = first;
            for _ in 0..5 {
                seed = (seed * 125 + 3) % 0x2A_AAAB;
                let high = (seed & 0xFFFF) << 16;
                seed = (seed * 125 + 3) % 0x2A_AAAB;
                t[at] = high | (seed & 0xFFFF);
                at += 0x100;
            }
        }
        t
    })
}

/// A name, one byte per character, hashed one of the four ways: ASCII case ignored and '/' read as '\'.
pub fn hash(name: &[u8], kind: usize) -> u32 {
    let t = table();
    let (mut seed1, mut seed2): (u32, u32) = (0x7FED_7FED, 0xEEEE_EEEE);
    for &c in name {
        let ch = if c == b'/' { b'\\' } else { c }.to_ascii_uppercase() as u32;
        seed1 = t[(kind << 8) + ch as usize] ^ seed1.wrapping_add(seed2);
        seed2 = ch.wrapping_add(seed1).wrapping_add(seed2).wrapping_add(seed2 << 5).wrapping_add(3);
    }
    seed1
}

/// A file's key: its name after the last '/' hashed, then turned by where it lies and its size when the archive says so.
pub fn key_of(path: &[u8], position: u32, size: u32, fix_key: bool) -> u32 {
    let last = match path.iter().rposition(|&c| c == b'/') {
        Some(slash) => &path[slash + 1..],
        None => path,
    };
    let key = hash(last, FILE_KEY);
    if fix_key {
        key.wrapping_add(position) ^ size
    } else {
        key
    }
}

/// Whole little-endian words decrypted in place; a last part of a word is left as it is.
pub fn decrypt(data: &mut [u8], key: u32) {
    let mut cipher = Cipher::new(key);
    for word in data.chunks_exact_mut(4) {
        let plain = cipher.word(u32::from_le_bytes([word[0], word[1], word[2], word[3]]));
        word.copy_from_slice(&plain.to_le_bytes());
    }
}

/// The cipher between one word and the next, so a file can be decrypted as its bytes arrive.
pub struct Cipher {
    key: u32,
    seed: u32,
}

impl Cipher {
    pub fn new(key: u32) -> Cipher {
        Cipher { key, seed: 0xEEEE_EEEE }
    }

    pub fn word(&mut self, word: u32) -> u32 {
        let t = table();
        self.seed = self.seed.wrapping_add(t[0x400 + (self.key & 0xFF) as usize]);
        let plain = word ^ self.key.wrapping_add(self.seed);
        self.key = ((!self.key) << 0x15).wrapping_add(0x1111_1111) | (self.key >> 0x0B);
        self.seed = plain.wrapping_add(self.seed).wrapping_add(self.seed << 5).wrapping_add(3);
        plain
    }
}
