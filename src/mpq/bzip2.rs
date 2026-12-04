//! MpqBzip2.cs: one bzip2 stream ('BZh', a block size, blocks, the end mark and the stream's CRC), decoded into exactly
//! the size the archive declares. Randomised blocks are refused, and so are bytes after the stream.

use super::bits::Bits;
use super::bzip2_block;

const BLOCK_MAGIC: u64 = 0x3141_5926_5359;
const END_MAGIC: u64 = 0x1772_4538_5090;

/// Whether the stream decoded to exactly `output`'s length.
pub fn into(input: &[u8], output: &mut [u8]) -> bool {
    if input.len() < 4 || &input[..3] != b"BZh" || !(b'1'..=b'9').contains(&input[3]) {
        return false;
    }
    let level = (input[3] - b'0') as usize;
    let mut bits = Bits::new(input, 4);
    let mut wrote = 0usize;
    let mut combined: u32 = 0;
    loop {
        let magic = match bits.long(48) {
            Ok(magic) => magic,
            Err(_) => return false,
        };
        if magic == END_MAGIC {
            return match bits.int(32) {
                Ok(stored) => stored == combined && wrote == output.len() && bits.ends_here(),
                Err(_) => false,
            };
        }
        if magic != BLOCK_MAGIC {
            return false;
        }
        let crc = match bits.int(32) {
            Ok(crc) => crc,
            Err(_) => return false,
        };
        match bzip2_block::decode(&mut bits, level * 100_000, output, &mut wrote) {
            Ok(got) if got == crc => combined = combined.rotate_left(1) ^ crc,
            _ => return false,
        }
    }
}
