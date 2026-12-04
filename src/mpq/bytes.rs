//! MpqBytes.cs: the little-endian numbers an MPQ is written in.

pub fn u16(b: &[u8], at: usize) -> u32 {
    b[at] as u32 | (b[at + 1] as u32) << 8
}

pub fn u32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

pub fn u64(b: &[u8], at: usize) -> u64 {
    u32(b, at) as u64 | (u32(b, at + 4) as u64) << 32
}
