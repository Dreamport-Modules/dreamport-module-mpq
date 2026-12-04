//! DreamportZlib.cs (the contract's Decode): one zlib stream, its two-byte header, raw deflate, and the Adler-32 of what it
//! decodes to at its very end. A stream that carries no Adler-32 at all is read only when its deflate data ends at its very
//! last byte. The bytes written, or -1.

use crate::inflate_walk;

const HEADER: usize = 2;
const TRAILER: usize = 4;

pub fn into(input: &[u8], output: &mut [u8]) -> i64 {
    if input.len() <= HEADER || !header_is_zlib(input[0], input[1]) {
        return -1;
    }
    if input.len() >= HEADER + TRAILER {
        let mut end = 0;
        let wrote = inflate_walk::into(input, HEADER, input.len() - HEADER - TRAILER, output, true, &mut end);
        if wrote >= 0 && adler32(&output[..wrote as usize]) == stored(input) {
            return wrote;
        }
    }
    unsummed(input, output)
}

fn unsummed(input: &[u8], output: &mut [u8]) -> i64 {
    let mut end = 0;
    let wrote = inflate_walk::into(input, HEADER, input.len() - HEADER, output, false, &mut end);
    if wrote >= 0 && end == input.len() {
        wrote
    } else {
        -1
    }
}

fn header_is_zlib(cmf: u8, flg: u8) -> bool {
    cmf & 0x0F == 8 && cmf >> 4 <= 7 && flg & 0x20 == 0 && ((cmf as u32) << 8 | flg as u32) % 31 == 0
}

fn stored(input: &[u8]) -> u32 {
    u32::from_be_bytes(input[input.len() - TRAILER..].try_into().unwrap_or([0; 4]))
}

fn adler32(data: &[u8]) -> u32 {
    const MOD: u32 = 65521;
    let (mut a, mut b) = (1u32, 0u32);
    for chunk in data.chunks(5552) {
        for &d in chunk {
            a += d as u32;
            b += a;
        }
        a %= MOD;
        b %= MOD;
    }
    (b << 16) | a
}
