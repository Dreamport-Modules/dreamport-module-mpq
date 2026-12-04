//! MpqHeader.cs: 'MPQ\x1A' at the start or on a 512-byte boundary (an 'MPQ\x1B' user data header may point at it), its
//! format, its sector size, and where its tables lie from it. Every position in the archive counts from the header.

use super::bytes::{u16, u32, u64};
use super::tables::MOST_ENTRIES;
use super::unpack::*;
use super::Failed;
use crate::host::Container;

pub const MOST_SHIFT: u32 = 15;

const ARCHIVE: u32 = 0x1A51_504D;
const USER_DATA: u32 = 0x1B51_504D;
const MOST_SEARCHED: usize = 64;
const VERSION1: i64 = 0x20;
const VERSION2: i64 = 0x2C;

pub struct Header {
    pub base: i64,
    pub format: u32,
    pub sector_shift: u32,
    pub hash_at: i64,
    pub block_at: i64,
    pub hi_block_at: i64,
    pub hash_count: usize,
    pub block_count: usize,
}

impl Header {
    pub fn sector_size(&self) -> u32 {
        512 << self.sector_shift
    }
}

pub fn read(file: &Container) -> Result<Header, Failed> {
    let mut at: i64 = 0;
    for _ in 0..MOST_SEARCHED {
        let head = match file.at(at, VERSION1)? {
            Some(head) => head,
            None => break,
        };
        let magic = u32(&head, 0);
        if magic == USER_DATA {
            let to = u32(&head, 8);
            if to == 0 || to % 512 != 0 {
                break;
            }
            at += to as i64;
            continue;
        }
        if magic == ARCHIVE {
            return fill(file, at, &head);
        }
        at += 512;
    }
    Err(NOT_MPQ.into())
}

fn fill(file: &Container, at: i64, head: &[u8]) -> Result<Header, Failed> {
    let mut h = Header {
        base: at,
        format: u16(head, 0x0C),
        sector_shift: u16(head, 0x0E),
        hash_at: u32(head, 0x10) as i64,
        block_at: u32(head, 0x14) as i64,
        hi_block_at: 0,
        hash_count: 0,
        block_count: 0,
    };
    let (hashes, blocks, length) = (u32(head, 0x18), u32(head, 0x1C), u32(head, 4));

    if h.format > 3 {
        return Err(OTHER_FORMAT.into());
    }
    if h.format >= 1 && (length as i64) < VERSION2 {
        return Err(HEADER_SHORT.into());
    }
    if h.sector_shift > MOST_SHIFT {
        return Err(TOO_LARGE_SECTOR.into());
    }
    if hashes == 0 || blocks == 0 {
        return Err(NO_TABLES.into());
    }
    if hashes as usize > MOST_ENTRIES || blocks as usize > MOST_ENTRIES {
        return Err(TABLES_TOO_LARGE.into());
    }

    h.hash_count = hashes as usize;
    h.block_count = blocks as usize;
    if h.format >= 1 {
        let more = file.at(at + VERSION1, VERSION2 - VERSION1)?.ok_or(Failed::from(HEADER_SHORT))?;
        h.hi_block_at = u64(&more, 0) as i64;
        h.hash_at |= (u16(&more, 8) as i64) << 32;
        h.block_at |= (u16(&more, 10) as i64) << 32;
    }
    Ok(h)
}
