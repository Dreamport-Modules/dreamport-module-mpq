//! MpqSelection.cs, what one archive keeps of it: a file that does not exist is passed over, and a delete marker, a patch
//! file or an imploded file is left out as the C# reader leaves it out. Choosing between archives, the entries option and
//! the limits stay in the host. A kept file's sizes are checked as the C# reader checks them in index mode.

use super::block::{Block, COMPRESS, DELETE_MARKER, EXISTS, IMPLODE, PATCH_FILE, SINGLE_UNIT};
use super::header::Header;
use super::unpack::*;

pub const MOST_DECODED: u32 = 64 << 20;

pub fn left_out(block: &Block) -> bool {
    !block.is(EXISTS) || block.is(DELETE_MARKER) || block.is(PATCH_FILE) || block.is(IMPLODE)
}

pub fn sizes(block: &Block, header: &Header, length: i64) -> Option<&'static str> {
    if block.size > i32::MAX as u32 || block.stored > i32::MAX as u32 {
        return Some(TOO_LARGE_FILE);
    }
    if block.position < 0 || header.base + block.position > length - block.stored as i64 {
        return Some(OUTSIDE);
    }
    if !block.is(COMPRESS) {
        return if block.stored == block.size { None } else { Some(STORED_SIZES) };
    }
    if block.size > 0 && block.stored == 0 {
        return Some(EXPANDS);
    }
    if block.is(SINGLE_UNIT) && block.stored < block.size && block.size > MOST_DECODED {
        return Some(TOO_LARGE_UNIT);
    }
    None
}
