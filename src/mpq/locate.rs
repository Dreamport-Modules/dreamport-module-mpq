//! MpqLocate.cs, for any host: each file located, never decoded. A file kept as it lies is a plain range, as in C#. Where
//! the C# reader reads its own words back (Method and Check), this listing says what any host can read: a file in one
//! compressed piece is one block of the decoder `mpq`, a file in sectors is its sectors, those kept as they lie named
//! stored. An encrypted file is a problem line: a listing cannot give a decoder its key.

use super::block::{ENCRYPTED, EXISTS, SINGLE_UNIT};
use super::bytes::u32;
use super::listing::{Listing, Named};
use super::selection;
use super::unpack::*;
use crate::host::{Container, Refused};

pub const MOST_PROOF: i64 = 64 << 20;
pub const STORED: &str = "stored";
pub const DECODER: &str = "mpq";

pub struct Range {
    pub offset: i64,
    pub length: i64,
    pub method: u32,
    pub size: u32,
    pub decoder: &'static str,
    pub block_size: u32,
    pub blocks: Vec<u32>,
    pub stored_blocks: Vec<u32>,
}

impl Range {
    fn stored(offset: i64, size: u32) -> Range {
        Range { offset, length: size as i64, method: 0, size, decoder: STORED, block_size: 0, blocks: Vec::new(), stored_blocks: Vec::new() }
    }
}

/// The archive's proof: its hash, block and hi-block tables.
pub fn proven(listing: &Listing) -> (i64, i64) {
    (listing.tables.proof_at, listing.tables.proof_length)
}

pub fn one(file: &Container, listing: &Listing, named: &Named) -> Result<Result<Range, &'static str>, Refused> {
    let header = &listing.header;
    let b = listing.tables.blocks[named.block];
    if let Some(problem) = selection::sizes(&b, header, file.len()) {
        return Ok(Err(problem));
    }
    let offset = header.base + b.position;
    if b.as_it_lies() || b.size == 0 {
        return Ok(Ok(Range::stored(offset, b.size)));
    }
    if b.is(ENCRYPTED) {
        return Ok(Err(ENCRYPTED_FILE));
    }

    let method = b.flags & !EXISTS;
    if b.is(SINGLE_UNIT) {
        if b.stored == b.size {
            return Ok(Ok(Range::stored(offset, b.size)));
        }
        if b.stored > b.size {
            return Ok(Err(STORED_SIZES));
        }
        let blocks = vec![b.stored];
        return Ok(Ok(Range { offset, length: b.stored as i64, method, size: b.size, decoder: DECODER, block_size: b.size, blocks, stored_blocks: Vec::new() }));
    }

    let sector = header.sector_size();
    let count = (b.size as u64).div_ceil(sector as u64) as usize;
    let table_length = (count + 1) * 4;
    if table_length > b.stored as usize {
        return Ok(Err(SECTORS_BROKEN));
    }
    let table = match file.at(offset, table_length as i64)? {
        Some(table) => table,
        None => return Ok(Err(OUTSIDE)),
    };

    let mut blocks = Vec::with_capacity(count);
    let mut stored_blocks = Vec::new();
    for i in 0..count {
        let (start, end) = (u32(&table, i * 4) as usize, u32(&table, i * 4 + 4) as usize);
        let want = (sector as u64).min(b.size as u64 - i as u64 * sector as u64) as usize;
        if start < table_length || end <= start || end > b.stored as usize || end - start > want {
            return Ok(Err(SECTORS_BROKEN));
        }
        if end - start == want {
            stored_blocks.push(i as u32);
        }
        blocks.push((end - start) as u32);
    }

    let first = u32(&table, 0) as i64;
    if stored_blocks.len() == count {
        return Ok(Ok(Range::stored(offset + first, b.size)));
    }
    let length = u32(&table, count * 4) as i64 - first;
    Ok(Ok(Range { offset: offset + first, length, method, size: b.size, decoder: DECODER, block_size: sector, blocks, stored_blocks }))
}
