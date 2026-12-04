//! MpqLocate.cs, for any host: each file located, never decoded. A file kept as it lies is a plain range, as in C#. Where
//! the C# reader reads its own words back (Method and Check), this listing says what any host can read: a file in one
//! compressed piece is one block of the decoder `mpq`, a file in sectors is its sectors, those kept as they lie named
//! stored. An encrypted file names the decoder `mpq-encrypted` for every block and carries its key as its param: block i
//! is decrypted with the key plus i, as MpqFileBytes.cs decrypts it, the offset table already read here with the key less one.
//! An encrypted file in one piece over 64 MiB, more than one block, is a solid of its own, decrypted as it streams.

use super::block::{Block, COMPRESS, ENCRYPTED, EXISTS, FIX_KEY, SINGLE_UNIT};
use super::bytes::u32;
use super::crypt;
use super::header::Header;
use super::listing::{Listing, Named};
use super::selection::{self, MOST_DECODED};
use super::unpack::*;
use crate::host::{Container, Refused};

pub const STORED: &str = "stored";
pub const DECODER: &str = "mpq";
pub const ENCRYPTED_DECODER: &str = "mpq-encrypted";

/// Where a file's bytes lie: a range, or a solid of its own.
pub enum Located {
    Range(Range),
    Solid(Solid),
}

/// Bytes `[offset, offset + length)` of the archive, decrypted with `key` as one stream, are the file's `size` bytes.
pub struct Solid {
    pub offset: i64,
    pub length: i64,
    pub size: u32,
    pub key: u32,
}

pub struct Range {
    pub offset: i64,
    pub length: i64,
    pub method: u32,
    pub size: u32,
    pub decoder: &'static str,
    pub block_size: u32,
    pub blocks: Vec<u32>,
    pub stored_blocks: Vec<u32>,
    pub param: Option<u32>,
}

impl Range {
    fn stored(offset: i64, size: u32) -> Located {
        Located::Range(Range { offset, length: size as i64, method: 0, size, decoder: STORED, block_size: 0, blocks: Vec::new(), stored_blocks: Vec::new(), param: None })
    }
}

/// The archive's proof: its tables.
pub fn proven(listing: &Listing) -> (i64, i64) {
    (listing.tables.proof_at, listing.tables.proof_length)
}

pub fn one(file: &Container, listing: &Listing, named: &Named) -> Result<Result<Located, &'static str>, Refused> {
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
        let key = crypt::key_of(&named.path, b.position as u32, b.size, b.is(FIX_KEY));
        return encrypted(file, header, &b, offset, key);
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
        return Ok(Ok(Located::Range(Range { offset, length: b.stored as i64, method, size: b.size, decoder: DECODER, block_size: b.size, blocks, stored_blocks: Vec::new(), param: None })));
    }

    let sectors = match sectors(file, header, &b, offset, None)? {
        Ok(sectors) => sectors,
        Err(problem) => return Ok(Err(problem)),
    };
    if sectors.kept.len() == sectors.blocks.len() {
        return Ok(Ok(Range::stored(offset + sectors.first, b.size)));
    }
    let length = sectors.end - sectors.first;
    let block_size = header.sector_size();
    Ok(Ok(Located::Range(Range { offset: offset + sectors.first, length, method, size: b.size, decoder: DECODER, block_size, blocks: sectors.blocks, stored_blocks: sectors.kept, param: None })))
}

/// Every block needs its key, so none is stored: one piece is block 0, or a solid when it is over one block (the C# reader
/// decodes no compressed piece over 64 MiB, so such a piece is kept as it lies and only decrypted); a file kept in sectors
/// is each sector as it lies.
fn encrypted(file: &Container, header: &Header, b: &Block, offset: i64, key: u32) -> Result<Result<Located, &'static str>, Refused> {
    let method = b.flags & !EXISTS;
    let sector = header.sector_size();
    let keyed = |offset: i64, length: i64, block_size: u32, blocks: Vec<u32>| {
        Located::Range(Range { offset, length, method, size: b.size, decoder: ENCRYPTED_DECODER, block_size, blocks, stored_blocks: Vec::new(), param: Some(key) })
    };

    if b.is(SINGLE_UNIT) {
        if b.stored > b.size {
            return Ok(Err(STORED_SIZES));
        }
        if b.size > MOST_DECODED {
            if b.stored != b.size {
                return Ok(Err(TOO_LARGE_UNIT));
            }
            return Ok(Ok(Located::Solid(Solid { offset, length: b.stored as i64, size: b.size, key })));
        }
        return Ok(Ok(keyed(offset, b.stored as i64, b.size, vec![b.stored])));
    }
    if !b.is(COMPRESS) {
        let count = (b.size as u64).div_ceil(sector as u64);
        let blocks = (0..count).map(|i| (sector as u64).min(b.size as u64 - i * sector as u64) as u32).collect();
        return Ok(Ok(keyed(offset, b.size as i64, sector, blocks)));
    }

    let sectors = match sectors(file, header, b, offset, Some(key.wrapping_sub(1)))? {
        Ok(sectors) => sectors,
        Err(problem) => return Ok(Err(problem)),
    };
    Ok(Ok(keyed(offset + sectors.first, sectors.end - sectors.first, sector, sectors.blocks)))
}

struct Sectors {
    first: i64,
    end: i64,
    blocks: Vec<u32>,
    kept: Vec<u32>,
}

/// The offset table at the file's start, decrypted with `table_key` when the file is encrypted, checked as MpqFileBytes.cs checks it.
fn sectors(file: &Container, header: &Header, b: &Block, offset: i64, table_key: Option<u32>) -> Result<Result<Sectors, &'static str>, Refused> {
    let sector = header.sector_size();
    let count = (b.size as u64).div_ceil(sector as u64) as usize;
    let table_length = (count + 1) * 4;
    if table_length > b.stored as usize {
        return Ok(Err(SECTORS_BROKEN));
    }
    let mut table = match file.at(offset, table_length as i64)? {
        Some(table) => table,
        None => return Ok(Err(OUTSIDE)),
    };
    if let Some(key) = table_key {
        crypt::decrypt(&mut table, key);
    }

    let mut blocks = Vec::with_capacity(count);
    let mut kept = Vec::new();
    for i in 0..count {
        let (start, end) = (u32(&table, i * 4) as usize, u32(&table, i * 4 + 4) as usize);
        let want = (sector as u64).min(b.size as u64 - i as u64 * sector as u64) as usize;
        if start < table_length || end <= start || end > b.stored as usize || end - start > want {
            return Ok(Err(SECTORS_BROKEN));
        }
        if end - start == want {
            kept.push(i as u32);
        }
        blocks.push((end - start) as u32);
    }
    Ok(Ok(Sectors { first: u32(&table, 0) as i64, end: u32(&table, count * 4) as i64, blocks, kept }))
}
