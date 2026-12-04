//! MpqTables.cs: the hash table (two checks of a name, its locale, its block) and the block table, each encrypted with
//! the key of its own name, and the hi-block table's upper 16 bits of each position. A name is found by walking the hash
//! table from where its first hash points, past deleted slots, to the first never used.

use super::block::Block;
use super::bytes::{u16, u32};
use super::crypt::{self, FILE_KEY, NAME_A, NAME_B, TABLE_OFFSET};
use super::header::Header;
use super::unpack::*;
use super::Failed;
use crate::host::Container;

pub const MOST_ENTRIES: usize = 1 << 22;

const RECORD: usize = 16;
const EMPTY: u32 = 0xFFFF_FFFF;
const DELETED: u32 = 0xFFFF_FFFE;
const NEUTRAL: u32 = 0;

pub struct Tables {
    hashes: Vec<u8>,
    pub blocks: Vec<Block>,
    pub proof_at: i64,
    pub proof_length: i64,
}

pub fn read(file: &Container, header: &Header) -> Result<Tables, Failed> {
    let hash_at = header.base + header.hash_at;
    let block_at = header.base + header.block_at;
    let hash_len = (header.hash_count * RECORD) as i64;
    let block_len = (header.block_count * RECORD) as i64;
    if !file.holds(hash_at, hash_len) || !file.holds(block_at, block_len) {
        return Err(TABLES_OUTSIDE.into());
    }
    let mut hashes = file.at(hash_at, hash_len)?.ok_or(Failed::from(TABLES_OUTSIDE))?;
    let mut blocks = file.at(block_at, block_len)?.ok_or(Failed::from(TABLES_OUTSIDE))?;
    crypt::decrypt(&mut hashes, crypt::hash(b"(hash table)", FILE_KEY));
    crypt::decrypt(&mut blocks, crypt::hash(b"(block table)", FILE_KEY));

    let hi_at = header.base.wrapping_add(header.hi_block_at);
    let high = if header.hi_block_at != 0 {
        if header.hi_block_at < 0 {
            return Err(TABLES_OUTSIDE.into());
        }
        Some(file.at(hi_at, (header.block_count * 2) as i64)?.ok_or(Failed::from(TABLES_OUTSIDE))?)
    } else {
        None
    };

    let records = (0..header.block_count)
        .map(|i| Block {
            position: u32(&blocks, i * RECORD) as i64 | high.as_ref().map_or(0, |h| (u16(h, i * 2) as i64) << 32),
            stored: u32(&blocks, i * RECORD + 4),
            size: u32(&blocks, i * RECORD + 8),
            flags: u32(&blocks, i * RECORD + 12),
        })
        .collect();

    let mut start = hash_at.min(block_at);
    let mut end = (hash_at + hash_len).max(block_at + block_len);
    if let Some(h) = &high {
        start = start.min(hi_at);
        end = end.max(hi_at + h.len() as i64);
    }
    Ok(Tables { hashes, blocks: records, proof_at: start, proof_length: end - start })
}

impl Tables {
    /// The block a name points at, or None: its neutral copy when it has one, else the first the walk meets.
    pub fn find(&self, name: &[u8]) -> Result<Option<usize>, Failed> {
        let count = self.hashes.len() / RECORD;
        let (a, b) = (crypt::hash(name, NAME_A), crypt::hash(name, NAME_B));
        let mut i = (crypt::hash(name, TABLE_OFFSET) % count as u32) as usize;
        let mut found = None;
        for _ in 0..count {
            let at = i * RECORD;
            i = (i + 1) % count;
            let block = u32(&self.hashes, at + 12);
            if block == EMPTY {
                break;
            }
            if block == DELETED || u32(&self.hashes, at) != a || u32(&self.hashes, at + 4) != b {
                continue;
            }
            if block as usize >= self.blocks.len() {
                return Err(HASH_OUTSIDE.into());
            }
            if u16(&self.hashes, at + 8) == NEUTRAL {
                return Ok(Some(block as usize));
            }
            if found.is_none() {
                found = Some(block as usize);
            }
        }
        Ok(found)
    }
}
