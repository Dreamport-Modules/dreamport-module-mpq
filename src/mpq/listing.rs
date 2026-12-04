//! MpqListing.cs and MpqNamed.cs: one archive's header and tables, and the files its own (listfile) names. An MPQ keeps
//! only hashes of its names, so a file the listfile does not name cannot be named. Names are the listfile's, one byte per
//! character, '\' written '/', each found once: two spellings of one name are one file, as .NET's OrdinalIgnoreCase sees it.

use super::block::{Block, ENCRYPTED, FIX_KEY};
use super::header::{self, Header};
use super::tables::{self, Tables};
use super::unpack::*;
use super::{crypt, file_bytes, Failed};
use crate::host::Container;
use std::collections::HashSet;

pub const LISTFILE: &[u8] = b"(listfile)";
pub const MOST_LISTFILE: u32 = 64 << 20;

const INTERNAL: [&[u8]; 3] = [LISTFILE, b"(attributes)", b"(signature)"];

pub struct Named {
    pub path: Vec<u8>,
    pub block: usize,
}

pub struct Listing {
    pub header: Header,
    pub tables: Tables,
    pub named: Vec<Named>,
}

pub fn read(file: &Container) -> Result<Listing, Failed> {
    let header = header::read(file)?;
    let tables = tables::read(file, &header)?;
    let mut listing = Listing { header, tables, named: Vec::new() };
    let text = listing.listfile_text(file)?;

    for name in INTERNAL {
        listing.tables.find(name)?;
    }

    let mut seen = HashSet::new();
    for line in text.split(|&c| c == b'\r' || c == b'\n' || c == b';' || c == 0).filter(|l| !l.is_empty()) {
        if !seen.insert(folded(line)) || INTERNAL.contains(&line) {
            continue;
        }
        if let Some(block) = listing.tables.find(line)? {
            let path = line.iter().map(|&c| if c == b'\\' { b'/' } else { c }).collect();
            listing.named.push(Named { path, block });
        }
    }
    Ok(listing)
}

/// The key .NET's OrdinalIgnoreCase gives a name of characters 0 to 255 once '/' is '\': ASCII and Latin-1 letters upper case.
fn folded(line: &[u8]) -> Vec<u8> {
    line.iter()
        .map(|&c| match c {
            b'/' => b'\\',
            b'a'..=b'z' => c - 32,
            0xE0..=0xFE if c != 0xF7 => c - 32,
            _ => c,
        })
        .collect()
}

impl Listing {
    /// A file the archive holds, decoded; its key comes from its name, and from where it lies when the archive says so.
    pub fn bytes(&self, file: &Container, path: &[u8], b: &Block) -> Result<Vec<u8>, Failed> {
        let key = if b.is(ENCRYPTED) { crypt::key_of(path, b.position as u32, b.size, b.is(FIX_KEY)) } else { 0 };
        file_bytes::read(file, self.header.base + b.position, b, key, self.header.sector_size())
    }

    fn listfile_text(&self, file: &Container) -> Result<Vec<u8>, Failed> {
        let block = match self.tables.find(LISTFILE)? {
            Some(block) => self.tables.blocks[block],
            None => return Ok(Vec::new()),
        };
        if block.size > MOST_LISTFILE {
            return Err(LISTFILE_TOO_LARGE.into());
        }
        match self.bytes(file, LISTFILE, &block) {
            Ok(bytes) => Ok(bytes),
            Err(Failed::Problem(problem)) => Err(Failed::Problem(format!("{}: {}", LISTFILE_UNREAD, problem))),
            Err(host) => Err(host),
        }
    }
}
