//! MpqFileBytes.cs: one MPQ file decoded into exactly its size: kept as it lies; one unit; or sectors, each listed in the
//! offset table at its start, each kept when it is as long as it decodes to and otherwise one byte naming its compression,
//! then the compressed bytes. Encrypted words are decrypted with the file's key, the offset table with the key less one
//! and sector i with the key plus i. Here it reads the (listfile); `decompress` is also the decoder `mpq`, and `keyed`
//! the decoder `mpq-encrypted`.

use super::block::{Block, COMPRESS, ENCRYPTED, IMPLODE, SINGLE_UNIT};
use super::bytes::u32;
use super::unpack::*;
use super::{bzip2, crypt, Failed};
use crate::host::Container;
use crate::zlib;

pub const ZLIB: u8 = 0x02;
pub const BZIP2: u8 = 0x10;

pub fn read(file: &Container, at: i64, block: &Block, key: u32, sector_size: u32) -> Result<Vec<u8>, Failed> {
    if block.size == 0 {
        return Ok(Vec::new());
    }
    if block.is(IMPLODE) {
        return Err(IMPLODED.into());
    }
    if block.stored > i32::MAX as u32 || block.size > i32::MAX as u32 {
        return Err(TOO_LARGE_EXTRACTED.into());
    }
    let raw = file.at(at, block.stored as i64)?.ok_or(Failed::from(OUTSIDE))?;

    if !block.is(COMPRESS) {
        return kept(raw, block, key, sector_size);
    }
    if block.is(SINGLE_UNIT) {
        return unit(raw, block, key);
    }
    sectors(raw, block, key, sector_size)
}

fn kept(mut raw: Vec<u8>, block: &Block, key: u32, sector_size: u32) -> Result<Vec<u8>, Failed> {
    if raw.len() != block.size as usize {
        return Err(STORED_SIZES.into());
    }
    if block.is(ENCRYPTED) {
        let step = if block.is(SINGLE_UNIT) { raw.len() } else { sector_size as usize };
        for (i, piece) in raw.chunks_mut(step).enumerate() {
            crypt::decrypt(piece, key.wrapping_add(i as u32));
        }
    }
    Ok(raw)
}

fn unit(mut raw: Vec<u8>, block: &Block, key: u32) -> Result<Vec<u8>, Failed> {
    if block.is(ENCRYPTED) {
        crypt::decrypt(&mut raw, key);
    }
    let size = block.size as usize;
    if raw.len() == size {
        return Ok(raw);
    }
    if raw.len() > size {
        return Err(STORED_SIZES.into());
    }
    let mut output = vec![0u8; size];
    decompress(&raw, &mut output).map_err(Failed::Problem)?;
    Ok(output)
}

fn sectors(mut raw: Vec<u8>, block: &Block, key: u32, sector_size: u32) -> Result<Vec<u8>, Failed> {
    let size = block.size as u64;
    let count = size.div_ceil(sector_size as u64) as usize;
    let table_length = (count + 1) * 4;
    if table_length > raw.len() {
        return Err(SECTORS_BROKEN.into());
    }
    if block.is(ENCRYPTED) {
        crypt::decrypt(&mut raw[..table_length], key.wrapping_sub(1));
    }

    let mut output = vec![0u8; block.size as usize];
    for i in 0..count {
        let (start, end) = (u32(&raw, i * 4) as usize, u32(&raw, i * 4 + 4) as usize);
        let want = (sector_size as u64).min(size - i as u64 * sector_size as u64) as usize;
        if start < table_length || end <= start || end > raw.len() || end - start > want {
            return Err(SECTORS_BROKEN.into());
        }
        if block.is(ENCRYPTED) {
            crypt::decrypt(&mut raw[start..end], key.wrapping_add(i as u32));
        }
        let into = &mut output[i * sector_size as usize..i * sector_size as usize + want];
        if end - start == want {
            into.copy_from_slice(&raw[start..end]);
        } else {
            decompress(&raw[start..end], into).map_err(Failed::Problem)?;
        }
    }
    Ok(output)
}

/// One encrypted block, as the C# reader reads a sector or a piece: decrypted with its key, then kept when it is as long as
/// it decodes to, otherwise decompressed. The input is left as the host gave it.
pub fn keyed(piece: &[u8], key: u32, output: &mut [u8]) -> Result<(), Option<String>> {
    let mut plain = Vec::new();
    plain.try_reserve_exact(piece.len()).map_err(|_| None)?;
    plain.extend_from_slice(piece);
    crypt::decrypt(&mut plain, key);
    if plain.len() == output.len() {
        output.copy_from_slice(&plain);
        return Ok(());
    }
    decompress(&plain, output).map_err(Some)
}

/// One compressed piece: its first byte names the compression, the rest decodes to exactly `output`'s length.
pub fn decompress(piece: &[u8], output: &mut [u8]) -> Result<(), String> {
    let (mask, body) = match piece.split_first() {
        Some(split) => split,
        None => return Err(UNDECODED.to_string()),
    };
    let decoded = match *mask {
        ZLIB => zlib::into(body, output) == output.len() as i64,
        BZIP2 => bzip2::into(body, output),
        other => return Err(format!("{} (0x{:02X})", OTHER_CODEC, other)),
    };
    if decoded {
        Ok(())
    } else {
        output.fill(0);
        Err(UNDECODED.to_string())
    }
}
