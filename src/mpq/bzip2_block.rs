//! MpqBzip2Block.cs: one bzip2 block after its magic and CRC: which bytes it uses, its Huffman tables and the selectors
//! that choose one for each group of 50 symbols, the symbols (runs of the front byte as RUNA and RUNB, else a
//! move-to-front index), the Burrows-Wheeler transform undone from its origin pointer, then each four equal bytes'
//! repeat count. Returns the block's CRC.

use super::bits::{Bits, Broken};
use super::huffman::Huffman;
use std::sync::OnceLock;

const GROUP_SIZE: usize = 50;
const MOST_SELECTORS: usize = 18002;
const MOST_CODE_LENGTH: usize = 20;

static CRC: OnceLock<[u32; 256]> = OnceLock::new();

pub fn decode(bits: &mut Bits, block_most: usize, output: &mut [u8], wrote: &mut usize) -> Result<u32, Broken> {
    if bits.bit()? != 0 {
        return Err(Broken);
    }
    let origin = bits.int(24)? as usize;

    let mut unseq = [0u8; 256];
    let mut in_use = 0usize;
    let groups16 = bits.int(16)?;
    for i in 0..16 {
        if groups16 & (0x8000 >> i) == 0 {
            continue;
        }
        let used = bits.int(16)?;
        for j in 0..16 {
            if used & (0x8000 >> j) != 0 {
                unseq[in_use] = (i * 16 + j) as u8;
                in_use += 1;
            }
        }
    }
    if in_use == 0 {
        return Err(Broken);
    }
    let alphabet = in_use + 2;

    let table_count = bits.int(3)? as usize;
    let selector_count = bits.int(15)? as usize;
    if !(2..=6).contains(&table_count) || selector_count == 0 || selector_count > MOST_SELECTORS {
        return Err(Broken);
    }

    let selectors = selectors(bits, table_count, selector_count)?;
    let mut tables = Vec::with_capacity(table_count);
    for _ in 0..table_count {
        tables.push(Huffman::new(&lengths(bits, alphabet)?, MOST_CODE_LENGTH)?);
    }

    let most = (block_most as i64).min((output.len() - *wrote) as i64 * 5 / 4 + 16) as usize;
    let mut block = vec![0u8; most];
    let count = symbols(bits, &tables, &selectors, &unseq, in_use, &mut block)?;
    if origin >= count {
        return Err(Broken);
    }
    undo(&block, count, origin, output, wrote)
}

fn selectors(bits: &mut Bits, table_count: usize, selector_count: usize) -> Result<Vec<u8>, Broken> {
    let mut order: Vec<u8> = (0..table_count as u8).collect();
    let mut selectors = vec![0u8; selector_count];
    for s in selectors.iter_mut() {
        let mut j = 0usize;
        while bits.bit()? == 1 {
            j += 1;
            if j >= table_count {
                return Err(Broken);
            }
        }
        let chosen = order[j];
        order.copy_within(0..j, 1);
        order[0] = chosen;
        *s = chosen;
    }
    Ok(selectors)
}

fn lengths(bits: &mut Bits, alphabet: usize) -> Result<Vec<usize>, Broken> {
    let mut lengths = vec![0usize; alphabet];
    let mut current = bits.int(5)? as i32;
    for l in lengths.iter_mut() {
        loop {
            if current < 1 || current > MOST_CODE_LENGTH as i32 {
                return Err(Broken);
            }
            if bits.bit()? == 0 {
                break;
            }
            current += if bits.bit()? == 0 { 1 } else { -1 };
        }
        *l = current as usize;
    }
    Ok(lengths)
}

fn symbols(bits: &mut Bits, tables: &[Huffman], selectors: &[u8], unseq: &[u8; 256], in_use: usize, block: &mut [u8]) -> Result<usize, Broken> {
    let mut front = [0u8; 256];
    for (i, f) in front.iter_mut().enumerate() {
        *f = i as u8;
    }
    let end = in_use + 1;
    let (mut count, mut group, mut left) = (0usize, usize::MAX, 0usize);
    let (mut run, mut weight) = (0i64, 0i64);
    loop {
        if left == 0 {
            group = group.wrapping_add(1);
            if group >= selectors.len() {
                return Err(Broken);
            }
            left = GROUP_SIZE;
        }
        left -= 1;
        let symbol = tables[selectors[group] as usize].decode(bits)?;
        if symbol <= 1 {
            if weight == 0 {
                weight = 1;
            }
            run += weight << symbol;
            weight <<= 1;
            if run > block.len() as i64 {
                return Err(Broken);
            }
            continue;
        }

        if weight != 0 {
            if count as i64 + run > block.len() as i64 {
                return Err(Broken);
            }
            let b = unseq[front[0] as usize];
            block[count..count + run as usize].fill(b);
            count += run as usize;
            run = 0;
            weight = 0;
        }

        if symbol == end {
            return Ok(count);
        }

        let index = symbol - 1;
        let moved = front[index];
        front.copy_within(0..index, 1);
        front[0] = moved;
        if count >= block.len() {
            return Err(Broken);
        }
        block[count] = unseq[moved as usize];
        count += 1;
    }
}

fn undo(block: &[u8], count: usize, origin: usize, output: &mut [u8], wrote: &mut usize) -> Result<u32, Broken> {
    let mut starts = [0usize; 256];
    for &b in &block[..count] {
        starts[b as usize] += 1;
    }
    let mut sum = 0;
    for s in starts.iter_mut() {
        let n = *s;
        *s = sum;
        sum += n;
    }
    let mut next = vec![0u32; count];
    for (i, &b) in block[..count].iter().enumerate() {
        next[starts[b as usize]] = i as u32;
        starts[b as usize] += 1;
    }

    let table = crc();
    let mut crc: u32 = 0xFFFF_FFFF;
    let (mut at, mut last, mut same) = (next[origin] as usize, -1i32, 0);
    for _ in 0..count {
        let b = block[at];
        at = next[at] as usize;
        if same == 4 {
            if output.len() - *wrote < b as usize {
                return Err(Broken);
            }
            for _ in 0..b {
                crc = put(output, wrote, last as u8, crc, table);
            }
            same = 0;
            last = -1;
            continue;
        }
        if *wrote >= output.len() {
            return Err(Broken);
        }
        crc = put(output, wrote, b, crc, table);
        same = if b as i32 == last { same + 1 } else { 1 };
        last = b as i32;
    }
    Ok(!crc)
}

fn put(output: &mut [u8], wrote: &mut usize, b: u8, crc: u32, table: &[u32; 256]) -> u32 {
    output[*wrote] = b;
    *wrote += 1;
    (crc << 8) ^ table[((crc >> 24) ^ b as u32) as usize]
}

fn crc() -> &'static [u32; 256] {
    CRC.get_or_init(|| {
        let mut table = [0u32; 256];
        for (i, t) in table.iter_mut().enumerate() {
            let mut c = (i as u32) << 24;
            for _ in 0..8 {
                c = if c & 0x8000_0000 != 0 { (c << 1) ^ 0x04C1_1DB7 } else { c << 1 };
            }
            *t = c;
        }
        table
    })
}
