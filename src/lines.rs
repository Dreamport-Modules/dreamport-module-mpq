//! The ABI v4 listing: UTF-8 JSON Lines, the container first, then one line per file its listfile names, in that order:
//! where its bytes lie, why they cannot be located, or that this archive deletes it from the archives before it. A file
//! that is a solid of its own is named on the archive line, in the order its entries come.

use crate::host::{Container, Refused, TOO_LARGE};
use crate::mpq::locate::{self, Located, Range, Solid, ENCRYPTED_DECODER};
use crate::mpq::selection::{self, Kind};
use crate::mpq::unpack::refusal;
use crate::mpq::{listing, Failed};
use std::fmt::Write;

pub fn list_mpq(file: &Container) -> Result<Vec<u8>, Refused> {
    let mpq = match listing::read(file) {
        Ok(mpq) => mpq,
        Err(Failed::Problem(problem)) => return Err(Refused(refusal(&problem))),
        Err(Failed::Host(refused)) => return Err(refused),
    };
    let (index_at, index_length) = locate::proven(&mpq);

    let mut entries = Lines::default();
    let mut solids = String::new();
    let mut count = 0usize;
    let mut line = String::new();
    for named in &mpq.named {
        let kind = selection::kind(&mpq.tables.blocks[named.block]);
        if kind == Kind::LeftOut {
            continue;
        }
        line.clear();
        line.push_str("{\"path\":");
        quote(&mut line, &named.path);
        if kind == Kind::Deleted {
            line.push_str(",\"deleted\":true");
        } else {
            match locate::one(file, &mpq, named)? {
                Ok(Located::Range(range)) => entry(&mut line, &range),
                Ok(Located::Solid(s)) => {
                    solid(&mut solids, &s);
                    let _ = write!(line, ",\"solid\":{},\"at\":0,\"size\":{}", count, s.size);
                    count += 1;
                }
                Err(problem) => {
                    line.push_str(",\"problem\":");
                    quote(&mut line, problem.as_bytes());
                }
            }
        }
        line.push('}');
        entries.add(&line)?;
    }

    line.clear();
    let _ = write!(line, "{{\"archive\":{{\"indexAt\":{},\"indexLength\":{},\"mount\":\"\"", index_at, index_length);
    if count > 0 {
        let _ = write!(line, ",\"solids\":[{}]", solids);
    }
    line.push_str("}}");
    let mut lines = Lines::default();
    lines.add(&line)?;
    lines.out.try_reserve(entries.out.len()).map_err(|_| Refused(TOO_LARGE))?;
    lines.out.extend_from_slice(&entries.out);
    Ok(lines.out)
}

fn solid(solids: &mut String, s: &Solid) {
    if !solids.is_empty() {
        solids.push(',');
    }
    let _ = write!(solids, "{{\"offset\":{},\"length\":{},\"decoder\":\"{}\",\"size\":{},\"param\":{}}}", s.offset, s.length, ENCRYPTED_DECODER, s.size, s.key);
}

fn entry(line: &mut String, r: &Range) {
    let _ = write!(
        line,
        ",\"offset\":{},\"length\":{},\"method\":{},\"size\":{},\"decoder\":\"{}\",\"blockSize\":{},\"blocks\":",
        r.offset, r.length, r.method, r.size, r.decoder, r.block_size
    );
    numbers(line, &r.blocks);
    if !r.stored_blocks.is_empty() {
        line.push_str(",\"storedBlocks\":");
        numbers(line, &r.stored_blocks);
    }
    if let Some(param) = r.param {
        let _ = write!(line, ",\"param\":{}", param);
    }
}

fn numbers(line: &mut String, values: &[u32]) {
    line.push('[');
    for (i, v) in values.iter().enumerate() {
        if i > 0 {
            line.push(',');
        }
        let _ = write!(line, "{}", v);
    }
    line.push(']');
}

/// One character per byte, as the C# reader reads the listfile.
fn quote(line: &mut String, latin: &[u8]) {
    line.push('"');
    for &b in latin {
        match b {
            b'"' => line.push_str("\\\""),
            b'\\' => line.push_str("\\\\"),
            b if b < 0x20 => {
                let _ = write!(line, "\\u{:04x}", b);
            }
            b => line.push(b as char),
        }
    }
    line.push('"');
}

#[derive(Default)]
struct Lines {
    out: Vec<u8>,
}

impl Lines {
    fn add(&mut self, line: &str) -> Result<(), Refused> {
        self.out.try_reserve(line.len() + 1).map_err(|_| Refused(TOO_LARGE))?;
        self.out.extend_from_slice(line.as_bytes());
        self.out.push(b'\n');
        Ok(())
    }
}
