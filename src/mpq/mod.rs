//! The reader `mpq`: every file one Blizzard MPQ archive (formats 1 to 4) names in its own (listfile), and where its
//! bytes lie. A translation of Somnium's C# reader (`Unpackers/Mpq/*.cs`), one Rust file per C# file; selection, the
//! order between archives and the limits stay in the host, and the decoder `mpq` decodes one compressed piece.

pub mod bits;
pub mod block;
pub mod bytes;
pub mod bzip2;
pub mod bzip2_block;
pub mod crypt;
pub mod file_bytes;
pub mod header;
pub mod huffman;
pub mod listing;
pub mod locate;
pub mod selection;
pub mod tables;
pub mod unpack;

use crate::host::Refused;

/// A C# problem string, or a read the host refused, which ends the whole listing.
pub enum Failed {
    Problem(String),
    Host(Refused),
}

impl From<&'static str> for Failed {
    fn from(problem: &'static str) -> Failed {
        Failed::Problem(problem.to_string())
    }
}

impl From<Refused> for Failed {
    fn from(refused: Refused) -> Failed {
        Failed::Host(refused)
    }
}
