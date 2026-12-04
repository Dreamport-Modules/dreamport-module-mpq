//! MpqUnpack.cs: the problems a listing shares with the reader, word for word, and the one it adds.

pub const NOT_MPQ: &str = "it is not an MPQ archive: no MPQ header lies at its start or on a 512-byte boundary";
pub const OTHER_FORMAT: &str = "it is an MPQ format this reader does not open; it opens versions 1 to 4";
pub const HEADER_SHORT: &str = "its header is shorter than its format's";
pub const TOO_LARGE_SECTOR: &str = "its sectors are over 16 MiB";
pub const NO_TABLES: &str = "it keeps no hash and block tables (only the HET and BET tables of later archives), which this reader does not read";
pub const TABLES_TOO_LARGE: &str = "its hash or block table declares more than 4,194,304 entries";
pub const TABLES_OUTSIDE: &str = "its hash, block or hi-block table does not fit inside it";
pub const HASH_OUTSIDE: &str = "its hash table points at a block its block table does not hold";
pub const LISTFILE_TOO_LARGE: &str = "its (listfile) is over 64 MiB";
pub const LISTFILE_UNREAD: &str = "its (listfile) cannot be read";
pub const TABLES_APART: &str = "its tables lie more than 64 MiB apart, too far to prove before each read; prepare it in extract mode";

pub const OUTSIDE: &str = "a file's bytes do not lie inside the archive";
pub const STORED_SIZES: &str = "a file kept as it is declares two different sizes";
pub const TOO_LARGE_FILE: &str = "a file declares more than 2 GiB";
pub const TOO_LARGE_UNIT: &str = "a file compressed in one piece declares more than 64 MiB, more than this reader decodes at once";
pub const EXPANDS: &str = "a compressed file declares more bytes than its sectors could hold";
pub const SECTORS_BROKEN: &str = "a file's sector offsets do not lie inside it, in order";
pub const UNDECODED: &str = "a file does not decode to the size it declares";
pub const OTHER_CODEC: &str = "a file is compressed in a way this reader does not decode; it decodes zlib and bzip2";
pub const IMPLODED: &str = "a file is imploded (PKWARE), which this reader does not decode yet";
pub const TOO_LARGE_EXTRACTED: &str = "a file is over 512 MiB, more than one copy may be; read it in place (index mode)";

pub const ENCRYPTED_FILE: &str ="an encrypted file: its key comes from its name and each sector's from its place, which a listing cannot give a decoder";

/// What `dp_list` returns for an archive it cannot list: -2 for what this reader does not open, -1 for the rest.
pub fn refusal(problem: &str) -> i64 {
    let unread_unsupported = problem.strip_prefix(LISTFILE_UNREAD).and_then(|p| p.strip_prefix(": ")).is_some_and(|p| p == IMPLODED || p.starts_with(OTHER_CODEC));
    if unread_unsupported || [OTHER_FORMAT, TOO_LARGE_SECTOR, NO_TABLES, TABLES_TOO_LARGE, LISTFILE_TOO_LARGE, TABLES_APART].contains(&problem) {
        -2
    } else {
        -1
    }
}
