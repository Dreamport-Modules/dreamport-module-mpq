//! MpqBlock.cs: one block table record, where a file lies from the header, its stored and decoded sizes, its flags.

pub const IMPLODE: u32 = 0x0000_0100;
pub const COMPRESS: u32 = 0x0000_0200;
pub const ENCRYPTED: u32 = 0x0001_0000;
pub const FIX_KEY: u32 = 0x0002_0000;
pub const PATCH_FILE: u32 = 0x0010_0000;
pub const SINGLE_UNIT: u32 = 0x0100_0000;
pub const DELETE_MARKER: u32 = 0x0200_0000;
pub const EXISTS: u32 = 0x8000_0000;

#[derive(Clone, Copy, Default)]
pub struct Block {
    pub position: i64,
    pub stored: u32,
    pub size: u32,
    pub flags: u32,
}

impl Block {
    pub fn is(&self, flag: u32) -> bool {
        self.flags & flag != 0
    }

    /// Kept exactly as it decodes: no compression, no encryption, one range of the archive.
    pub fn as_it_lies(&self) -> bool {
        !self.is(COMPRESS | IMPLODE | ENCRYPTED)
    }
}
