//! MpqBits.cs: bits read most significant first, as bzip2 writes them. Reading past the input is `Broken`.

#[derive(Debug)]
pub struct Broken;

pub struct Bits<'a> {
    input: &'a [u8],
    at: usize,
    bit: u32,
}

impl<'a> Bits<'a> {
    pub fn new(input: &'a [u8], at: usize) -> Bits<'a> {
        Bits { input, at, bit: 0 }
    }

    pub fn bit(&mut self) -> Result<u32, Broken> {
        let byte = *self.input.get(self.at).ok_or(Broken)?;
        let b = (byte as u32 >> (7 - self.bit)) & 1;
        self.bit += 1;
        if self.bit == 8 {
            self.bit = 0;
            self.at += 1;
        }
        Ok(b)
    }

    pub fn int(&mut self, count: u32) -> Result<u32, Broken> {
        let mut v = 0u32;
        for _ in 0..count {
            v = (v << 1) | self.bit()?;
        }
        Ok(v)
    }

    pub fn long(&mut self, count: u32) -> Result<u64, Broken> {
        let mut v = 0u64;
        for _ in 0..count {
            v = (v << 1) | self.bit()? as u64;
        }
        Ok(v)
    }

    /// Only the padding of the last byte is left: nothing follows the stream.
    pub fn ends_here(&self) -> bool {
        if self.bit == 0 {
            self.at == self.input.len()
        } else {
            self.at + 1 == self.input.len()
        }
    }
}
