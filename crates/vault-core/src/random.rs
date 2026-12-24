use crate::error::{Error, Result};

pub trait Random {
    fn fill(&mut self, buf: &mut [u8]) -> Result<()>;
}

/// The operating system generator.
pub struct SystemRandom;

impl Random for SystemRandom {
    fn fill(&mut self, buf: &mut [u8]) -> Result<()> {
        getrandom::fill(buf).map_err(|_| Error::Random)
    }
}
