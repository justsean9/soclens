mod redaction;
mod sigma;
mod spl;

/// Deterministic xorshift64 PRNG so fuzz/property sweeps are 100% reproducible.
pub struct DeterministicRng(u64);

impl DeterministicRng {
    pub fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    pub fn next_range(&mut self, lo: usize, hi_inclusive: usize) -> usize {
        let span = hi_inclusive - lo + 1;
        lo + (self.next_u64() as usize % span)
    }
}
