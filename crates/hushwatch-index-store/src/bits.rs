//! A set of document numbers in one segment, one bit each.

/// Documents in a block, the unit in which columns are read and summarised.
pub const BLOCK: u32 = 256;
pub const BLOCK_WORDS: usize = (BLOCK / 64) as usize;

#[derive(Clone, Debug, PartialEq)]
pub struct Bits {
    words: Vec<u64>,
    len: u32,
}

impl Bits {
    pub fn none(len: u32) -> Bits {
        Bits {
            words: vec![0; (len as usize).div_ceil(64)],
            len,
        }
    }

    pub fn all(len: u32) -> Bits {
        let mut b = Bits {
            words: vec![!0; (len as usize).div_ceil(64)],
            len,
        };
        b.trim();
        b
    }

    fn trim(&mut self) {
        let tail = self.len % 64;
        if let (true, Some(w)) = (tail != 0, self.words.last_mut()) {
            *w &= (1 << tail) - 1;
        }
    }

    /// How many documents the segment has, in the set or not.
    pub fn len(&self) -> u32 {
        self.len
    }

    pub fn set(&mut self, i: u32) {
        self.words[(i / 64) as usize] |= 1 << (i % 64);
    }

    pub fn get(&self, i: u32) -> bool {
        self.words[(i / 64) as usize] >> (i % 64) & 1 == 1
    }

    pub fn and(&mut self, o: &Bits) {
        self.words
            .iter_mut()
            .zip(&o.words)
            .for_each(|(a, b)| *a &= b);
    }

    pub fn or(&mut self, o: &Bits) {
        self.words
            .iter_mut()
            .zip(&o.words)
            .for_each(|(a, b)| *a |= b);
    }

    pub fn and_not(&mut self, o: &Bits) {
        self.words
            .iter_mut()
            .zip(&o.words)
            .for_each(|(a, b)| *a &= !b);
    }

    pub fn is_empty(&self) -> bool {
        self.words.iter().all(|w| *w == 0)
    }

    pub fn count(&self) -> u64 {
        self.words.iter().map(|w| u64::from(w.count_ones())).sum()
    }

    /// Every block in turn; the last may have fewer words.
    pub fn blocks(&self) -> std::slice::Chunks<'_, u64> {
        self.words.chunks(BLOCK_WORDS)
    }

    /// Sets the first `len` documents of a block.
    pub fn set_block(&mut self, block: usize, len: usize) {
        let from = block * BLOCK_WORDS;
        for (i, w) in self.words[from..][..len.div_ceil(64)]
            .iter_mut()
            .enumerate()
        {
            *w |= match len - i * 64 {
                n if n < 64 => (1 << n) - 1,
                _ => !0,
            };
        }
    }

    /// Adds the documents of one block.
    pub fn or_block(&mut self, block: usize, bits: &[u64; BLOCK_WORDS]) {
        self.words[block * BLOCK_WORDS..]
            .iter_mut()
            .zip(bits)
            .for_each(|(a, b)| *a |= b);
    }

    pub fn iter(&self) -> impl Iterator<Item = u32> + '_ {
        self.words.iter().enumerate().flat_map(|(i, &w)| {
            let mut w = w;
            std::iter::from_fn(move || {
                (w != 0).then(|| {
                    let b = w.trailing_zeros();
                    w &= w - 1;
                    i as u32 * 64 + b
                })
            })
        })
    }

    pub fn to_vec(&self) -> Vec<u32> {
        let mut v = Vec::with_capacity(self.count() as usize);
        v.extend(self.iter());
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_algebra() {
        let mut a = Bits::none(130);
        for i in [0, 63, 64, 129] {
            a.set(i);
        }
        assert_eq!(a.to_vec(), [0, 63, 64, 129]);
        let mut n = Bits::all(130);
        assert_eq!(n.count(), 130);
        n.and_not(&a);
        assert_eq!(n.count(), 126);
        n.and(&a);
        assert!(n.is_empty());
        n.or(&a);
        assert_eq!(n, a);
        assert!(a.get(64) && !a.get(65));
        assert_eq!(Bits::all(0).count(), 0);
    }

    #[test]
    fn blocks() {
        let mut a = Bits::none(700);
        a.set_block(1, 256);
        a.set_block(2, 188);
        assert_eq!(a.to_vec(), (256..700).collect::<Vec<u32>>());
        a.or_block(0, &[1, 0, 0, 1 << 63]);
        assert_eq!(a.count(), 446);
        assert!(a.get(0) && a.get(255));
        let n: Vec<usize> = a.blocks().map(<[u64]>::len).collect();
        assert_eq!(n, [4, 4, 3]);
    }
}
