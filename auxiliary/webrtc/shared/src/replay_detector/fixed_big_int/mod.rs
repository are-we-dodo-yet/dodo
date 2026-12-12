use std::fmt;

enum Storage {
  /// Inline 128-bit window covering all standard SRTP (64/128-bit) and DTLS (64-bit)
  /// replay windows with zero heap allocation and single-instruction shifts.
  Inline(u128),
  Heap(Vec<u64>),
}

#[cfg(test)]
impl Storage {
  fn is_zero(&self) -> bool {
    match self {
      Storage::Inline(v) => *v == 0,
      Storage::Heap(words) => words.iter().all(|w| *w == 0),
    }
  }
}

// FixedBigInt is the fix-sized multi-word integer.
pub(crate) struct FixedBigInt {
  bits: Storage,
  n: usize,
  msb_mask: u64,
  inline_mask: u128,
}

impl fmt::Display for FixedBigInt {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let mut out = String::new();
    match &self.bits {
      Storage::Inline(v) => {
        let chunks = self.n.div_ceil(64).max(1);
        for i in (0..chunks).rev() {
          let word = (*v >> (i * 64)) as u64;
          out += format!("{word:016X}").as_str();
        }
      }
      Storage::Heap(words) => {
        for i in (0..words.len()).rev() {
          out += format!("{:016X}", words[i]).as_str();
        }
      }
    }

    write!(f, "{out}")
  }
}

impl FixedBigInt {
  pub(crate) fn new(n: usize) -> Self {
    if n <= 128 {
      let inline_mask = if n == 0 {
        0
      } else if n == 128 {
        u128::MAX
      } else {
        (1u128 << n) - 1
      };
      return FixedBigInt {
        bits: Storage::Inline(0),
        n,
        msb_mask: 0,
        inline_mask,
      };
    }

    let chunk_size = n.div_ceil(64).max(1);

    FixedBigInt {
      bits: Storage::Heap(vec![0; chunk_size]),
      n,
      // The top word holds the window's last `n % 64` bits; a shift must clear only
      // the bits above them.
      msb_mask: if n.is_multiple_of(64) {
        u64::MAX
      } else {
        (1 << (n % 64)) - 1
      },
      inline_mask: 0,
    }
  }

  // lsh is the left shift operation.
  #[inline]
  pub(crate) fn lsh(&mut self, n: usize) {
    if n == 0 {
      return;
    }
    match &mut self.bits {
      Storage::Inline(v) => {
        if n >= 128 {
          *v = 0;
        } else {
          *v = (*v << n) & self.inline_mask;
        }
      }
      Storage::Heap(words) => {
        let n_chunk = (n / 64) as isize;
        let n_n = n % 64;

        for i in (0..words.len() as isize).rev() {
          let mut carry: u64 = 0;
          if i - n_chunk >= 0 {
            carry = if n_n >= 64 {
              0
            } else {
              words[(i - n_chunk) as usize] << n_n
            };
            if i - n_chunk > 0 {
              carry |= if n_n == 0 {
                0
              } else {
                words[(i - n_chunk - 1) as usize] >> (64 - n_n)
              };
            }
          }
          words[i as usize] = if n >= 64 {
            carry
          } else {
            (words[i as usize] << n) | carry
          };
        }

        let last = words.len() - 1;
        words[last] &= self.msb_mask;
      }
    }
  }

  // bit returns i-th bit of the fixedBigInt.
  #[inline]
  pub(crate) fn bit(&self, i: usize) -> usize {
    if i >= self.n {
      return 0;
    }
    match &self.bits {
      Storage::Inline(v) => usize::from((*v >> i) & 1 != 0),
      Storage::Heap(words) => {
        let chunk = i / 64;
        let pos = i % 64;
        usize::from(words[chunk] & (1 << pos) != 0)
      }
    }
  }

  // set_bit sets i-th bit to 1.
  #[inline]
  pub(crate) fn set_bit(&mut self, i: usize) {
    if i >= self.n {
      return;
    }
    match &mut self.bits {
      Storage::Inline(v) => *v |= 1u128 << i,
      Storage::Heap(words) => {
        let chunk = i / 64;
        let pos = i % 64;
        words[chunk] |= 1 << pos;
      }
    }
  }
}
