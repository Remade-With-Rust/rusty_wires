//! ChaCha20 a block at a time, on any machine.

pub(crate) const CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

fn quarter(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    for (x, y, z, by) in [(a, b, d, 16), (c, d, b, 12), (a, b, d, 8), (c, d, b, 7)] {
        s[x] = s[x].wrapping_add(s[y]);
        s[z] = (s[z] ^ s[x]).rotate_left(by);
    }
}

/// The block of keystream at `state`'s counter.
fn block(state: &[u32; 16]) -> [u8; 64] {
    let mut s = *state;
    for _ in 0..10 {
        for i in 0..4 {
            quarter(&mut s, i, i + 4, i + 8, i + 12);
        }
        for i in 0..4 {
            quarter(&mut s, i, (i + 1) % 4 + 4, (i + 2) % 4 + 8, (i + 3) % 4 + 12);
        }
    }
    let mut out = [0; 64];
    for ((o, w), first) in out.chunks_exact_mut(4).zip(s).zip(state) {
        o.copy_from_slice(&w.wrapping_add(*first).to_le_bytes());
    }
    out
}

/// Encrypt or decrypt `data` with the blocks after the first; the MAC's key, from the first.
pub(crate) fn apply(mut state: [u32; 16], data: &mut [u8]) -> [u8; 32] {
    let first = block(&state);
    for part in data.chunks_mut(64) {
        state[12] = state[12].wrapping_add(1);
        for (d, k) in part.iter_mut().zip(block(&state)) {
            *d ^= k;
        }
    }
    core::array::from_fn(|i| first[i])
}

/// The first round of the columns no block counter is in, worked out once for a message: they are the
/// same in all its blocks. Of the first column only the first sum.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) fn columns(s: &[u32; 16]) -> [u32; 16] {
    let mut x = *s;
    for i in 1..4 {
        let (a, b, c, d) = (i, 4 + i, 8 + i, 12 + i);
        x[a] = x[a].wrapping_add(x[b]);
        x[d] = (x[d] ^ x[a]).rotate_left(16);
        x[c] = x[c].wrapping_add(x[d]);
        x[b] = (x[b] ^ x[c]).rotate_left(12);
        x[a] = x[a].wrapping_add(x[b]);
        x[d] = (x[d] ^ x[a]).rotate_left(8);
        x[c] = x[c].wrapping_add(x[d]);
        x[b] = (x[b] ^ x[c]).rotate_left(7);
    }
    x[0] = x[0].wrapping_add(x[4]);
    x
}

