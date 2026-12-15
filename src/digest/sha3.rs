// Copyright 2026 The *ring* project authors.
//
// Permission to use, copy, modify, and/or distribute this software for any
// purpose with or without fee is hereby granted, provided that the above
// copyright notice and this permission notice appear in all copies.

use zeroize::Zeroize;

const ROUND_CONSTANTS: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808a,
    0x8000000080008000,
    0x000000000000808b,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008a,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000a,
    0x000000008000808b,
    0x800000000000008b,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800a,
    0x800000008000000a,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];

const ROTATION: [u32; 25] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];

pub(crate) struct Sponge {
    state: [u64; 25],
    block: [u8; 168],
    rate: usize,
    used: usize,
    suffix: u8,
    finalized: bool,
    squeeze_offset: usize,
}

impl Sponge {
    pub(crate) fn shake128() -> Self {
        Self::new(168, 0x1f)
    }

    pub(crate) fn shake256() -> Self {
        Self::new(136, 0x1f)
    }

    pub(crate) fn sha3_256() -> Self {
        Self::new(136, 0x06)
    }

    pub(crate) fn sha3_512() -> Self {
        Self::new(72, 0x06)
    }

    fn new(rate: usize, suffix: u8) -> Self {
        Self {
            state: [0; 25],
            block: [0; 168],
            rate,
            used: 0,
            suffix,
            finalized: false,
            squeeze_offset: 0,
        }
    }

    pub(crate) fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            if self.used == 0 && input.len() >= self.rate {
                absorb(&mut self.state, &input[..self.rate]);
                input = &input[self.rate..];
                continue;
            }

            let take = core::cmp::min(self.rate - self.used, input.len());
            self.block[self.used..self.used + take].copy_from_slice(&input[..take]);
            self.used += take;
            input = &input[take..];

            if self.used == self.rate {
                absorb(&mut self.state, &self.block[..self.rate]);
                self.block[..self.rate].fill(0);
                self.used = 0;
            }
        }
    }

    pub(crate) fn finalize(mut self, output: &mut [u8]) {
        self.squeeze(output);
    }

    pub(crate) fn squeeze(&mut self, mut output: &mut [u8]) {
        if !self.finalized {
            self.block[self.used] ^= self.suffix;
            self.block[self.rate - 1] ^= 0x80;
            absorb(&mut self.state, &self.block[..self.rate]);
            self.finalized = true;
        }

        while !output.is_empty() {
            if self.squeeze_offset == self.rate {
                keccak_f1600(&mut self.state);
                self.squeeze_offset = 0;
            }

            let take = core::cmp::min(self.rate - self.squeeze_offset, output.len());
            for (index, byte) in output[..take].iter_mut().enumerate() {
                let offset = self.squeeze_offset + index;
                *byte = (self.state[offset / 8] >> ((offset % 8) * 8)) as u8;
            }
            self.squeeze_offset += take;
            output = &mut output[take..];
        }
    }
}

impl Drop for Sponge {
    fn drop(&mut self) {
        self.state.zeroize();
        self.block.zeroize();
    }
}

pub(crate) fn sha3_256(input: &[u8]) -> [u8; 32] {
    let mut output = [0; 32];
    let mut sponge = Sponge::sha3_256();
    sponge.update(input);
    sponge.finalize(&mut output);
    output
}

pub(crate) fn sha3_512(input: &[u8]) -> [u8; 64] {
    let mut output = [0; 64];
    let mut sponge = Sponge::sha3_512();
    sponge.update(input);
    sponge.finalize(&mut output);
    output
}

fn absorb(state: &mut [u64; 25], block: &[u8]) {
    for (index, chunk) in block.chunks_exact(8).enumerate() {
        state[index] ^= u64::from_le_bytes(chunk.try_into().expect("8-byte lane"));
    }
    keccak_f1600(state);
}

fn keccak_f1600(state: &mut [u64; 25]) {
    for round_constant in ROUND_CONSTANTS {
        let mut columns = [0u64; 5];
        for x in 0..5 {
            columns[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }

        for x in 0..5 {
            let delta = columns[(x + 4) % 5] ^ columns[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                state[x + 5 * y] ^= delta;
            }
        }

        let mut permuted = [0u64; 25];
        for x in 0..5 {
            for y in 0..5 {
                let source = x + 5 * y;
                let target_x = y;
                let target_y = (2 * x + 3 * y) % 5;
                permuted[target_x + 5 * target_y] = state[source].rotate_left(ROTATION[source]);
            }
        }

        for x in 0..5 {
            for y in 0..5 {
                state[x + 5 * y] = permuted[x + 5 * y]
                    ^ ((!permuted[(x + 1) % 5 + 5 * y]) & permuted[(x + 2) % 5 + 5 * y]);
            }
        }

        state[0] ^= round_constant;
    }
}

#[cfg(test)]
mod tests {
    use super::Sponge;

    fn decode_hex<const N: usize>(input: &str) -> [u8; N] {
        assert_eq!(input.len(), 2 * N);
        let mut output = [0; N];
        for (index, pair) in input.as_bytes().chunks_exact(2).enumerate() {
            let digit = |byte: u8| match byte {
                b'0'..=b'9' => byte - b'0',
                b'a'..=b'f' => byte - b'a' + 10,
                _ => panic!("invalid hex"),
            };
            output[index] = (digit(pair[0]) << 4) | digit(pair[1]);
        }
        output
    }

    #[test]
    fn nist_fips_202_empty_input_vectors() {
        let mut sha3_256 = [0; 32];
        Sponge::sha3_256().finalize(&mut sha3_256);
        assert_eq!(
            sha3_256.as_slice(),
            decode_hex::<32>("a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a")
        );

        let mut sha3_512 = [0; 64];
        Sponge::sha3_512().finalize(&mut sha3_512);
        assert_eq!(
            sha3_512.as_slice(),
            decode_hex::<64>(
                "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"
            )
        );

        let mut shake128 = [0; 32];
        Sponge::shake128().finalize(&mut shake128);
        assert_eq!(
            shake128.as_slice(),
            decode_hex::<32>("7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26")
        );

        let mut shake256 = [0; 64];
        Sponge::shake256().finalize(&mut shake256);
        assert_eq!(
            shake256.as_slice(),
            decode_hex::<64>(
                "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be"
            )
        );
    }

    #[test]
    fn nist_fips_202_abc_vectors() {
        let mut sha3_256 = [0; 32];
        let mut sponge = Sponge::sha3_256();
        sponge.update(b"abc");
        sponge.finalize(&mut sha3_256);
        assert_eq!(
            sha3_256.as_slice(),
            decode_hex::<32>("3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532")
        );

        let mut sha3_512 = [0; 64];
        let mut sponge = Sponge::sha3_512();
        sponge.update(b"abc");
        sponge.finalize(&mut sha3_512);
        assert_eq!(
            sha3_512.as_slice(),
            decode_hex::<64>(
                "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
            )
        );

        let mut shake128 = [0; 32];
        let mut sponge = Sponge::shake128();
        sponge.update(b"abc");
        sponge.finalize(&mut shake128);
        assert_eq!(
            shake128.as_slice(),
            decode_hex::<32>("5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8")
        );

        let mut shake256 = [0; 64];
        let mut sponge = Sponge::shake256();
        sponge.update(b"abc");
        sponge.finalize(&mut shake256);
        assert_eq!(
            shake256.as_slice(),
            decode_hex::<64>(
                "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4"
            )
        );
    }

    #[test]
    fn update_boundaries_match_one_shot() {
        let input = [0x5a; 337];

        let mut one_shot = [0; 64];
        let mut sponge = Sponge::shake256();
        sponge.update(&input);
        sponge.finalize(&mut one_shot);

        let mut chunked = [0; 64];
        let mut sponge = Sponge::shake256();
        sponge.update(&input[..135]);
        sponge.update(&input[135..136]);
        sponge.update(&input[136..]);
        sponge.finalize(&mut chunked);

        assert_eq!(one_shot, chunked);
    }

    #[test]
    fn multi_block_sha3_matches_nist_test_vector() {
        let mut input = [0u8; 1088];
        for (index, byte) in input.iter_mut().enumerate() {
            *byte = index as u8;
        }
        assert_eq!(
            super::sha3_256(&input),
            decode_hex::<32>("e7c2ed8e01adf37c75d8acb4a833e112a838b42d45a1fe0439a740e3a7af997a")
        );
    }

    #[test]
    fn shake256_multiple_squeeze_calls_match_reference() {
        let input: [u8; 64] = core::array::from_fn(|index| index as u8);
        let mut output = [0u8; 32];
        let mut sponge = Sponge::shake256();
        sponge.update(&input);
        sponge.squeeze(&mut output[..7]);
        sponge.squeeze(&mut output[7..]);
        assert_eq!(
            output,
            decode_hex::<32>("755e8863a2b2bc067f51c1637a71c819d524dc37c17ba7a29c6ee3767c996a49")
        );
    }
}
