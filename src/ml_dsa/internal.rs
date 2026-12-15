// Copyright 2026 The *ring* project authors.
//
// Permission to use, copy, modify, and/or distribute this software for any
// purpose with or without fee is hereby granted, provided that the above
// copyright notice and this permission notice appear in all copies.

use crate::digest::sha3::Sponge;
use zeroize::Zeroize;

const N: usize = 256;
const Q: i64 = 8_380_417;
const MAX_K: usize = 8;
const MAX_L: usize = 7;

type Poly = [i32; N];
type PolyMatrix = [[Poly; MAX_L]; MAX_K];

#[derive(Clone, Copy)]
pub(super) struct Parameters {
    k: usize,
    l: usize,
    eta: i32,
    tau: usize,
    beta: i32,
    gamma1: i32,
    gamma2: i32,
    omega: usize,
    ctilde_bytes: usize,
}

impl Parameters {
    pub(super) const fn ml_dsa_44() -> Self {
        Self {
            k: 4,
            l: 4,
            eta: 2,
            tau: 39,
            beta: 78,
            gamma1: 1 << 17,
            gamma2: (Q as i32 - 1) / 88,
            omega: 80,
            ctilde_bytes: 32,
        }
    }

    pub(super) const fn ml_dsa_65() -> Self {
        Self {
            k: 6,
            l: 5,
            eta: 4,
            tau: 49,
            beta: 196,
            gamma1: 1 << 19,
            gamma2: (Q as i32 - 1) / 32,
            omega: 55,
            ctilde_bytes: 48,
        }
    }

    pub(super) const fn ml_dsa_87() -> Self {
        Self {
            k: 8,
            l: 7,
            eta: 2,
            tau: 60,
            beta: 120,
            gamma1: 1 << 19,
            gamma2: (Q as i32 - 1) / 32,
            omega: 75,
            ctilde_bytes: 64,
        }
    }
}

struct KeyMaterial {
    public_key: [u8; 32 + MAX_K * 320],
    tr: [u8; 64],
    key: [u8; 32],
    s1: [[i32; N]; MAX_L],
    s2: [[i32; N]; MAX_K],
    t0: [[i32; N]; MAX_K],
}

impl Drop for KeyMaterial {
    fn drop(&mut self) {
        self.tr.zeroize();
        self.key.zeroize();
        self.s1.zeroize();
        self.s2.zeroize();
        self.t0.zeroize();
    }
}

fn reduce(value: i64) -> i32 {
    let remainder = value % Q;
    let negative_mask = remainder >> 63;
    (remainder + (Q & negative_mask)) as i32
}

fn add(a: &Poly, b: &Poly) -> Poly {
    let mut output = [0; N];
    for i in 0..N {
        output[i] = reduce(a[i] as i64 + b[i] as i64);
    }
    output
}

fn sub(a: &Poly, b: &Poly) -> Poly {
    let mut output = [0; N];
    for i in 0..N {
        output[i] = reduce(a[i] as i64 - b[i] as i64);
    }
    output
}

fn multiply(a: &Poly, b: &Poly) -> Poly {
    let mut accumulator = [0i64; N];
    for (i, &left) in a.iter().enumerate() {
        for (j, &right) in b.iter().enumerate() {
            let index = i + j;
            let product = left as i64 * right as i64;
            if index < N {
                accumulator[index] += product;
            } else {
                accumulator[index - N] -= product;
            }
        }
    }
    let mut output = [0; N];
    for i in 0..N {
        output[i] = reduce(accumulator[i]);
    }
    accumulator.zeroize();
    output
}

fn modular_power(mut base: i64, mut exponent: u32) -> i32 {
    let mut result = 1i64;
    while exponent != 0 {
        if exponent & 1 != 0 {
            result = result * base % Q;
        }
        base = base * base % Q;
        exponent >>= 1;
    }
    result as i32
}

fn bit_reverse_8(value: usize) -> u32 {
    (value as u8).reverse_bits() as u32
}

fn ntt(poly: &mut Poly) {
    let mut index = 0usize;
    let mut length = N / 2;
    while length > 0 {
        let mut start = 0;
        while start < N {
            index += 1;
            let zeta = modular_power(1753, bit_reverse_8(index));
            for offset in start..start + length {
                let product = reduce(zeta as i64 * poly[offset + length] as i64);
                let value = poly[offset];
                poly[offset] = reduce(value as i64 + product as i64);
                poly[offset + length] = reduce(value as i64 - product as i64);
            }
            start += 2 * length;
        }
        length >>= 1;
    }
}

fn inverse_ntt(poly: &mut Poly) {
    let mut index = N;
    let mut length = 1;
    while length < N {
        let mut start = 0;
        while start < N {
            index -= 1;
            let zeta = -modular_power(1753, bit_reverse_8(index));
            for offset in start..start + length {
                let value = poly[offset];
                let other = poly[offset + length];
                poly[offset] = reduce(value as i64 + other as i64);
                poly[offset + length] = reduce(zeta as i64 * (value as i64 - other as i64));
            }
            start += 2 * length;
        }
        length <<= 1;
    }
    for value in poly {
        *value = reduce(*value as i64 * 8_347_681);
    }
}

fn shake256(input: &[u8], output: &mut [u8]) {
    let mut sponge = Sponge::shake256();
    sponge.update(input);
    sponge.finalize(output);
}

fn expand_matrix(rho: &[u8; 32], params: Parameters, matrix: &mut PolyMatrix) {
    for (row_index, row) in matrix.iter_mut().enumerate().take(params.k) {
        for (column_index, poly) in row.iter_mut().enumerate().take(params.l) {
            let mut input = [0u8; 34];
            input[..32].copy_from_slice(rho);
            input[32] = column_index as u8;
            input[33] = row_index as u8;
            let mut sponge = Sponge::shake128();
            sponge.update(&input);
            sample_uniform(&mut sponge, poly);
            input.zeroize();
        }
    }
}

fn sample_uniform(sponge: &mut Sponge, output: &mut Poly) {
    let mut buffer = [0u8; 168];
    let mut filled = 0;
    while filled < N {
        sponge.squeeze(&mut buffer);
        for chunk in buffer.chunks_exact(3) {
            let value = (chunk[0] as u32) | ((chunk[1] as u32) << 8) | ((chunk[2] as u32) << 16);
            let value = value & 0x7f_ffff;
            if value < Q as u32 {
                output[filled] = value as i32;
                filled += 1;
                if filled == N {
                    break;
                }
            }
        }
    }
    buffer.zeroize();
}

fn sample_eta(seed: &[u8; 64], nonce: u16, eta: i32, output: &mut Poly) {
    let mut input = [0u8; 66];
    input[..64].copy_from_slice(seed);
    input[64..].copy_from_slice(&nonce.to_le_bytes());
    let mut sponge = Sponge::shake256();
    sponge.update(&input);
    let mut buffer = [0u8; 168];
    let mut filled = 0;
    while filled < N {
        sponge.squeeze(&mut buffer);
        for byte in buffer {
            for value in [(byte & 15) as i32, (byte >> 4) as i32] {
                if eta == 2 && value < 15 {
                    output[filled] = 2 - value % 5;
                    filled += 1;
                } else if eta == 4 && value <= 8 {
                    output[filled] = eta - value;
                    filled += 1;
                }
                if filled == N {
                    break;
                }
            }
            if filled == N {
                break;
            }
        }
    }
    input.zeroize();
    buffer.zeroize();
}

fn power2round(value: i32) -> (i32, i32) {
    let high = (value + (1 << 12) - 1) >> 13;
    (high, value - (high << 13))
}

fn pack_bits(values: &[i32], bits: usize, output: &mut [u8]) {
    output.fill(0);
    for (index, &value) in values.iter().enumerate() {
        let value = value as u32;
        for bit in 0..bits {
            let position = index * bits + bit;
            output[position / 8] |= (((value >> bit) & 1) as u8) << (position % 8);
        }
    }
}

fn unpack_bits(input: &[u8], bits: usize, output: &mut [i32]) {
    for (index, value) in output.iter_mut().enumerate() {
        let mut decoded = 0u32;
        for bit in 0..bits {
            let position = index * bits + bit;
            decoded |= (((input[position / 8] >> (position % 8)) & 1) as u32) << bit;
        }
        *value = decoded as i32;
    }
}

fn derive_key_material(seed: &[u8; 32], params: Parameters) -> KeyMaterial {
    let public_bytes = 32 + params.k * 320;
    let mut input = [0u8; 34];
    input[..32].copy_from_slice(seed);
    input[32] = params.k as u8;
    input[33] = params.l as u8;
    let mut expanded = [0u8; 128];
    shake256(&input, &mut expanded);
    let rho: &[u8; 32] = expanded[..32].try_into().expect("rho size");
    let rhoprime: &[u8; 64] = expanded[32..96].try_into().expect("rhoprime size");
    let key: &[u8; 32] = expanded[96..].try_into().expect("key size");

    let mut matrix = [[[0i32; N]; MAX_L]; MAX_K];
    expand_matrix(rho, params, &mut matrix);
    let mut s1 = [[0i32; N]; MAX_L];
    let mut s2 = [[0i32; N]; MAX_K];
    for (index, poly) in s1.iter_mut().enumerate().take(params.l) {
        sample_eta(rhoprime, index as u16, params.eta, poly);
    }
    for (index, poly) in s2.iter_mut().enumerate().take(params.k) {
        sample_eta(rhoprime, (params.l + index) as u16, params.eta, poly);
    }
    let mut secret_ntt = s1;
    for poly in secret_ntt.iter_mut().take(params.l) {
        ntt(poly);
    }

    let mut material = KeyMaterial {
        public_key: [0; 32 + MAX_K * 320],
        tr: [0; 64],
        key: *key,
        s1,
        s2,
        t0: [[0; N]; MAX_K],
    };
    material.public_key[..32].copy_from_slice(rho);
    for row in 0..params.k {
        let mut t_ntt = [0i32; N];
        for column in 0..params.l {
            for index in 0..N {
                t_ntt[index] = reduce(
                    t_ntt[index] as i64
                        + matrix[row][column][index] as i64 * secret_ntt[column][index] as i64,
                );
            }
        }
        inverse_ntt(&mut t_ntt);
        let mut t = t_ntt;
        t = add(&t, &material.s2[row]);
        let mut high = [0i32; N];
        for index in 0..N {
            (high[index], material.t0[row][index]) = power2round(t[index]);
        }
        pack_bits(
            &high,
            10,
            &mut material.public_key[32 + row * 320..32 + (row + 1) * 320],
        );
        t.zeroize();
        t_ntt.zeroize();
        high.zeroize();
    }

    let mut sponge = Sponge::shake256();
    sponge.update(&material.public_key[..public_bytes]);
    sponge.squeeze(&mut material.tr);
    input.zeroize();
    expanded.zeroize();
    matrix.zeroize();
    s1.zeroize();
    s2.zeroize();
    secret_ntt.zeroize();
    material
}

pub(super) fn public_key_from_seed(
    seed: &[u8; 32],
    params: Parameters,
    output: &mut [u8],
) -> Result<(), crate::error::Unspecified> {
    let public_bytes = 32 + params.k * 320;
    if output.len() != public_bytes {
        return Err(crate::error::Unspecified);
    }
    let material = derive_key_material(seed, params);
    output.copy_from_slice(&material.public_key[..public_bytes]);
    Ok(())
}

fn sample_in_ball(seed: &[u8], tau: usize, output: &mut Poly) {
    let mut sponge = Sponge::shake256();
    sponge.update(seed);
    let mut signs = [0u8; 8];
    sponge.squeeze(&mut signs);
    let mut sign_bits = u64::from_le_bytes(signs);
    output.fill(0);

    let mut buffer = [0u8; 168];
    for i in (N - tau)..N {
        let j = loop {
            sponge.squeeze(&mut buffer[..1]);
            let candidate = buffer[0] as usize;
            if candidate <= i {
                break candidate;
            }
        };
        let sign = (sign_bits & 1) as i32;
        sign_bits >>= 1;
        output[i] = output[j];
        output[j] = 1 - 2 * sign;
    }
    signs.zeroize();
    buffer.zeroize();
}

fn centered_norm_exceeds(poly: &Poly, bound: i32) -> bool {
    poly.iter().any(|&value| {
        let value = if value > Q as i32 / 2 {
            value - Q as i32
        } else {
            value
        };
        let absolute = (value ^ (value >> 31)) - (value >> 31);
        absolute >= bound
    })
}

fn decompose(value: i32, gamma2: i32) -> (i32, i32) {
    let two_gamma2 = 2 * gamma2;
    let modulus = (Q as i32 - 1) / two_gamma2;
    let mut high = (value + gamma2) / two_gamma2;
    if high == modulus {
        high = 0;
    }
    let mut low = value - high * two_gamma2;
    if low > Q as i32 / 2 {
        low -= Q as i32;
    }
    (high, low)
}

fn high_bits(poly: &Poly, gamma2: i32, output: &mut Poly) {
    for (out, &value) in output.iter_mut().zip(poly) {
        *out = decompose(value, gamma2).0;
    }
}

fn low_bits(poly: &Poly, gamma2: i32, output: &mut Poly) {
    for (out, &value) in output.iter_mut().zip(poly) {
        *out = decompose(value, gamma2).1;
    }
}

fn sample_mask(seed: &[u8; 64], nonce: u16, gamma1: i32, output: &mut Poly) {
    let mut input = [0u8; 66];
    input[..64].copy_from_slice(seed);
    input[64..].copy_from_slice(&nonce.to_le_bytes());
    let bits = if gamma1 == 1 << 17 { 18 } else { 20 };
    let sample_bytes = N * bits / 8;
    let mut buffer = [0u8; 640];
    let mut sponge = Sponge::shake256();
    sponge.update(&input);
    sponge.squeeze(&mut buffer[..sample_bytes]);
    for (index, out) in output.iter_mut().enumerate() {
        let bit_offset = index * bits;
        let mut value = 0u32;
        for bit in 0..bits {
            let source = bit_offset + bit;
            value |= (((buffer[source / 8] >> (source % 8)) & 1) as u32) << bit;
        }
        *out = gamma1 - value as i32;
    }
    input.zeroize();
    buffer.zeroize();
}

fn pack_hint(hints: &[[bool; N]; MAX_K], params: Parameters, output: &mut [u8]) {
    output.fill(0);
    let mut index = 0;
    for row in 0..params.k {
        for column in 0..N {
            if hints[row][column] {
                output[index] = column as u8;
                index += 1;
            }
        }
        output[params.omega + row] = index as u8;
    }
}

fn unpack_hint(input: &[u8], params: Parameters, hints: &mut [[bool; N]; MAX_K]) -> bool {
    if input.len() != params.omega + params.k {
        return false;
    }
    hints.zeroize();
    let mut start = 0;
    for row in 0..params.k {
        let end = input[params.omega + row] as usize;
        if end < start || end > params.omega {
            return false;
        }
        let indices = &input[start..end];
        if indices.windows(2).any(|window| window[0] >= window[1]) {
            return false;
        }
        for &column in indices {
            hints[row][column as usize] = true;
        }
        start = end;
    }
    input[start..params.omega].iter().all(|&value| value == 0)
}

fn pack_w1(poly: &Poly, gamma2: i32, output: &mut [u8]) {
    let modulus = (Q as i32 - 1) / (2 * gamma2);
    let bits = (32 - (modulus - 1).leading_zeros()) as usize;
    let values: Poly = core::array::from_fn(|index| poly[index]);
    pack_bits(&values, bits, output);
}

fn pack_z(poly: &Poly, gamma1: i32, output: &mut [u8]) {
    let values: Poly = core::array::from_fn(|index| {
        let value = if poly[index] > Q as i32 / 2 {
            poly[index] - Q as i32
        } else {
            poly[index]
        };
        gamma1 - value
    });
    let bits = if gamma1 == 1 << 17 { 18 } else { 20 };
    pack_bits(&values, bits, output);
}

fn unpack_z(input: &[u8], gamma1: i32, output: &mut Poly) {
    let bits = if gamma1 == 1 << 17 { 18 } else { 20 };
    unpack_bits(input, bits, output);
    for value in output {
        *value = gamma1 - *value;
    }
}

pub(super) fn validate_signature(
    params: Parameters,
    signature: &[u8],
) -> Result<(), crate::error::Unspecified> {
    let bits = if params.gamma1 == 1 << 17 { 18 } else { 20 };
    let z_poly_bytes = N * bits / 8;
    let signature_bytes = params.ctilde_bytes + params.l * z_poly_bytes + params.omega + params.k;
    if signature.len() != signature_bytes {
        return Err(crate::error::Unspecified);
    }

    let mut hints = [[false; N]; MAX_K];
    let hints_offset = params.ctilde_bytes + params.l * z_poly_bytes;
    if !unpack_hint(&signature[hints_offset..], params, &mut hints) {
        return Err(crate::error::Unspecified);
    }

    let mut z = [[0i32; N]; MAX_L];
    for (column, poly) in z.iter_mut().enumerate().take(params.l) {
        let start = params.ctilde_bytes + column * z_poly_bytes;
        unpack_z(&signature[start..start + z_poly_bytes], params.gamma1, poly);
        if centered_norm_exceeds(poly, params.gamma1 - params.beta) {
            z.zeroize();
            hints.zeroize();
            return Err(crate::error::Unspecified);
        }
    }
    z.zeroize();
    hints.zeroize();
    Ok(())
}

fn compute_mu(tr: &[u8; 64], context: &[u8], message: &[u8], output: &mut [u8; 64]) {
    let mut sponge = Sponge::shake256();
    sponge.update(tr);
    sponge.update(&[0, context.len() as u8]);
    sponge.update(context);
    sponge.update(message);
    sponge.squeeze(output);
}

pub(super) fn sign_with_seed(
    seed: &[u8; 32],
    params: Parameters,
    context: &[u8],
    message: &[u8],
    randomizer: &[u8; 32],
    output: &mut [u8],
) -> Result<(), crate::error::Unspecified> {
    let signature_bytes = params.ctilde_bytes
        + params.l * N * if params.gamma1 == 1 << 17 { 18 } else { 20 } / 8
        + params.omega
        + params.k;
    if context.len() > 255 || output.len() != signature_bytes {
        return Err(crate::error::Unspecified);
    }
    let material = derive_key_material(seed, params);
    let mut mu = [0u8; 64];
    compute_mu(&material.tr, context, message, &mut mu);
    let mut rhopp_input = [0u8; 128];
    rhopp_input[..32].copy_from_slice(&material.key);
    rhopp_input[32..64].copy_from_slice(randomizer);
    rhopp_input[64..].copy_from_slice(&mu);
    let mut rhopp = [0u8; 64];
    shake256(&rhopp_input, &mut rhopp);

    let gamma2_minus_beta = params.gamma2 - params.beta;
    let gamma1_minus_beta = params.gamma1 - params.beta;
    let two_gamma2 = 2 * params.gamma2;
    let modulus = (Q as i32 - 1) / two_gamma2;
    let w1_bits = (32 - (modulus - 1).leading_zeros()) as usize;
    let w1_poly_bytes = N * w1_bits / 8;
    let z_poly_bytes = N * if params.gamma1 == 1 << 17 { 18 } else { 20 } / 8;
    let mut y = [[0i32; N]; MAX_L];
    let mut w = [[0i32; N]; MAX_K];
    let mut w1 = [[0i32; N]; MAX_K];
    let mut hints = [[false; N]; MAX_K];
    let mut ctilde = [0u8; 64];
    let mut challenge = [0i32; N];
    let mut s1_ntt = material.s1;
    let mut s2_ntt = material.s2;
    let mut t0_ntt = material.t0;
    for poly in s1_ntt.iter_mut().take(params.l) {
        ntt(poly);
    }
    for poly in s2_ntt.iter_mut().take(params.k) {
        ntt(poly);
    }
    for poly in t0_ntt.iter_mut().take(params.k) {
        ntt(poly);
    }
    let mut matrix = [[[0i32; N]; MAX_L]; MAX_K];
    expand_matrix(
        material.public_key[..32].try_into().expect("rho size"),
        params,
        &mut matrix,
    );

    let attempts = (u16::MAX as u32 + 1 - params.l as u32) / params.l as u32;
    for attempt in 0..attempts {
        let nonce = attempt * params.l as u32;
        for (index, poly) in y.iter_mut().enumerate().take(params.l) {
            sample_mask(&rhopp, (nonce + index as u32) as u16, params.gamma1, poly);
        }
        let mut y_ntt = y;
        for poly in y_ntt.iter_mut().take(params.l) {
            ntt(poly);
        }
        for row in 0..params.k {
            let mut w_ntt = [0i32; N];
            for column in 0..params.l {
                for index in 0..N {
                    w_ntt[index] = reduce(
                        w_ntt[index] as i64
                            + matrix[row][column][index] as i64 * y_ntt[column][index] as i64,
                    );
                }
            }
            inverse_ntt(&mut w_ntt);
            w[row] = w_ntt;
            w_ntt.zeroize();
        }
        y_ntt.zeroize();
        for row in 0..params.k {
            high_bits(&w[row], params.gamma2, &mut w1[row]);
        }
        let mut w1_encoded = [0u8; MAX_K * N * 6 / 8];
        for row in 0..params.k {
            pack_w1(
                &w1[row],
                params.gamma2,
                &mut w1_encoded[row * w1_poly_bytes..(row + 1) * w1_poly_bytes],
            );
        }
        let mut hash_input = [0u8; 64 + MAX_K * N * 6 / 8];
        hash_input[..64].copy_from_slice(&mu);
        hash_input[64..64 + params.k * w1_poly_bytes]
            .copy_from_slice(&w1_encoded[..params.k * w1_poly_bytes]);
        shake256(
            &hash_input[..64 + params.k * w1_poly_bytes],
            &mut ctilde[..params.ctilde_bytes],
        );
        sample_in_ball(&ctilde[..params.ctilde_bytes], params.tau, &mut challenge);
        let mut challenge_ntt = challenge;
        ntt(&mut challenge_ntt);

        let mut z = y;
        let mut cs2 = [[0i32; N]; MAX_K];
        let mut ct0 = [[0i32; N]; MAX_K];
        let mut reject = false;
        for column in 0..params.l {
            let mut product = [0i32; N];
            for index in 0..N {
                product[index] = reduce(challenge_ntt[index] as i64 * s1_ntt[column][index] as i64);
            }
            inverse_ntt(&mut product);
            z[column] = add(&z[column], &product);
            product.zeroize();
            if centered_norm_exceeds(&z[column], gamma1_minus_beta) {
                reject = true;
            }
        }
        if !reject {
            for row in 0..params.k {
                let mut product_s2 = [0i32; N];
                let mut product_t0 = [0i32; N];
                for index in 0..N {
                    product_s2[index] =
                        reduce(challenge_ntt[index] as i64 * s2_ntt[row][index] as i64);
                    product_t0[index] =
                        reduce(challenge_ntt[index] as i64 * t0_ntt[row][index] as i64);
                }
                inverse_ntt(&mut product_s2);
                inverse_ntt(&mut product_t0);
                cs2[row] = product_s2;
                ct0[row] = product_t0;
                let w_minus_cs2 = sub(&w[row], &cs2[row]);
                let mut r0 = [0i32; N];
                low_bits(&w_minus_cs2, params.gamma2, &mut r0);
                if centered_norm_exceeds(&r0, gamma2_minus_beta)
                    || centered_norm_exceeds(&ct0[row], params.gamma2)
                {
                    reject = true;
                }
                let mut r = add(&w_minus_cs2, &ct0[row]);
                for index in 0..N {
                    hints[row][index] = decompose(r[index], params.gamma2).0
                        != decompose(w_minus_cs2[index], params.gamma2).0;
                }
                r.zeroize();
                r0.zeroize();
                product_s2.zeroize();
                product_t0.zeroize();
            }
        }
        let weight = hints
            .iter()
            .take(params.k)
            .flatten()
            .filter(|&&value| value)
            .count();
        if reject || weight > params.omega {
            z.zeroize();
            cs2.zeroize();
            ct0.zeroize();
            hints.zeroize();
            w1_encoded.zeroize();
            hash_input.zeroize();
            continue;
        }
        output[..params.ctilde_bytes].copy_from_slice(&ctilde[..params.ctilde_bytes]);
        let z_offset = params.ctilde_bytes;
        for column in 0..params.l {
            pack_z(
                &z[column],
                params.gamma1,
                &mut output
                    [z_offset + column * z_poly_bytes..z_offset + (column + 1) * z_poly_bytes],
            );
        }
        pack_hint(
            &hints,
            params,
            &mut output[z_offset + params.l * z_poly_bytes..],
        );
        mu.zeroize();
        rhopp_input.zeroize();
        rhopp.zeroize();
        y.zeroize();
        w.zeroize();
        w1.zeroize();
        hints.zeroize();
        ctilde.zeroize();
        challenge.zeroize();
        challenge_ntt.zeroize();
        s1_ntt.zeroize();
        s2_ntt.zeroize();
        t0_ntt.zeroize();
        matrix.zeroize();
        return Ok(());
    }
    Err(crate::error::Unspecified)
}

pub(super) fn verify_with_public_key(
    public_key: &[u8],
    params: Parameters,
    context: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), crate::error::Unspecified> {
    let public_bytes = 32 + params.k * 320;
    let z_bits = if params.gamma1 == 1 << 17 { 18 } else { 20 };
    let z_poly_bytes = N * z_bits / 8;
    let signature_bytes = params.ctilde_bytes + params.l * z_poly_bytes + params.omega + params.k;
    if context.len() > 255 || public_key.len() != public_bytes || signature.len() != signature_bytes
    {
        return Err(crate::error::Unspecified);
    }

    let mut hints = [[false; N]; MAX_K];
    let hints_offset = params.ctilde_bytes + params.l * z_poly_bytes;
    if !unpack_hint(&signature[hints_offset..], params, &mut hints) {
        return Err(crate::error::Unspecified);
    }

    let mut z = [[0i32; N]; MAX_L];
    for (column, poly) in z.iter_mut().enumerate().take(params.l) {
        let start = params.ctilde_bytes + column * z_poly_bytes;
        unpack_z(&signature[start..start + z_poly_bytes], params.gamma1, poly);
        if centered_norm_exceeds(poly, params.gamma1 - params.beta) {
            z.zeroize();
            hints.zeroize();
            return Err(crate::error::Unspecified);
        }
    }

    let rho: &[u8; 32] = public_key[..32].try_into().expect("rho size");
    let mut matrix = [[[0i32; N]; MAX_L]; MAX_K];
    expand_matrix(rho, params, &mut matrix);
    let mut t1 = [[0i32; N]; MAX_K];
    for (row, poly) in t1.iter_mut().enumerate().take(params.k) {
        unpack_bits(&public_key[32 + row * 320..32 + (row + 1) * 320], 10, poly);
        for value in poly.iter_mut() {
            *value <<= 13;
        }
        ntt(poly);
    }
    let mut z_ntt = z;
    for poly in z_ntt.iter_mut().take(params.l) {
        ntt(poly);
    }
    let mut ctilde = [0u8; 64];
    ctilde[..params.ctilde_bytes].copy_from_slice(&signature[..params.ctilde_bytes]);
    let mut challenge = [0i32; N];
    sample_in_ball(&ctilde[..params.ctilde_bytes], params.tau, &mut challenge);
    let mut challenge_ntt = challenge;
    ntt(&mut challenge_ntt);

    let gamma_modulus = (Q as i32 - 1) / (2 * params.gamma2);
    let mut w1_encoded = [0u8; MAX_K * N * 6 / 8];
    let w1_bits = (32 - (gamma_modulus - 1).leading_zeros()) as usize;
    let w1_poly_bytes = N * w1_bits / 8;
    for row in 0..params.k {
        let mut az = [0i32; N];
        let mut ct1 = [0i32; N];
        for column in 0..params.l {
            for index in 0..N {
                az[index] = reduce(
                    az[index] as i64
                        + matrix[row][column][index] as i64 * z_ntt[column][index] as i64,
                );
            }
        }
        for index in 0..N {
            ct1[index] = reduce(challenge_ntt[index] as i64 * t1[row][index] as i64);
        }
        inverse_ntt(&mut az);
        inverse_ntt(&mut ct1);
        let mut w = sub(&az, &ct1);
        let mut w1 = [0i32; N];
        for index in 0..N {
            let (high, low) = decompose(w[index], params.gamma2);
            w1[index] = if hints[row][index] {
                if low > 0 {
                    (high + 1) % gamma_modulus
                } else {
                    (high + gamma_modulus - 1) % gamma_modulus
                }
            } else {
                high
            };
        }
        pack_w1(
            &w1,
            params.gamma2,
            &mut w1_encoded[row * w1_poly_bytes..(row + 1) * w1_poly_bytes],
        );
        w.zeroize();
        w1.zeroize();
        az.zeroize();
        ct1.zeroize();
    }

    let mut mu = [0u8; 64];
    let mut tr = [0u8; 64];
    shake256(public_key, &mut tr);
    compute_mu(&tr, context, message, &mut mu);
    let mut hash_input = [0u8; 64 + MAX_K * N * 6 / 8];
    hash_input[..64].copy_from_slice(&mu);
    hash_input[64..64 + params.k * w1_poly_bytes]
        .copy_from_slice(&w1_encoded[..params.k * w1_poly_bytes]);
    let mut expected = [0u8; 64];
    shake256(
        &hash_input[..64 + params.k * w1_poly_bytes],
        &mut expected[..params.ctilde_bytes],
    );

    let valid = crate::bb::verify_slices_are_equal(
        &expected[..params.ctilde_bytes],
        &ctilde[..params.ctilde_bytes],
    )
    .is_ok();
    matrix.zeroize();
    t1.zeroize();
    z.zeroize();
    z_ntt.zeroize();
    ctilde.zeroize();
    challenge.zeroize();
    challenge_ntt.zeroize();
    hints.zeroize();
    w1_encoded.zeroize();
    mu.zeroize();
    tr.zeroize();
    hash_input.zeroize();
    expected.zeroize();
    if valid {
        Ok(())
    } else {
        Err(crate::error::Unspecified)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_K, MAX_L, N, Parameters, Poly, Q, add, compute_mu, decompose, derive_key_material,
        expand_matrix, high_bits, inverse_ntt, multiply, ntt, pack_bits, pack_z,
        public_key_from_seed, reduce, sample_in_ball, sample_mask, shake256, sign_with_seed, sub,
        unpack_bits, unpack_hint, unpack_z, validate_signature, verify_with_public_key,
    };
    use ::ml_dsa::Keypair as _;
    use ::ml_dsa::signature::digest::Update;
    use zeroize::Zeroize;

    #[test]
    fn public_keys_match_reference_implementation() {
        macro_rules! compare_key {
            ($params:expr, $kind:ty, $expected_bytes:expr) => {{
                let seed = [0x35; 32];
                let mut encoded = [0u8; $expected_bytes];
                public_key_from_seed(&seed, $params, &mut encoded).unwrap();
                let mut reference_seed: ::ml_dsa::Seed = seed.into();
                let reference_key = ::ml_dsa::SigningKey::<$kind>::from_seed(&reference_seed);
                reference_seed.zeroize();
                let reference_encoded = reference_key.verifying_key().encode();
                assert_eq!(encoded.as_slice(), reference_encoded.as_slice());
            }};
        }

        compare_key!(Parameters::ml_dsa_44(), ::ml_dsa::MlDsa44, 1312);
        compare_key!(Parameters::ml_dsa_65(), ::ml_dsa::MlDsa65, 1952);
        compare_key!(Parameters::ml_dsa_87(), ::ml_dsa::MlDsa87, 2592);
    }

    #[test]
    fn derived_private_material_matches_parameter_bounds() {
        for params in [
            Parameters::ml_dsa_44(),
            Parameters::ml_dsa_65(),
            Parameters::ml_dsa_87(),
        ] {
            let material = derive_key_material(&[0x35; 32], params);
            let eta = params.eta;
            assert!(
                material.s1[..params.l]
                    .iter()
                    .flatten()
                    .all(|&value| (-eta..=eta).contains(&value))
            );
            assert!(
                material.s2[..params.k]
                    .iter()
                    .flatten()
                    .all(|&value| (-eta..=eta).contains(&value))
            );
            assert!(
                material.t0[..params.k]
                    .iter()
                    .flatten()
                    .all(|&value| (-4096..4096).contains(&value))
            );

            let public_bytes = 32 + params.k * 320;
            let mut expected_tr = [0; 64];
            shake256(&material.public_key[..public_bytes], &mut expected_tr);
            assert_eq!(material.tr, expected_tr);
            assert!(material.key.iter().any(|&byte| byte != 0));
        }
    }

    #[test]
    fn deterministic_signatures_match_reference_implementation() {
        macro_rules! compare_signature {
            ($params:expr, $kind:ty, $signature_bytes:expr) => {{
                let seed = [0x35; 32];
                let randomizer = [0u8; 32];
                let message = b"internal ML-DSA differential test";
                let context = b"ring";
                let mut encoded = [0u8; $signature_bytes];
                sign_with_seed(&seed, $params, context, message, &randomizer, &mut encoded)
                    .unwrap();

                let reference_seed: ::ml_dsa::Seed = seed.into();
                let reference_key = ::ml_dsa::SigningKey::<$kind>::from_seed(&reference_seed);
                let material = derive_key_material(&seed, $params);
                let mut mu = [0u8; 64];
                compute_mu(&material.tr, context, message, &mut mu);
                let reference_mu = reference_key
                    .verifying_key()
                    .compute_mu(
                        |shake| {
                            shake.update(message);
                            Ok(())
                        },
                        context,
                    )
                    .unwrap();
                assert_eq!(mu.as_slice(), reference_mu.as_slice());
                let reference_signature = reference_key
                    .expanded_key()
                    .sign_deterministic(message, context)
                    .unwrap()
                    .encode();
                assert_eq!(
                    encoded
                        .iter()
                        .zip(reference_signature.as_slice())
                        .position(|(actual, expected)| actual != expected),
                    None
                );
                let parsed_signature =
                    ::ml_dsa::Signature::<$kind>::try_from(encoded.as_slice()).unwrap();
                assert!(reference_key.verifying_key().verify_with_context(
                    message,
                    context,
                    &parsed_signature
                ));
                verify_with_public_key(
                    reference_key.verifying_key().encode().as_slice(),
                    $params,
                    context,
                    message,
                    &encoded,
                )
                .unwrap();
            }};
        }

        compare_signature!(Parameters::ml_dsa_44(), ::ml_dsa::MlDsa44, 2420);
        compare_signature!(Parameters::ml_dsa_65(), ::ml_dsa::MlDsa65, 3309);
        compare_signature!(Parameters::ml_dsa_87(), ::ml_dsa::MlDsa87, 4627);
    }

    #[test]
    fn verification_rejects_tampered_or_malformed_signatures() {
        let seed = [0x35; 32];
        let params = Parameters::ml_dsa_44();
        let mut signature = [0u8; 2420];
        sign_with_seed(&seed, params, b"", b"message", &[0; 32], &mut signature).unwrap();
        assert!(validate_signature(params, &signature).is_ok());
        assert!(validate_signature(params, &signature[..2419]).is_err());
        let public_key = {
            let mut output = [0u8; 1312];
            public_key_from_seed(&seed, params, &mut output).unwrap();
            output
        };
        assert!(verify_with_public_key(&public_key, params, b"", b"message", &signature).is_ok());
        assert!(verify_with_public_key(&public_key, params, b"", b"changed", &signature).is_err());
        assert!(
            verify_with_public_key(&public_key, params, b"context", b"message", &signature)
                .is_err()
        );
        assert!(
            verify_with_public_key(&public_key, params, b"", b"message", &signature[..2419])
                .is_err()
        );

        signature[0] ^= 1;
        assert!(verify_with_public_key(&public_key, params, b"", b"message", &signature).is_err());
    }

    #[test]
    fn verification_polynomial_reconstruction_matches_signing_identity() {
        let seed = [0x35; 32];
        let params = Parameters::ml_dsa_44();
        let mut signature = [0u8; 2420];
        sign_with_seed(
            &seed,
            params,
            b"ring",
            b"internal ML-DSA differential test",
            &[0; 32],
            &mut signature,
        )
        .unwrap();
        let material = derive_key_material(&seed, params);

        let z_bits = 18;
        let z_poly_bytes = N * z_bits / 8;
        let mut z = [[0i32; N]; MAX_L];
        for column in 0..params.l {
            let start = params.ctilde_bytes + column * z_poly_bytes;
            unpack_z(
                &signature[start..start + z_poly_bytes],
                params.gamma1,
                &mut z[column],
            );
            let mut repacked = [0u8; 576];
            pack_z(&z[column], params.gamma1, &mut repacked);
            assert_eq!(
                &signature[start..start + z_poly_bytes],
                &repacked[..z_poly_bytes]
            );
        }
        let mut challenge = [0i32; N];
        sample_in_ball(
            &signature[..params.ctilde_bytes],
            params.tau,
            &mut challenge,
        );
        let mut challenge_hat = challenge;
        ntt(&mut challenge_hat);
        let mut matrix = [[[0i32; N]; MAX_L]; MAX_K];
        expand_matrix(
            material.public_key[..32].try_into().unwrap(),
            params,
            &mut matrix,
        );
        let mut s1_hat = material.s1;
        let mut s2_hat = material.s2;
        let mut t0_hat = material.t0;
        for poly in s1_hat.iter_mut().take(params.l) {
            ntt(poly);
        }
        for poly in s2_hat.iter_mut().take(params.k) {
            ntt(poly);
        }
        for poly in t0_hat.iter_mut().take(params.k) {
            ntt(poly);
        }

        let mut y = z;
        for column in 0..params.l {
            let mut cs1 = [0i32; N];
            for index in 0..N {
                cs1[index] = reduce(challenge_hat[index] as i64 * s1_hat[column][index] as i64);
            }
            inverse_ntt(&mut cs1);
            y[column] = sub(&y[column], &cs1);
        }

        let mut mu = [0u8; 64];
        compute_mu(
            &material.tr,
            b"ring",
            b"internal ML-DSA differential test",
            &mut mu,
        );
        let mut rhopp_input = [0u8; 128];
        rhopp_input[..32].copy_from_slice(&material.key);
        rhopp_input[64..].copy_from_slice(&mu);
        let mut rhopp = [0u8; 64];
        shake256(&rhopp_input, &mut rhopp);
        let mut found_nonce = false;
        for nonce in (0..1000).step_by(params.l) {
            let mut candidate = [[0i32; N]; MAX_L];
            for (index, poly) in candidate.iter_mut().enumerate().take(params.l) {
                sample_mask(&rhopp, (nonce + index) as u16, params.gamma1, poly);
                for value in poly {
                    *value = reduce(*value as i64);
                }
            }
            if candidate[..params.l] == y[..params.l] {
                found_nonce = true;
                break;
            }
        }
        assert!(found_nonce);

        let mut hints = [[false; N]; MAX_K];
        let hints_offset = params.ctilde_bytes + params.l * z_poly_bytes;
        assert!(unpack_hint(&signature[hints_offset..], params, &mut hints));
        for row in 0..params.k {
            let mut az = [0i32; N];
            let mut ay = [0i32; N];
            let mut t1 = [0i32; N];
            unpack_bits(
                &material.public_key[32 + row * 320..32 + (row + 1) * 320],
                10,
                &mut t1,
            );
            for value in &mut t1 {
                *value <<= 13;
            }
            ntt(&mut t1);
            for column in 0..params.l {
                let mut y_hat = y[column];
                let mut z_hat = z[column];
                ntt(&mut y_hat);
                ntt(&mut z_hat);
                for index in 0..N {
                    ay[index] = reduce(
                        ay[index] as i64 + matrix[row][column][index] as i64 * y_hat[index] as i64,
                    );
                    az[index] = reduce(
                        az[index] as i64 + matrix[row][column][index] as i64 * z_hat[index] as i64,
                    );
                }
            }
            let mut c_s2 = [0i32; N];
            let mut c_t0 = [0i32; N];
            let mut c_t1 = [0i32; N];
            for index in 0..N {
                c_s2[index] = reduce(challenge_hat[index] as i64 * s2_hat[row][index] as i64);
                c_t0[index] = reduce(challenge_hat[index] as i64 * t0_hat[row][index] as i64);
                c_t1[index] = reduce(challenge_hat[index] as i64 * t1[index] as i64);
            }
            inverse_ntt(&mut ay);
            inverse_ntt(&mut az);
            inverse_ntt(&mut c_s2);
            inverse_ntt(&mut c_t0);
            inverse_ntt(&mut c_t1);
            let expected = add(&sub(&ay, &c_s2), &c_t0);
            assert_eq!(sub(&az, &c_t1), expected);

            let mut expected_w1 = [0i32; N];
            let mut recovered_w1 = [0i32; N];
            let w_minus_cs2 = sub(&ay, &c_s2);
            high_bits(&w_minus_cs2, params.gamma2, &mut expected_w1);
            for index in 0..N {
                let (high, low) = decompose(expected[index], params.gamma2);
                recovered_w1[index] = if hints[row][index] {
                    if low > 0 {
                        (high + 1) % 44
                    } else {
                        (high + 43) % 44
                    }
                } else {
                    high
                };
            }
            if let Some(index) = recovered_w1
                .iter()
                .zip(expected_w1.iter())
                .position(|(actual, expected)| actual != expected)
            {
                panic!(
                    "row={row}, index={index}, hint={}, wp={:?}, target={:?}, actual={}, expected={}",
                    hints[row][index],
                    decompose(expected[index], params.gamma2),
                    decompose(w_minus_cs2[index], params.gamma2),
                    recovered_w1[index],
                    expected_w1[index]
                );
            }
        }
    }

    #[test]
    fn packed_polynomial_round_trip() {
        let input: [i32; N] = core::array::from_fn(|index| (index as i32 * 37) & 1023);
        let mut encoded = [0u8; 320];
        let mut output = [0i32; N];
        pack_bits(&input, 10, &mut encoded);
        unpack_bits(&encoded, 10, &mut output);
        assert_eq!(output, input);
    }

    #[test]
    fn z_polynomial_codec_round_trip() {
        let input: Poly = core::array::from_fn(|index| (index as i32 * 3571) % 200_000 - 100_000);
        let mut encoded = [0u8; 576];
        let mut decoded = [0i32; N];
        pack_z(&input, 1 << 17, &mut encoded);
        unpack_z(&encoded, 1 << 17, &mut decoded);
        assert_eq!(decoded, input);
    }

    #[test]
    fn ntt_round_trip() {
        let input: Poly = core::array::from_fn(|index| (index as i32 * 37) % Q as i32);
        let mut output = input;
        ntt(&mut output);
        inverse_ntt(&mut output);
        assert_eq!(output, input);
    }

    #[test]
    fn ntt_product_matches_negacyclic_product() {
        let a: Poly = core::array::from_fn(|index| (index as i32 * 37) % 17 - 8);
        let b: Poly = core::array::from_fn(|index| (index as i32 * 19) % 13 - 6);
        let expected = multiply(&a, &b);
        let mut a_ntt = a;
        let mut b_ntt = b;
        ntt(&mut a_ntt);
        ntt(&mut b_ntt);
        for index in 0..N {
            a_ntt[index] = reduce(a_ntt[index] as i64 * b_ntt[index] as i64);
        }
        inverse_ntt(&mut a_ntt);
        assert_eq!(a_ntt, expected);
    }

    #[test]
    fn negacyclic_multiplication_matches_schoolbook() {
        let mut a: Poly = [0; N];
        let mut b: Poly = [0; N];
        a[0] = 3;
        a[1] = -2;
        a[31] = 6;
        a[N - 1] = 4;
        b[0] = -5;
        b[2] = 7;
        b[29] = 4;
        b[N - 1] = 9;

        let mut expected = [0i32; N];
        for (i, &x) in a.iter().enumerate() {
            for (j, &y) in b.iter().enumerate() {
                let index = i + j;
                let product = x as i64 * y as i64;
                if index < N {
                    expected[index] = (expected[index] as i64 + product).rem_euclid(Q) as i32;
                } else {
                    expected[index - N] =
                        (expected[index - N] as i64 - product).rem_euclid(Q) as i32;
                }
            }
        }
        assert_eq!(multiply(&a, &b), expected);
    }

    #[test]
    fn polynomial_add_and_subtract_are_inverse() {
        let a = core::array::from_fn(|i| (i as i32 * 1237) % Q as i32);
        let b = core::array::from_fn(|i| (i as i32 * 31 + 19) % Q as i32);
        assert_eq!(sub(&add(&a, &b), &b), a);
    }
}
