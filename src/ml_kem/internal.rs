// Copyright 2026 The *ring* project authors.
//
// Permission to use, copy, modify, and/or distribute this software for any
// purpose with or without fee is hereby granted, provided that the above
// copyright notice and this permission notice appear in all copies.

use crate::digest::sha3::{self, Sponge};
use zeroize::Zeroize;

const N: usize = 256;
const Q: i32 = 3329;
const MAX_K: usize = 4;

type Poly = [i16; N];
type PolyVec = [Poly; MAX_K];
#[derive(Clone, Copy)]
struct Parameters {
    k: usize,
    eta1: usize,
    du: usize,
    dv: usize,
}

impl Parameters {
    fn new(k: usize) -> Self {
        match k {
            2 => Self {
                k,
                eta1: 3,
                du: 10,
                dv: 4,
            },
            3 => Self {
                k,
                eta1: 2,
                du: 10,
                dv: 4,
            },
            4 => Self {
                k,
                eta1: 2,
                du: 11,
                dv: 5,
            },
            _ => unreachable!("ML-KEM parameter set"),
        }
    }

    fn public_key_bytes(self) -> usize {
        self.k * 384 + 32
    }

    fn ciphertext_bytes(self) -> usize {
        self.k * N * self.du / 8 + N * self.dv / 8
    }

    fn secret_key_bytes(self) -> usize {
        self.k * 384
    }
}

pub(super) fn keygen(seed: &[u8; 64], k: usize, public_key: &mut [u8]) {
    let params = Parameters::new(k);
    assert_eq!(public_key.len(), params.public_key_bytes());

    let mut domain = [0u8; 33];
    domain[..32].copy_from_slice(&seed[..32]);
    domain[32] = k as u8;
    let mut expanded = sha3::sha3_512(&domain);
    let rho: &[u8; 32] = expanded[..32].try_into().expect("rho size");
    let sigma: &[u8; 32] = expanded[32..].try_into().expect("sigma size");

    let mut matrix = [[[0i16; N]; MAX_K]; MAX_K];
    for (i, row) in matrix.iter_mut().enumerate().take(k) {
        for (j, poly) in row.iter_mut().enumerate().take(k) {
            *poly = sample_uniform(rho, j as u8, i as u8);
        }
    }

    let mut secret = [[0i16; N]; MAX_K];
    let mut error = [[0i16; N]; MAX_K];
    let mut nonce = 0u8;
    for poly in secret.iter_mut().take(k) {
        *poly = sample_noise(sigma, nonce, params.eta1);
        nonce += 1;
    }
    for poly in error.iter_mut().take(k) {
        *poly = sample_noise(sigma, nonce, params.eta1);
        nonce += 1;
    }
    for poly in secret.iter_mut().take(k) {
        ntt(poly);
    }
    for poly in error.iter_mut().take(k) {
        ntt(poly);
    }

    let mut public = [[0i16; N]; MAX_K];
    for i in 0..k {
        let mut sum = [0i16; N];
        for j in 0..k {
            add_assign(&mut sum, &base_multiply(&matrix[i][j], &secret[j]));
        }
        add_assign(&mut sum, &error[i]);
        public[i] = sum;
    }

    let mut secret_bytes = [0u8; 1536];
    encode_polyvec(
        &secret,
        k,
        12,
        &mut secret_bytes[..params.secret_key_bytes()],
    );
    encode_polyvec(&public, k, 12, &mut public_key[..k * 384]);
    public_key[k * 384..].copy_from_slice(rho);

    expanded.zeroize();
    domain.zeroize();
    secret.zeroize();
    error.zeroize();
    matrix.zeroize();
    public.zeroize();
    secret_bytes.zeroize();
}

pub(super) fn encapsulate(
    public_key: &[u8],
    message: &[u8; 32],
    k: usize,
    ciphertext: &mut [u8],
) -> [u8; 32] {
    let params = Parameters::new(k);
    assert_eq!(public_key.len(), params.public_key_bytes());
    assert_eq!(ciphertext.len(), params.ciphertext_bytes());

    let mut input = [0u8; 64];
    input[..32].copy_from_slice(message);
    input[32..].copy_from_slice(&sha3::sha3_256(public_key));
    let mut kr = sha3::sha3_512(&input);
    pke_encrypt(public_key, message, &kr[32..], params, ciphertext);
    let mut shared = [0u8; 32];
    shared.copy_from_slice(&kr[..32]);

    input.zeroize();
    kr.zeroize();
    shared
}

pub(super) fn decapsulate(seed: &[u8; 64], ciphertext: &[u8], k: usize) -> [u8; 32] {
    let params = Parameters::new(k);
    assert_eq!(ciphertext.len(), params.ciphertext_bytes());
    let mut public_key = [0u8; 1568];
    keygen(seed, k, &mut public_key[..params.public_key_bytes()]);

    let mut domain = [0u8; 33];
    domain[..32].copy_from_slice(&seed[..32]);
    domain[32] = k as u8;
    let mut expanded = sha3::sha3_512(&domain);
    let sigma: &[u8; 32] = expanded[32..].try_into().expect("sigma size");
    let mut secret = [[0i16; N]; MAX_K];
    let mut secret_key = [0u8; 1536];
    let mut nonce = 0u8;
    for poly in secret.iter_mut().take(k) {
        *poly = sample_noise(sigma, nonce, params.eta1);
        nonce += 1;
        ntt(poly);
    }
    encode_polyvec(&secret, k, 12, &mut secret_key[..params.secret_key_bytes()]);

    let mut message = [0u8; 32];
    pke_decrypt(
        &secret_key[..params.secret_key_bytes()],
        ciphertext,
        params,
        &mut message,
    );
    let mut input = [0u8; 64];
    input[..32].copy_from_slice(&message);
    input[32..].copy_from_slice(&sha3::sha3_256(&public_key[..params.public_key_bytes()]));
    let mut kr = sha3::sha3_512(&input);
    let mut comparison = [0u8; 1568];
    pke_encrypt(
        &public_key[..params.public_key_bytes()],
        &message,
        &kr[32..],
        params,
        &mut comparison[..params.ciphertext_bytes()],
    );

    let mut good = [0u8; 32];
    good.copy_from_slice(&kr[..32]);

    let mut fallback = [0u8; 32];
    let mut fallback_sponge = Sponge::shake256();
    fallback_sponge.update(&seed[32..]);
    fallback_sponge.update(ciphertext);
    fallback_sponge.finalize(&mut fallback);

    let mut difference = 0u8;
    for (a, b) in ciphertext
        .iter()
        .zip(&comparison[..params.ciphertext_bytes()])
    {
        difference |= a ^ b;
    }
    let mask = ((difference as u16).wrapping_sub(1) >> 8) as u8;
    for i in 0..32 {
        good[i] = (good[i] & mask) | (fallback[i] & !mask);
    }

    public_key.zeroize();
    domain.zeroize();
    expanded.zeroize();
    secret.zeroize();
    secret_key.zeroize();
    message.zeroize();
    input.zeroize();
    kr.zeroize();
    comparison.zeroize();
    fallback.zeroize();
    good
}

fn pke_encrypt(
    public_key_bytes: &[u8],
    message: &[u8; 32],
    randomness: &[u8],
    params: Parameters,
    ciphertext: &mut [u8],
) {
    let k = params.k;
    let mut public = [[0i16; N]; MAX_K];
    decode_polyvec(&public_key_bytes[..k * 384], k, 12, &mut public);
    let rho: &[u8; 32] = public_key_bytes[k * 384..].try_into().expect("rho size");
    let mut matrix = [[[0i16; N]; MAX_K]; MAX_K];
    for (i, row) in matrix.iter_mut().enumerate().take(k) {
        for (j, poly) in row.iter_mut().enumerate().take(k) {
            *poly = sample_uniform(rho, i as u8, j as u8);
        }
    }

    let mut r = [[0i16; N]; MAX_K];
    let mut e1 = [[0i16; N]; MAX_K];
    let mut nonce = 0u8;
    for poly in r.iter_mut().take(k) {
        *poly = sample_noise(randomness, nonce, params.eta1);
        nonce += 1;
        ntt(poly);
    }
    for poly in e1.iter_mut().take(k) {
        *poly = sample_noise(randomness, nonce, 2);
        nonce += 1;
    }
    let mut e2 = sample_noise(randomness, nonce, 2);

    let mut u = [[0i16; N]; MAX_K];
    for i in 0..k {
        let mut sum = [0i16; N];
        for j in 0..k {
            add_assign(&mut sum, &base_multiply(&matrix[i][j], &r[j]));
        }
        inverse_ntt(&mut sum);
        add_assign(&mut sum, &e1[i]);
        u[i] = sum;
    }
    let mut v = [0i16; N];
    for i in 0..k {
        add_assign(&mut v, &base_multiply(&public[i], &r[i]));
    }
    inverse_ntt(&mut v);
    add_assign(&mut v, &e2);
    let mut encoded_message = decode_message(message);
    add_assign(&mut v, &encoded_message);

    let u_bytes = k * N * params.du / 8;
    encode_polyvec(&u, k, params.du, &mut ciphertext[..u_bytes]);
    encode_poly(&v, params.dv, &mut ciphertext[u_bytes..]);

    public.zeroize();
    matrix.zeroize();
    r.zeroize();
    e1.zeroize();
    e2.zeroize();
    u.zeroize();
    v.zeroize();
    encoded_message.zeroize();
}

fn pke_decrypt(secret_key: &[u8], ciphertext: &[u8], params: Parameters, message: &mut [u8; 32]) {
    let k = params.k;
    let u_bytes = k * N * params.du / 8;
    let mut u = [[0i16; N]; MAX_K];
    let mut secret = [[0i16; N]; MAX_K];
    let mut v = [0i16; N];
    decode_polyvec(&ciphertext[..u_bytes], k, params.du, &mut u);
    decode_poly(&ciphertext[u_bytes..], params.dv, &mut v);
    decode_polyvec(secret_key, k, 12, &mut secret);
    for poly in u.iter_mut().take(k) {
        ntt(poly);
    }
    let mut product = [0i16; N];
    for i in 0..k {
        add_assign(&mut product, &base_multiply(&secret[i], &u[i]));
    }
    inverse_ntt(&mut product);
    sub_assign(&mut v, &product);
    encode_message(&v, message);
    u.zeroize();
    secret.zeroize();
    v.zeroize();
    product.zeroize();
}

fn sample_uniform(rho: &[u8; 32], first: u8, second: u8) -> Poly {
    let mut sponge = Sponge::shake128();
    sponge.update(rho);
    sponge.update(&[first, second]);
    let mut output = [0i16; N];
    let mut accepted = 0;
    let mut buffer = [0u8; 168];
    while accepted < N {
        sponge.squeeze(&mut buffer);
        for chunk in buffer.chunks_exact(3) {
            let d1 = chunk[0] as u16 | (((chunk[1] & 0x0f) as u16) << 8);
            let d2 = (chunk[1] >> 4) as u16 | ((chunk[2] as u16) << 4);
            if d1 < Q as u16 {
                output[accepted] = d1 as i16;
                accepted += 1;
                if accepted == N {
                    break;
                }
            }
            if d2 < Q as u16 {
                output[accepted] = d2 as i16;
                accepted += 1;
                if accepted == N {
                    break;
                }
            }
        }
    }
    buffer.zeroize();
    output
}

fn sample_noise(seed: &[u8], nonce: u8, eta: usize) -> Poly {
    let mut input = [0u8; 33];
    input[..32].copy_from_slice(&seed[..32]);
    input[32] = nonce;
    let mut bytes = [0u8; 192];
    shake256(&input, &mut bytes[..eta * 64]);
    let mut output = [0i16; N];
    let bits_per_coefficient = eta * 2;
    for (index, coefficient) in output.iter_mut().enumerate() {
        let mut positive = 0i16;
        let mut negative = 0i16;
        for bit in 0..eta {
            let offset = index * bits_per_coefficient + bit;
            positive += ((bytes[offset / 8] >> (offset % 8)) & 1) as i16;
            let offset = index * bits_per_coefficient + eta + bit;
            negative += ((bytes[offset / 8] >> (offset % 8)) & 1) as i16;
        }
        *coefficient = positive - negative;
    }
    input.zeroize();
    bytes.zeroize();
    output
}

fn ntt(poly: &mut Poly) {
    let mut k = 1usize;
    let mut length = 128usize;
    while length >= 2 {
        let mut start = 0;
        while start < N {
            let zeta = zeta(k);
            k += 1;
            for index in start..start + length {
                let t = fqmul(zeta as i32, poly[index + length] as i32);
                poly[index + length] = poly[index] - t;
                poly[index] += t;
            }
            start += 2 * length;
        }
        length >>= 1;
    }
    for coefficient in poly.iter_mut() {
        *coefficient = reduce(*coefficient as i32);
    }
}

fn inverse_ntt(poly: &mut Poly) {
    let mut k = 127usize;
    let mut length = 2usize;
    while length <= 128 {
        let mut start = 0;
        while start < N {
            let zeta = zeta(k);
            k -= 1;
            for index in start..start + length {
                let t = poly[index];
                poly[index] = reduce(t as i32 + poly[index + length] as i32);
                poly[index + length] = fqmul(zeta as i32, poly[index + length] as i32 - t as i32);
            }
            start += 2 * length;
        }
        length <<= 1;
    }
    for coefficient in poly.iter_mut() {
        *coefficient = fqmul(3303, *coefficient as i32);
    }
}

fn zeta(index: usize) -> i16 {
    let reverse = index.reverse_bits() >> (usize::BITS - 7);
    let mut value = 1i32;
    let mut base = 17i32;
    let mut exponent = reverse;
    while exponent != 0 {
        if exponent & 1 != 0 {
            value = value * base % Q;
        }
        base = base * base % Q;
        exponent >>= 1;
    }
    let value = if value > Q / 2 { value - Q } else { value };
    value as i16
}

fn base_multiply(a: &Poly, b: &Poly) -> Poly {
    let mut output = [0i16; N];
    for i in 0..64 {
        let zeta = zeta(64 + i) as i32;
        let offset = 4 * i;
        base_multiply_pair(
            &mut output[offset..offset + 2],
            &a[offset..offset + 2],
            &b[offset..offset + 2],
            zeta,
        );
        base_multiply_pair(
            &mut output[offset + 2..offset + 4],
            &a[offset + 2..offset + 4],
            &b[offset + 2..offset + 4],
            -zeta,
        );
    }
    output
}

fn base_multiply_pair(output: &mut [i16], a: &[i16], b: &[i16], zeta: i32) {
    output[0] = reduce(
        fqmul(zeta, fqmul(a[1] as i32, b[1] as i32) as i32) as i32
            + fqmul(a[0] as i32, b[0] as i32) as i32,
    );
    output[1] =
        reduce(fqmul(a[0] as i32, b[1] as i32) as i32 + fqmul(a[1] as i32, b[0] as i32) as i32);
}

fn add_assign(a: &mut Poly, b: &Poly) {
    for (x, y) in a.iter_mut().zip(b) {
        *x = reduce(*x as i32 + *y as i32);
    }
}

fn sub_assign(a: &mut Poly, b: &Poly) {
    for (x, y) in a.iter_mut().zip(b) {
        *x = reduce(*x as i32 - *y as i32);
    }
}

fn reduce(value: i32) -> i16 {
    let value = value as i64;
    let quotient = (20_159 * value + (1 << 25)) >> 26;
    let mut remainder = value - quotient * Q as i64;

    for _ in 0..8 {
        let negative_mask = remainder >> 63;
        remainder += Q as i64 & negative_mask;
        let at_least_q_mask = !((remainder - Q as i64) >> 63);
        remainder -= Q as i64 & at_least_q_mask;
    }

    remainder as i16
}

fn canonical(value: i32) -> u16 {
    reduce(value) as u16
}

fn fqmul(a: i32, b: i32) -> i16 {
    reduce(a * b)
}

fn encode_polyvec(polys: &PolyVec, k: usize, bits: usize, output: &mut [u8]) {
    for (poly, bytes) in polys
        .iter()
        .take(k)
        .zip(output.chunks_exact_mut(N * bits / 8))
    {
        encode_poly(poly, bits, bytes);
    }
}

fn decode_polyvec(bytes: &[u8], k: usize, bits: usize, output: &mut PolyVec) {
    for (poly, encoded) in output
        .iter_mut()
        .take(k)
        .zip(bytes.chunks_exact(N * bits / 8))
    {
        decode_poly(encoded, bits, poly);
    }
}

fn encode_poly(poly: &Poly, bits: usize, output: &mut [u8]) {
    output.fill(0);
    let mask = (1u32 << bits) - 1;
    for (index, coefficient) in poly.iter().enumerate() {
        let value = if bits == 12 {
            canonical(*coefficient as i32) as u32
        } else {
            ((((canonical(*coefficient as i32) as u32) << bits) + Q as u32 / 2) / Q as u32) & mask
        };
        for bit in 0..bits {
            let position = index * bits + bit;
            output[position / 8] |= (((value >> bit) & 1) as u8) << (position % 8);
        }
    }
}

fn decode_poly(input: &[u8], bits: usize, output: &mut Poly) {
    for (index, coefficient) in output.iter_mut().enumerate() {
        let mut value = 0u32;
        for bit in 0..bits {
            let position = index * bits + bit;
            value |= (((input[position / 8] >> (position % 8)) & 1) as u32) << bit;
        }
        *coefficient = if bits == 12 {
            value as i16
        } else {
            (((value * Q as u32) + (1 << (bits - 1))) >> bits) as i16
        };
    }
}

fn decode_message(message: &[u8; 32]) -> Poly {
    let mut poly = [0i16; N];
    for (index, coefficient) in poly.iter_mut().enumerate() {
        let bit = (message[index / 8] >> (index % 8)) & 1;
        *coefficient = bit as i16 * ((Q as i16 + 1) / 2);
    }
    poly
}

fn encode_message(poly: &Poly, message: &mut [u8; 32]) {
    message.fill(0);
    for (index, coefficient) in poly.iter().enumerate() {
        let value =
            (((canonical(*coefficient as i32) as u32 * 2 + Q as u32 / 2) / Q as u32) & 1) as u8;
        message[index / 8] |= value << (index % 8);
    }
}

fn shake256(input: &[u8], output: &mut [u8]) {
    let mut sponge = Sponge::shake256();
    sponge.update(input);
    sponge.finalize(output);
}

#[cfg(all(test, feature = "ml-kem-test-vectors"))]
mod tests {
    use super::{N, Poly, Q, base_multiply, decapsulate, encapsulate, inverse_ntt, keygen, ntt};
    use ::ml_kem::kem::{Decapsulate, FromSeed, KeyExport};
    use zeroize::Zeroize;

    #[test]
    fn ml_kem_768_matches_reference_implementation() {
        let seed = [7u8; 64];
        let message = [9u8; 32];
        let mut reference_seed: ::ml_kem::Seed = seed.into();
        let (reference_decapsulation_key, reference_encapsulation_key) =
            <::ml_kem::MlKem768 as FromSeed>::from_seed(&reference_seed);
        reference_seed.zeroize();

        let mut public_key = [0u8; 1184];
        keygen(&seed, 3, &mut public_key);
        assert_eq!(
            public_key.as_slice(),
            reference_encapsulation_key.to_bytes().as_slice()
        );

        let mut reference_message: ::ml_kem::B32 = message.into();
        let (reference_ciphertext, reference_secret) =
            reference_encapsulation_key.encapsulate_deterministic(&reference_message);
        reference_message.zeroize();
        let mut ciphertext = [0u8; 1088];
        let shared_secret = encapsulate(&public_key, &message, 3, &mut ciphertext);
        assert_eq!(ciphertext.as_slice(), reference_ciphertext.as_slice());
        assert_eq!(shared_secret.as_slice(), reference_secret.as_slice());
        assert_eq!(decapsulate(&seed, &ciphertext, 3), shared_secret);

        let mut corrupted = ciphertext;
        corrupted[17] ^= 0x80;
        let corrupted_ciphertext =
            ::ml_kem::kem::Ciphertext::<::ml_kem::MlKem768>::try_from(&corrupted[..]).unwrap();
        let mut reference_shared = [0; 32];
        reference_shared.copy_from_slice(
            reference_decapsulation_key
                .decapsulate(&corrupted_ciphertext)
                .as_slice(),
        );
        assert_eq!(decapsulate(&seed, &corrupted, 3), reference_shared);
    }

    #[test]
    fn ntt_inverse_round_trip() {
        let mut polynomial = [0i16; N];
        for (index, coefficient) in polynomial.iter_mut().enumerate() {
            *coefficient = (index as i16 * 97 + 13) % Q as i16;
        }
        let expected = polynomial;
        ntt(&mut polynomial);
        inverse_ntt(&mut polynomial);
        assert_eq!(polynomial, expected);
    }

    #[test]
    fn ntt_multiplication_matches_negacyclic_product() {
        let mut a: Poly = [0; N];
        let mut b: Poly = [0; N];
        a[0] = 3;
        a[1] = -2;
        a[17] = 6;
        b[0] = -5;
        b[2] = 7;
        b[19] = 4;

        let mut a_ntt = a;
        let mut b_ntt = b;
        ntt(&mut a_ntt);
        ntt(&mut b_ntt);
        let mut actual = base_multiply(&a_ntt, &b_ntt);
        inverse_ntt(&mut actual);

        let mut expected = [0i16; N];
        for (i, &x) in a.iter().enumerate() {
            for (j, &y) in b.iter().enumerate() {
                let index = i + j;
                let product = x as i32 * y as i32;
                if index < N {
                    expected[index] = (expected[index] as i32 + product).rem_euclid(Q) as i16;
                } else {
                    expected[index - N] =
                        (expected[index - N] as i32 - product).rem_euclid(Q) as i16;
                }
            }
        }
        assert_eq!(actual.map(|c| c as i32), expected.map(|c| c as i32));
    }

    #[test]
    fn reduction_matches_modular_arithmetic_at_boundaries() {
        let boundaries = [
            i32::MIN,
            i32::MIN + 1,
            -1_000_000_000,
            -1_000_000,
            -3329,
            -1665,
            -1,
            0,
            1,
            1664,
            1665,
            3329,
            1_000_000,
            1_000_000_000,
            i32::MAX - 1,
            i32::MAX,
        ];
        for value in boundaries {
            assert_eq!(super::reduce(value) as i32, value.rem_euclid(Q));
        }

        let mut state = 0x9e37_79b9u32;
        for _ in 0..100_000 {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let value = state as i32;
            assert_eq!(super::reduce(value) as i32, value.rem_euclid(Q));
        }
    }

    macro_rules! reference_parameter_set {
        ($name:ident, $kem:ty, $k:literal, $pk_bytes:literal, $ct_bytes:literal) => {
            #[test]
            fn $name() {
                let seed = [0x37; 64];
                let message = [0x91; 32];
                let mut reference_seed: ::ml_kem::Seed = seed.into();
                let (reference_decapsulation_key, reference_encapsulation_key) =
                    <$kem as FromSeed>::from_seed(&reference_seed);
                reference_seed.zeroize();
                let mut public_key = [0; $pk_bytes];
                keygen(&seed, $k, &mut public_key);
                assert_eq!(
                    public_key.as_slice(),
                    reference_encapsulation_key.to_bytes().as_slice()
                );

                let mut reference_message: ::ml_kem::B32 = message.into();
                let (reference_ciphertext, reference_secret) =
                    reference_encapsulation_key.encapsulate_deterministic(&reference_message);
                reference_message.zeroize();
                let mut ciphertext = [0; $ct_bytes];
                let shared_secret = encapsulate(&public_key, &message, $k, &mut ciphertext);
                assert_eq!(ciphertext.as_slice(), reference_ciphertext.as_slice());
                assert_eq!(shared_secret.as_slice(), reference_secret.as_slice());
                assert_eq!(decapsulate(&seed, &ciphertext, $k), shared_secret);

                let reference_ciphertext =
                    ::ml_kem::kem::Ciphertext::<$kem>::try_from(&ciphertext[..]).unwrap();
                let reference_shared =
                    reference_decapsulation_key.decapsulate(&reference_ciphertext);
                assert_eq!(shared_secret.as_slice(), reference_shared.as_slice());
            }
        };
    }

    reference_parameter_set!(
        ml_kem_512_matches_reference,
        ::ml_kem::MlKem512,
        2,
        800,
        768
    );
    reference_parameter_set!(
        ml_kem_1024_matches_reference,
        ::ml_kem::MlKem1024,
        4,
        1568,
        1568
    );
}
