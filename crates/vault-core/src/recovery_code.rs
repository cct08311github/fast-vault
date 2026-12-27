//! The printed recovery code (design 5.1): 160 random bits plus a check group.

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::Error;
use crate::random::Random;

/// 32 symbols without the look-alikes 0, O, 1 and I.
pub(crate) const ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

const ENTROPY_BYTES: usize = 20;
const BODY_SYMBOLS: usize = 32;
const ALL_SYMBOLS: usize = BODY_SYMBOLS + 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    Length,
    Symbol,
    Check,
}

/// A new code in its canonical printed form, which is also the recovery file's password.
pub fn generate(rng: &mut dyn Random) -> Result<Zeroizing<String>, Error> {
    let mut entropy = Zeroizing::new([0u8; ENTROPY_BYTES]);
    rng.fill(entropy.as_mut())?;
    let mut values = Zeroizing::new(Vec::with_capacity(ALL_SYMBOLS));
    regroup(entropy.as_ref(), 8, 5, &mut values);
    values.extend_from_slice(&check_group(entropy.as_ref()));
    Ok(canonical(&values))
}

/// Accepts any case, with or without hyphens and spaces; returns the canonical form.
pub fn parse(input: &str) -> Result<Zeroizing<String>, ParseError> {
    let mut values = Zeroizing::new(Vec::with_capacity(ALL_SYMBOLS));
    for c in input.chars().filter(|c| !matches!(c, '-' | ' ')) {
        let value = (0u8..)
            .zip(ALPHABET)
            .find(|(_, s)| char::from(**s) == c.to_ascii_uppercase())
            .ok_or(ParseError::Symbol)?
            .0;
        if values.len() == ALL_SYMBOLS {
            return Err(ParseError::Length);
        }
        values.push(value);
    }
    let (body, check) = values
        .split_at_checked(BODY_SYMBOLS)
        .ok_or(ParseError::Length)?;
    if values.len() != ALL_SYMBOLS {
        return Err(ParseError::Length);
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(ENTROPY_BYTES));
    regroup(body, 5, 8, &mut bytes);
    if !bool::from(check_group(&bytes).as_slice().ct_eq(check)) {
        return Err(ParseError::Check);
    }
    Ok(canonical(&values))
}

// Re-cuts a big-endian bit string from `from`-bit values into `to`-bit values.
// Leftover bits are dropped.
fn regroup(input: &[u8], from: u32, to: u32, out: &mut Vec<u8>) {
    let (mut buffer, mut bits) = (0u32, 0u32);
    for &value in input {
        buffer = ((buffer << from) | u32::from(value)) & 0xffff;
        bits += from;
        while bits >= to {
            bits -= to;
            out.push(((buffer >> bits) & ((1 << to) - 1)) as u8);
        }
    }
}

// First 20 bits of the labelled hash, as four symbol values.
fn check_group(entropy: &[u8]) -> Zeroizing<Vec<u8>> {
    let hash = Zeroizing::new(<[u8; 32]>::from(
        Sha256::new()
            .chain_update(b"fastvault/v1/recovery-check")
            .chain_update(entropy)
            .finalize(),
    ));
    let mut out = Zeroizing::new(Vec::with_capacity(4));
    let [a, b, c, ..] = *hash;
    regroup(&[a, b, c], 8, 5, &mut out);
    out
}

fn canonical(values: &[u8]) -> Zeroizing<String> {
    let mut text = Zeroizing::new(String::with_capacity(values.len() * 5 / 4));
    for (i, &value) in values.iter().enumerate() {
        if i > 0 && i % 4 == 0 {
            text.push('-');
        }
        text.extend(ALPHABET.get(usize::from(value)).map(|&s| char::from(s)));
    }
    text
}
