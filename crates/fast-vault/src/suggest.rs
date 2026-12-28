//! Passwords for entries.

use vault_core::error::Result;
use vault_core::random::Random;
use zeroize::Zeroizing;

/// Without characters that look alike or that systems tend to refuse.
const LETTERS: &[u8] = b"abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ";
const DIGITS: &[u8] = b"23456789";
const SYMBOLS: &[u8] = b"!#%*+-=?@_";

/// At least one of each kind, as many systems ask for.
pub fn password(length: usize, symbols: bool, rng: &mut dyn Random) -> Result<Zeroizing<String>> {
    // With too few there would be no room for each kind.
    let length = length.max(8);
    let kinds: &[&[u8]] = match symbols {
        true => &[LETTERS, DIGITS, SYMBOLS],
        false => &[LETTERS, DIGITS],
    };
    let all: Vec<u8> = kinds.concat();
    loop {
        let mut password = Zeroizing::new(String::with_capacity(length));
        while password.len() < length {
            password.push(pick(&all, rng)?);
        }
        let has = |kind: &&[u8]| password.bytes().any(|b| kind.contains(&b));
        let both = password.bytes().any(|b| b.is_ascii_lowercase())
            && password.bytes().any(|b| b.is_ascii_uppercase());
        if both && kinds.iter().all(has) {
            return Ok(password);
        }
    }
}

/// Every one as likely as the next: numbers past the last whole round are
/// thrown away.
fn pick(all: &[u8], rng: &mut dyn Random) -> Result<char> {
    let limit = 256 - 256 % all.len();
    loop {
        let mut byte = Zeroizing::new([0u8; 1]);
        rng.fill(byte.as_mut())?;
        let n = usize::from(byte[0]);
        if let (true, Some(c)) = (n < limit, all.get(n % all.len())) {
            return Ok(char::from(*c));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vault_core::random::SystemRandom;

    #[test]
    fn every_kind_and_every_character_turns_up() {
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..500 {
            let p = password(20, true, &mut SystemRandom).unwrap();
            assert_eq!(p.len(), 20);
            assert!(p.bytes().any(|b| SYMBOLS.contains(&b)));
            assert!(p.bytes().any(|b| DIGITS.contains(&b)));
            seen.extend(p.bytes());
        }
        assert_eq!(seen.len(), LETTERS.len() + DIGITS.len() + SYMBOLS.len());
        assert_eq!(password(0, true, &mut SystemRandom).unwrap().len(), 8);
        let plain = password(20, false, &mut SystemRandom).unwrap();
        assert!(plain.bytes().all(|b| b.is_ascii_alphanumeric()));
    }
}
