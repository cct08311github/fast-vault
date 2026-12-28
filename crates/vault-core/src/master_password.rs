//! Rules for new master passwords (design 3.4).

use zeroize::Zeroizing;

use crate::error::Error;
use crate::random::Random;

// 32 symbols to copy by hand: in lower case it is l that reads like 1 or I, and
// o like 0. The recovery code is written in capitals and has its own.
const SYMBOLS: &[u8; 32] = b"abcdefghijkmnpqrstuvwxyz23456789";
const MIN_CHARS: usize = 8;
// What zxcvbn gives 8 characters it finds no pattern in: it counts only ten
// guesses for each of those.
const MIN_GUESSES: u64 = 100_000_000;
// Below this the user is told, and decides.
const GOOD_GUESSES: u64 = 1_000_000_000_000;
// zxcvbn's cost grows steeply with length and version 3 reads only 100 characters,
// so cutting here loses nothing and avoids copying a huge paste.
const STRENGTH_CHARS: usize = 100;

/// How hard an accepted password is to guess.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Strength {
    /// Accepted, though the user is to be told that longer is safer.
    Modest,
    Good,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WeakPassword {
    TooShort,
    TooGuessable,
    /// Holds something that is not seen and that no key types, as text copied
    /// from a web page can.
    Unseen,
}

// Control characters, those Unicode calls format characters or fillers, and
// spaces that look like the usual one. The wide space of Chinese is typed.
fn is_unseen(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{a0}' | '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}'..='\u{1160}'
            | '\u{1680}' | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
            | '\u{2000}'..='\u{200f}' | '\u{2028}'..='\u{202f}' | '\u{205f}'..='\u{206f}'
            | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
            | '\u{fff0}'..='\u{fffb}' | '\u{e0000}'..='\u{e0fff}')
}

/// Three hyphenated groups of four symbols: 60 random bits. In lower case, so
/// that no Shift is needed to type it.
pub fn generate(rng: &mut dyn Random) -> Result<Zeroizing<String>, Error> {
    let mut random = Zeroizing::new([0u8; 12]);
    rng.fill(random.as_mut())?;
    let mut password = Zeroizing::new(String::with_capacity(14));
    for (i, &byte) in random.iter().enumerate() {
        if i > 0 && i % 4 == 0 {
            password.push('-');
        }
        // Uniform because 32 divides 256.
        let symbol = SYMBOLS.get(usize::from(byte & 31));
        password.extend(symbol.map(|&s| char::from(s)));
    }
    Ok(password)
}

/// Whether there is something in it that nobody would see or could type.
pub fn has_unseen(text: &str) -> bool {
    text.contains(is_unseen)
}

/// Whether a password the user chose is strong enough, and can be typed again.
pub fn check_new(password: &str) -> Result<Strength, WeakPassword> {
    if has_unseen(password) {
        return Err(WeakPassword::Unseen);
    }
    if password.chars().count() < MIN_CHARS {
        return Err(WeakPassword::TooShort);
    }
    let end = password
        .char_indices()
        .nth(STRENGTH_CHARS)
        .map_or(password.len(), |(i, _)| i);
    let head = password.get(..end).unwrap_or(password);
    match zxcvbn::zxcvbn(head, &[]).guesses() {
        n if n < MIN_GUESSES => Err(WeakPassword::TooGuessable),
        n if n < GOOD_GUESSES => Ok(Strength::Modest),
        _ => Ok(Strength::Good),
    }
}
