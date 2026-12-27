//! Rules for new master passwords (design 3.4).

use zeroize::Zeroizing;

use crate::error::Error;
use crate::random::Random;
use crate::recovery_code::ALPHABET;

const MIN_CHARS: usize = 12;
const MIN_GUESSES: u64 = 10_000_000_000_000_000;
// zxcvbn's cost grows steeply with length and version 3 reads only 100 characters,
// so cutting here loses nothing and avoids copying a huge paste.
const STRENGTH_CHARS: usize = 100;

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

/// Four hyphenated groups of four symbols: 80 random bits.
pub fn generate(rng: &mut dyn Random) -> Result<Zeroizing<String>, Error> {
    let mut random = Zeroizing::new([0u8; 16]);
    rng.fill(random.as_mut())?;
    let mut password = Zeroizing::new(String::with_capacity(19));
    for (i, &byte) in random.iter().enumerate() {
        if i > 0 && i % 4 == 0 {
            password.push('-');
        }
        // Uniform because 32 divides 256.
        password.extend(ALPHABET.get(usize::from(byte & 31)).map(|&s| char::from(s)));
    }
    Ok(password)
}

/// Whether there is something in it that nobody would see or could type.
pub fn has_unseen(text: &str) -> bool {
    text.contains(is_unseen)
}

/// Whether a password the user chose is strong enough, and can be typed again.
pub fn check_new(password: &str) -> Result<(), WeakPassword> {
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
    if zxcvbn::zxcvbn(head, &[]).guesses() < MIN_GUESSES {
        return Err(WeakPassword::TooGuessable);
    }
    Ok(())
}
