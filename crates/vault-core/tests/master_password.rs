use vault_core::error::Error;
use vault_core::master_password::{Strength, WeakPassword, check_new, generate};
use vault_core::random::{Random, SystemRandom};

struct Count(u8);

impl Random for Count {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), Error> {
        for b in buf {
            *b = self.0;
            self.0 = self.0.wrapping_add(1);
        }
        Ok(())
    }
}

struct Scattered;

impl Random for Scattered {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), Error> {
        for (i, b) in buf.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(151).wrapping_add(43) ^ (i as u8).wrapping_mul(i as u8);
        }
        Ok(())
    }
}

struct Broken;

impl Random for Broken {
    fn fill(&mut self, _: &mut [u8]) -> Result<(), Error> {
        Err(Error::Random)
    }
}

#[test]
fn generated_form() {
    assert_eq!(generate(&mut Count(0)).unwrap().as_str(), "abcd-efgh-ijkm");
    // 32 divides 256, so the upper bits are simply dropped.
    assert_eq!(generate(&mut Count(32)).unwrap().as_str(), "abcd-efgh-ijkm");
    assert_eq!(
        generate(&mut Count(244)).unwrap().as_str(),
        "wxyz-2345-6789"
    );
    assert!(generate(&mut Broken).is_err());
}

#[test]
fn generated_symbols_are_32_that_are_not_taken_for_another() {
    let mut seen = std::collections::BTreeSet::new();
    for start in (0..=252).step_by(12) {
        let password = generate(&mut Count(start)).unwrap();
        seen.extend(password.chars().filter(|c| *c != '-'));
    }
    assert_eq!(seen.len(), 32, "{seen:?}");
    assert!(!seen.iter().any(|c| "lo01".contains(*c)), "{seen:?}");
    assert!(
        seen.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
    );
}

#[test]
fn generated_passwords_are_accepted() {
    // Scattered bytes: a counter would produce an easily guessed alphabetical run.
    let password = generate(&mut Scattered).unwrap();
    assert_eq!(check_new(&password), Ok(Strength::Good));
    // Not all are Good: chance now and then makes a pattern, which zxcvbn
    // counts as easier.
    for _ in 0..10_000 {
        let password = generate(&mut SystemRandom).unwrap();
        assert!(check_new(&password).is_ok(), "{}", password.as_str());
    }
}

#[test]
fn length_is_counted_in_characters() {
    assert_eq!(check_new(""), Err(WeakPassword::TooShort));
    assert_eq!(check_new("kV9#qT2"), Err(WeakPassword::TooShort));
    // 7 characters but far more than 8 bytes.
    assert_eq!(check_new("鑰匙森林海洋山"), Err(WeakPassword::TooShort));
}

#[test]
fn eight_characters_without_a_pattern_are_accepted() {
    for password in [
        "kv9qt2xl",
        "x7gq2mzp",
        "hw4ncr8j",
        "p3vzk9td",
        "kV9#qT2!",
        "鑰匙森林海洋山脈",
    ] {
        assert_eq!(check_new(password), Ok(Strength::Modest), "{password}");
    }
}

#[test]
fn longer_is_good() {
    assert_eq!(check_new("x7gq2mzpv4k"), Ok(Strength::Modest));
    assert_eq!(check_new("x7gq2mzpv4kt"), Ok(Strength::Good));
    assert_eq!(check_new("kV9#qT2!xLm7$wRz"), Ok(Strength::Good));
}

#[test]
fn guessable_passwords_are_refused() {
    for weak in [
        "password1234",
        "Password1",
        "12345678",
        "qwertyuiop",
        "aaaaaaaaaaaaaaaaaaaa",
        "qwertyuiopasdf",
    ] {
        assert_eq!(check_new(weak), Err(WeakPassword::TooGuessable), "{weak}");
    }
}

#[test]
fn what_cannot_be_seen_is_refused() {
    for c in [
        '\u{200b}',
        '\u{feff}',
        '\u{202e}',
        '\u{ad}',
        '\u{e0041}',
        '\t',
        '\u{a0}',
        '\u{2009}',
        '\u{202f}',
    ] {
        let password = format!("kV9#qT2!{c}xLm7$wRz");
        assert_eq!(check_new(&password), Err(WeakPassword::Unseen), "{c:?}");
    }
    assert_eq!(
        check_new("kV9# qT2! 鑰匙\u{3000}xLm7$é"),
        Ok(Strength::Good)
    );
}

#[test]
fn very_long_input_is_quick() {
    let long = "ab".repeat(2_000_000);
    let start = std::time::Instant::now();
    assert_eq!(check_new(&long), Err(WeakPassword::TooGuessable));
    assert!(start.elapsed().as_secs() < 5);
}
