use vault_core::error::Error;
use vault_core::master_password::{WeakPassword, check_new, generate};
use vault_core::random::Random;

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
    assert_eq!(
        generate(&mut Count(0)).unwrap().as_str(),
        "ABCD-EFGH-JKLM-NPQR"
    );
    // 32 divides 256, so the upper bits are simply dropped.
    assert_eq!(
        generate(&mut Count(32)).unwrap().as_str(),
        "ABCD-EFGH-JKLM-NPQR"
    );
    assert_eq!(
        generate(&mut Count(240)).unwrap().as_str(),
        "STUV-WXYZ-2345-6789"
    );
    assert!(generate(&mut Broken).is_err());
}

#[test]
fn generated_password_is_accepted() {
    // Scattered bytes: a counter would produce an easily guessed alphabetical run.
    let password = generate(&mut Scattered).unwrap();
    assert_eq!(check_new(&password), Ok(()));
}

#[test]
fn length_is_counted_in_characters() {
    assert_eq!(check_new(""), Err(WeakPassword::TooShort));
    assert_eq!(check_new("kV9#qT2!xLm"), Err(WeakPassword::TooShort));
    // 11 characters but far more than 12 bytes.
    assert_eq!(
        check_new("鑰匙森林海洋山脈河流雲"),
        Err(WeakPassword::TooShort)
    );
}

#[test]
fn guessable_passwords_are_refused() {
    for weak in [
        "password1234",
        "aaaaaaaaaaaaaaaaaaaa",
        "qwertyuiopasdf",
        "test-Password-01",
    ] {
        assert_eq!(check_new(weak), Err(WeakPassword::TooGuessable), "{weak}");
    }
    assert_eq!(check_new("kV9#qT2!xLm7$wRz"), Ok(()));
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
    assert_eq!(check_new("kV9# qT2! 鑰匙\u{3000}xLm7$é"), Ok(()));
}

#[test]
fn very_long_input_is_quick() {
    let long = "ab".repeat(2_000_000);
    let start = std::time::Instant::now();
    assert_eq!(check_new(&long), Err(WeakPassword::TooGuessable));
    assert!(start.elapsed().as_secs() < 5);
}
