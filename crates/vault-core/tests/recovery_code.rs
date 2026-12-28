use vault_core::error::Error;
use vault_core::random::Random;
use vault_core::recovery_code::{ParseError, generate, parse};

struct Fixed(Vec<u8>);

impl Random for Fixed {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), Error> {
        if self.0.len() < buf.len() {
            return Err(Error::Random);
        }
        buf.copy_from_slice(&self.0.drain(..buf.len()).collect::<Vec<_>>());
        Ok(())
    }
}

// Expected texts computed independently with Python hashlib.
const VECTORS: [([u8; 20], &str); 3] = [
    ([0; 20], "AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-M2V4"),
    (
        [
            1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20,
        ],
        "AEBA-GBAF-A2DS-SCJL-BNGA-4DSR-CAJT-EE2W-V9Q5",
    ),
    ([255; 20], "9999-9999-9999-9999-9999-9999-9999-9999-LSHF"),
];

#[test]
fn known_answers() {
    for (entropy, text) in VECTORS {
        let code = generate(&mut Fixed(entropy.to_vec())).unwrap();
        assert_eq!(code.as_str(), text);
        // The full printed text is the recovery file's password (design 5.1).
        assert_eq!(code.len(), 44);
        assert_eq!(parse(text).unwrap().as_str(), text);
    }
}

#[test]
fn random_failure_is_reported() {
    assert!(generate(&mut Fixed(vec![0; 19])).is_err());
}

#[test]
fn case_spaces_and_hyphens_are_ignored() {
    let text = VECTORS[1].1;
    for typed in [
        text.to_lowercase(),
        text.replace('-', ""),
        text.replace('-', " "),
        format!("  {text}- "),
    ] {
        assert_eq!(parse(&typed).unwrap().as_str(), text);
    }
}

fn error(input: &str) -> Option<ParseError> {
    parse(input).err()
}

#[test]
fn errors_are_distinguished() {
    let text = VECTORS[1].1;
    assert_eq!(error(""), Some(ParseError::Length));
    assert_eq!(error(&text[..text.len() - 1]), Some(ParseError::Length));
    assert_eq!(error(&format!("{text}A")), Some(ParseError::Length));
    assert_eq!(error(&"A".repeat(1_000_000)), Some(ParseError::Length));
    for bad in ['0', 'O', '1', 'I', '_', '\t', '碼'] {
        let typed = text.replacen('A', &bad.to_string(), 1);
        assert_eq!(error(&typed), Some(ParseError::Symbol), "{bad:?}");
    }
    assert_eq!(error(&text.replacen('A', "B", 1)), Some(ParseError::Check));
    assert_eq!(
        error(&text.replace("V9Q5", "V9Q6")),
        Some(ParseError::Check)
    );
}

#[test]
fn every_single_symbol_change_is_caught() {
    let text = VECTORS[1].1;
    for (i, old) in text.char_indices().filter(|(_, c)| *c != '-') {
        let new = if old == 'Z' { "Y" } else { "Z" };
        let mut typed = text.to_string();
        typed.replace_range(i..i + 1, new);
        assert!(parse(&typed).is_err(), "position {i}");
    }
}
