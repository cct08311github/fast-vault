//! Random damage: errors are fine, panics are not. A few seconds, always the
//! same, unless `FASTVAULT_FUZZ` says for how many seconds, which also picks
//! new seeds.
//!
//! `FASTVAULT_SEED` set to a printed seed runs that one again (name the test
//! too, the seed is used as it is). Give at least as long a time as the run that
//! printed it had, longer on a slower machine: with the seed alone it runs about
//! 3 seconds. Build it the same way, as the long runs are built:
//!
//!     FASTVAULT_SEED=<seed> FASTVAULT_FUZZ=10800 CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true cargo test --locked --release -p vault-core --test fuzz -- --exact <kind> --nocapture
mod common;

use std::time::{Duration, Instant, SystemTime};

use common::*;
use vault_core::grant::Grant;
use vault_core::import::{Columns, Encoding, parse};
use vault_core::kdbx::Locked;
use vault_core::random::SystemRandom;
use vault_core::seal::Sealer;
use vault_core::variant::VariantDict;
use vault_core::xml;

const SPECIAL: &[u8] = b"<>&;\"'/=![]-?\0\xff";

fn mutate(rng: &mut Xorshift, seed: &[u8]) -> Vec<u8> {
    let mut data = seed.to_vec();
    for _ in 0..1 + rng.below(6) {
        let at = rng.below(data.len());
        match rng.below(6) {
            0 if !data.is_empty() => data[at] ^= 1 << rng.below(8),
            1 if !data.is_empty() => data[at] = rng.next() as u8,
            2 => data.truncate(at),
            3 => data.insert(at, SPECIAL[rng.below(SPECIAL.len())]),
            4 => {
                let end = at + rng.below(data.len() - at + 1);
                let copy = data[at..end].to_vec();
                data.splice(at..at, copy);
            }
            // Extreme lengths.
            _ if data.len() >= at + 4 => {
                let v = [0, 1, i32::MAX, -1, i32::MIN, 65536][rng.below(6)];
                data[at..at + 4].copy_from_slice(&v.to_le_bytes());
            }
            _ => {}
        }
    }
    data
}

fn run(seed: u64, mut case: impl FnMut(&mut Xorshift)) {
    let long = std::env::var("FASTVAULT_FUZZ").map(|n| n.parse().unwrap());
    let given = std::env::var("FASTVAULT_SEED").map(|n| n.parse::<u64>().unwrap());
    let seed = match (given, &long) {
        (Ok(given), _) => given,
        (_, Ok(_)) => seed ^ SystemTime::UNIX_EPOCH.elapsed().unwrap().as_nanos() as u64,
        _ => seed,
    };
    println!("seed {seed}");
    let mut rng = Xorshift(seed);
    let (start, mut cases) = (Instant::now(), 0u64);
    while start.elapsed() < Duration::from_secs(long.clone().unwrap_or(3)) {
        case(&mut rng);
        cases += 1;
    }
    println!("{cases} cases");
}

const XML: &str = "<?xml version=\"1.0\"?><KeePassFile><Meta a=\"&lt;\"><!--c--><![CDATA[d]]><?p q?></Meta><Root><V Protected=\"True\">MTIz</V>x&#xD;&amp;</Root></KeePassFile>";

#[test]
fn xml_parser() {
    let sealer = Sealer::new(&mut SystemRandom).unwrap();
    run(1, |rng| {
        let data = mutate(rng, XML.as_bytes());
        if let Ok(root) = xml::parse(&data, &mut |c| Ok(sealer.seal(&c))) {
            // Whatever is accepted can be written and read again.
            let out = xml::write(&root, &mut |s| sealer.open(s)).unwrap();
            xml::parse(&out, &mut |c| Ok(sealer.seal(&c))).unwrap();
        }
    });
}

#[test]
fn variant_dictionary() {
    let seed = argon_dict(1 << 20, 2);
    run(2, |rng| {
        if let Ok(dict) = VariantDict::parse(&mutate(rng, &seed)) {
            assert!(VariantDict::parse(&dict.serialize().unwrap()).is_ok());
        }
    });
}

#[test]
fn header() {
    let mut build = Build::default();
    build.header.push((12, argon_dict(1, 1)));
    let file = build.file();
    let len = header_len(&file);
    run(3, |rng| {
        let mut bad = mutate(rng, &file[..len]);
        // Half of the time with a matching hash, to get past it.
        if rng.below(2) == 0 && bad.len() >= 12 {
            let at = bad.len();
            bad.extend([0; 32]);
            rehash(&mut bad, at);
        }
        bad.extend(&file[len + 32..]);
        if let Ok(locked) = Locked::parse(&bad) {
            let _ = locked.kdf().check(RAM);
            let _ = locked.open(&key(), &mut SystemRandom);
        }
    });
}

/// An accepted file must be one we can save again without losing anything.
fn open_and_rewrite(file: &[u8]) {
    let Ok(locked) = Locked::parse(file) else {
        return;
    };
    let Ok(db) = locked.open(&key(), &mut SystemRandom) else {
        return;
    };
    // The keys stay; only settings beyond the limits could make this fail.
    let out = db.write(&key(), &mut SystemRandom).unwrap();
    let back = Locked::parse(&out).unwrap().open(&key(), &mut SystemRandom);
    assert!(back.unwrap().same_content(&db));
}

#[test]
fn inner_header() {
    let mut build = Build::default();
    build.inner.push((3, vec![1, 2, 3]));
    build.inner.push((9, vec![4; 5]));
    build.inner.push((3, vec![0]));
    let payload = build.payload();
    let fields = payload.len() - build.xml.len();
    run(5, |rng| {
        let mut bad = mutate(rng, &payload[..fields]);
        bad.extend(&build.xml);
        open_and_rewrite(&build.file_with(bad));
    });
}

/// Damage inside a correctly authenticated file reaches the inner parsers.
#[test]
fn payload() {
    let mut build = Build {
        xml: XML.into(),
        ..Build::default()
    };
    build.inner.push((3, vec![1, 2, 3]));
    let payload = build.payload();
    let gzipped = gzip(&payload);
    let mut compressed = Build::default();
    set(&mut compressed.header, 3, 1u32.to_le_bytes());
    let mut aes = Build::default();
    set(&mut aes.header, 2, AES_UUID.to_be_bytes());
    set(&mut aes.header, 7, [3; 16]);
    run(4, |rng| {
        let file = match rng.below(3) {
            0 => build.file_with(mutate(rng, &payload)),
            1 => compressed.file_with(mutate(rng, &gzipped)),
            // Random ciphertext, correctly authenticated: padding and worse.
            _ => {
                let mut data = vec![0; 16 * rng.below(8) + rng.below(2)];
                data.iter_mut().for_each(|b| *b = rng.next() as u8);
                aes.assemble(&data)
            }
        };
        open_and_rewrite(&file);
    });
}

#[test]
fn table_of_passwords() {
    let seed = "title,username,password\n\"主機, 一\",u,\"p\"\"1\"\r\n二,,{REF:P@I:0}\n";
    let encodings = [
        None,
        Some(Encoding::Utf8),
        Some(Encoding::Utf16Le),
        Some(Encoding::Utf16Be),
        Some(Encoding::Big5),
        Some(Encoding::Gb18030),
    ];
    run(6, |rng| {
        let data = mutate(rng, seed.as_bytes());
        let _ = parse(&data, encodings[rng.below(6)], &Columns::Auto, &[]);
    });
}

#[test]
fn grants() {
    let seed = r#"{"version":1,"account":"a","hosts":[{"id":"h","protocol":"ssh","address":"x.test","port":22,"fingerprint":{"key_type":"k","sha256":"s"}}]}"#;
    assert!(Grant::parse(seed).is_some());
    run(7, |rng| {
        let data = mutate(rng, seed.as_bytes());
        let _ = Grant::parse(&String::from_utf8_lossy(&data));
    });
}
