use std::collections::BTreeMap;

use vault_core::grant::{
    Fingerprint, Grant, Host, Protocol, credential_version, digest, split_account, supplied,
    version_key_id,
};

const SSH: &str = r#"{"id":"h1","protocol":"ssh","address":"Host.Example.Test","port":22,"fingerprint":{"key_type":"ssh-ed25519","sha256":"AbCd"}}"#;
const RDP: &str =
    r#"{"id":"h2","protocol":"rdp","address":"10.0.0.1","port":3389,"fingerprint":null}"#;

fn json(account: &str, hosts: &[&str]) -> String {
    format!(
        r#"{{"version":1,"account":"{account}","hosts":[{}]}}"#,
        hosts.join(",")
    )
}

fn ssh() -> Host {
    Host {
        id: "h1".into(),
        protocol: Protocol::Ssh,
        address: "host.example.test".into(),
        port: 22,
        fingerprint: Some(Fingerprint {
            key_type: "ssh-ed25519".into(),
            sha256: "AbCd".into(),
        }),
    }
}

fn rdp() -> Host {
    Host {
        id: "h2".into(),
        protocol: Protocol::Rdp,
        address: "10.0.0.1".into(),
        port: 3389,
        fingerprint: None,
    }
}

#[test]
fn approved_hosts_match() {
    let grant = Grant::parse(&json("acc", &[SSH, RDP])).unwrap();
    assert_eq!(grant.account, "acc");
    assert!(grant.matches("acc", &ssh()));
    assert!(grant.matches("acc", &rdp()));
    let mut upper = ssh();
    upper.address = "HOST.EXAMPLE.TEST".into();
    assert!(grant.matches("acc", &upper));
}

#[test]
fn every_field_must_be_equal() {
    let grant = Grant::parse(&json("acc", &[SSH])).unwrap();
    assert!(!grant.matches("Acc", &ssh()));
    let changes: [fn(&mut Host); 9] = [
        |h| h.id = "H1".into(),
        |h| h.protocol = Protocol::Rdp,
        |h| h.address = "host.example.test.".into(),
        |h| h.address = "other.example.test".into(),
        |h| h.port = 23,
        |h| h.port = 0,
        |h| h.fingerprint = None,
        |h| h.fingerprint.as_mut().unwrap().key_type = "ssh-rsa".into(),
        |h| h.fingerprint.as_mut().unwrap().sha256 = "abcd".into(),
    ];
    for (i, change) in changes.iter().enumerate() {
        let mut host = ssh();
        change(&mut host);
        assert!(!grant.matches("acc", &host), "change {i}");
    }
}

#[test]
fn only_ascii_letters_are_folded_in_addresses() {
    let raw = json("acc", &[&RDP.replace("10.0.0.1", "Ä.example.test")]);
    let grant = Grant::parse(&raw).unwrap();
    let mut host = rdp();
    host.address = "ä.example.test".into();
    assert!(!grant.matches("acc", &host));
    host.address = "Ä.EXAMPLE.test".into();
    assert!(grant.matches("acc", &host));
}

#[test]
fn anything_unclear_is_no_grant() {
    let good = json("acc", &[SSH]);
    assert!(Grant::parse(&good).is_some());
    let fp = r#"{"key_type":"ssh-ed25519","sha256":"AbCd"}"#;
    let bad = [
        String::new(),
        "null".into(),
        good.replace(r#""version":1"#, r#""version":2"#),
        good.replace(r#""version":1,"#, ""),
        good.replace(r#""account":"acc""#, r#""account":"""#),
        // unknown and duplicate keys, at each level
        good.replace(r#""version":1"#, r#""version":1,"extra":0"#),
        good.replace(r#""port":22"#, r#""port":22,"extra":0"#),
        good.replace(r#""sha256""#, r#""extra":0,"sha256""#),
        good.replace(r#""version":1"#, r#""version":1,"version":1"#),
        good.replace(r#""port":22"#, r#""port":22,"port":22"#),
        good.replace(r#""sha256""#, r#""key_type":"ssh-ed25519","sha256""#),
        good.replace(r#""port":22"#, r#""fingerprint":null,"port":22"#),
        // values out of range or of another kind
        good.replace(r#""port":22"#, r#""port":0"#),
        good.replace(r#""port":22"#, r#""port":65536"#),
        good.replace(r#""protocol":"ssh""#, r#""protocol":"vnc""#),
        good.replace(r#""protocol":"ssh""#, r#""protocol":"SSH""#),
        good.replace(r#""protocol":"ssh""#, r#""protocol":{"ssh":null}"#),
        good.replace(r#""id":"h1""#, r#""id":"""#),
        good.replace("Host.Example.Test", ""),
        good.replace(r#""AbCd""#, r#""""#),
        // SSH needs a fingerprint, and it may never be left out
        good.replace(fp, "null"),
        json("acc", &[&RDP.replace(r#","fingerprint":null"#, "")]),
        // one bad host spoils the whole grant
        json("acc", &[RDP, &SSH.replace(r#""port":22"#, r#""port":0"#)]),
        // positional arrays are not the format
        r#"[1,"acc",[]]"#.into(),
        r#"{"version":1,"account":"acc","hosts":[["h2","rdp","10.0.0.1",3389,null]]}"#.into(),
        good.replace(fp, r#"["ssh-ed25519","AbCd"]"#),
        format!("{good}x"),
        format!("{good}{}", " ".repeat(1 << 20)),
        "[".repeat(100_000),
    ];
    for (i, raw) in bad.iter().enumerate() {
        assert!(Grant::parse(raw).is_none(), "case {i}");
    }
}

// RDP may pin the certificate; adding, changing or dropping one breaks the approval.
#[test]
fn rdp_certificate_fingerprint() {
    let pinned = RDP.replace(
        r#""fingerprint":null"#,
        r#""fingerprint":{"key_type":"x509","sha256":"AbCd"}"#,
    );
    let grant = Grant::parse(&json("acc", &[&pinned])).unwrap();
    let mut host = rdp();
    assert!(!grant.matches("acc", &host));
    host.fingerprint = Some(Fingerprint {
        key_type: "x509".into(),
        sha256: "AbCd".into(),
    });
    assert!(grant.matches("acc", &host));
    assert!(
        !Grant::parse(&json("acc", &[RDP]))
            .unwrap()
            .matches("acc", &host)
    );
    host.fingerprint.as_mut().unwrap().sha256 = "other".into();
    assert!(!grant.matches("acc", &host));
}

fn stored(entries: &[(&str, &str)]) -> BTreeMap<String, String> {
    entries
        .iter()
        .map(|(entry, raw)| (format!("FastVault.Grant.{entry}"), raw.to_string()))
        .collect()
}

#[test]
fn an_account_named_twice_is_not_supplied() {
    let all = stored(&[
        ("a", &json("twice", &[SSH])),
        ("b", &json("twice", &[RDP])),
        ("c", &json("once", &[RDP])),
        ("d", "unreadable"),
    ]);
    let result = supplied(&all);
    assert_eq!(
        result.grants.keys().collect::<Vec<_>>(),
        ["FastVault.Grant.c"]
    );
    assert_eq!(
        result.duplicated_accounts.iter().collect::<Vec<_>>(),
        ["twice"]
    );
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// Expected values computed independently with Python's hmac module.
#[test]
fn keyed_values() {
    let key = [7; 32];
    assert_eq!(
        hex(&credential_version(
            &key,
            &[1; 16],
            "user01",
            "test-Password-01"
        )),
        "691057337e50a78967cd684743e378ef"
    );
    assert_eq!(hex(&version_key_id(&key)), "99ec9be0b871b818");
    let grants = stored(&[("b", "bc"), ("a", "a")]);
    assert_eq!(
        hex(&digest(&key, &grants)),
        "401208cf2fbf6fd5f1a6228d14ef0329780d03f9a9751f25790054d6d07f1332"
    );
}

#[test]
fn keyed_values_separate_their_fields() {
    let key = [7; 32];
    let version = |user, password| credential_version(&key, &[1; 16], user, password);
    assert_ne!(version("ab", "c"), version("a", "bc"));
    assert_ne!(version("a", "c"), version("b", "c"));
    let one = stored(&[("a", "ab")]);
    assert_ne!(digest(&key, &one), digest(&key, &stored(&[("a", "a")])));
    assert_ne!(digest(&key, &one), digest(&key, &BTreeMap::new()));
    assert_ne!(digest(&key, &one), digest(&[8; 32], &one));
}

#[test]
fn account_splitting() {
    let rdp = |u| split_account(Protocol::Rdp, u);
    assert_eq!(rdp(r"CORP\user01"), Some(("CORP", "user01")));
    assert_eq!(rdp(r".\user01"), Some((".", "user01")));
    assert_eq!(
        rdp("user01@example.test"),
        Some(("", "user01@example.test"))
    );
    assert_eq!(rdp("user01"), Some(("", "user01")));
    assert_eq!(rdp(""), None);
    assert_eq!(rdp(r"CORP\"), None);
    assert_eq!(rdp(r"a\b\c"), None);
    assert_eq!(
        split_account(Protocol::Ssh, r"CORP\user01"),
        Some(("", r"CORP\user01"))
    );
    assert_eq!(split_account(Protocol::Ssh, ""), None);
}

// Deterministic damage to a valid grant: parsing must only ever return.
#[test]
fn fuzz_damaged_json() {
    let seed_text = json("acc", &[SSH, RDP]);
    let pieces = [
        "{", "}", "[", "]", "\"", ":", ",", "null", "1e999", "-1", "\\u0000", "é",
    ];
    let mut state = 0x2545_f491_4f6c_dd1du64;
    let mut next = |n: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state % n as u64) as usize
    };
    for _ in 0..20_000 {
        let mut bytes = seed_text.clone().into_bytes();
        for _ in 0..=next(4) {
            let at = next(bytes.len() + 1);
            let end = (at + next(8)).min(bytes.len());
            bytes.splice(at..end, pieces[next(pieces.len())].bytes());
        }
        if let Some(grant) = Grant::parse(&String::from_utf8_lossy(&bytes)) {
            assert!(!grant.account.is_empty());
            assert!(grant.hosts.iter().all(|h| h.port != 0));
        }
    }
}
