//! Taking turns with the real programs (design 12). They are not part of the
//! build, so these run only when asked, with `keepassxc-cli` on the path and
//! `pykeepass` installed for `python3`:
//!
//!     cargo test -p vault-core --test programs -- --ignored
//!
//! On Windows `python3` has to be on the path too, and what the programs print
//! may end its lines with CRLF, which only the comparisons undo.
//! The GUI test additionally requires the hosted Windows interop job. For a
//! local CLI-only run on Windows add `--skip keepassxc_gui_and_we_take_turns`.
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use vault_core::error::Error;
use vault_core::import::{self, Columns};
use vault_core::kdbx::Locked;
use vault_core::kdf::{Argon2Variant, Argon2Version, CompositeKey, KdfParams};
use vault_core::meta::{Id, Recovery};
use vault_core::random::SystemRandom;
use vault_core::recovery_code;
use vault_core::tree::FieldEdit;
use vault_core::vault::{Known, Notices, Prepared, Vault};

#[path = "programs/gui.rs"]
mod gui;

#[cfg(windows)]
#[test]
#[ignore = "needs the hosted Windows interop job and its official KeePassXC 2.8.0 GUI"]
fn keepassxc_gui_and_we_take_turns() {
    gui::take_turns();
}

const RAM: u64 = 8 << 30;
const NOW: i64 = 1_798_117_227;
const PASSWORD: &str = "測試 test-Password-1";

struct File(PathBuf);

impl File {
    fn new(name: &str, bytes: &[u8]) -> Self {
        let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
        let _ = std::fs::remove_file(&path);
        if !bytes.is_empty() {
            std::fs::write(&path, bytes).unwrap();
        }
        Self(path)
    }

    fn read(&self) -> Vec<u8> {
        std::fs::read(&self.0).unwrap()
    }

    fn keepassxc(&self, command: &str, args: &[&str], input: &str) -> String {
        let mut c = Command::new("keepassxc-cli");
        c.arg(command)
            .arg("-q")
            .args(args.iter().filter(|a| a.starts_with('-')));
        c.arg(&self.0)
            .args(args.iter().filter(|a| !a.starts_with('-')));
        run(c, input)
    }

    fn python(&self, script: &str) -> String {
        let script = format!(
            "import sys\nfrom pykeepass import PyKeePass\n\
             kp = PyKeePass(sys.argv[1], password=sys.argv[2])\n{script}"
        );
        let mut c = Command::new("python3");
        c.args(["-I", "-X", "utf8", "-c"])
            .arg(script)
            .arg(&self.0)
            .arg(PASSWORD);
        run(c, "")
    }
}

fn run(mut command: Command, input: &str) -> String {
    command.env("LC_ALL", "C.UTF-8");
    let command = command.stdin(Stdio::piped()).stdout(Stdio::piped());
    let mut child = command.stderr(Stdio::piped()).spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    let errors = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{command:?}: {errors}");
    String::from_utf8(out.stdout).unwrap()
}

/// With the line ends of Windows made plain, for comparing. Elsewhere the text
/// has to match as it is.
fn lines(text: &str) -> String {
    if cfg!(windows) {
        text.replace("\r\n", "\n")
    } else {
        text.to_string()
    }
}

fn key(password: &str) -> CompositeKey {
    CompositeKey::from_password(password)
}

fn unlock(bytes: &[u8], password: &str, known: Option<&Known>) -> (Vault, Notices) {
    let file = Locked::parse(bytes).unwrap();
    Vault::unlock(&file, &key(password), known, RAM, NOW, &mut SystemRandom).unwrap()
}

fn prepare(vault: &Vault) -> (Prepared, Known) {
    let p = vault.prepare(NOW, &mut SystemRandom).unwrap();
    let known = Known {
        vault_id: p.vault_id,
        max_revision: p.revision,
        grants: Some(p.grants),
    };
    (p, known)
}

const FIELDS: [(&str, &str); 6] = [
    ("Title", "主機 <1> & \"二\""),
    ("UserName", "使用者"),
    ("Password", "密碼 x1\u{1f511}{3}"),
    ("URL", "https://example.test/?a=1&b=2"),
    ("Notes", "第一行\n第二行\ttab"),
    ("自訂", "protected 值"),
];

fn sample() -> (Vault, Id) {
    let rng = &mut SystemRandom;
    let kdf = KdfParams::Argon2 {
        variant: Argon2Variant::Id,
        version: Argon2Version::V13,
        memory_bytes: 64 << 20,
        iterations: 2,
        parallelism: 4,
        salt: vec![1; 32],
    };
    let mut vault = Vault::create(&key(PASSWORD), kdf, RAM, NOW, rng).unwrap();
    let top = vault.groups()[0].id;
    let group = vault.add_group(&top, "伺服器", NOW, rng).unwrap();
    let edits = FIELDS.map(|(name, value)| FieldEdit {
        name,
        value: Some(value),
        protected: name == "自訂",
    });
    let mut first = edits;
    first[2].value = Some("older");
    let id = vault.add_entry(&group, &first, NOW, rng).unwrap();
    let edits = FIELDS.map(|(name, value)| FieldEdit {
        name,
        value: Some(value),
        protected: name == "自訂",
    });
    vault.edit_entry(&id, &edits, NOW + 1).unwrap();
    vault
        .attach(&id, "檔案.bin", &[0, 1, 2, 255], NOW + 2)
        .unwrap();
    (vault, id)
}

fn check(vault: &Vault, id: &Id) {
    for (name, value) in FIELDS {
        assert_eq!(*vault.field(id, name).unwrap(), value, "{name}");
    }
    assert_eq!(*vault.version_field(id, 0, "Password").unwrap(), "older");
    assert_eq!(*vault.attachment(id, "檔案.bin").unwrap(), [0, 1, 2, 255]);
}

#[test]
#[ignore = "needs keepassxc-cli"]
fn keepassxc_and_we_take_turns() {
    let (vault, id) = sample();
    let (mut p, mut known) = prepare(&vault);
    let input = format!("{PASSWORD}\n");
    let entry = format!("伺服器/{}", FIELDS[0].1);
    for turn in 0..20 {
        let file = File::new("keepassxc.kdbx", &p.bytes);
        for (name, value) in FIELDS {
            let shown = file.keepassxc("show", &["-s", &format!("-a{name}"), &entry], &input);
            assert_eq!(lines(&shown).trim_end_matches('\n'), value, "{name}");
        }
        file.keepassxc("mkdir", &[&format!("新群組 {turn}")], &input);
        let title = format!("新 {turn}");
        file.keepassxc(
            "add",
            &["-uname", "-p", &title],
            &format!("{input}pw {turn}\n"),
        );

        let (vault, notices) = unlock(&file.read(), PASSWORD, Some(&known));
        assert_eq!(notices, Notices::default());
        assert_eq!(vault.key_id().unwrap(), p.key_id);
        assert_eq!(vault.groups().len(), 3 + turn);
        assert_eq!(vault.entries().len(), 2 + turn);
        let new = vault
            .entries()
            .into_iter()
            .find(|e| *e.title == title)
            .unwrap();
        assert_eq!(
            *vault.field(&new.id, "Password").unwrap(),
            format!("pw {turn}")
        );
        check(&vault, &id);
        (p, known) = prepare(&vault);
    }

    // Recycled over there, and then with another password.
    let file = File::new("keepassxc.kdbx", &p.bytes);
    file.keepassxc("rm", &["新 0"], &input);
    let (vault, _) = unlock(&file.read(), PASSWORD, Some(&known));
    assert_eq!(vault.entries().iter().filter(|e| e.in_bin).count(), 1);
    file.keepassxc(
        "db-edit",
        &["-p"],
        &format!("{input}another one\nanother one\n"),
    );
    let (vault, notices) = unlock(&file.read(), "another one", Some(&known));
    assert!(notices.new_period);
    check(&vault, &id);
}

/// The entries of both files have to be there. What we keep about the vault is
/// taken from either file: KeePassXC compares the times at which it read them,
/// in whole seconds. So both have to end well, the newer record counting as such
/// and any other being told apart.
#[test]
#[ignore = "needs keepassxc-cli"]
fn keepassxc_merges_our_vaults() {
    let rng = &mut SystemRandom;
    let (vault, id) = sample();
    let (old, _) = prepare(&vault);
    let with = |vault: &Vault, title: &str, at: i64, rng: &mut SystemRandom| {
        let mut vault = vault.clone();
        let top = vault.groups()[0].id;
        let edit = FieldEdit {
            name: "Title",
            value: Some(title),
            protected: false,
        };
        vault.add_entry(&top, &[edit], at, rng).unwrap();
        vault
    };
    let mut newer = with(
        &unlock(&old.bytes, PASSWORD, None).0,
        "newer",
        NOW + 60,
        rng,
    );
    let recovery = Recovery {
        key_id: newer.key_id().unwrap(),
        sha256: [7; 32],
        created: NOW + 60,
    };
    newer.set_recovery(&recovery, NOW + 60).unwrap();
    let newer = newer.prepare(NOW + 60, rng).unwrap();
    let known = Known {
        vault_id: newer.vault_id,
        max_revision: newer.revision,
        grants: Some(newer.grants),
    };
    let foreign = with(&sample().0, "foreign", NOW + 120, rng);
    let foreign = foreign.prepare(NOW + 120, rng).unwrap();

    let theirs = File::new("merge-theirs.kdbx", &[]);
    theirs.keepassxc("db-create", &["-p"], &format!("{PASSWORD}\n{PASSWORD}\n"));
    theirs.keepassxc("add", &["theirs"], &format!("{PASSWORD}\n"));
    let theirs = theirs.read();

    let newest = Notices::default();
    let older = Notices {
        older_than: Some(newer.revision),
        ..newest
    };
    let another = Notices {
        new_period: true,
        another_vault: true,
        ..newest
    };
    let cases = [
        (
            "theirs into newer",
            &newer.bytes[..],
            &theirs[..],
            "theirs",
            [newest, newest],
        ),
        (
            "old into newer",
            &newer.bytes,
            &old.bytes,
            "newer",
            [newest, older],
        ),
        (
            "newer into old",
            &old.bytes,
            &newer.bytes,
            "newer",
            [older, newest],
        ),
        (
            "foreign into newer",
            &newer.bytes,
            &foreign.bytes,
            "foreign",
            [newest, another],
        ),
    ];
    for (name, to, from, title, either) in cases {
        let to = File::new("merge-to.kdbx", to);
        let from = File::new("merge-from.kdbx", from);
        let from = from.0.to_str().unwrap();
        to.keepassxc("merge", &["-s", from], &format!("{PASSWORD}\n"));
        let (vault, notices) = unlock(&to.read(), PASSWORD, Some(&known));
        assert!(either.contains(&notices), "{name}: {notices:?}");
        // The recovery code counts only where the newer record is still there.
        let code = vault.recovery().map(|r| r.sha256);
        let there = notices == newest;
        assert_eq!(code, there.then_some([7; 32]), "{name}");
        check(&vault, &id);
        assert!(vault.entries().iter().any(|e| *e.title == title), "{name}");
        // It can be saved, and is the newest from then on.
        let again = vault.prepare(NOW + 180, rng).unwrap();
        let (vault, _) = unlock(&again.bytes, PASSWORD, None);
        check(&vault, &id);
    }
}

#[test]
#[ignore = "needs keepassxc-cli"]
fn we_import_what_keepassxc_exports() {
    let (mut vault, id) = sample();
    let password = "密碼 \"引號\", x\n第二行";
    let edit = FieldEdit {
        name: "Password",
        value: Some(password),
        protected: true,
    };
    vault.edit_entry(&id, &[edit], NOW + 3).unwrap();
    let (p, _) = prepare(&vault);
    let file = File::new("export.kdbx", &p.bytes);
    let csv = file.keepassxc("export", &["-fcsv"], &format!("{PASSWORD}\n"));
    let import = import::parse(csv.as_bytes(), None, &Columns::Auto, &[]).unwrap();
    assert_eq!(import.rows.len(), 1);
    let row = &import.rows[0];
    assert_eq!(*row.title, FIELDS[0].1);
    assert_eq!(*row.username, FIELDS[1].1);
    assert_eq!(lines(&row.password), password);
    assert_eq!(*row.url, FIELDS[3].1);
    assert_eq!(lines(&row.notes), FIELDS[4].1);
    // The path from the top group, by the names of the groups.
    let top = vault.groups()[0].name.to_string();
    assert_eq!(*row.group, format!("{top}/伺服器"));
}

#[test]
#[ignore = "needs keepassxc-cli and pykeepass"]
fn a_file_made_elsewhere_becomes_a_vault() {
    let file = File::new("theirs.kdbx", &[]);
    let input = format!("{PASSWORD}\n");
    // The command line version makes KDBX 3.1, which we turn away.
    file.keepassxc("db-create", &["-p", "-t100"], &format!("{input}{input}"));
    let error = Locked::parse(&file.read()).err();
    assert_eq!(
        error,
        Some(Error::UnsupportedVersion { major: 3, minor: 1 })
    );
    let file = File::new("theirs.kdbx", &[]);
    let mut c = Command::new("python3");
    let script = "import sys, pykeepass; pykeepass.create_database(sys.argv[1], sys.argv[2])";
    c.args(["-I", "-X", "utf8", "-c", script])
        .arg(&file.0)
        .arg(PASSWORD);
    run(c, "");
    file.keepassxc("add", &["-p", "一"], &format!("{input}pw\n"));
    let (vault, notices) = unlock(&file.read(), PASSWORD, None);
    assert!(notices.new_period && !notices.read_only && !notices.grants_reset);
    let (p, known) = prepare(&vault);
    let file = File::new("theirs.kdbx", &p.bytes);
    let shown = file.keepassxc("show", &["-s", "-aPassword", "一"], &input);
    assert_eq!(lines(&shown), "pw\n");
    assert!(!unlock(&file.read(), PASSWORD, Some(&known)).1.new_period);
}

#[test]
#[ignore = "needs keepassxc-cli"]
fn keepassxc_opens_the_recovery_file_with_the_printed_text() {
    let (vault, _) = sample();
    let rng = &mut SystemRandom;
    let code = recovery_code::generate(rng).unwrap();
    let bytes = vault.recovery_file(PASSWORD, &code, RAM, NOW, rng).unwrap();
    let file = File::new("recovery.kdbx", &bytes);
    let args = ["-s", "-aPassword", "FastVault"];
    let shown = file.keepassxc("show", &args, &format!("{}\n", *code));
    assert_eq!(lines(&shown), format!("{PASSWORD}\n"));
}

#[test]
#[ignore = "needs python3 with pykeepass"]
fn pykeepass_and_we_take_turns() {
    let (vault, id) = sample();
    let (mut p, mut known) = prepare(&vault);
    let script = r#"
def show(*v): sys.stdout.buffer.write(("\0".join(v)).encode())
e = kp.entries[0]
show(e.title, e.username, e.password, e.url, e.notes, e.custom_properties["自訂"], e.history[0].password, e.attachments[0].filename, e.attachments[0].data.hex())
kp.add_entry(kp.root_group, "新 %d" % len(kp.entries), "u", "密碼")
kp.save()
"#;
    for turn in 0..20 {
        let file = File::new("pykeepass.kdbx", &p.bytes);
        let shown = file.python(script);
        let mut want: Vec<&str> = FIELDS.iter().map(|f| f.1).collect();
        want.extend(["older", "檔案.bin", "000102ff"]);
        assert_eq!(shown.split('\0').collect::<Vec<_>>(), want);
        let (vault, notices) = unlock(&file.read(), PASSWORD, Some(&known));
        assert_eq!(notices, Notices::default());
        assert_eq!(vault.entries().len(), 2 + turn);
        check(&vault, &id);
        (p, known) = prepare(&vault);
    }
}

/// Which of the own fields are protected, each with its value.
fn own(vault: &Vault, id: &Id) -> Vec<(String, bool, String)> {
    let names = vault.field_names(id).into_iter();
    let own = names.filter(|(name, _)| name == "token" || name == "代號");
    let mut own: Vec<_> = own
        .map(|(name, protected)| {
            let value = vault.field(id, &name).unwrap().to_string();
            (name, protected, value)
        })
        .collect();
    own.sort();
    own
}

#[test]
#[ignore = "needs keepassxc-cli and pykeepass"]
fn a_field_changed_to_plain_or_hidden_stays_so_elsewhere() {
    let (mut vault, id) = sample();
    let field = |name, value, protected| FieldEdit {
        name,
        value: Some(value),
        protected,
    };
    let edits = [
        field("token", "值-token", true),
        field("代號", "值-plain", false),
    ];
    vault.edit_entry(&id, &edits, NOW + 3).unwrap();
    // Each the other way round.
    let edits = [
        field("token", "值-token", false),
        field("代號", "值-plain", true),
    ];
    vault.edit_entry(&id, &edits, NOW + 4).unwrap();
    let want = vec![
        ("token".to_string(), false, "值-token".to_string()),
        ("代號".to_string(), true, "值-plain".to_string()),
    ];
    assert_eq!(own(&vault, &id), want);
    let (p, known) = prepare(&vault);
    let entry = format!("伺服器/{}", FIELDS[0].1);
    let input = format!("{PASSWORD}\n");

    // KeePassXC tells the value of either, and in its export the mark.
    let file = File::new("marks-keepassxc.kdbx", &p.bytes);
    for (name, _, value) in &want {
        let shown = file.keepassxc("show", &["-s", &format!("-a{name}"), &entry], &input);
        assert_eq!(lines(&shown), format!("{value}\n"), "{name}");
    }
    let xml = file.keepassxc("export", &["-fxml"], &input);
    for (name, protected, value) in &want {
        let at = xml.find(&format!("<Key>{name}</Key>")).unwrap();
        let rest = &xml[at..];
        let string = &rest[..rest.find("</String>").unwrap()];
        assert!(string.contains(value.as_str()), "{string}");
        let marked = string.contains("ProtectInMemory=\"True\"");
        assert_eq!(marked, *protected, "{string}");
    }
    file.keepassxc("mkdir", &["by-them"], &input);
    let (back, notices) = unlock(&file.read(), PASSWORD, Some(&known));
    assert_eq!(notices, Notices::default());
    assert!(back.groups().iter().any(|g| g.name == "by-them"));
    assert_eq!(own(&back, &id), want);

    let file = File::new("marks-pykeepass.kdbx", &p.bytes);
    let shown = file.python(
        r#"
e = kp.entries[0]
out = []
for name in ("token", "代號"):
    mark = e.is_custom_property_protected(name)
    out += [name, str(mark), e.get_custom_property(name)]
sys.stdout.buffer.write("\0".join(out).encode())
kp.add_group(kp.root_group, "by-them")
kp.save()
"#,
    );
    let told = |(name, protected, value): &(String, bool, String)| {
        let mark = if *protected { "True" } else { "False" };
        [name.clone(), mark.to_string(), value.clone()]
    };
    let expected: Vec<String> = want.iter().flat_map(told).collect();
    assert_eq!(shown.split('\0').collect::<Vec<_>>(), expected);
    let (back, notices) = unlock(&file.read(), PASSWORD, Some(&known));
    assert_eq!(notices, Notices::default());
    assert!(back.groups().iter().any(|g| g.name == "by-them"));
    assert_eq!(own(&back, &id), want);
}
