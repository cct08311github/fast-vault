//! Keep the expected identities outside the file throughout the exchange.
use super::{
    FIELDS, FieldEdit, Id, NOW, Notices, PASSWORD, SystemRandom, Vault, prepare, sample, unlock,
};

struct Expected {
    entry: Id,
    root: Id,
    group: Id,
    markers: Vec<(Id, String, Id)>,
}

impl Expected {
    fn new(vault: &Vault, entry: Id) -> Self {
        let groups = vault.groups();
        Self {
            entry,
            root: groups[0].id,
            group: groups[1].id,
            markers: Vec::new(),
        }
    }

    fn mark(&mut self, vault: &mut Vault, round: usize) {
        let title = format!("FastVault {round}");
        let field = FieldEdit {
            name: "Title",
            value: Some(&title),
            protected: false,
        };
        let id = vault
            .add_entry(&self.root, &[field], NOW, &mut SystemRandom)
            .unwrap();
        self.markers.push((id, title, self.root));
    }

    fn check(&self, vault: &Vault) {
        let groups = vault.groups();
        assert_eq!(groups.len(), 2);
        assert!(
            groups
                .iter()
                .any(|g| g.id == self.root && g.name == "FastVault" && !g.in_bin)
        );
        assert!(groups.iter().any(|g| g.id == self.group
            && g.parent == Some(self.root)
            && g.name == "伺服器"
            && !g.in_bin));
        let entries = vault.entries();
        assert_eq!(entries.len(), 1 + self.markers.len());
        assert!(
            entries
                .iter()
                .any(|e| e.id == self.entry && e.group == self.group && !e.in_bin)
        );
        for (id, title, group) in &self.markers {
            assert!(
                entries
                    .iter()
                    .any(|e| e.id == *id && *e.title == *title && e.group == *group && !e.in_bin),
                "missing or changed source marker"
            );
        }

        // Check all fields and protection bits in both historical versions
        // as well as the current entry. Keep field values out of failure logs.
        let id = &self.entry;
        assert_eq!(vault.version_times(id), [Some(NOW), Some(NOW + 1)]);
        for version in [Some(0), Some(1), None] {
            let names = match version {
                Some(n) => vault.version_names(id, n),
                None => vault.field_names(id),
            };
            assert_eq!(names.len(), FIELDS.len());
            for (name, value) in FIELDS {
                let protected = matches!(name, "Password" | "自訂");
                assert!(
                    names.iter().any(|(k, p)| k == name && *p == protected),
                    "field or protection changed at {version:?}: {name}"
                );
                let expected = if version == Some(0) && name == "Password" {
                    "older"
                } else {
                    value
                };
                let actual = match version {
                    Some(n) => vault.version_field(id, n, name),
                    None => vault.field(id, name),
                };
                assert!(
                    actual.is_some_and(|v| *v == expected),
                    "field changed at {version:?}: {name}"
                );
            }
        }
        assert_eq!(vault.attachment_names(id), ["檔案.bin"]);
        assert!(*vault.attachment(id, "檔案.bin").unwrap() == [0, 1, 2, 255]);
    }
}

#[test]
fn sample_and_source_marker_survive_a_fastvault_save() {
    let (mut vault, id) = sample();
    let mut expected = Expected::new(&vault, id);
    expected.mark(&mut vault, 1);
    let (saved, known) = prepare(&vault);
    let (back, notices) = unlock(&saved.bytes, PASSWORD, Some(&known));
    assert_eq!(notices, Notices::default());
    expected.check(&back);
}

#[test]
#[should_panic(expected = "missing or changed source marker")]
fn changing_a_marker_without_changing_the_count_fails() {
    let (mut vault, id) = sample();
    let mut expected = Expected::new(&vault, id);
    expected.mark(&mut vault, 1);
    expected.markers[0].1 = "KeePassXC 1".into();
    expected.check(&vault);
}

#[test]
#[should_panic(expected = "missing or changed source marker")]
fn moving_a_marker_to_another_group_fails() {
    let (mut vault, id) = sample();
    let mut expected = Expected::new(&vault, id);
    expected.mark(&mut vault, 1);
    vault
        .move_to(&expected.markers[0].0, &expected.group, NOW)
        .unwrap();
    expected.check(&vault);
}

// With local records a missing revision is filled in using the last known revision.
// Every actual save advances past zero. Without those records the fallback is zero.
fn preserved_revision(bytes: &[u8], expected: u64) -> bool {
    expected > 0 && unlock(bytes, PASSWORD, None).0.revision() == expected
}

#[test]
fn a_missing_revision_must_not_be_hidden_by_local_records() {
    use super::{Locked, RAM, key};

    let (vault, _) = sample();
    let (saved, known) = prepare(&vault);
    assert!(preserved_revision(&saved.bytes, saved.revision));
    let locked = Locked::parse(&saved.bytes).unwrap();
    let k = locked.kdf().derive(&key(PASSWORD), RAM).unwrap();
    let mut db = locked.open(&k, &mut SystemRandom).unwrap();
    db.root
        .child_mut("Meta")
        .unwrap()
        .child_mut("CustomData")
        .unwrap()
        .remove_elements(|e| e.text_of("Key").as_deref() == Some("FastVault.Revision"));
    let rewritten = db.write(&k, &mut SystemRandom).unwrap();
    assert_eq!(
        unlock(&rewritten, PASSWORD, Some(&known)).0.revision(),
        saved.revision
    );
    assert!(!preserved_revision(&rewritten, saved.revision));
}

#[cfg(windows)]
pub(super) fn take_turns() {
    use std::{env, fs, path::PathBuf};

    // Fail before touching any local file or process outside the intended job.
    for (name, expected) in [
        ("GITHUB_ACTIONS", "true"),
        ("GITHUB_REPOSITORY", "cct08311github/fast-vault"),
        ("GITHUB_WORKFLOW", "Check"),
        ("GITHUB_JOB", "interop"),
        ("RUNNER_ENVIRONMENT", "github-hosted"),
        ("RUNNER_OS", "Windows"),
    ] {
        assert!(
            env::var(name).is_ok_and(|s| s == expected),
            "unexpected {name}"
        );
    }
    let workspace = PathBuf::from(env::var_os("GITHUB_WORKSPACE").unwrap());
    let interop = workspace.join("target").join("interop");
    // Compare canonical Windows paths one component at a time. Verbatim
    // paths do not treat a forward slash as a directory separator.
    let base = fs::canonicalize(&workspace).unwrap();
    assert_eq!(
        fs::canonicalize(env!("CARGO_MANIFEST_DIR")).unwrap(),
        base.join("crates").join("vault-core")
    );
    assert_eq!(
        fs::canonicalize(&interop).unwrap(),
        base.join("target").join("interop")
    );

    let (mut vault, id) = sample();
    let mut expected = Expected::new(&vault, id);
    for round in 1..=20 {
        eprintln!("KeePassXC 2.8.0 GUI synthetic round {round}/20");
        expected.mark(&mut vault, round);
        let (saved, known) = prepare(&vault);
        let dir = interop.join(format!("gui-{}-{round}", std::process::id()));
        fs::create_dir(&dir).unwrap(); // Never reopen or overwrite an existing fixture.
        let path = dir.join("sample.kdbx");
        fs::write(&path, &saved.bytes).unwrap();
        write_with_gui(&dir, round);
        let bytes = fs::read(path).unwrap();
        assert!(bytes != *saved.bytes, "GUI did not rewrite the file");
        assert!(
            preserved_revision(&bytes, saved.revision),
            "GUI did not preserve the revision"
        );
        let (back, notices) = unlock(&bytes, PASSWORD, Some(&known));
        assert_eq!(notices, Notices::default());
        assert_eq!(back.vault_id().unwrap(), saved.vault_id);
        assert_eq!(back.key_id().unwrap(), saved.key_id);
        assert_eq!(back.revision(), saved.revision);

        let title = format!("KeePassXC {round}");
        let gui_entry = back
            .entries()
            .into_iter()
            .find(|e| *e.title == title)
            .expect("missing GUI marker");
        expected
            .markers
            .push((gui_entry.id, title, gui_entry.group));
        expected.check(&back);
        fs::remove_dir_all(dir).unwrap();
        vault = back;
    }

    // The last GUI edit must also survive being saved by us.
    let (saved, known) = prepare(&vault);
    let (back, notices) = unlock(&saved.bytes, PASSWORD, Some(&known));
    assert_eq!(notices, Notices::default());
    expected.check(&back);
}

#[cfg(windows)]
fn write_with_gui(dir: &std::path::Path, round: usize) {
    use std::{
        env,
        io::Write,
        path::PathBuf,
        process::{Command, Stdio},
    };

    let powershell = PathBuf::from(env::var_os("SystemRoot").unwrap())
        .join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    let script = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("programs")
        .join("gui.ps1");
    let mut child = Command::new(powershell)
        .args(["-NoLogo", "-NoProfile", "-NonInteractive", "-MTA", "-File"])
        .arg(script)
        .arg(round.to_string())
        .current_dir(dir)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(child.stdin.take().unwrap(), "{PASSWORD}").unwrap();
    let status = child.wait().unwrap();
    assert!(status.success(), "GUI round {round} failed ({status})");
}
