//! Backups, imports and other files.

use super::*;

impl App {
    pub(super) fn backups(&mut self, copies: vault_flow::Result<Vec<Copy>>) {
        self.busy = None;
        match copies {
            Ok(copies) if matches!(self.screen, Screen::Main) => {
                self.page = Page::Backups(Some(Arc::new(copies)));
                self.refresh();
            }
            Ok(mut backups) => {
                // Those on disk have to stay named, so that the choice can
                // move them into the backups.
                let Screen::Gate { copies, .. } =
                    std::mem::replace(&mut self.screen, Screen::Looking)
                else {
                    return;
                };
                if let Ok(mut all) = Arc::try_unwrap(copies) {
                    all.retain(|c| c.place != Place::Backup && c.file.is_ok());
                    all.append(&mut backups);
                    self.gate(Arc::new(all), true, None, false);
                }
            }
            Err(e) => self.problem = Some(words::error(&e)),
        }
    }

    pub(super) fn open_other(&mut self, from: Other, password: Option<Zeroizing<String>>) {
        let Some(session) = &self.session else { return };
        let with = (session.view(), password);
        let job = FileJob::OpenOther {
            from: match &from {
                Other::Backup(copies, n) => From::Backup(copies.clone(), *n),
                Other::File(_, bytes) => From::File(bytes.clone()),
            },
            with: self.loans.lend(with),
        };
        if !matches!(&self.page, Page::Other { .. }) {
            self.go(Page::Other {
                from,
                vault: None,
                changes: Vec::new(),
                needs_password: false,
            });
        }
        self.wait("正在開啟…", job);
        self.refresh();
    }

    pub(super) fn other(&mut self, opened: vault_flow::Result<Box<Vault>>) {
        self.busy = None;
        let mine = self.vault().cloned();
        let typed = !self.typed(Slot::Password).is_empty();
        let Page::Other {
            vault,
            changes,
            needs_password,
            from,
        } = &mut self.page
        else {
            return;
        };
        match opened {
            Ok(other) => {
                *needs_password = false;
                if let (Other::Backup(..), Some(mine)) = (&from, mine) {
                    *changes = mine.changes_to(&other);
                }
                *vault = Some(other);
                self.drop_inputs();
            }
            Err(Error::Vault(VaultError::WrongPassword | VaultError::WrongKeyOrDamaged)) => {
                *needs_password = true;
                self.refresh();
                match typed {
                    true => self.fault(Slot::Password, "主密碼不對，或檔案已損壞"),
                    false => self.focus(Slot::Password),
                }
            }
            Err(e) => self.problem = Some(words::error(&e)),
        }
    }

    /// The user picked a file or folder.
    pub fn picked(&mut self, what: Browse, path: PathBuf) {
        if what == Browse::Second {
            self.set_second(Some(path));
        } else {
            // It may have locked while the window for picking was open.
            if self.busy.is_some() || self.vault().is_none() != (what == Browse::Recovery) {
                return;
            }
            self.busy = Some("正在讀取檔案…");
            self.tell(Job::Outside(OutsideJob::Read(what, path)));
        }
        self.refresh();
    }

    /// The file the user picked has been read.
    pub fn take_in(&mut self, what: Browse, path: PathBuf, bytes: Zeroizing<Vec<u8>>) {
        let name = path.file_name().unwrap_or_default();
        let name = name.to_string_lossy().into_owned();
        match what {
            Browse::Second => {}
            Browse::Recovery => {
                let code = self.secret(Slot::Password);
                self.unlock(Key::CodeFor(Arc::new(bytes.to_vec()), code));
            }
            Browse::Attachment(id) => {
                let now = self.now.secs;
                self.change("附件已加入", |vault, _| {
                    vault.attach(&id, &name, &bytes, now)
                });
            }
            Browse::Import => {
                if Locked::parse(&bytes).is_ok() {
                    let bytes = Arc::new(bytes.to_vec());
                    return self.open_other(Other::File(path, bytes), None);
                }
                let stem = path.file_stem().unwrap_or_default().to_string_lossy();
                self.import(stem.into_owned(), bytes, None, Columns::Auto, false);
            }
        }
        self.refresh();
    }

    pub(super) fn import(
        &mut self,
        name: String,
        bytes: Zeroizing<Vec<u8>>,
        encoding: Option<Encoding>,
        mut columns: Columns,
        with_duplicates: bool,
    ) {
        let Some(vault) = self.vault() else { return };
        let entries = vault.entries();
        let mine: Vec<(&str, &str, &str)> = entries
            .iter()
            .filter(|e| !e.in_bin)
            .map(|e| (e.title.as_str(), e.username.as_str(), e.url.as_str()))
            .collect();
        let mut parsed = vault_core::import::parse(&bytes, encoding, &columns, &mine);
        if let Err(ImportError::UnknownHeader) = parsed {
            // The user says which column is what. The first row may hold a
            // password, so its text is not shown as names unless asked for.
            columns = Columns::Manual {
                mapping: Mapping::default(),
                has_header: false,
            };
            parsed = vault_core::import::parse(&bytes, encoding, &columns, &mine);
        }
        self.go(Page::Import(Box::new(ImportPage {
            name,
            bytes,
            encoding,
            columns,
            parsed,
            with_duplicates,
        })));
    }

    /// Reads the same file in another way.
    pub(super) fn import_again(&mut self, encoding: Option<Encoding>, columns: Columns) {
        match std::mem::replace(&mut self.page, Page::Entry) {
            Page::Import(p) => self.import(p.name, p.bytes, encoding, columns, p.with_duplicates),
            page => self.page = page,
        }
    }

    pub(super) fn import_now(&mut self) {
        let now = self.now.secs;
        let day = words::day(now + self.now.zone);
        match std::mem::replace(&mut self.page, Page::Entry) {
            Page::Import(page) => {
                if let Ok(import) = &page.parsed {
                    let rows: Vec<_> = page.wanted(import).collect();
                    let name = format!("匯入 {day} {}", page.name);
                    let count = rows.len();
                    let done = self.change(
                        "匯入完成。請刪除原本的明文檔",
                        |vault, rng| vault.import_rows(&rows, &name, now, rng).map(|_| ()),
                    );
                    if done && count > 0 {
                        return self.go(Page::Entry);
                    }
                }
                self.page = Page::Import(page);
            }
            Page::Other {
                from: Other::File(path, _),
                vault: Some(other),
                ..
            } => {
                let stem = path.file_stem().unwrap_or_default().to_string_lossy();
                let name = format!("匯入 {day} {stem}");
                self.change("匯入完成", |vault, rng| {
                    vault.import_vault(&other, &name, now, rng).map(|_| ())
                });
                self.go(Page::Entry);
            }
            page => self.page = page,
        }
    }

    pub(super) fn set_second(&mut self, second: Option<PathBuf>) {
        self.settings.second.clone_from(&second);
        self.layout.second.clone_from(&second);
        self.keep_settings();
        self.second_failed = false;
        self.tell(Job::File(FileJob::SecondLocation(second)));
        if self.state.settled {
            self.after_files();
        }
    }

    /// Changes a copy of the vault and saves it. False if that did not work.
    pub(super) fn change(
        &mut self,
        said: &'static str,
        f: impl FnOnce(&mut Vault, &mut dyn Random) -> vault_core::error::Result<()>,
    ) -> bool {
        let Some(mut vault) = self.vault().cloned() else {
            return false;
        };
        match f(&mut vault, &mut self.rng) {
            Ok(()) => {
                self.save(vault, Then::Said(said));
                self.saving.is_some()
            }
            Err(e) => {
                self.problem = Some(words::error(&Error::Vault(e)));
                false
            }
        }
    }
}
