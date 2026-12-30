//! Backups, imports and other files.

use super::*;

impl App {
    pub(super) fn backups(&mut self, copies: vault_flow::Result<(Vec<Copy>, Option<Error>)>) {
        self.busy = None;
        if let Ok((copies, error)) = &copies {
            self.state.backup_error = *error;
            if let Some(error) = error {
                words::note(error);
            }
            answers::note_unreadable(copies);
        }
        match copies {
            Ok((copies, _)) if matches!(self.screen, Screen::Main) => {
                self.page = Page::Backups(Some(Arc::new(copies)));
                self.refresh();
            }
            Ok((mut backups, _)) => {
                // Those on disk have to stay named, so that the choice can
                // move them into the backups.
                let Screen::Gate { copies, .. } = &self.screen else {
                    return;
                };
                let mut all = Vec::clone(copies);
                all.retain(|c| c.place != Place::Backup && c.head.is_ok());
                all.append(&mut backups);
                self.gate(Arc::new(all), true, None, false);
            }
            Err(e) => self.problem = Some(words::error(&e)),
        }
    }

    pub(super) fn open_other(&mut self, from: Other, password: Option<Zeroizing<String>>) {
        let Some(session) = &self.session else { return };
        // Another file, not another try with the one on show.
        let new = password.is_none();
        let with = (session.view(), password);
        let job = FileJob::OpenOther {
            from: match &from {
                Other::Backup(copies, n) => From::Backup(copies.clone(), *n),
                Other::File(_, file) => From::File(file.clone()),
            },
            with: self.loans.lend(with),
        };
        if new {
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
        // It may have locked while the window for picking was open.
        if self.asked != Some(self.epoch)
            || self.busy.is_some()
            || self.is_quitting()
            || self.vault().is_none() != (what == Browse::Recovery)
        {
            return;
        }
        self.asked = None;
        if what == Browse::Second {
            self.busy = Some("正在確認備份位置…");
            self.tell(Job::Outside(OutsideJob::CheckSecond(path)));
        } else {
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
                self.change(Then::Said("附件已加入"), |vault, _| {
                    vault.attach(&id, &name, &bytes, now)
                });
            }
            Browse::Import => {
                if let Ok(file) = Locked::parse(&bytes) {
                    return self.open_other(Other::File(path, Arc::new(file)), None);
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
        let day = words::day(self.now.local(now));
        let page = std::mem::replace(&mut self.page, Page::Entry);
        match &page {
            Page::Import(page) => {
                if let Ok(import) = &page.parsed {
                    let rows: Vec<_> = page.wanted(import).collect();
                    let name = format!("匯入 {day} {}", page.name);
                    if rows.is_empty() {
                        self.problem = Some("沒有可以匯入的資料。".into());
                    } else {
                        let then = Then::Leave("匯入完成。請刪除原本的明文檔");
                        self.change(then, |vault, rng| {
                            vault.import_rows(&rows, &name, now, rng).map(|_| ())
                        });
                    }
                }
            }
            Page::Other {
                from: Other::File(path, _),
                vault: Some(other),
                ..
            } => {
                let stem = path.file_stem().unwrap_or_default().to_string_lossy();
                let name = format!("匯入 {day} {stem}");
                self.change(Then::Leave("匯入完成"), |vault, rng| {
                    vault.import_vault(other, &name, now, rng).map(|_| ())
                });
            }
            _ => {}
        }
        // It stays until the save is done.
        self.page = page;
    }

    pub(super) fn set_second(&mut self, second: Option<PathBuf>) {
        if second.as_ref().is_some_and(|p| p.to_str().is_none()) {
            // The settings are a text file.
            return self.say("這個資料夾的名稱含有無法記錄的字元，請換一個");
        }
        if self.layout.second != second {
            self.state.second_generation = self.state.second_generation.wrapping_add(1);
            self.state.second_ok = None;
            self.second.1 |= self.second.0;
        }
        self.settings.second.clone_from(&second);
        self.layout.second.clone_from(&second);
        self.keep_settings();
        self.second_error = None;
        self.tell(Job::File(FileJob::SecondLocation(
            second,
            self.state.second_generation,
        )));
        if self.state.settled {
            self.after_files();
        }
    }

    /// Changes a copy of the vault and saves it. What follows from that only
    /// happens once it is saved.
    pub(super) fn change(
        &mut self,
        then: Then,
        f: impl FnOnce(&mut Vault, &mut dyn Random) -> vault_core::error::Result<()>,
    ) {
        let Some(mut vault) = self.vault().cloned() else {
            return;
        };
        match f(&mut vault, &mut self.rng) {
            Ok(()) => self.save(vault, then),
            Err(e) => self.problem = Some(words::error(&Error::Vault(e))),
        }
    }
}
