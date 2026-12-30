//! What the answers of the lanes change, and what follows a save.

use super::*;

impl App {
    pub fn done(&mut self, epoch: u32, done: Done) {
        // Slow places elsewhere do not keep the program from ending.
        if !matches!(
            done,
            Done::Second(_) | Done::CheckedSecond(_) | Done::Read(..) | Done::Printed(_)
        ) {
            self.running = self.running.saturating_sub(1);
        }
        let current = epoch == self.epoch;
        match done {
            Done::Saved(report, state) => {
                self.state.update(state);
                if current {
                    self.saved(&report);
                } else if !matches!(report.outcome, Outcome::Saved | Outcome::SavedPendingSwap) {
                    self.lost(&report);
                }
                self.after_files();
            }
            Done::Retried(state) => {
                self.retrying = false;
                if self.state.update(state) {
                    self.after_files();
                }
            }
            Done::DraftsWritten(all) => {
                self.retrying_drafts = false;
                // A successful retry may precede a failed write of a newer edit.
                self.drafts_written = all;
            }
            Done::Settings(ok) => {
                if !ok {
                    self.say("設定沒有寫入磁碟，下次啟動會是原本的設定");
                }
            }
            Done::Second(verified) => {
                // A newer save or another destination supersedes this work.
                if std::mem::take(&mut self.second).1 {
                    self.update_second();
                } else if self.layout.second.is_some() {
                    match verified {
                        Ok(Some(verified)) => {
                            self.second_error = None;
                            self.file(FileJob::SecondDone(verified));
                            self.check_code();
                        }
                        // The newer save or pending swap triggers a fresh check.
                        Ok(None) => {}
                        Err(error) => self.second_error = Some(error),
                    }
                }
            }
            Done::SecondRecorded(state) => {
                // A timestamp update must not start another sync.
                self.state.update(state);
            }
            Done::Written(ok) => self.say(match ok {
                true => "附件已存成檔案，它沒有加密",
                false => "附件沒有寫入，請確認位置與空間",
            }),
            Done::Printed(ok) => self.say(match ok {
                true => "已送到印表機",
                false => "列印失敗",
            }),
            // A session that comes too late is dropped, and its key with it.
            _ if !current => {}
            // Only a lock takes back, and it goes with another epoch.
            Done::Dropped => self.busy = None,
            Done::CheckedSecond(result) => {
                self.busy = None;
                match result {
                    Ok(path) => self.set_second(Some(path)),
                    Err(e) => self.problem = Some(words::describe(&Error::Files(e.into()))),
                }
            }
            Done::Read(what, path, bytes) => {
                self.busy = None;
                match bytes {
                    Some(bytes) => self.take_in(what, path, bytes),
                    None => self.say("檔案讀不出來，或超過 64 MB"),
                }
            }
            Done::Looked(look) => self.looked(look),
            Done::Opened(opened) => self.opened(opened),
            Done::Entered(entered) => match entered {
                Ok(on_disk) => {
                    let Some(c) = self.entering.take() else {
                        return;
                    };
                    self.notices = c.opened.notices;
                    let session = c.opened.into_session(on_disk, c.by_code);
                    self.busy = Some("正在讀取草稿…");
                    let work = self.loans.lend((session, c.password));
                    self.job(Job::Draft(DraftJob::Load(work)));
                }
                Err(e) => {
                    self.entering = None;
                    // Something changed on disk meanwhile: look again.
                    self.busy = None;
                    self.look(false);
                    self.problem = Some(words::error(&e));
                }
            },
            Done::Created(session) => match session {
                Ok(session) => {
                    let password = self.secret(Slot::New);
                    self.unlocked(*session);
                    self.save_as_is(Then::Code(password));
                }
                Err(e) => {
                    self.busy = None;
                    self.fault(Slot::New, &words::error(&e));
                }
            },
            Done::Drafts(session, others) => {
                self.others = others.unwrap_or_default();
                self.unlocked(*session);
                self.first_steps();
            }
            Done::NewPassword(vault) => {
                self.busy = None;
                match vault {
                    Ok((vault, password)) => self.save(*vault, Then::Code(password)),
                    Err(Error::WrongPassword) => self.fault(Slot::Password, "主密碼不對"),
                    Err(e) => self.fault(Slot::New, &words::error(&e)),
                }
            }
            Done::NewCode(code) => {
                self.busy = None;
                let made = self.making.take().unwrap_or_default();
                match code {
                    Ok(stored) => self.go(Page::Code(Some(Box::new(stored.with(made))))),
                    Err(Error::WrongPassword) => {
                        self.go_unless(|p| matches!(p, Page::Code(None)), Page::Code(None));
                        self.fault(Slot::Password, "主密碼不對");
                    }
                    Err(e) => {
                        self.go_unless(|p| matches!(p, Page::Code(None)), Page::Code(None));
                        self.problem = Some(words::error(&e));
                    }
                }
            }
            Done::Code(ok) => self.code_ok = Some(ok),
            Done::Backups(copies) => self.backups(copies),
            Done::Other(vault) => self.other(vault),
            Done::Forgot(left) => {
                self.busy = None;
                match left {
                    Err(Error::WrongPassword) => self.fault(Slot::Password, "主密碼不對"),
                    Ok(left) => {
                        self.go(Page::Password { forced: false });
                        self.forgot(left);
                    }
                    Err(e) => self.problem = Some(words::error(&e)),
                }
            }
        }
        self.refresh();
        self.may_quit();
    }

    fn forgot(&mut self, left: vault_store::backup::Removed) {
        let mut words = Vec::new();
        if left.stuck > 0 {
            words.push(format!("還有 {} 個舊檔案刪不掉，請稍後再試。", left.stuck));
        }
        if left.unknown > 0 {
            words.push(format!(
                "另有 {} 個檔案屬於這個保險箱沒有紀錄的主密碼，沒有刪除。它們可能是別的保險箱，也可能是舊主密碼還打得開的備份。確定用不到時，請到備份資料夾或第二個備份位置自己刪除。備份資料夾：{}",
                left.unknown,
                self.layout.backups().display(),
            ));
        }
        if words.is_empty() {
            self.say("舊主密碼時期的備份與復原檔都刪除了");
        } else {
            self.problem = Some(words.join("\n"));
        }
    }

    /// The last save before a lock did not work, and what it was for is no
    /// longer on show.
    fn lost(&mut self, report: &vault_store::files::Report) {
        let why = match report.outcome {
            Outcome::Failed(e) => words::error(&Error::Files(e)),
            _ => "保險箱在別處被改過。".into(),
        };
        let previous = self.problem.take().unwrap_or_default();
        self.problem = Some(format!(
            "鎖定前最後一次變更沒有存入。{why}{previous}解鎖後請確認草稿和變更內容。"
        ));
        // Not before the user has seen it.
        self.exit = Exit::Running;
    }

    pub(super) fn go_unless(&mut self, there: impl Fn(&Page) -> bool, page: Page) {
        if !there(&self.page) {
            self.go(page);
        }
    }

    pub(super) fn looked(&mut self, look: vault_flow::Result<(Look, State)>) {
        self.busy = None;
        let problem = self.problem.take();
        match look {
            Err(e) => {
                words::note(&e);
                self.screen = Screen::Stuck(e);
                self.open();
            }
            Ok((look, state)) => {
                self.state.update(state);
                match look {
                    Look::New => self.start_new(),
                    Look::Ready(copies) => {
                        note_unreadable(&copies);
                        self.gate(Arc::new(copies), false, None, false);
                    }
                    Look::Choose(copies) => {
                        if let Some(error) = self.state.backup_error {
                            words::note(&error);
                        }
                        note_unreadable(&copies);
                        self.gate(Arc::new(copies), true, None, false);
                    }
                }
            }
        }
        self.problem = problem;
    }

    pub(super) fn start_new(&mut self) {
        self.screen = Screen::New;
        self.drop_inputs();
        self.put(Slot::New, Input::new(Kind::Secret, "主密碼", ""));
        self.put(Slot::Again, Input::new(Kind::Secret, "再輸入一次", ""));
        self.open();
    }

    pub(super) fn opened(
        &mut self,
        opened: vault_flow::Result<(Box<Opened>, usize, Zeroizing<String>)>,
    ) {
        self.busy = None;
        let Screen::Gate {
            by_code, candidate, ..
        } = &mut self.screen
        else {
            return;
        };
        match opened {
            Ok((opened, at, password)) => {
                let plain = at == 0 && opened.notices.older_than.is_none();
                let plain = plain && !opened.notices.another_vault;
                let plain = plain && opened.place != Place::Backup;
                *candidate = Some(Candidate {
                    opened,
                    at,
                    password,
                    by_code: *by_code,
                });
                self.drop_inputs();
                if plain {
                    self.enter();
                } else {
                    self.open();
                }
            }
            Err(e) => {
                let words = match (&e, *by_code) {
                    (Error::WrongPassword, true) => {
                        "找不到這組復原碼能開的復原檔。它可能屬於另一個主密碼時期。".into()
                    }
                    _ => words::error(&e),
                };
                if let Some(input) = self.inputs.get_mut(&Slot::Password) {
                    input.text.clear();
                }
                self.fault(Slot::Password, &words);
            }
        }
    }

    pub(super) fn enter(&mut self) {
        let Screen::Gate {
            copies, candidate, ..
        } = &mut self.screen
        else {
            return;
        };
        if let Some(c) = candidate.take() {
            let copies = copies.clone();
            match c.opened.facts() {
                Ok(facts) => {
                    self.entering = Some(c);
                    let facts = Box::new(facts);
                    self.wait("正在解鎖…", FileJob::Enter { facts, copies });
                }
                Err(e) => {
                    self.look(false);
                    self.problem = Some(words::error(&e));
                }
            }
        }
    }

    pub(super) fn unlocked(&mut self, session: Session) {
        self.busy = None;
        self.session = Some(session);
        self.watch = Watch::new(self.settings.limits(), self.now.ms);
        self.screen = Screen::Main;
        self.relist();
        self.go(Page::Entry);
        self.at = At::List;
        self.check_code();
    }

    /// What has to come first after unlocking.
    pub(super) fn first_steps(&mut self) {
        let Some(session) = &self.session else {
            return;
        };
        let read_only = session.vault().is_read_only();
        let drafts = session.drafts().next().is_some() || !self.others.is_empty();
        if session.must_change_password() && !read_only {
            self.go(Page::Password { forced: true });
        } else if drafts && !read_only {
            self.go(Page::Drafts);
        }
        let Some(session) = &self.session else {
            return;
        };
        if session.must_save() && !session.must_change_password() && !read_only {
            self.save_as_is(Then::Nothing);
        }
    }

    pub(super) fn after_files(&mut self) {
        if !self.state.settled {
            return;
        }
        self.tell(Job::Draft(DraftJob::Tidy));
        self.check_code();
        self.update_second();
    }

    /// Brings the second location up to date. One that hangs must not
    /// collect jobs.
    fn update_second(&mut self) {
        if self.layout.second.is_none() {
            return;
        }
        if self.second.0 {
            self.second.1 = true;
        } else {
            self.second.0 = true;
            self.tell(Job::Second(self.layout.clone()));
        }
    }

    pub(super) fn check_code(&mut self) {
        if let Some(session) = &self.session {
            let standing = session.standing();
            self.file(FileJob::CheckCode(standing));
        }
    }

    // ----- Saving -----

    pub(super) fn save_as_is(&mut self, then: Then) {
        if let Some(vault) = self.vault().cloned() {
            self.save(vault, then);
        }
    }

    pub(super) fn save(&mut self, vault: Vault, then: Then) {
        let Some(session) = &mut self.session else {
            return;
        };
        match session.begin_save(&vault, world!(self)) {
            Ok((cipher, next)) => {
                let restoring = matches!(then, Then::Restore);
                self.saving = Some(Saving { next, then });
                self.wait(
                    "正在儲存…",
                    FileJob::Save {
                        cipher: Box::new(cipher),
                        restoring,
                    },
                );
            }
            Err(e) => self.problem = Some(words::error(&e)),
        }
        self.refresh();
    }

    pub(super) fn saved(&mut self, report: &vault_store::files::Report) {
        self.busy = None;
        let (Some(saving), Some(session)) = (self.saving.take(), &mut self.session) else {
            return;
        };
        let after = session.end_save(saving.next, report, world!(self));
        match after {
            Ok(After::Done(again)) => {
                self.notices.read_only &= session.vault().is_read_only();
                for (old, bytes) in again {
                    let replaces = Replaces::Same(old);
                    self.job(Job::Draft(DraftJob::Put { bytes, replaces }));
                }
                self.relist();
                let words = match report.outcome {
                    Outcome::SavedPendingSwap => "已寫入，等待換上正式檔",
                    _ => match saving.then {
                        Then::Said(words) | Then::Leave(words) => words,
                        Then::Group { .. } => "群組已建立",
                        Then::Restore => "已還原成那份備份的內容",
                        _ => "已儲存",
                    },
                };
                self.say(words);
                self.then(saving.then, report.outcome == Outcome::Saved);
            }
            Ok(After::NotSaved(e)) => {
                let why = words::error(&Error::Files(e));
                self.problem = Some(match self.page {
                    _ if matches!(saving.then, Then::Restore) => {
                        format!("還原未完成，請確認備份位置與磁碟狀態。{why}")
                    }
                    Page::Edit(_) => format!("沒有儲存，內容還在畫面上。{why}"),
                    _ => format!("剛才的變更沒有存入，請再做一次。{why}"),
                });
            }
            Ok(After::Reload) => {
                // An edit goes the way of a lock: into a draft that is
                // offered again once the changed file is open.
                self.lock();
                let detail = self.problem.take().unwrap_or_default();
                self.problem = Some(format!(
                    "保險箱在別處被改過，這次沒有儲存。{detail}請重新輸入主密碼，確認草稿和變更內容。"
                ));
            }
            Err(e) => self.problem = Some(words::error(&e)),
        }
    }

    pub(super) fn then(&mut self, then: Then, in_place: bool) {
        match then {
            Then::Nothing | Then::Said(_) => {}
            Then::Leave(_) | Then::Restore => {
                let gone = |id: &Id| {
                    let groups = self.vault().map(Vault::groups).unwrap_or_default();
                    groups.iter().any(|g| g.id == *id && g.in_bin)
                };
                // The list showed the group that was just put into the bin.
                if matches!(&self.page, Page::Group(id) if self.group == Some(*id) && gone(id)) {
                    self.group = None;
                    self.relist();
                }
                self.go(Page::Entry);
            }
            Then::Group { id, into } => {
                match &mut self.page {
                    Page::Edit(editor) if into => editor.group = id,
                    _ => {
                        self.group = Some(id);
                        self.relist();
                    }
                }
                self.refresh();
            }
            Then::Close => {
                let entry = match &self.page {
                    Page::Edit(editor) => Some((editor.entry, editor.draft.clone())),
                    _ => None,
                };
                self.go(Page::Entry);
                if let Some((id, draft)) = entry {
                    self.select(&id);
                    if let Some(name) = draft {
                        self.finish_draft(&name);
                    }
                    self.refresh();
                }
            }
            Then::Code(password) => {
                self.go(Page::Code(None));
                if in_place {
                    self.make_code(password);
                }
            }
            Then::Draft(name) => {
                self.finish_draft(&name);
                self.drafts_left();
            }
        }
    }

    pub(super) fn make_code(&mut self, password: Zeroizing<String>) {
        let Some(session) = &self.session else { return };
        let Ok(code) = vault_flow::recovery::generate(&mut self.rng) else {
            return;
        };
        let standing = session.standing();
        let work = self.loans.lend(CodeWork {
            session: session.view(),
            password,
            code: code.clone(),
        });
        self.making = Some(code);
        self.wait("正在建立復原碼…", FileJob::NewCode(standing, work));
    }

    pub(super) fn finish_draft(&mut self, name: &str) {
        if let Some(session) = &mut self.session {
            session.drop_draft(name);
        }
        self.others.retain(|o| o.name != name);
        self.tell(Job::Draft(DraftJob::Finish(name.into())));
        if self.state.settled {
            self.tell(Job::Draft(DraftJob::Tidy));
        }
    }

    pub(super) fn drafts_left(&mut self) {
        let left = self
            .session
            .as_ref()
            .is_some_and(|s| s.drafts().next().is_some());
        if left || !self.others.is_empty() {
            self.refresh();
        } else {
            self.go(Page::Entry);
        }
    }
}

/// Notes why copies cannot be opened as they arrive, not each time a page
/// shows it.
#[track_caller]
pub(super) fn note_unreadable(copies: &[Copy]) {
    for e in copies.iter().filter_map(|c| c.head.as_ref().err()) {
        words::note_own(e);
    }
}
