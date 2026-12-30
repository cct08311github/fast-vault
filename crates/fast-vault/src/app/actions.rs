//! What each button does.

use super::editing::custom_box;
use super::*;
use crate::lent::Lent;
use vault_core::master_password::{Strength, check_new};

impl App {
    pub(super) fn unlock(&mut self, key: Key) {
        let Screen::Gate { copies, pick, .. } = &self.screen else {
            return;
        };
        let (copies, pick) = (copies.clone(), *pick);
        if self.typed(Slot::Password).is_empty() {
            return self.fault(Slot::Password, "請先輸入");
        }
        if let Some(input) = self.inputs.get_mut(&Slot::Password) {
            input.error = None;
        }
        self.problem = None;
        let key = self.loans.lend(key);
        self.wait("正在解鎖…", FileJob::Open { copies, pick, key });
    }

    /// The new master password, if both boxes hold the same good one.
    pub(super) fn new_password(&mut self, asked: Option<Question>) -> Option<Zeroizing<String>> {
        for slot in [Slot::New, Slot::Again, Slot::Password] {
            if let Some(input) = self.inputs.get_mut(&slot) {
                input.error = None;
            }
        }
        let strength = match check_new(self.typed(Slot::New)) {
            Ok(strength) => strength,
            Err(weak) => {
                self.fault(Slot::New, words::weak(weak));
                return None;
            }
        };
        if self.typed(Slot::New) != self.typed(Slot::Again) {
            self.fault(Slot::Again, "兩次輸入的不一樣");
            return None;
        }
        // Asked last, when nothing else stands in the way.
        if strength == Strength::Modest && !self.made && !self.confirmed(asked, Ask::Modest, None) {
            self.refresh();
            return None;
        }
        Some(self.secret(Slot::New))
    }

    pub fn act(&mut self, act: Act) {
        // One thing at a time; only locking always works.
        if self.busy.is_some() && act != Act::Lock || self.is_quitting() && act != Act::DropDrafts {
            return;
        }
        // Until there is a new password nothing else is allowed.
        let forced = matches!(self.page, Page::Password { forced: true });
        let allowed = matches!(
            act,
            Act::NewPassword
                | Act::SuggestPassword
                | Act::ShowTyped(Slot::New)
                | Act::CopyTyped(Slot::New)
                | Act::Lock
                | Act::Cancel
                | Act::Back
                | Act::DropDrafts
        );
        if self.session.is_some() && forced && !allowed {
            return;
        }
        // Looking at a secret leaves what the page says. Anything else takes
        // it off, and a question with it: it is then asked again.
        let mut asked = None;
        if !matches!(act, Act::ShowField(_) | Act::ShowTyped(_)) {
            self.problem = None;
            asked = self.question.take();
        }
        // What is sent off is no longer to be read.
        if matches!(
            act,
            Act::Create
                | Act::Unlock
                | Act::PickRecoveryFile
                | Act::NewPassword
                | Act::NewCode
                | Act::ConfirmCode
                | Act::Save
                | Act::OpenOther
                | Act::ForgetOld
                | Act::RenameGroup
        ) {
            self.reveal = None;
        }
        match act {
            Act::Look | Act::LookPast => {
                self.look(act == Act::LookPast);
                self.open();
            }
            Act::Create => {
                if let Some(password) = self.new_password(asked) {
                    let password = self.loans.lend(password);
                    self.wait("正在建立保險箱…", FileJob::Create(password));
                }
            }
            Act::Unlock => {
                let typed = self.secret(Slot::Password);
                let by_code = matches!(self.screen, Screen::Gate { by_code: true, .. });
                self.unlock(if by_code {
                    Key::Code(typed)
                } else {
                    Key::Password(typed)
                });
            }
            Act::WithCode | Act::WithPassword => {
                if let Screen::Gate {
                    copies,
                    choose,
                    pick,
                    ..
                } = &self.screen
                {
                    let (copies, choose, pick) = (copies.clone(), *choose, *pick);
                    self.gate(copies, choose, pick, act == Act::WithCode);
                }
            }
            Act::PickRecoveryFile => {
                if self.typed(Slot::Password).is_empty() {
                    return self.fault(Slot::Password, "請先輸入復原碼，再選復原檔");
                }
                self.browse(Browse::Recovery);
            }
            Act::Copies => match &self.screen {
                Screen::Gate { copies, .. } => {
                    let damaged = |c: &Copy| c.place == Place::Main && c.head.is_err();
                    let aside = copies.iter().any(damaged);
                    self.wait("正在尋找備份…", FileJob::Backups { aside });
                }
                _ => {
                    self.go(Page::Backups(None));
                    self.wait("正在尋找備份…", FileJob::Backups { aside: false });
                }
            },
            Act::Pick(n) => {
                if let Screen::Gate { copies, .. } = &self.screen {
                    let copies = copies.clone();
                    self.gate(copies, true, Some(n), false);
                }
            }
            Act::Enter => self.enter(),
            Act::Back => self.back(),
            Act::NewEntry => self.new_entry(),
            Act::Groups => self.menu = Some(Menu::groups(self, false)),
            Act::Menu => self.menu = Some(Menu::commands(self)),
            Act::Lock => return self.lock(),
            Act::DropDrafts => {
                if self.exit == Exit::Waiting && !self.drafts_written {
                    self.exit = Exit::DiscardDrafts;
                    self.may_quit();
                }
            }
            Act::Edit => {
                if let Some(id) = self.selected() {
                    let vault = self.vault();
                    if vault.is_some_and(|v| v.entries().iter().any(|e| e.id == id && e.in_bin)) {
                        self.say("這個項目在回收筒裡，請先移回清單再編輯");
                    } else {
                        self.edit_entry(id);
                    }
                }
            }
            Act::CopyField(field) => self.copy(field, asked),
            Act::ShowField(field) => {
                if let Some((id, version)) = self.shown() {
                    self.toggle(Reveal::Stored(id, version, field));
                }
            }
            Act::ShowTyped(slot) => self.toggle(Reveal::Typed(slot)),
            Act::CopyTyped(slot) => {
                // Not what opens the vault.
                let ours = matches!(slot, Slot::New | Slot::Secret | Slot::Custom(_));
                let text = self.secret(slot);
                // A new master password is taken as typed wherever it goes.
                let field = matches!(slot, Slot::Secret | Slot::Custom(_));
                if ours
                    && !text.is_empty()
                    && (!field || self.may_copy(asked, Ask::CopyTyped(slot), &text))
                {
                    self.hand_over(text, true);
                }
            }
            Act::OpenUrl => {
                if let Some(url) = self.value(Field::Url).and_then(|u| words::web(&u)) {
                    self.wants.push(Want::OpenUrl(url));
                }
            }
            Act::History => {
                if let Some(entry) = self.selected() {
                    self.go(Page::History { entry, shown: None });
                }
            }
            Act::Version(n) => {
                if let Page::History { shown, .. } = &mut self.page {
                    *shown = Some(n);
                }
            }
            Act::RestoreVersion => {
                if let Page::History {
                    entry,
                    shown: Some(n),
                } = self.page
                    && self.may_lose(asked, Act::RestoreVersion)
                {
                    let now = self.now.secs;
                    self.change(Then::Leave("已還原成那一版"), |v, _| {
                        v.restore_version(&entry, n, now)
                    });
                }
            }
            Act::Attach => {
                // Asked before the file is picked. With no version and no
                // attachment there is nothing that adding one could drop.
                if let Some(id) = self.selected()
                    && (self.vault().is_some_and(|v| {
                        v.version_times(&id).is_empty() && v.attachment_names(&id).is_empty()
                    }) || self.may_lose(asked, act))
                {
                    self.browse(Browse::Attachment(id));
                }
            }
            Act::SaveAttachment(n) => {
                if let (Some(id), Some(vault)) = (self.selected(), self.vault())
                    && let Some(name) = vault.attachment_names(&id).get(n)
                {
                    let want = Want::SaveFile(id, name.clone());
                    self.asked = Some(self.epoch);
                    self.wants.push(want);
                }
            }
            Act::RemoveAttachment(n) => {
                if let Some(id) = self.selected()
                    && self.may_lose(asked, act)
                {
                    let now = self.now.secs;
                    self.change(
                        Then::Said(match self.keeps_history() {
                            true => "附件已移除，修改歷程裡還有",
                            false => "附件已移除",
                        }),
                        |vault, _| {
                            let names = vault.attachment_names(&id);
                            let name = names.get(n).ok_or(VaultError::NotFound)?;
                            vault.remove_attachment(&id, name, now)
                        },
                    );
                }
            }
            Act::ToBin => {
                if let Some(id) = self.selected() {
                    let now = self.now.secs;
                    self.change(Then::Said("已移到回收筒"), |v, rng| {
                        v.recycle(&id, now, rng)
                    });
                }
            }
            Act::FromBin => {
                if let Some(id) = self.selected() {
                    let now = self.now.secs;
                    self.change(Then::Said("已移回"), |vault, _| {
                        let groups = vault.groups();
                        let top = groups.first().ok_or(VaultError::NotFound)?.id;
                        vault.move_to(&id, &top, now)
                    });
                }
            }
            Act::DeleteForever => {
                if let Some(id) = self.selected() {
                    let now = self.now.secs;
                    self.change(
                        Then::Said("已永久刪除，較早的備份裡還有"),
                        |v, _| v.delete(&id, now),
                    );
                }
            }
            Act::Save => match &self.page {
                Page::Group(_) => return self.act(Act::RenameGroup),
                _ => self.save_edit(),
            },
            Act::Cancel => self.back(),
            Act::Generate(symbols) => self.suggest(symbols),
            Act::EditGroup => self.menu = Some(Menu::groups(self, true)),
            Act::AddCustom => self.add_custom(false),
            Act::AddSecret => self.add_custom(true),
            Act::SwitchCustom(n) => self.switch_custom(n),
            Act::RemoveCustom(n) => self.remove_custom(n),
            Act::Warning(alert) => self.warned(alert),
            Act::NewCode => {
                let password = self.secret(Slot::Password);
                self.make_code(password);
            }
            Act::PrintCode => {
                self.wants.push(Want::Print);
            }
            Act::CopyCode => {
                if let (Page::Code(Some(code)), Some(_)) = (&self.page, &self.session) {
                    let code = code.code.clone();
                    self.hand_over(code, true);
                }
            }
            Act::ConfirmCode => {
                let (Page::Code(Some(code)), Some(session)) = (&self.page, &self.session) else {
                    return;
                };
                match code.confirm(session, self.typed(Slot::CodeEnd), self.now.secs) {
                    Ok(vault) => {
                        self.code_ok = None;
                        self.save(vault, Then::Leave("復原碼已生效"));
                    }
                    Err(_) => self.fault(Slot::CodeEnd, "和畫面上的不一樣，請照紙上再輸入一次"),
                }
            }
            Act::NewPassword => {
                let Page::Password { forced } = self.page else {
                    return self.go(Page::Password { forced: false });
                };
                let Some(new) = self.new_password(asked) else {
                    return;
                };
                let Some(session) = &self.session else { return };
                let work = PasswordWork {
                    session: session.view(),
                    present: (!forced).then(|| self.secret(Slot::Password)),
                    new,
                };
                let work = self.loans.lend(work);
                self.wait("正在換主密碼…", FileJob::NewPassword(work));
            }
            Act::SuggestPassword => {
                if let Ok(password) = vault_core::master_password::generate(&mut self.rng)
                    && let Some(input) = self.inputs.get_mut(&Slot::New)
                {
                    input.text.set(&password);
                    input.error = None;
                    if let Some(again) = self.inputs.get_mut(&Slot::Again) {
                        again.text.clear();
                    }
                    // Never asked about: it has 60 random bits, whatever
                    // pattern zxcvbn may see in them.
                    self.made = true;
                    // It is to be written down.
                    self.show(Reveal::Typed(Slot::New));
                }
            }
            Act::Backup(n) => {
                if let Page::Backups(Some(copies)) = &self.page {
                    let from = Other::Backup(copies.clone(), n);
                    self.open_other(from, None);
                }
            }
            Act::OpenOther => {
                let password = self.secret(Slot::Password);
                if password.is_empty() {
                    return self.fault(Slot::Password, "請先輸入");
                }
                if let Page::Other { from, .. } = &self.page {
                    self.open_other(from.clone(), Some(password));
                }
            }
            Act::Restore => self.restore(),
            Act::ImportFile => self.browse(Browse::Import),
            Act::ImportEncoding(encoding) => {
                if let Page::Import(page) = &self.page {
                    let columns = page.columns.clone();
                    self.import_again(encoding, columns);
                }
            }
            Act::ImportColumn(field) => {
                if let Page::Import(page) = &self.page {
                    self.menu = Menu::columns(page, field);
                }
            }
            Act::ImportHeader => {
                if let Page::Import(page) = &self.page
                    && let Ok(import) = &page.parsed
                {
                    let columns = Columns::Manual {
                        mapping: import.mapping.clone(),
                        has_header: !page.has_header(),
                    };
                    self.import_again(page.encoding, columns);
                }
            }
            Act::ImportDuplicates => {
                if let Page::Import(page) = &mut self.page {
                    page.with_duplicates = !page.with_duplicates;
                }
            }
            Act::ImportNow => self.import_now(),
            Act::ForgetOld => {
                let password = self.secret(Slot::Password);
                if password.is_empty() {
                    self.fault(Slot::Password, "刪除之前請輸入目前的主密碼");
                } else if let Some(session) = &self.session {
                    let work = (session.view(), password);
                    let work = self.loans.lend(work);
                    self.wait("正在刪除舊的備份…", FileJob::ForgetOld(work));
                }
            }
            Act::PickSecond => self.browse(Browse::Second),
            Act::NoSecond => self.set_second(None),
            Act::Idle(up) => self.adjust(|s| s.step_idle(up)),
            Act::Unused(up) => self.adjust(|s| s.step_unused(up)),
            Act::Clip(up) => self.adjust(|s| s.step_clip(up)),
            Act::DraftApply(n) => self.take_draft(n, false),
            Act::DraftCopy(n) => self.take_draft(n, true),
            Act::DraftDrop(n) => {
                if let Some(name) = self.draft_name(n) {
                    self.finish_draft(&name);
                    self.drafts_left();
                }
            }
            Act::Later => self.go(Page::Entry),
            Act::Repair
                if self
                    .session
                    .as_ref()
                    .is_some_and(Session::must_change_password) =>
            {
                // Repairs on the way.
                self.go(Page::Password { forced: true });
            }
            Act::Repair => {
                self.change(Then::Said("已修復，可以編輯了"), |v, rng| {
                    v.repair(rng)
                });
            }
            Act::RenameGroup => {
                if let Page::Group(id) = self.page {
                    let (name, now) = (self.typed(Slot::GroupName).to_owned(), self.now.secs);
                    if name.trim().is_empty() {
                        return self.fault(Slot::GroupName, "請輸入名稱");
                    }
                    self.change(Then::Leave("群組已改名"), |v, _| {
                        v.rename_group(&id, name.trim(), now)
                    });
                }
            }
            Act::BinGroup => {
                if let Page::Group(id) = self.page {
                    let now = self.now.secs;
                    let then = Then::Leave("群組與裡面的項目都移到回收筒了");
                    self.change(then, |v, rng| v.recycle(&id, now, rng));
                }
            }
        }
        self.refresh();
    }

    fn keeps_history(&self) -> bool {
        self.vault().is_some_and(|v| v.history_limit() != Some(0))
    }

    /// Whether to go on with what drops content for good: at once while there
    /// is a history to go back to, and otherwise at the second press.
    fn may_lose(&mut self, asked: Option<Question>, act: Act) -> bool {
        self.keeps_history() || self.confirmed(asked, Ask::Loses(act), self.shown())
    }

    /// Whether a value may go to the clipboard: one that another program
    /// would replace with something else only at the second press.
    fn may_copy(&mut self, asked: Option<Question>, ask: Ask, value: &str) -> bool {
        !vault_core::placeholder::contains(value) || self.confirmed(asked, ask, self.shown())
    }

    /// Whether this was the question up just before. If not, it is now.
    fn confirmed(
        &mut self,
        asked: Option<Question>,
        ask: Ask,
        of: Option<(Id, Option<usize>)>,
    ) -> bool {
        let question = Question { ask, of };
        if asked == Some(question) {
            return true;
        }
        self.problem = None;
        self.question = Some(question);
        false
    }

    fn browse(&mut self, what: Browse) {
        self.asked = Some(self.epoch);
        self.wants.push(Want::Browse(what));
    }

    pub(super) fn keep_settings(&mut self) {
        let job = FileJob::Settings(self.settings.clone());
        self.file(job);
    }

    pub(super) fn adjust(&mut self, f: impl FnOnce(&mut Settings)) {
        f(&mut self.settings);
        let limits = self.settings.limits();
        self.watch.set_limits(limits);
        self.keep_settings();
    }

    pub(super) fn warned(&mut self, alert: Alert) {
        match alert {
            Alert::ReadOnly => self.act(Act::Repair),
            Alert::Drafts => self.go(Page::Drafts),
            Alert::NoCode => self.go(Page::Code(None)),
            Alert::NoSecond | Alert::SecondOld => self.go(Page::Settings),
            Alert::Exposed => {
                self.say("離開座位前請鎖定保險箱，並避免在這台電腦執行來路不明的程式")
            }
            Alert::WeakKdf => self.go(Page::Password { forced: false }),
            Alert::Waiting | Alert::Record | Alert::Backup => {
                self.last_retry = 0;
                self.tick();
            }
        }
    }

    pub(super) fn back(&mut self) {
        if let Screen::Gate { copies, choose, .. } = &self.screen {
            let (copies, choose) = (copies.clone(), *choose);
            return self.gate(copies, choose, None, false);
        }
        match &self.page {
            // Until there is a new password nothing else is allowed.
            Page::Password { forced: true } => self.lock(),
            Page::Other {
                from: Other::Backup(copies, _),
                ..
            } => {
                let copies = copies.clone();
                self.go(Page::Backups(Some(copies)));
            }
            Page::Edit(editor) if editor.draft.is_some() => self.go(Page::Drafts),
            Page::History {
                entry,
                shown: Some(_),
            } => {
                let entry = *entry;
                self.go(Page::History { entry, shown: None });
            }
            _ => self.go(Page::Entry),
        }
    }

    pub(super) fn restore(&mut self) {
        let now = self.now.secs;
        let page = std::mem::replace(&mut self.page, Page::Entry);
        if let Page::Other {
            vault: Some(other), ..
        } = &page
        {
            self.change(Then::Restore, |v, _| v.restore(other, now));
        }
        // It stays until the save is done.
        self.page = page;
    }

    /// Of the drafts shown, opened ones first.
    pub(super) fn draft_name(&self, n: usize) -> Option<String> {
        let opened: Vec<String> = self
            .session
            .iter()
            .flat_map(Session::drafts)
            .map(|(name, _)| name.to_owned())
            .collect();
        let mut all = opened
            .into_iter()
            .chain(self.others.iter().map(|o| o.name.clone()));
        all.nth(n)
    }

    /// Opens a draft in the editor, or saves it as an entry beside the one
    /// there is.
    pub(super) fn take_draft(&mut self, n: usize, copy: bool) {
        let Some(session) = &self.session else { return };
        let Some((name, draft)) = session.drafts().nth(n) else {
            return;
        };
        let name = name.to_owned();
        if copy {
            let Ok(draft) = as_new_entry(draft, "（衝突副本）", world!(self)) else {
                return;
            };
            let Some(mut vault) = self.vault().cloned() else {
                return;
            };
            match vault.apply_draft(&draft, self.now.secs) {
                Ok(()) => self.save(vault, Then::Draft(name)),
                Err(e) => self.problem = Some(words::error(&Error::Vault(e))),
            }
            return;
        }
        let is_new = !session
            .vault()
            .entries()
            .iter()
            .any(|e| e.id == draft.entry);
        let names = draft.fields.iter().map(|f| (f.name.clone(), f.protected));
        let editor = Editor {
            entry: draft.entry,
            is_new,
            group: draft.group,
            custom: custom(names.collect()),
            draft: Some(name),
            protected: Vec::new(),
        };
        self.edit(editor, draft.fields);
    }

    pub(super) fn add_custom(&mut self, protected: bool) {
        let name = self.typed(Slot::CustomName).trim().to_owned();
        let Page::Edit(editor) = &mut self.page else {
            return;
        };
        let taken = STANDARD.iter().any(|(n, _)| *n == name)
            || editor.custom.iter().any(|(n, _)| *n == name);
        if name.is_empty() || taken {
            let words = if taken {
                "已經有這個欄位"
            } else {
                "請輸入欄位名稱"
            };
            return self.fault(Slot::CustomName, words);
        }
        let n = editor.custom.len();
        editor.custom.push((name.clone(), protected));
        self.put(Slot::Custom(n), custom_box(&name, protected, ""));
        self.put(
            Slot::CustomName,
            Input::new(Kind::Line, "新增自訂欄位", "欄位名稱"),
        );
        self.refresh();
        self.focus(Slot::Custom(n));
    }

    /// What has been typed stays in the box.
    pub(super) fn switch_custom(&mut self, n: usize) {
        let Page::Edit(editor) = &mut self.page else {
            return;
        };
        let Some((name, protected)) = editor.custom.get_mut(n) else {
            return;
        };
        *protected = !*protected;
        let old = self.inputs.get(&Slot::Custom(n));
        let value = old.map_or("", |i| &i.text);
        let input = custom_box(name, *protected, value);
        self.put(Slot::Custom(n), input);
        self.reveal = None;
        // The edit control may still hold what is now to be hidden.
        self.wants.push(Want::Wipe);
    }

    pub(super) fn remove_custom(&mut self, n: usize) {
        let Page::Edit(editor) = &mut self.page else {
            return;
        };
        if n >= editor.custom.len() {
            return;
        }
        // The fields after it move up into its box.
        self.reveal = None;
        editor.custom.remove(n);
        let left = editor.custom.len();
        self.inputs.remove(&Slot::Custom(n));
        for at in n..left {
            if let Some(input) = self.inputs.remove(&Slot::Custom(at + 1)) {
                self.inputs.insert(Slot::Custom(at), input);
            }
        }
    }

    /// A field of the selected entry, or of the version on show.
    pub fn value(&self, field: Field) -> Option<Zeroizing<String>> {
        let vault = self.vault()?;
        let (id, version) = self.shown()?;
        let name = match field {
            Field::User => "UserName".into(),
            Field::Secret => "Password".into(),
            Field::Url => "URL".into(),
            Field::Notes => "Notes".into(),
            Field::Custom(n) => self.custom_fields().into_iter().nth(n)?.0,
        };
        match version {
            Some(n) => vault.version_field(&id, n, &name),
            None => vault.field(&id, &name),
        }
    }

    /// The entry on show, and which of its earlier versions if it is one.
    pub(super) fn shown(&self) -> Option<(Id, Option<usize>)> {
        match self.page {
            Page::History { entry, shown } => Some((entry, shown)),
            _ => Some((self.selected()?, None)),
        }
    }

    /// The names of the user's own fields of what is on show, as
    /// [`Field::Custom`] counts them, and whether each is protected.
    pub fn custom_fields(&self) -> Vec<(String, bool)> {
        let (Some(vault), Some((id, version))) = (self.vault(), self.shown()) else {
            return Vec::new();
        };
        custom(match version {
            Some(n) => vault.version_names(&id, n),
            None => vault.field_names(&id),
        })
    }

    pub(super) fn copy(&mut self, field: Field, asked: Option<Question>) {
        let Some(value) = self.value(field).filter(|v| !v.is_empty()) else {
            return;
        };
        if !self.may_copy(asked, Ask::Copy(field), &value) {
            return;
        }
        let secret = matches!(field, Field::Secret | Field::Custom(_) | Field::Notes);
        self.hand_over(value, secret);
    }

    /// Puts a text on the clipboard. A secret is taken back after the set
    /// time.
    fn hand_over(&mut self, text: Zeroizing<String>, secret: bool) {
        self.wants.push(Want::Copy(text));
        self.clip_before = self.clip_until;
        self.clip_until = secret.then(|| self.now.ms + self.settings.clip * 1000);
        if secret {
            let words = format!("已複製，{} 秒後從剪貼簿清除", self.settings.clip);
            self.say(&words);
        } else {
            self.say("已複製");
        }
    }

    /// The user picked where an attachment goes. Nothing happens if it was
    /// locked meanwhile.
    pub fn save_attachment(&mut self, entry: &Id, name: &str, path: PathBuf) {
        if self.asked.take() != Some(self.epoch) {
            return;
        }
        if let Some(bytes) = self.vault().and_then(|v| v.attachment(entry, name)) {
            let bytes = self.loans.lend(bytes);
            self.job(Job::Outside(OutsideJob::Write(path, bytes)));
        }
    }

    /// What to print around the recovery code, and the code, while it is on
    /// show.
    pub fn paper(&mut self) -> Option<(Vec<String>, Lent<Zeroizing<String>>)> {
        match (&self.session, &self.page) {
            (Some(_), Page::Code(Some(code))) => {
                let about = crate::pages::on_paper(&code.file_name, self.now);
                Some((about, self.loans.lend(code.code.clone())))
            }
            _ => None,
        }
    }

    /// Something was copied out of an edit control. Notes may hold secrets.
    pub fn copied_by_hand(&mut self) {
        self.clip_until = Some(self.now.ms + self.settings.clip * 1000);
        let words = format!("已複製，{} 秒後從剪貼簿清除", self.settings.clip);
        self.say(&words);
    }

    /// The clipboard could not be used, or not be cleared.
    pub fn clipboard_failed(&mut self, clearing: bool) {
        if clearing {
            self.say("剪貼簿清除失敗，密碼可能還在剪貼簿裡");
        } else {
            // The one before may still be there, and has to go in time.
            self.clip_until = self.clip_before;
            self.say(words::NO_COPY);
        }
    }
}
