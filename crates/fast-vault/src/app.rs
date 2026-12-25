//! What the window shows and what happens on each action. Knows nothing of
//! Windows: slow work goes out as [`Job`]s, the clipboard and dialogs as
//! [`Want`]s, and time comes in with every call.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use fast_ui::icons::Icon;
use fast_ui::input::{Event, Key as K};
use fast_ui::widgets::{Focus, Items, List, Row, Toast};
use vault_core::error::Error as VaultError;
use vault_core::import::{Encoding, Import};
use vault_core::kdbx::Locked;
use vault_core::meta::Id;
use vault_core::random::{Random, SystemRandom};
use vault_core::sidefile::{Draft, DraftField};
use vault_core::tree::FieldEdit;
use vault_core::vault::{Change, Notices, Vault};
use vault_flow::drafts::OtherDraft;
use vault_flow::recovery::NewCode;
use vault_flow::session::{Next, as_new_entry};
use vault_flow::watch::Watch;
use vault_flow::{After, Copy, Error, Look, Opened, Place, Session, World};
use vault_store::files::Outcome;
use zeroize::Zeroizing;

use crate::form::{Form, Hit, Input, Inputs, Kind};
use crate::lanes::{Done, DraftJob, FileJob, From, Job, Key, State};
use crate::menu::{Menu, Pick};
use crate::settings::Settings;
use crate::words;

/// The boxes there are.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Slot {
    Search,
    Menu,
    /// The master password, or a recovery code.
    Password,
    New,
    Again,
    /// The end of a recovery code, typed from the paper.
    CodeEnd,
    Title,
    User,
    Secret,
    Url,
    Notes,
    Custom(usize),
    CustomName,
    GroupName,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Field {
    User,
    Secret,
    Url,
    Notes,
    Custom(usize),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Act {
    // Outside.
    Look,
    Create,
    Unlock,
    WithCode,
    WithPassword,
    PickRecoveryFile,
    Copies,
    Pick(usize),
    Enter,
    Back,
    // The list.
    NewEntry,
    Groups,
    Menu,
    Lock,
    // An entry.
    Edit,
    CopyField(Field),
    ShowField(Field),
    OpenUrl,
    History,
    Version(usize),
    RestoreVersion,
    Attach,
    SaveAttachment(usize),
    RemoveAttachment(usize),
    ToBin,
    FromBin,
    DeleteForever,
    // The editor.
    Save,
    Cancel,
    Generate(bool),
    ShowTyped(Slot),
    EditGroup,
    AddCustom,
    RemoveCustom(usize),
    // Pages.
    Warning(Alert),
    NewCode,
    PrintCode,
    ConfirmCode,
    NewPassword,
    SuggestPassword,
    Backup(usize),
    Restore,
    ImportFile,
    ImportEncoding(Option<Encoding>),
    ImportDuplicates,
    ImportNow,
    ForgetOld,
    PickSecond,
    NoSecond,
    Idle(bool),
    Unused(bool),
    Clip(bool),
    DraftApply(usize),
    DraftCopy(usize),
    DraftDrop(usize),
    Later,
    Repair,
    RenameGroup,
    BinGroup,
    /// End although a draft could not be written.
    DropDrafts,
}

/// Something the user should do something about, shown below the list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Alert {
    ReadOnly,
    Drafts,
    Waiting,
    Record,
    NoCode,
    NoSecond,
    SecondOld,
    Backup,
    WeakKdf,
}

/// What only the window can do.
pub enum Want {
    Copy(Zeroizing<String>),
    ClearCopy,
    Browse(Browse),
    /// Ask where to, and then for [`App::attachment`] of this name.
    SaveFile(Id, String),
    OpenUrl(String),
    /// Ask for a printer, and then for [`App::paper`].
    Print,
    /// Forget all drawn text and empty the edit controls.
    Wipe,
    Quit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Browse {
    Recovery,
    Import,
    Attachment,
    Second,
}

/// A copy the key fitted, before it becomes the vault.
pub struct Candidate {
    pub opened: Box<Opened>,
    pub at: usize,
    pub password: Zeroizing<String>,
    pub by_code: bool,
}

pub enum Screen {
    Looking,
    Stuck(Error),
    New,
    Gate {
        copies: Arc<Vec<Copy>>,
        /// The user has to say which one.
        choose: bool,
        pick: Option<usize>,
        by_code: bool,
        candidate: Option<Candidate>,
    },
    Main,
}

pub struct Editor {
    pub entry: Id,
    pub is_new: bool,
    pub group: Id,
    /// Name, and whether it is protected.
    pub custom: Vec<(String, bool)>,
    removed: Vec<String>,
    /// The draft this comes from.
    draft: Option<String>,
}

pub struct ImportPage {
    pub name: String,
    pub bytes: Zeroizing<Vec<u8>>,
    pub encoding: Option<Encoding>,
    pub parsed: Result<Import, vault_core::import::ImportError>,
    pub with_duplicates: bool,
}

pub enum Page {
    /// The selected entry, or what to do first.
    Entry,
    Edit(Editor),
    History {
        entry: Id,
        shown: Option<usize>,
    },
    Drafts,
    Code(Option<Box<NewCode>>),
    Password {
        forced: bool,
    },
    Backups(Option<Arc<Vec<Copy>>>),
    /// A backup or other file, to take over or to take from.
    Other {
        from: Other,
        vault: Option<Box<Vault>>,
        changes: Vec<Change>,
        needs_password: bool,
    },
    Import(Box<ImportPage>),
    Settings,
    Group(Id),
}

#[derive(Clone)]
pub enum Other {
    Backup(Arc<Vec<Copy>>, usize),
    File(PathBuf),
}

/// What a save under way is for.
enum Then {
    Nothing,
    Said(&'static str),
    Close,
    /// A recovery code for the new password.
    Code(Zeroizing<String>),
    Draft(String),
}

struct Saving {
    next: Next,
    then: Then,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Now {
    /// Of a clock that counts sleep and that nobody can set.
    pub ms: u64,
    pub idle: Option<u64>,
    /// Seconds since 1970, and what local time adds.
    pub secs: i64,
    pub zone: i64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum At {
    List,
    Form,
}

pub struct App {
    pub screen: Screen,
    pub page: Page,
    pub inputs: Inputs<Slot>,
    pub form: Form<Act, Slot>,
    pub list: List,
    pub lines: Lines,
    pub at: At,
    pub menu: Option<Menu>,
    pub toast: Toast,
    pub settings: Settings,
    pub session: Option<Session>,
    pub notices: Notices,
    pub others: Vec<OtherDraft>,
    pub state: State,
    pub second_failed: bool,
    pub code_ok: Option<bool>,
    /// Only entries of this group; the bin is a group too.
    pub group: Option<Id>,
    /// What the window waits for, if anything.
    pub busy: Option<&'static str>,
    pub problem: Option<String>,
    pub now: Now,
    pub layout: vault_store::names::Layout,
    pub memory: u64,
    pub drafts_written: bool,
    jobs: Vec<(u32, Job)>,
    wants: Vec<Want>,
    epoch: u32,
    running: usize,
    retrying: bool,
    last_retry: u64,
    watch: Option<Watch>,
    saving: Option<Saving>,
    clip_until: Option<u64>,
    quitting: bool,
    /// The search has the keyboard rather than the list.
    pub searching: bool,
    rng: SystemRandom,
    pointer: (f32, f32),
}

/// One line of the list for each entry that fits the search.
#[derive(Default)]
pub struct Lines(pub Vec<Line>);

pub struct Line {
    pub id: Id,
    title: Zeroizing<String>,
    user: Zeroizing<String>,
    group: String,
}

impl Items for Lines {
    fn count(&self) -> usize {
        self.0.len()
    }

    fn id(&self, index: usize) -> u64 {
        self.0.get(index).map_or(0, |l| short(&l.id))
    }

    fn row(&self, index: usize) -> Row {
        let Some(l) = self.0.get(index) else {
            return Row::default();
        };
        let title: &str = if l.title.is_empty() {
            "（沒有名稱）"
        } else {
            &l.title
        };
        Row::new(title)
            .detail(l.user.as_str())
            .trailing(l.group.clone())
            .sensitive()
    }
}

/// Ids are random, so half of one tells entries apart.
fn short(id: &Id) -> u64 {
    let (half, _) = id.split_at(8);
    half.try_into().map_or(0, u64::from_le_bytes)
}

macro_rules! world {
    ($app:ident) => {
        &mut World {
            physical_memory: $app.memory,
            now: $app.now.secs,
            rng: &mut $app.rng,
        }
    };
}

impl App {
    pub fn new(settings: Settings, layout: vault_store::names::Layout, memory: u64) -> Self {
        let search = Input::new(Kind::Line, "", "搜尋名稱、帳號、網址");
        let mut app = Self {
            screen: Screen::Looking,
            page: Page::Entry,
            inputs: Inputs::from([(Slot::Search, search)]),
            form: Form::default(),
            list: List::two_line("沒有符合的項目"),
            lines: Lines::default(),
            at: At::Form,
            menu: None,
            toast: Toast::default(),
            settings,
            session: None,
            notices: Notices::default(),
            others: Vec::new(),
            state: State::default(),
            second_failed: false,
            code_ok: None,
            group: None,
            busy: None,
            problem: None,
            now: Now::default(),
            layout,
            memory,
            drafts_written: true,
            jobs: Vec::new(),
            wants: Vec::new(),
            epoch: 0,
            running: 0,
            retrying: false,
            last_retry: 0,
            watch: None,
            saving: None,
            clip_until: None,
            quitting: false,
            searching: false,
            rng: SystemRandom,
            pointer: (0.0, 0.0),
        };
        app.look();
        app.open();
        app
    }

    pub fn take_jobs(&mut self) -> Vec<(u32, Job)> {
        std::mem::take(&mut self.jobs)
    }

    pub fn take_wants(&mut self) -> Vec<Want> {
        std::mem::take(&mut self.wants)
    }

    pub fn vault(&self) -> Option<&Vault> {
        self.session.as_ref().map(Session::vault)
    }

    fn job(&mut self, job: Job) {
        self.running += 1;
        self.jobs.push((self.epoch, job));
    }

    fn file(&mut self, job: FileJob) {
        self.job(Job::File(job));
    }

    /// A job without an answer.
    fn tell(&mut self, job: Job) {
        self.jobs.push((self.epoch, job));
    }

    fn wait(&mut self, words: &'static str, job: FileJob) {
        self.busy = Some(words);
        self.file(job);
    }

    fn look(&mut self) {
        self.screen = Screen::Looking;
        self.file(FileJob::Look);
    }

    pub fn say(&mut self, words: &str) {
        self.toast.show(words, None, Instant::now());
    }

    // ----- Pages -----

    /// Shows the present screen or page from its start.
    pub fn open(&mut self) {
        self.form.open(crate::pages::parts(self));
        match self.first_input() {
            Some(slot) => self.focus(slot),
            None if matches!(self.screen, Screen::Main) => {}
            None => {
                self.form.enter(false);
            }
        }
    }

    /// Follows a change without moving anything the user is at.
    pub fn refresh(&mut self) {
        self.form.renew(crate::pages::parts(self));
    }

    fn first_input(&self) -> Option<Slot> {
        match (&self.screen, &self.page) {
            (Screen::New, _) => Some(Slot::New),
            (
                Screen::Gate {
                    candidate: None,
                    choose,
                    pick,
                    ..
                },
                _,
            ) => (!choose || pick.is_some()).then_some(Slot::Password),
            (Screen::Main, Page::Edit(_)) => Some(Slot::Title),
            (Screen::Main, Page::Password { forced: true }) => Some(Slot::New),
            (Screen::Main, Page::Password { .. } | Page::Code(None)) => Some(Slot::Password),
            (Screen::Main, Page::Code(Some(_))) => Some(Slot::CodeEnd),
            (
                Screen::Main,
                Page::Other {
                    needs_password: true,
                    ..
                },
            ) => Some(Slot::Password),
            (Screen::Main, Page::Group(_)) => Some(Slot::GroupName),
            _ => None,
        }
    }

    fn focus(&mut self, slot: Slot) {
        self.at = At::Form;
        self.list.focus = Focus::None;
        self.form.focus_input(slot);
    }

    fn put(&mut self, slot: Slot, input: Input) {
        self.inputs.insert(slot, input);
    }

    /// Empties and forgets every box but the search.
    fn drop_inputs(&mut self) {
        self.inputs.retain(|slot, _| *slot == Slot::Search);
    }

    pub fn typed(&self, slot: Slot) -> &str {
        self.inputs.get(&slot).map_or("", |i| &i.text)
    }

    fn secret(&self, slot: Slot) -> Zeroizing<String> {
        Zeroizing::new(self.typed(slot).to_owned())
    }

    fn fault(&mut self, slot: Slot, words: &str) {
        if let Some(input) = self.inputs.get_mut(&slot) {
            input.error = Some(words.into());
        }
        self.refresh();
        self.focus(slot);
    }

    fn go(&mut self, page: Page) {
        self.drop_inputs();
        self.problem = None;
        let secret = |label: &str| Input::new(Kind::Secret, label, "");
        match &page {
            Page::Code(None) => self.put(Slot::Password, secret("現在的主密碼")),
            Page::Code(Some(_)) => {
                let end = Input::new(Kind::Secret, "照紙上輸入最後兩組", "");
                self.put(Slot::CodeEnd, end);
            }
            Page::Password { forced } => {
                if !forced {
                    self.put(Slot::Password, secret("現在的主密碼"));
                }
                self.put(Slot::New, secret("新的主密碼"));
                self.put(Slot::Again, secret("再輸入一次"));
            }
            Page::Other { .. } => self.put(Slot::Password, secret("這份檔案的主密碼")),
            Page::Group(id) => {
                let groups = self.vault().map(Vault::groups).unwrap_or_default();
                let name = groups.into_iter().find(|g| g.id == *id);
                let name = name.map(|g| g.name).unwrap_or_default();
                self.put(
                    Slot::GroupName,
                    Input::new(Kind::Line, "群組名稱", "").with(&name),
                );
            }
            _ => {}
        }
        self.page = page;
        self.open();
    }

    fn gate(&mut self, copies: Arc<Vec<Copy>>, choose: bool, pick: Option<usize>, by_code: bool) {
        self.drop_inputs();
        let label = if by_code { "復原碼" } else { "主密碼" };
        self.put(Slot::Password, Input::new(Kind::Secret, label, ""));
        self.screen = Screen::Gate {
            copies,
            choose,
            pick,
            by_code,
            candidate: None,
        };
        self.open();
    }

    // ----- The list -----

    /// Fills the list anew from the vault, the search and the group.
    pub fn relist(&mut self) {
        let Some(vault) = self.session.as_ref().map(Session::vault) else {
            self.lines = Lines::default();
            self.list.reset();
            return;
        };
        let groups = vault.groups();
        let name = |id: &Id| {
            let group = groups.iter().find(|g| g.id == *id && g.parent.is_some());
            group.map(|g| g.name.clone()).unwrap_or_default()
        };
        let bin = self
            .group
            .is_some_and(|id| groups.iter().any(|g| g.id == id && g.in_bin));
        let query = self.inputs.get(&Slot::Search);
        let query = Zeroizing::new(query.map(|i| i.text.to_lowercase()).unwrap_or_default());
        let words: Vec<&str> = query.split_whitespace().collect();
        let mut found: Vec<(Zeroizing<String>, Line)> = Vec::new();
        for e in vault.entries() {
            let wanted = match self.group {
                _ if e.in_bin != bin => false,
                Some(id) if !bin => within(&groups, e.group, id),
                _ => true,
            };
            if !wanted {
                continue;
            }
            let group = name(&e.group);
            let all = Zeroizing::new(
                [&e.title, &e.username, &e.url, group.as_str()]
                    .join("\n")
                    .to_lowercase(),
            );
            if words.iter().all(|w| all.contains(w)) {
                let line = Line {
                    id: e.id,
                    title: e.title,
                    user: e.username,
                    group,
                };
                found.push((Zeroizing::new(line.title.to_lowercase()), line));
            }
        }
        found.sort_by(|(a, _), (b, _)| a.as_str().cmp(b.as_str()));
        let lines: Vec<Line> = found.into_iter().map(|(_, line)| line).collect();
        let empty = match (words.is_empty(), bin) {
            (false, _) => "沒有符合的項目",
            (true, true) => "回收筒是空的",
            (true, false) => "還沒有任何項目",
        };
        self.list.set_empty(empty, None);
        self.lines = Lines(lines);
        self.list.update(&self.lines);
    }

    pub fn selected(&self) -> Option<Id> {
        self.lines.0.get(self.list.selected()?).map(|l| l.id)
    }

    fn select(&mut self, id: &Id) {
        if let Some(at) = self.lines.0.iter().position(|l| l.id == *id) {
            self.list.select(at, &self.lines);
        }
    }

    // ----- Time -----

    /// To be called before anything else on every event. True if it locked.
    pub fn begin(&mut self, now: Now) -> bool {
        self.now = now;
        let due = self
            .watch
            .as_mut()
            .is_some_and(|w| w.must_lock(now.ms, now.idle));
        if due {
            self.lock();
        }
        due
    }

    /// Locked, with nothing left to do or to show.
    pub fn settled_down(&self) -> bool {
        self.state.settled && self.drafts_written && !self.toast.is_open() && !self.is_waiting()
    }

    /// Whether jobs or wants are to be taken.
    pub fn is_waiting(&self) -> bool {
        !self.jobs.is_empty() || !self.wants.is_empty()
    }

    /// Every second. True if there is something new to show.
    pub fn tick(&mut self) -> bool {
        if self.clip_until.is_some_and(|at| self.now.ms >= at) {
            self.clip_until = None;
            self.wants.push(Want::ClearCopy);
        }
        let changed = self.toast.tick(Instant::now());
        let open = !self.state.settled || !self.drafts_written;
        if open && !self.retrying && self.now.ms.saturating_sub(self.last_retry) >= 10_000 {
            self.last_retry = self.now.ms;
            if !matches!(self.screen, Screen::New | Screen::Looking) {
                self.retrying = true;
                self.file(FileJob::Retry);
            }
            if !self.drafts_written {
                self.job(Job::Draft(DraftJob::Retry));
            }
        }
        changed
    }

    /// When the clipboard is to be cleared.
    pub fn clip_until(&self) -> Option<u64> {
        self.clip_until
    }

    // ----- Locking -----

    /// Everything secret goes at once. What is being edited is kept as a
    /// draft, encrypted before the key goes.
    pub fn lock(&mut self) {
        if self.session.is_none() && !matches!(self.screen, Screen::Gate { .. }) {
            // Making the first vault: only what was typed has to go.
            if matches!(self.screen, Screen::New) {
                self.start_new();
            }
            return;
        }
        let draft = match &self.page {
            Page::Edit(editor) => self.changed(editor).then(|| self.draft(editor)),
            _ => None,
        };
        let replaces = match &self.page {
            Page::Edit(editor) => editor.draft.clone(),
            _ => None,
        };
        if let Some(session) = self.session.take()
            && let Ok(Some(bytes)) = session.lock(draft.as_ref(), world!(self))
        {
            self.drafts_written = false;
            self.job(Job::Draft(DraftJob::Put { bytes, replaces }));
        }
        self.saving = None;
        self.watch = None;
        self.wants.push(Want::ClearCopy);
        self.clip_until = None;
        self.wants.push(Want::Wipe);
        self.inputs.clear();
        self.put(
            Slot::Search,
            Input::new(Kind::Line, "", "搜尋名稱、帳號、網址"),
        );
        self.page = Page::Entry;
        self.menu = None;
        self.toast.hide();
        self.others.clear();
        self.notices = Notices::default();
        self.group = None;
        self.code_ok = None;
        self.problem = None;
        self.busy = None;
        self.relist();
        // Answers to earlier questions no longer count.
        self.epoch += 1;
        self.tell(Job::File(FileJob::Lock));
        self.look();
        self.open();
    }

    /// Lock, finish what is under way, and go.
    pub fn quit(&mut self) {
        self.lock();
        self.quitting = true;
        self.may_quit();
    }

    fn may_quit(&mut self) {
        if self.quitting && self.running == 0 && self.drafts_written {
            self.wants.push(Want::Quit);
        }
    }

    pub fn is_quitting(&self) -> bool {
        self.quitting
    }

    // ----- Answers -----

    pub fn done(&mut self, epoch: u32, done: Done) {
        // A slow second location does not keep the program from ending.
        if !matches!(done, Done::Second(_)) {
            self.running = self.running.saturating_sub(1);
        }
        let current = epoch == self.epoch;
        match done {
            Done::Saved(report, state) => {
                self.state = state;
                if current {
                    self.saved(&report);
                }
                self.after_files();
            }
            Done::Retried(state) => {
                self.retrying = false;
                let news = state != self.state;
                self.state = state;
                if news {
                    self.after_files();
                }
            }
            Done::DraftsWritten(all) => self.drafts_written = all,
            Done::Settings(ok) => {
                if !ok {
                    self.say("設定沒有寫入磁碟，下次啟動會是原本的設定");
                }
            }
            Done::Second(ok) => {
                self.second_failed = !ok;
                if ok {
                    self.file(FileJob::SecondDone);
                    self.check_code();
                }
            }
            // A session that comes too late is dropped, and its key with it.
            _ if !current => {}
            Done::Looked(look) => self.looked(look),
            Done::Opened(opened) => self.opened(opened),
            Done::Entered(entered) => match entered {
                Ok((session, password)) => {
                    self.busy = Some("正在讀取草稿…");
                    self.job(Job::Draft(DraftJob::Load { session, password }));
                }
                Err(e) => {
                    // Something changed on disk meanwhile: look again.
                    self.busy = None;
                    self.look();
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
                match code {
                    Ok(code) => self.go(Page::Code(Some(code))),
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
                    Ok(0) => self.say("舊的備份與復原檔都刪除了"),
                    Ok(n) => self.problem = Some(format!("還有 {n} 個舊檔案刪不掉，請稍後再試。")),
                    Err(e) => self.problem = Some(words::error(&e)),
                }
            }
        }
        self.refresh();
        self.may_quit();
    }

    fn go_unless(&mut self, there: impl Fn(&Page) -> bool, page: Page) {
        if !there(&self.page) {
            self.go(page);
        }
    }

    fn looked(&mut self, look: vault_flow::Result<(Look, State)>) {
        self.busy = None;
        let problem = self.problem.take();
        match look {
            Err(e) => {
                self.screen = Screen::Stuck(e);
                self.open();
            }
            Ok((look, state)) => {
                self.state = state;
                match look {
                    Look::New => self.start_new(),
                    Look::Ready(copies) => self.gate(Arc::new(copies), false, None, false),
                    Look::Choose(copies) => self.gate(Arc::new(copies), true, None, false),
                }
            }
        }
        self.problem = problem;
    }

    fn start_new(&mut self) {
        self.screen = Screen::New;
        self.drop_inputs();
        self.put(Slot::New, Input::new(Kind::Secret, "主密碼", ""));
        self.put(Slot::Again, Input::new(Kind::Secret, "再輸入一次", ""));
        self.open();
    }

    fn opened(&mut self, opened: vault_flow::Result<(Box<Opened>, usize, Zeroizing<String>)>) {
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

    fn enter(&mut self) {
        let Screen::Gate {
            copies, candidate, ..
        } = &mut self.screen
        else {
            return;
        };
        if let Some(c) = candidate.take() {
            let copies = copies.clone();
            self.notices = c.opened.notices;
            self.wait(
                "正在解鎖…",
                FileJob::Enter {
                    opened: c.opened,
                    copies,
                    by_code: c.by_code,
                    password: c.password,
                },
            );
        }
    }

    fn unlocked(&mut self, session: Session) {
        self.busy = None;
        self.session = Some(session);
        self.watch = Some(Watch::new(self.settings.limits(), self.now.ms));
        self.screen = Screen::Main;
        self.relist();
        self.go(Page::Entry);
        self.at = At::List;
        self.check_code();
    }

    /// What has to come first after unlocking.
    fn first_steps(&mut self) {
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

    fn after_files(&mut self) {
        if !self.state.settled {
            return;
        }
        self.tell(Job::Draft(DraftJob::Tidy));
        self.check_code();
        if self.layout.second.is_some() {
            self.tell(Job::Second(self.layout.clone()));
        }
    }

    fn check_code(&mut self) {
        if let Some(session) = &self.session {
            let view = Box::new(session.view());
            self.file(FileJob::CheckCode(view));
        }
    }

    // ----- Saving -----

    fn save_as_is(&mut self, then: Then) {
        if let Some(vault) = self.vault().cloned() {
            self.save(vault, then);
        }
    }

    fn save(&mut self, vault: Vault, then: Then) {
        let Some(session) = &mut self.session else {
            return;
        };
        match session.begin_save(&vault, world!(self)) {
            Ok((cipher, next)) => {
                self.saving = Some(Saving { next, then });
                self.wait("正在儲存…", FileJob::Save(Box::new(cipher)));
            }
            Err(e) => self.problem = Some(words::error(&e)),
        }
        self.refresh();
    }

    fn saved(&mut self, report: &vault_store::files::Report) {
        self.busy = None;
        let (Some(saving), Some(session)) = (self.saving.take(), &mut self.session) else {
            return;
        };
        let after = session.end_save(saving.next, report, world!(self));
        match after {
            Ok(After::Done(again)) => {
                for (old, bytes) in again {
                    let replaces = Some(old);
                    self.job(Job::Draft(DraftJob::Put { bytes, replaces }));
                }
                self.relist();
                let words = match report.outcome {
                    Outcome::SavedPendingSwap => "已寫入，等待換上正式檔",
                    _ => match saving.then {
                        Then::Said(words) => words,
                        _ => "已儲存",
                    },
                };
                self.say(words);
                self.then(saving.then, report.outcome == Outcome::Saved);
            }
            Ok(After::NotSaved(e)) => {
                let why = words::error(&Error::Files(e));
                self.problem = Some(format!("沒有儲存，內容還在畫面上。{why}"));
            }
            Ok(After::Reload) => {
                // An edit goes the way of a lock: into a draft that is
                // offered again once the changed file is open.
                self.lock();
                self.problem = Some(
                    "保險箱在別處被改過，這次沒有儲存。請重新輸入主密碼；編輯中的內容已存成草稿，解鎖後可以套用。"
                        .into(),
                );
            }
            Err(e) => self.problem = Some(words::error(&e)),
        }
    }

    fn then(&mut self, then: Then, in_place: bool) {
        match then {
            Then::Nothing | Then::Said(_) => {}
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
                if in_place && let Some(session) = &self.session {
                    let session = Box::new(session.view());
                    self.wait("正在建立復原碼…", FileJob::NewCode { session, password });
                }
            }
            Then::Draft(name) => {
                self.finish_draft(&name);
                self.drafts_left();
            }
        }
    }

    fn finish_draft(&mut self, name: &str) {
        if let Some(session) = &mut self.session {
            session.drop_draft(name);
        }
        self.others.retain(|o| o.name != name);
        self.tell(Job::Draft(DraftJob::Finish(name.into())));
        if self.state.settled {
            self.tell(Job::Draft(DraftJob::Tidy));
        }
    }

    fn drafts_left(&mut self) {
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

    // ----- Editing -----

    fn edit(&mut self, editor: Editor, fields: Vec<DraftField>) {
        self.drop_inputs();
        let line = |label: &str, hint: &str| Input::new(Kind::Line, label, hint);
        self.put(Slot::Title, line("名稱", "例如：檔案伺服器"));
        self.put(Slot::User, line("帳號", ""));
        self.put(Slot::Secret, Input::new(Kind::Secret, "密碼", ""));
        self.put(Slot::Url, line("網址", "https://"));
        self.put(Slot::Notes, Input::new(Kind::Lines, "備註", ""));
        self.put(Slot::CustomName, line("新增自訂欄位", "欄位名稱"));
        for (n, (name, protected)) in editor.custom.iter().enumerate() {
            let kind = if *protected { Kind::Secret } else { Kind::Line };
            self.put(Slot::Custom(n), Input::new(kind, name, ""));
        }
        for field in &fields {
            let slot = match STANDARD.iter().find(|(name, _)| *name == field.name) {
                Some((_, slot)) => Some(*slot),
                None => {
                    let at = editor.custom.iter().position(|(n, _)| *n == field.name);
                    at.map(Slot::Custom)
                }
            };
            if let Some(input) = slot.and_then(|s| self.inputs.get_mut(&s)) {
                input.text.set(&field.value);
            }
        }
        self.page = Page::Edit(editor);
        self.problem = None;
        self.open();
    }

    fn edit_entry(&mut self, id: Id) {
        let Some(vault) = self.vault() else { return };
        let Some(group) = vault.entries().into_iter().find(|e| e.id == id) else {
            return;
        };
        let names = vault.field_names(&id);
        let fields = names
            .iter()
            .filter_map(|(name, protected)| {
                Some(DraftField {
                    name: name.clone(),
                    value: vault.field(&id, name)?,
                    protected: *protected,
                })
            })
            .collect();
        let editor = Editor {
            entry: id,
            is_new: false,
            group: group.group,
            custom: custom(names),
            removed: Vec::new(),
            draft: None,
        };
        self.edit(editor, fields);
    }

    fn new_entry(&mut self) {
        let Some(vault) = self.vault() else { return };
        let groups = vault.groups();
        let usable = |id: &Id| groups.iter().any(|g| g.id == *id && !g.in_bin);
        let group = self.group.filter(usable);
        let Some(group) = group.or(groups.first().map(|g| g.id)) else {
            return;
        };
        let Ok(entry) = Vault::new_id(&mut self.rng) else {
            return;
        };
        let editor = Editor {
            entry,
            is_new: true,
            group,
            custom: Vec::new(),
            removed: Vec::new(),
            draft: None,
        };
        self.edit(editor, Vec::new());
    }

    fn draft(&self, editor: &Editor) -> Draft {
        let field = |name: &str, slot: Slot, protected: bool| DraftField {
            name: name.into(),
            value: self.secret(slot),
            protected,
        };
        let standard = STANDARD
            .iter()
            .map(|(name, slot)| field(name, *slot, *slot == Slot::Secret));
        let custom = editor.custom.iter().enumerate();
        let custom = custom.map(|(n, (name, p))| field(name, Slot::Custom(n), *p));
        Draft {
            entry: editor.entry,
            group: editor.group,
            fields: standard.chain(custom).collect(),
        }
    }

    /// Whether the editor holds anything the vault does not.
    pub fn changed(&self, editor: &Editor) -> bool {
        let Some(vault) = self.vault() else {
            return false;
        };
        if editor.is_new {
            return editor.draft.is_some()
                || self
                    .draft(editor)
                    .fields
                    .iter()
                    .any(|f| !f.value.is_empty());
        }
        !editor.removed.is_empty() || !vault.has_draft(&self.draft(editor))
    }

    fn save_edit(&mut self) {
        let Page::Edit(editor) = &self.page else {
            return;
        };
        if self.typed(Slot::Title).trim().is_empty() {
            return self.fault(Slot::Title, "請輸入名稱");
        }
        if !self.changed(editor) {
            return self.then(Then::Close, true);
        }
        let draft = self.draft(editor);
        let Some(mut vault) = self.vault().cloned() else {
            return;
        };
        let now = self.now.secs;
        let there = vault.entries().iter().any(|e| e.id == editor.entry);
        let result = if there {
            let mut edits: Vec<FieldEdit> = draft
                .fields
                .iter()
                .map(|f| FieldEdit {
                    name: &f.name,
                    value: Some(&f.value),
                    protected: f.protected,
                })
                .collect();
            edits.extend(editor.removed.iter().map(|name| FieldEdit {
                name,
                value: None,
                protected: false,
            }));
            let moved = vault
                .entries()
                .iter()
                .any(|e| e.id == editor.entry && e.group != editor.group);
            vault
                .edit_entry(&editor.entry, &edits, now)
                .and_then(|()| match moved {
                    true => vault.move_to(&editor.entry, &editor.group, now),
                    false => Ok(()),
                })
        } else {
            vault.apply_draft(&draft, now)
        };
        match result {
            Ok(()) => self.save(vault, Then::Close),
            Err(VaultError::Placeholder) => self.fault(
                Slot::Secret,
                "密碼裡有 {TITLE} 這類寫法，其他密碼軟體會把它換成別的內容，請改掉。",
            ),
            Err(e) => {
                self.problem = Some(words::error(&Error::Vault(e)));
                self.refresh();
            }
        }
    }

    fn suggest(&mut self, symbols: bool) {
        match crate::suggest::password(20, symbols, &mut self.rng) {
            Ok(password) => {
                if let Some(input) = self.inputs.get_mut(&Slot::Secret) {
                    input.text.set(&password);
                }
            }
            Err(e) => self.problem = Some(words::error(&Error::Vault(e))),
        }
    }

    // ----- Files taken in -----

    fn backups(&mut self, copies: vault_flow::Result<Vec<Copy>>) {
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

    fn open_other(&mut self, from: Other, password: Option<Zeroizing<String>>) {
        let Some(session) = &self.session else { return };
        let session = Box::new(session.view());
        let job = FileJob::OpenOther {
            session,
            from: match &from {
                Other::Backup(copies, n) => From::Backup(copies.clone(), *n),
                Other::File(path) => From::File(path.clone()),
            },
            password,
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

    fn other(&mut self, opened: vault_flow::Result<Box<Vault>>) {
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

    /// The user picked a file or folder. The window has read the file.
    pub fn picked(&mut self, what: Browse, path: PathBuf, bytes: Option<Zeroizing<Vec<u8>>>) {
        let name = path.file_name().unwrap_or_default();
        let name = name.to_string_lossy().into_owned();
        match what {
            Browse::Second => self.set_second(Some(path)),
            Browse::Recovery => {
                let code = self.secret(Slot::Password);
                self.unlock(Key::CodeFor(path, code));
            }
            Browse::Attachment => {
                let (Some(id), Some(bytes)) = (self.selected(), bytes) else {
                    return;
                };
                let now = self.now.secs;
                self.change("附件已加入", |vault, _| {
                    vault.attach(&id, &name, &bytes, now)
                });
            }
            Browse::Import => {
                let Some(bytes) = bytes else { return };
                if Locked::parse(&bytes).is_ok() {
                    return self.open_other(Other::File(path), None);
                }
                let stem = path.file_stem().unwrap_or_default().to_string_lossy();
                self.import(stem.into_owned(), bytes, None, false);
            }
        }
        self.refresh();
    }

    fn import(
        &mut self,
        name: String,
        bytes: Zeroizing<Vec<u8>>,
        encoding: Option<Encoding>,
        with_duplicates: bool,
    ) {
        let Some(vault) = self.vault() else { return };
        let entries = vault.entries();
        let mine: Vec<(&str, &str, &str)> = entries
            .iter()
            .filter(|e| !e.in_bin)
            .map(|e| (e.title.as_str(), e.username.as_str(), e.url.as_str()))
            .collect();
        let columns = vault_core::import::Columns::Auto;
        let parsed = vault_core::import::parse(&bytes, encoding, &columns, &mine);
        self.go(Page::Import(Box::new(ImportPage {
            name,
            bytes,
            encoding,
            parsed,
            with_duplicates,
        })));
    }

    fn import_now(&mut self) {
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
                from: Other::File(path),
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

    fn set_second(&mut self, second: Option<PathBuf>) {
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
    fn change(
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

    // ----- Actions -----

    fn unlock(&mut self, key: Key) {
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
        self.wait("正在解鎖…", FileJob::Open { copies, pick, key });
    }

    /// The new master password, if both boxes hold the same good one.
    fn new_password(&mut self) -> Option<Zeroizing<String>> {
        for slot in [Slot::New, Slot::Again, Slot::Password] {
            if let Some(input) = self.inputs.get_mut(&slot) {
                input.error = None;
            }
        }
        if let Err(weak) = vault_core::master_password::check_new(self.typed(Slot::New)) {
            self.fault(Slot::New, words::weak(weak));
            return None;
        }
        if self.typed(Slot::New) != self.typed(Slot::Again) {
            self.fault(Slot::Again, "兩次輸入的不一樣");
            return None;
        }
        Some(self.secret(Slot::New))
    }

    pub fn act(&mut self, act: Act) {
        // One thing at a time; only locking always works.
        if self.busy.is_some() && act != Act::Lock || self.quitting && act != Act::DropDrafts {
            return;
        }
        self.problem = None;
        match act {
            Act::Look => {
                self.look();
                self.open();
            }
            Act::Create => {
                if let Some(password) = self.new_password() {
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
                self.wants.push(Want::Browse(Browse::Recovery));
            }
            Act::Copies => match &self.screen {
                Screen::Gate { copies, .. } => {
                    let damaged = |c: &Copy| c.place == Place::Main && c.file.is_err();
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
                self.drafts_written = true;
                self.may_quit();
            }
            Act::Edit => {
                if let Some(id) = self.selected() {
                    self.edit_entry(id);
                }
            }
            Act::CopyField(field) => self.copy(field),
            Act::ShowField(_) | Act::ShowTyped(_) => {}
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
                {
                    let now = self.now.secs;
                    self.change("已還原成那一版", |v, _| {
                        v.restore_version(&entry, n, now)
                    });
                    self.go(Page::Entry);
                }
            }
            Act::Attach => self.wants.push(Want::Browse(Browse::Attachment)),
            Act::SaveAttachment(n) => {
                if let (Some(id), Some(vault)) = (self.selected(), self.vault())
                    && let Some(name) = vault.attachment_names(&id).get(n)
                {
                    let want = Want::SaveFile(id, name.clone());
                    self.wants.push(want);
                }
            }
            Act::RemoveAttachment(n) => {
                if let Some(id) = self.selected() {
                    let now = self.now.secs;
                    self.change("附件已移除，舊版本裡還有", |vault, _| {
                        let names = vault.attachment_names(&id);
                        let name = names.get(n).ok_or(VaultError::NotFound)?;
                        vault.remove_attachment(&id, name, now)
                    });
                }
            }
            Act::ToBin => {
                if let Some(id) = self.selected() {
                    let now = self.now.secs;
                    self.change("已移到回收筒", |v, rng| v.recycle(&id, now, rng));
                }
            }
            Act::FromBin => {
                if let Some(id) = self.selected() {
                    let now = self.now.secs;
                    self.change("已移回", |vault, _| {
                        let groups = vault.groups();
                        let top = groups.first().ok_or(VaultError::NotFound)?.id;
                        vault.move_to(&id, &top, now)
                    });
                }
            }
            Act::DeleteForever => {
                if let Some(id) = self.selected() {
                    let now = self.now.secs;
                    self.change("已永久刪除，較早的備份裡還有", |v, _| {
                        v.delete(&id, now)
                    });
                }
            }
            Act::Save => match &self.page {
                Page::Group(_) => return self.act(Act::RenameGroup),
                _ => self.save_edit(),
            },
            Act::Cancel => self.back(),
            Act::Generate(symbols) => self.suggest(symbols),
            Act::EditGroup => self.menu = Some(Menu::groups(self, true)),
            Act::AddCustom => self.add_custom(),
            Act::RemoveCustom(n) => self.remove_custom(n),
            Act::Warning(alert) => self.warned(alert),
            Act::NewCode => {
                let Some(session) = &self.session else { return };
                let (session, password) = (Box::new(session.view()), self.secret(Slot::Password));
                self.wait("正在建立復原碼…", FileJob::NewCode { session, password });
            }
            Act::PrintCode => {
                self.wants.push(Want::Print);
            }
            Act::ConfirmCode => {
                let (Page::Code(Some(code)), Some(session)) = (&self.page, &self.session) else {
                    return;
                };
                match code.confirm(session, self.typed(Slot::CodeEnd), self.now.secs) {
                    Ok(vault) => {
                        self.go(Page::Entry);
                        self.code_ok = None;
                        self.save(vault, Then::Said("復原碼已生效"));
                    }
                    Err(_) => self.fault(Slot::CodeEnd, "和畫面上的不一樣，請照紙上再輸入一次"),
                }
            }
            Act::NewPassword => {
                let Page::Password { forced } = self.page else {
                    return self.go(Page::Password { forced: false });
                };
                let Some(new) = self.new_password() else {
                    return;
                };
                let Some(session) = &self.session else { return };
                let job = FileJob::NewPassword {
                    session: Box::new(session.view()),
                    present: (!forced).then(|| self.secret(Slot::Password)),
                    new,
                };
                self.wait("正在換主密碼…", job);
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
                }
            }
            Act::Backup(n) => {
                if let Page::Backups(Some(copies)) = &self.page {
                    let from = Other::Backup(copies.clone(), n);
                    self.open_other(from, None);
                }
            }
            Act::Restore => self.restore(),
            Act::ImportFile => self.wants.push(Want::Browse(Browse::Import)),
            Act::ImportEncoding(encoding) => {
                if let Page::Import(page) = &self.page {
                    let (name, bytes) = (page.name.clone(), page.bytes.clone());
                    self.import(name, bytes, encoding, page.with_duplicates);
                }
            }
            Act::ImportDuplicates => {
                if let Page::Import(page) = &mut self.page {
                    page.with_duplicates = !page.with_duplicates;
                }
            }
            Act::ImportNow => self.import_now(),
            Act::ForgetOld => {
                if let Some(session) = &self.session {
                    let session = Box::new(session.view());
                    self.wait("正在刪除舊的備份…", FileJob::ForgetOld(session));
                }
            }
            Act::PickSecond => self.wants.push(Want::Browse(Browse::Second)),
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
                self.change("已修復，可以編輯了", |v, rng| v.repair(rng));
                self.notices.read_only = false;
            }
            Act::RenameGroup => {
                if let Page::Group(id) = self.page {
                    let (name, now) = (self.typed(Slot::GroupName).to_owned(), self.now.secs);
                    if name.trim().is_empty() {
                        return self.fault(Slot::GroupName, "請輸入名稱");
                    }
                    self.change("群組已改名", |v, _| {
                        v.rename_group(&id, name.trim(), now)
                    });
                    self.go(Page::Entry);
                }
            }
            Act::BinGroup => {
                if let Page::Group(id) = self.page {
                    let now = self.now.secs;
                    self.group = None;
                    self.change("群組與裡面的項目都移到回收筒了", |v, rng| {
                        v.recycle(&id, now, rng)
                    });
                    self.go(Page::Entry);
                }
            }
        }
        self.refresh();
    }

    fn keep_settings(&mut self) {
        let job = FileJob::Settings(self.settings.clone());
        self.file(job);
    }

    fn adjust(&mut self, f: impl FnOnce(&mut Settings)) {
        f(&mut self.settings);
        let limits = self.settings.limits();
        if let Some(watch) = &mut self.watch {
            watch.set_limits(limits);
        }
        self.keep_settings();
    }

    fn warned(&mut self, alert: Alert) {
        match alert {
            Alert::ReadOnly => self.act(Act::Repair),
            Alert::Drafts => self.go(Page::Drafts),
            Alert::NoCode => self.go(Page::Code(None)),
            Alert::NoSecond | Alert::SecondOld => self.go(Page::Settings),
            Alert::WeakKdf => self.go(Page::Password { forced: false }),
            Alert::Waiting | Alert::Record | Alert::Backup => {
                self.last_retry = 0;
                self.tick();
            }
        }
    }

    fn back(&mut self) {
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

    fn restore(&mut self) {
        let Page::Other {
            vault: Some(other), ..
        } = std::mem::replace(&mut self.page, Page::Entry)
        else {
            return;
        };
        let now = self.now.secs;
        self.change("已還原成那份備份的內容", |v, _| {
            v.restore(&other, now)
        });
        self.go(Page::Entry);
    }

    /// Of the drafts shown, opened ones first.
    fn draft_name(&self, n: usize) -> Option<String> {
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
    fn take_draft(&mut self, n: usize, copy: bool) {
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
            removed: Vec::new(),
            draft: Some(name),
        };
        self.edit(editor, draft.fields);
    }

    fn add_custom(&mut self) {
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
        editor.removed.retain(|r| *r != name);
        let n = editor.custom.len();
        // What gets a field of its own is mostly a PIN or a key.
        editor.custom.push((name.clone(), true));
        self.put(Slot::Custom(n), Input::new(Kind::Secret, &name, ""));
        self.put(
            Slot::CustomName,
            Input::new(Kind::Line, "新增自訂欄位", "欄位名稱"),
        );
        self.refresh();
        self.focus(Slot::Custom(n));
    }

    fn remove_custom(&mut self, n: usize) {
        let Page::Edit(editor) = &mut self.page else {
            return;
        };
        if n >= editor.custom.len() {
            return;
        }
        let (name, _) = editor.custom.remove(n);
        editor.removed.push(name);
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
        let id = self.selected()?;
        let vault = self.vault()?;
        let name = match field {
            Field::User => "UserName".into(),
            Field::Secret => "Password".into(),
            Field::Url => "URL".into(),
            Field::Notes => "Notes".into(),
            Field::Custom(n) => custom(vault.field_names(&id)).into_iter().nth(n)?.0,
        };
        match self.page {
            Page::History {
                entry,
                shown: Some(n),
            } => vault.version_field(&entry, n, &name),
            _ => vault.field(&id, &name),
        }
    }

    fn copy(&mut self, field: Field) {
        let Some(value) = self.value(field).filter(|v| !v.is_empty()) else {
            return;
        };
        self.wants.push(Want::Copy(value));
        let secret = matches!(field, Field::Secret | Field::Custom(_));
        self.clip_until = secret.then(|| self.now.ms + self.settings.clip * 1000);
        if secret {
            let words = format!("已複製，{} 秒後從剪貼簿清除", self.settings.clip);
            self.say(&words);
        } else {
            self.say("已複製");
        }
    }

    /// The bytes of an attachment, unless it was locked meanwhile.
    pub fn attachment(&self, entry: &Id, name: &str) -> Option<Zeroizing<Vec<u8>>> {
        self.vault()?.attachment(entry, name)
    }

    /// What to print around the recovery code, and the code, while it is on
    /// show.
    pub fn paper(&self) -> Option<(Vec<String>, Zeroizing<String>)> {
        match (&self.session, &self.page) {
            (Some(_), Page::Code(Some(code))) => {
                let about = crate::pages::on_paper(&code.file_name, self.now);
                Some((about, code.code.clone()))
            }
            _ => None,
        }
    }

    /// The clipboard could not be used, or not be cleared.
    pub fn clipboard_failed(&mut self, clearing: bool) {
        if clearing {
            self.say("剪貼簿清除失敗，密碼可能還在剪貼簿裡");
        } else {
            self.clip_until = None;
            self.say("剪貼簿正被其他程式使用，沒有複製");
        }
    }

    // ----- Input -----

    /// The user did something in this window.
    pub fn used(&mut self) {
        if let Some(watch) = &mut self.watch {
            watch.used(self.now.ms);
        }
    }

    pub fn mouse(&mut self, event: &Event) {
        if !matches!(event, Event::Move(..) | Event::Leave) {
            self.used();
        }
        if self.toast.event(event, Instant::now()) {
            return;
        }
        if let Some(mut menu) = self.menu.take() {
            match menu.event(event) {
                Some(Some(pick)) => self.pick(pick),
                Some(None) => self.refresh(),
                None => self.menu = Some(menu),
            }
            return;
        }
        if matches!(self.screen, Screen::Main) && self.side(event) {
            return;
        }
        let held = self.form.held();
        if matches!(event, Event::Down(..) | Event::DoubleClick(..)) {
            self.at = At::Form;
            self.list.focus = Focus::None;
        }
        let hit = self.form.event(event, &mut self.inputs);
        if let Some(Hit::Act(act)) = hit {
            self.act(act);
        } else if self.form.held() != held {
            self.refresh();
        }
    }

    /// The search and the list. True if the event was only for them.
    fn side(&mut self, event: &Event) -> bool {
        if let Event::Move(x, y) = *event {
            self.pointer = (x, y);
        }
        let (x, y) = self.pointer;
        if matches!(event, Event::Wheel(_)) {
            let on = self.list.rect().contains(x, y);
            if on {
                self.list.event(event, &self.lines);
            }
            return on;
        }
        let over = match *event {
            Event::Down(x, y) | Event::DoubleClick(x, y) => self.over_side(x, y),
            _ => false,
        };
        if over && !self.leave_page() {
            return true;
        }
        if let Event::Down(x, y) = *event
            && self.inputs.get(&Slot::Search).is_some_and(|i| i.over(x, y))
        {
            self.search();
            return true;
        }
        if over {
            self.at = At::List;
            self.list.focus = Focus::Pointer;
            self.form.blur();
        }
        let before = self.list.selected_id();
        self.list.event(event, &self.lines);
        if over || self.list.selected_id() != before {
            self.show_selected();
        }
        over
    }

    fn over_side(&self, x: f32, y: f32) -> bool {
        self.list.rect().contains(x, y)
            || self.inputs.get(&Slot::Search).is_some_and(|i| i.over(x, y))
    }

    fn show_selected(&mut self) {
        if matches!(self.page, Page::Entry) {
            self.refresh();
        } else {
            let at = self.at;
            self.go(Page::Entry);
            self.at = at;
        }
    }

    /// Whether the page may be left for another entry. What is typed is not
    /// thrown away by a click beside it.
    fn leave_page(&mut self) -> bool {
        let stay = match &self.page {
            Page::Edit(editor) => self.changed(editor),
            Page::Password { forced } => *forced,
            Page::Code(code) => code.is_some(),
            _ => false,
        } || self.busy.is_some();
        if stay {
            self.say("請先完成或取消目前的頁面");
        }
        !stay
    }

    pub fn search(&mut self) {
        if self.leave_page() {
            self.form.blur();
            self.at = At::List;
            self.list.focus = Focus::None;
            self.searching = true;
        }
    }

    pub fn key(&mut self, key: K, shift: bool) {
        self.used();
        let event = Event::Key(key);
        if let Some(mut menu) = self.menu.take() {
            match menu.event(&event) {
                Some(Some(pick)) => self.pick(pick),
                Some(None) => self.refresh(),
                None => self.menu = Some(menu),
            }
            return;
        }
        match key {
            K::Tab => return self.tab(shift),
            K::Escape => {
                let main = matches!(self.screen, Screen::Main);
                if self.searching && !self.typed(Slot::Search).is_empty() {
                    if let Some(input) = self.inputs.get_mut(&Slot::Search) {
                        input.text.clear();
                    }
                    self.relist();
                    self.refresh();
                } else if main && self.at == At::Form && self.leave_page() {
                    self.back();
                }
                return;
            }
            _ => {}
        }
        if self.at == At::List {
            if key == K::Enter && self.selected().is_some() {
                return self.act(Act::Edit);
            }
            let before = self.list.selected_id();
            self.list.event(&event, &self.lines);
            if self.list.selected_id() != before {
                self.show_selected();
            }
            return;
        }
        let held = self.form.held();
        if key == K::Enter && self.form.focused_input().is_some() {
            return self.submit();
        }
        if let Some(Hit::Act(act)) = self.form.event(&event, &mut self.inputs) {
            self.act(act);
        }
        if self.form.held() != held {
            self.refresh();
        }
    }

    pub fn key_up(&mut self) {
        if self.form.held().is_some() {
            self.form.key_up();
            self.refresh();
        }
    }

    /// Enter in an input box does what the main button of the page does.
    fn submit(&mut self) {
        let act = match (&self.screen, &self.page) {
            (Screen::New, _) => Act::Create,
            (Screen::Gate { .. }, _) => Act::Unlock,
            (Screen::Main, Page::Edit(_)) => match self.form.focused_input() {
                Some(Slot::CustomName) => Act::AddCustom,
                Some(Slot::Notes) => return,
                _ => Act::Save,
            },
            (Screen::Main, Page::Password { .. }) => Act::NewPassword,
            (Screen::Main, Page::Code(None)) => Act::NewCode,
            (Screen::Main, Page::Code(Some(_))) => Act::ConfirmCode,
            (Screen::Main, Page::Group(_)) => Act::RenameGroup,
            (Screen::Main, Page::Other { from, .. }) => {
                let (from, password) = (from.clone(), self.secret(Slot::Password));
                return self.open_other(from, Some(password));
            }
            _ => return,
        };
        self.act(act);
    }

    /// Search, list, page and round again.
    fn tab(&mut self, back: bool) {
        if !matches!(self.screen, Screen::Main) {
            if !self.form.tab(back) {
                self.form.enter(back);
            }
            return;
        }
        match (self.at, self.searching, back) {
            (At::List, true, false) | (At::Form, _, true)
                if self.at == At::List || !self.form.tab(true) =>
            {
                (self.at, self.searching) = (At::List, false);
                self.list.focus = Focus::Keyboard;
                self.form.blur();
            }
            (At::List, false, true) => {
                self.list.focus = Focus::None;
                self.searching = true;
            }
            (At::List, _, _) => {
                self.list.focus = Focus::None;
                self.searching = false;
                self.at = At::Form;
                if !self.form.enter(back) {
                    self.at = At::List;
                    self.searching = true;
                }
            }
            (At::Form, _, false) if !self.form.tab(false) => {
                self.at = At::List;
                self.searching = true;
            }
            _ => {}
        }
    }

    /// Ctrl with a letter. True if it means something here.
    pub fn chord(&mut self, letter: char, shift: bool) -> bool {
        self.used();
        if letter == 'L' {
            self.lock();
            return true;
        }
        let main = matches!(self.screen, Screen::Main);
        if !main || self.busy.is_some() || self.menu.is_some() {
            return false;
        }
        let typing = self.editing().is_some() || self.form.focused_input().is_some();
        let act = match (letter, shift) {
            ('P', true) => Act::Menu,
            ('F', false) => {
                self.search();
                return true;
            }
            ('S', false) if matches!(self.page, Page::Edit(_) | Page::Group(_)) => Act::Save,
            ('N', false) => Act::NewEntry,
            ('E', false) => Act::Edit,
            ('B', false) => Act::CopyField(Field::User),
            ('U', false) => Act::OpenUrl,
            ('C', false) if !typing || self.searching => Act::CopyField(Field::Secret),
            _ => return false,
        };
        let leaves = matches!(act, Act::NewEntry | Act::Edit | Act::Menu);
        if !leaves || self.leave_page() {
            self.act(act);
        }
        true
    }

    // ----- Typing -----

    /// The box the system's edit control belongs in, if any.
    pub fn editing(&self) -> Option<Slot> {
        if self.menu.is_some() {
            return Some(Slot::Menu);
        }
        if self.busy.is_some() {
            return None;
        }
        if self.at == At::List && matches!(self.screen, Screen::Main) {
            return self.searching.then_some(Slot::Search);
        }
        let slot = self.form.focused_input()?;
        let input = self.inputs.get(&slot)?;
        (input.kind != Kind::Secret).then_some(slot)
    }

    /// The box whose letters come to us one by one.
    pub fn secret_slot(&self) -> Option<Slot> {
        if self.menu.is_some()
            || self.busy.is_some()
            || self.at == At::List && matches!(self.screen, Screen::Main)
        {
            return None;
        }
        let slot = self.form.focused_input()?;
        (self.inputs.get(&slot)?.kind == Kind::Secret).then_some(slot)
    }

    /// Letters for a secret box. Backspace and Ctrl+Backspace come as such.
    pub fn letter(&mut self, c: char) {
        self.used();
        let Some(input) = self.secret_slot().and_then(|s| self.inputs.get_mut(&s)) else {
            return;
        };
        input.error = None;
        match c {
            '\u{8}' => input.text.pop(),
            '\u{7f}' => input.text.clear(),
            c if c.is_control() => return,
            c => {
                input.text.push(c.encode_utf8(&mut [0; 4]));
            }
        }
        self.refresh();
    }

    pub fn paste(&mut self, text: &str) {
        self.used();
        if let Some(input) = self.secret_slot().and_then(|s| self.inputs.get_mut(&s)) {
            input.error = None;
            // One line, as copied from a page or a table.
            input.text.push(text.trim_matches(['\r', '\n', '\t']));
            self.refresh();
        }
    }

    /// The edit control has this text now.
    pub fn edited(&mut self, text: &str) {
        self.used();
        match self.editing() {
            Some(Slot::Menu) => {
                if let Some(menu) = &mut self.menu {
                    menu.filter(text);
                }
            }
            Some(slot) => {
                if let Some(input) = self.inputs.get_mut(&slot) {
                    input.text.set(text);
                    input.error = None;
                }
                if slot == Slot::Search {
                    self.relist();
                }
                self.refresh();
            }
            None => {}
        }
    }

    fn pick(&mut self, pick: Pick) {
        self.menu = None;
        match pick {
            Pick::Act(act) => self.act(act),
            Pick::Go(page) => {
                if self.leave_page() {
                    self.go(page.page());
                }
            }
            Pick::Show(group) => {
                self.group = group;
                self.relist();
                self.show_selected();
            }
            Pick::Into(group) => {
                if let Page::Edit(editor) = &mut self.page {
                    editor.group = group;
                }
                self.refresh();
            }
            Pick::NewGroup(name, into) => self.new_group(&name, into),
            Pick::GroupPage(id) => {
                if self.leave_page() {
                    self.go(Page::Group(id));
                }
            }
        }
    }

    /// A group of its own is saved at once; the edit goes on in it.
    fn new_group(&mut self, name: &str, into: bool) {
        let now = self.now.secs;
        let mut made = None;
        let done = self.change("群組已建立", |vault, rng| {
            let top = vault.groups().first().ok_or(VaultError::NotFound)?.id;
            made = Some(vault.add_group(&top, name, now, rng)?);
            Ok(())
        });
        if let (true, Some(id)) = (done, made) {
            match &mut self.page {
                Page::Edit(editor) if into => editor.group = id,
                _ => self.group = Some(id),
            }
        }
        self.refresh();
    }

    /// A button of the left side.
    pub fn from_side(&mut self, act: Act) {
        self.used();
        if act == Act::Lock || self.leave_page() {
            self.act(act);
        }
    }
}

impl ImportPage {
    /// The rows that would be taken in.
    pub fn wanted<'a>(
        &self,
        import: &'a Import,
    ) -> impl Iterator<Item = &'a vault_core::import::Row> {
        let all = self.with_duplicates;
        import.rows.iter().filter(move |r| {
            !r.flags.unstorable && (all || !(r.flags.repeated || r.flags.duplicate_existing))
        })
    }
}

const STANDARD: [(&str, Slot); 5] = [
    ("Title", Slot::Title),
    ("UserName", Slot::User),
    ("Password", Slot::Secret),
    ("URL", Slot::Url),
    ("Notes", Slot::Notes),
];

/// The fields the user added.
pub fn custom(names: Vec<(String, bool)>) -> Vec<(String, bool)> {
    let own = |n: &(String, bool)| !STANDARD.iter().any(|(s, _)| *s == n.0);
    names.into_iter().filter(own).collect()
}

fn within(groups: &[vault_core::tree::GroupInfo], mut group: Id, wanted: Id) -> bool {
    // As many steps as there are groups, should they go round.
    for _ in 0..=groups.len() {
        if group == wanted {
            return true;
        }
        match groups.iter().find(|g| g.id == group).and_then(|g| g.parent) {
            Some(parent) => group = parent,
            None => return false,
        }
    }
    false
}

pub fn icon_for(alert: Alert) -> Icon {
    match alert {
        Alert::Drafts => Icon::File,
        Alert::NoSecond | Alert::WeakKdf => Icon::Info,
        _ => Icon::Warning,
    }
}
