//! What the window shows and what happens on each action. Knows nothing of
//! Windows: slow work goes out as [`Job`]s, the clipboard and dialogs as
//! [`Want`]s, and time comes in with every call.

/// What the vault needs from outside.
macro_rules! world {
    ($app:ident) => {
        &mut World {
            physical_memory: $app.memory,
            now: $app.now.secs,
            rng: &mut $app.rng,
        }
    };
}

mod actions;
mod answers;
mod editing;
mod files;
mod input;

pub(crate) use input::instead;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use fast_ui::icons::Icon;
use fast_ui::input::{Event, Key as K};
use fast_ui::widgets::{Focus, Items, List, ListAction, Row, Toast};
use vault_core::error::Error as VaultError;
use vault_core::import::{Columns, Encoding, Import, ImportError, Mapping, Row as CsvRow};
use vault_core::kdbx::Locked;
use vault_core::meta::Id;
use vault_core::random::{Random, SystemRandom};
use vault_core::sidefile::{Draft, DraftField};
use vault_core::vault::{Change, Notices, Vault};
use vault_flow::drafts::{OtherDraft, Replaces};
use vault_flow::recovery::NewCode;
use vault_flow::session::{Next, as_new_entry};
use vault_flow::watch::Watch;
use vault_flow::{After, Copy, Error, Look, Opened, Place, Session, World};
use vault_store::files::Outcome;
use zeroize::Zeroizing;

use crate::form::{Form, Hit, Input, Inputs, Kind};
use crate::lanes::{
    CodeWork, Done, DraftJob, FileJob, From, Job, Key, OutsideJob, PasswordWork, State,
};
use crate::lent::Loans;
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

/// How long a secret stays on show: long enough to write it down by hand.
const SHOW_MS: u64 = 120_000;

/// What takes a second press.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ask {
    /// Copying a field, or a box, that holds KeePass substitution syntax.
    Copy(Field),
    CopyTyped(Slot),
    /// A new master password that is only modest.
    Modest,
    /// Dropping what no history keeps.
    Loses(Act),
}

/// A question that is up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Question {
    pub ask: Ask,
    /// The entry and version it is about, if it is about one.
    of: Option<(Id, Option<usize>)>,
}

/// The one secret on show.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reveal {
    /// A field of an entry, or of an earlier version of it. Naming both, it
    /// cannot pass to whatever is looked at next.
    Stored(Id, Option<usize>, Field),
    /// What is typed in a box.
    Typed(Slot),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Act {
    // Outside.
    Look,
    /// Go on without the newer content that cannot be read.
    LookPast,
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
    /// Shows it, or hides it again.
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
    CopyTyped(Slot),
    EditGroup,
    AddCustom,
    /// A field of the user's own whose value is hidden on screen.
    AddSecret,
    /// Hides a field of the user's own on screen, or no longer.
    SwitchCustom(usize),
    RemoveCustom(usize),
    // Pages.
    Warning(Alert),
    NewCode,
    PrintCode,
    CopyCode,
    ConfirmCode,
    NewPassword,
    SuggestPassword,
    Backup(usize),
    OpenOther,
    Restore,
    ImportFile,
    ImportEncoding(Option<Encoding>),
    ImportDuplicates,
    /// Another column for this field, counted as in `Mapping::fields`.
    ImportColumn(usize),
    /// Whether the first row holds names.
    ImportHeader,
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
    /// Our memory is less protected than it should be.
    Exposed,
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
    /// For this entry, whichever is selected by the time the file is read.
    Attachment(Id),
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
    protected: Vec<Slot>,
    /// The draft this comes from.
    draft: Option<String>,
}

pub struct ImportPage {
    pub name: String,
    pub bytes: Zeroizing<Vec<u8>>,
    pub encoding: Option<Encoding>,
    pub columns: Columns,
    pub parsed: Result<Import, ImportError>,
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
    File(PathBuf, Arc<Locked>),
}

/// What a save under way is for.
enum Then {
    Nothing,
    Said(&'static str),
    /// Closes the page as well.
    Leave(&'static str),
    Restore,
    /// Shows the new group, or puts the entry being edited into it.
    Group {
        id: Id,
        into: bool,
    },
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
    /// Windows did not do all it was asked to protect our memory.
    pub exposed: bool,
}

impl Now {
    /// In local time. Files may hold any time at all.
    pub fn local(&self, secs: i64) -> i64 {
        secs.saturating_add(self.zone)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum At {
    List,
    Form,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Exit {
    Running,
    Waiting,
    DiscardDrafts,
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
    pub second_error: Option<vault_store::Error>,
    /// Under way, and whether to go again after that.
    second: (bool, bool),
    pub code_ok: Option<bool>,
    /// Only entries of this group; the bin is a group too.
    pub group: Option<Id>,
    /// What the window waits for, if anything.
    pub busy: Option<&'static str>,
    pub problem: Option<String>,
    /// What waits for a second press. It is shown for exactly as long as it
    /// is set, so what the page says and what a press does always agree.
    pub question: Option<Question>,
    pub now: Now,
    pub layout: vault_store::names::Layout,
    pub memory: u64,
    pub drafts_written: bool,
    jobs: Vec<(u32, Job)>,
    wants: Vec<Want>,
    epoch: u32,
    running: usize,
    retrying: bool,
    retrying_drafts: bool,
    last_retry: u64,
    watch: Watch,
    saving: Option<Saving>,
    /// Keys and passwords the lanes have at the moment.
    loans: Loans,
    /// Fits, and is being made the current vault on disk.
    entering: Option<Candidate>,
    /// A recovery code whose file is being written.
    making: Option<Zeroizing<String>>,
    /// The new password is one we made, and needs no word about being only
    /// modest. Ends with the next change to it.
    made: bool,
    /// The secret on show, and until when.
    reveal: Option<(Reveal, u64)>,
    clip_until: Option<u64>,
    /// The same before the last copy, which may fail.
    clip_before: Option<u64>,
    /// When a window for picking a file was asked for.
    asked: Option<u32>,
    exit: Exit,
    /// The search has the keyboard rather than the list.
    pub searching: bool,
    rng: SystemRandom,
    pointer: (f32, f32),
    numbers: Numbers,
    /// The group and the words the list was last filled for.
    listed: Option<(Option<Id>, Zeroizing<String>)>,
}

/// One line of the list for each entry that fits the search.
#[derive(Default)]
pub struct Lines(pub Vec<Line>);

pub struct Line {
    pub id: Id,
    /// What the list knows it by.
    key: u64,
    title: Zeroizing<String>,
    user: Zeroizing<String>,
    group: String,
}

impl Items for Lines {
    fn count(&self) -> usize {
        self.0.len()
    }

    fn id(&self, index: usize) -> u64 {
        self.0.get(index).map_or(0, |l| l.key)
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

/// The list wants a number for each entry that no other has and that stays
/// with it. Part of an id would not do, as a file may hold any ids, the same
/// one twice as well.
#[derive(Default)]
struct Numbers(BTreeMap<(Id, u32), u64>);

impl Numbers {
    /// The number of the entry that is the `nth` with this id.
    fn of(&mut self, id: Id, nth: u32) -> u64 {
        let next = self.0.len() as u64;
        *self.0.entry((id, nth)).or_insert(next)
    }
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
            watch: Watch::new(settings.limits(), 0),
            settings,
            session: None,
            notices: Notices::default(),
            others: Vec::new(),
            state: State::default(),
            second_error: None,
            second: (false, false),
            code_ok: None,
            group: None,
            busy: None,
            problem: None,
            question: None,
            now: Now::default(),
            layout,
            memory,
            drafts_written: true,
            jobs: Vec::new(),
            wants: Vec::new(),
            epoch: 0,
            running: 0,
            retrying: false,
            retrying_drafts: false,
            last_retry: 0,
            saving: None,
            loans: Loans::default(),
            entering: None,
            making: None,
            made: false,
            reveal: None,
            clip_until: None,
            clip_before: None,
            asked: None,
            exit: Exit::Running,
            searching: false,
            rng: SystemRandom,
            pointer: (0.0, 0.0),
            numbers: Numbers::default(),
            listed: None,
        };
        app.look(false);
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

    fn look(&mut self, without_unread: bool) {
        self.screen = Screen::Looking;
        self.file(FileJob::Look { without_unread });
    }

    pub fn say(&mut self, words: &str) {
        self.toast.show(words, None, Instant::now());
    }

    // ----- Pages -----

    /// Shows the present screen or page from its start.
    pub fn open(&mut self) {
        self.reveal = None;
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
        // What was shown is not shown again on coming back to it.
        if let Some((Reveal::Stored(id, version, _), _)) = self.reveal
            && self.shown() != Some((id, version))
        {
            self.reveal = None;
        }
        // Nor is a question about one entry kept for another, however the
        // selection moved.
        if let Some(Question { of: Some(of), .. }) = self.question
            && self.shown() != Some(of)
        {
            self.question = None;
        }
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
        self.searching = false;
        self.list.focus = Focus::None;
        self.form.focus_input(slot);
    }

    fn put(&mut self, slot: Slot, input: Input) {
        self.inputs.insert(slot, input);
    }

    /// Empties and forgets every box but the search.
    fn drop_inputs(&mut self) {
        self.reveal = None;
        self.made = false;
        self.question = None;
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
            // Nothing of this vault stays for the next one.
            self.listed = None;
            self.numbers = Numbers::default();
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
        // Before this one, so that it keeps its number whatever is listed.
        let mut seen: BTreeMap<Id, u32> = BTreeMap::new();
        for e in vault.entries() {
            let nth = seen.entry(e.id).or_default();
            let key = self.numbers.of(e.id, *nth);
            *nth += 1;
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
                    key,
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
        // Another search or group starts from its top. A search only taken
        // back leaves what was found with it selected.
        let asked = (self.group, Zeroizing::new(words.join(" ")));
        if self.listed.as_ref() != Some(&asked) {
            let taken_back =
                asked.1.is_empty() && self.listed.as_ref().is_some_and(|l| l.0 == asked.0);
            if !taken_back {
                self.list.reset();
            }
            self.listed = Some(asked);
        }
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
        if !self.watch.must_lock(now.ms, now.idle) {
            return false;
        }
        let secrets = self.holds_secrets();
        if secrets {
            self.lock();
        }
        self.watch = Watch::new(self.settings.limits(), now.ms);
        secrets
    }

    /// Whether there is anything a lock would take away: the vault, a copy
    /// waiting for a word from the user, or a password not yet sent off.
    fn holds_secrets(&self) -> bool {
        let gate = matches!(&self.screen, Screen::Gate { candidate, .. } if candidate.is_some());
        let mut inputs = self.inputs.values();
        gate || self.session.is_some()
            // A copy of a new password, which has no vault yet.
            || self.clip_until.is_some()
            || self.entering.is_some()
            || !self.loans.is_empty()
            || inputs.any(|i| i.kind == Kind::Secret && !i.text.is_empty())
    }

    /// Locked, with nothing left to do or to show.
    pub fn settled_down(&self) -> bool {
        !self.holds_secrets()
            && self.state.settled
            && self.drafts_written
            && !self.toast.is_open()
            && self.reveal.is_none()
            && !self.is_waiting()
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
        let mut changed = self.toast.tick(Instant::now());
        if self.reveal.is_some_and(|(_, until)| self.now.ms >= until) {
            self.reveal = None;
            self.refresh();
            changed = true;
        }
        let open = !self.state.settled || self.waiting_for_drafts();
        if open && self.now.ms.saturating_sub(self.last_retry) >= 10_000 {
            self.last_retry = self.now.ms;
            // One that hangs must not collect more.
            let can = !matches!(self.screen, Screen::New | Screen::Looking);
            if !self.state.settled && can && !self.retrying {
                self.retrying = true;
                self.file(FileJob::Retry);
            }
            if self.waiting_for_drafts() && !self.retrying_drafts {
                self.retrying_drafts = true;
                self.job(Job::Draft(DraftJob::Retry));
            }
        }
        changed
    }

    /// The secret on show, if any.
    pub fn reveal(&self) -> Option<Reveal> {
        self.reveal.map(|(what, _)| what)
    }

    /// Whether this field of what is on show is shown in clear.
    pub fn reveals_field(&self, field: Field) -> bool {
        let here = self.shown();
        here.is_some_and(|(id, v)| self.reveal() == Some(Reveal::Stored(id, v, field)))
    }

    /// Shows a secret, which hides any other.
    fn show(&mut self, what: Reveal) {
        self.reveal = Some((what, self.now.ms + SHOW_MS));
    }

    /// The same, or hides it again.
    fn toggle(&mut self, what: Reveal) {
        if self.reveal() == Some(what) {
            self.reveal = None;
        } else {
            self.show(what);
        }
    }

    /// When the clipboard is to be cleared.
    pub fn clip_until(&self) -> Option<u64> {
        self.clip_until
    }

    // ----- Locking -----

    /// Everything secret goes at once. What is being edited is kept as a
    /// draft, encrypted before the key goes.
    pub fn lock(&mut self) {
        self.loans.take_back();
        self.entering = None;
        self.making = None;
        self.made = false;
        self.question = None;
        self.reveal = None;
        if self.session.is_none() && !matches!(self.screen, Screen::Gate { .. }) {
            // Making the first vault: only what was typed has to go.
            if matches!(self.screen, Screen::New) {
                self.epoch += 1;
                self.busy = None;
                self.wants.push(Want::ClearCopy);
                self.clip_until = None;
                self.clip_before = None;
                self.wants.push(Want::Wipe);
                self.start_new();
            }
            return;
        }
        // Locked again, as when the display goes off some time after: what is
        // told there may not have been read yet.
        let again = self.session.is_none();
        let draft = match &self.page {
            Page::Edit(editor) => self.changed(editor).then(|| self.draft(editor)),
            _ => None,
        };
        let replaces = match &self.page {
            Page::Edit(Editor {
                draft: Some(old), ..
            }) => Replaces::Older(old.clone()),
            _ => Replaces::Nothing,
        };
        self.tell(Job::Draft(DraftJob::Lock));
        let mut lost = false;
        if let Some(session) = self.session.take() {
            match session.lock(draft.as_ref(), world!(self)) {
                Ok(Some(bytes)) => {
                    self.drafts_written = false;
                    self.job(Job::Draft(DraftJob::Put { bytes, replaces }));
                }
                Ok(None) => {}
                Err(_) => lost = true,
            }
        }
        self.saving = None;
        self.wants.push(Want::ClearCopy);
        self.clip_until = None;
        self.clip_before = None;
        self.searching = false;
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
        if !again {
            self.problem = None;
        }
        self.busy = None;
        self.relist();
        // Answers to earlier questions no longer count.
        self.epoch += 1;
        self.tell(Job::File(FileJob::Lock));
        self.look(false);
        if lost {
            // As with a failed save, let the user see this before exiting.
            self.exit = Exit::Running;
            self.problem = Some("編輯中的內容沒能存成草稿，解鎖後請重新輸入。".into());
        }
        self.open();
    }

    /// Lock, finish what is under way, and go.
    pub fn quit(&mut self) {
        if !self.is_quitting() {
            self.exit = Exit::Waiting;
            self.lock();
        }
        self.may_quit();
    }

    pub(crate) fn waiting_for_drafts(&self) -> bool {
        !self.drafts_written && self.exit != Exit::DiscardDrafts
    }

    fn may_quit(&mut self) {
        if self.is_quitting() && self.running == 0 && !self.waiting_for_drafts() {
            self.wants.push(Want::Quit);
        }
    }

    pub fn is_quitting(&self) -> bool {
        self.exit != Exit::Running
    }
}

impl ImportPage {
    /// The rows that would be taken in.
    pub fn wanted<'a>(&self, import: &'a Import) -> impl Iterator<Item = &'a CsvRow> {
        let all = self.with_duplicates;
        import.rows.iter().filter(move |r| {
            !r.flags.unstorable && (all || !(r.flags.repeated || r.flags.duplicate_existing))
        })
    }

    pub fn has_header(&self) -> bool {
        !matches!(
            self.columns,
            Columns::Manual {
                has_header: false,
                ..
            }
        )
    }

    /// What to call a column.
    pub fn column(import: &Import, at: usize) -> String {
        match import.header.get(at).map(|h| h.trim()) {
            Some(name) if name.chars().count() > 16 => name.chars().take(15).chain(['…']).collect(),
            Some(name) if !name.is_empty() => name.into(),
            _ => format!("第 {} 欄", at + 1),
        }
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
        Alert::NoSecond | Alert::WeakKdf | Alert::Exposed => Icon::Info,
        _ => Icon::Warning,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_line_of_the_list_has_a_number_of_its_own() {
        let mut numbers = Numbers::default();
        let one = [1; 16];
        // The same in its first half.
        let mut other = one;
        other[15] = 2;
        let first = [numbers.of(one, 0), numbers.of(other, 0), numbers.of(one, 1)];
        assert!(first[0] != first[1] && first[0] != first[2] && first[1] != first[2]);
        let again = [numbers.of(one, 0), numbers.of(other, 0), numbers.of(one, 1)];
        assert_eq!(first, again);
    }
}
