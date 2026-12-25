//! Slow work, each kind in a lane of its own: a slow disk must not keep a
//! draft from being written, nor a network share the vault from being saved.
//! Results go back to the window as messages.

use std::path::PathBuf;
use std::sync::Arc;

use vault_core::kdbx::Locked;
use vault_core::kdf::{CompositeKey, KdfParams};
use vault_core::random::SystemRandom;
use vault_core::vault::Vault;
use vault_flow::drafts::OtherDraft;
use vault_flow::recovery::{NewCode, password_from};
use vault_flow::{Cipher, Copy, Desk, DraftBox, Error, Look, Opened, Result, Session, World};
use vault_store::disk::Disk;
use vault_store::files::Report;
use vault_store::names::Layout;
use vault_store::{Files, Store};
use zeroize::Zeroizing;

use crate::settings::Settings;

/// Password or recovery code, as typed.
pub enum Key {
    Password(Zeroizing<String>),
    Code(Zeroizing<String>),
    /// A recovery file picked by hand, and its code.
    CodeFor(PathBuf, Zeroizing<String>),
}

/// For the lane that owns the vault file.
pub enum FileJob {
    Look {
        /// Go on although newer content cannot be read.
        without_unread: bool,
    },
    /// Tries the key on one copy, or on each in turn.
    Open {
        copies: Arc<Vec<Copy>>,
        pick: Option<usize>,
        key: Key,
    },
    Enter {
        opened: Box<Opened>,
        copies: Arc<Vec<Copy>>,
        by_code: bool,
        password: Zeroizing<String>,
    },
    Create(Zeroizing<String>),
    Save(Box<Cipher>),
    Retry,
    Lock,
    NewPassword {
        session: Box<Session>,
        present: Option<Zeroizing<String>>,
        new: Zeroizing<String>,
    },
    NewCode {
        session: Box<Session>,
        password: Zeroizing<String>,
    },
    /// Is there a recovery code that works, and are earlier ones to go?
    CheckCode(Box<Session>),
    /// All copies to choose from. A main file that is no vault is set aside.
    Backups {
        aside: bool,
    },
    /// Opens a backup or another file to take from it.
    OpenOther {
        session: Box<Session>,
        from: From,
        password: Option<Zeroizing<String>>,
    },
    ForgetOld(Box<Session>, Zeroizing<String>),
    SecondLocation(Option<PathBuf>),
    SecondDone,
    Settings(Settings),
}

pub enum From {
    Backup(Arc<Vec<Copy>>, usize),
    File(PathBuf),
}

/// For the lane that owns the drafts.
pub enum DraftJob {
    /// Opens the drafts while the password is at hand.
    Load {
        session: Box<Session>,
        password: Zeroizing<String>,
    },
    Put {
        bytes: Zeroizing<Vec<u8>>,
        replaces: Option<String>,
    },
    Finish(String),
    Tidy,
    Retry,
}

pub enum Job {
    File(FileJob),
    Draft(DraftJob),
    /// Bring the second location up to date.
    Second(Layout),
}

/// What the files are like after a job.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct State {
    pub settled: bool,
    pub backup_missing: bool,
    pub record_missing: bool,
    /// Windows does not let the main file be replaced.
    pub refused: bool,
    pub second_ok: Option<i64>,
}

pub enum Done {
    Looked(Result<(Look, State)>),
    /// Which copy it was, with the password.
    Opened(Result<(Box<Opened>, usize, Zeroizing<String>)>),
    Entered(Result<(Box<Session>, Zeroizing<String>)>),
    Created(Result<Box<Session>>),
    Saved(Report, State),
    Retried(State),
    NewPassword(Result<(Box<Vault>, Zeroizing<String>)>),
    NewCode(Result<Box<NewCode>>),
    Code(bool),
    Backups(Result<Vec<Copy>>),
    Other(Result<Box<Vault>>),
    Forgot(Result<usize>),
    Drafts(Box<Session>, Result<Vec<OtherDraft>>),
    /// False while a draft is only in memory.
    DraftsWritten(bool),
    Second(bool),
    Settings(bool),
}

const MAX_FILE: u64 = 64 << 20;

pub struct FileLane<'a> {
    desk: Desk<'a>,
    disk: &'a dyn Disk,
    root: PathBuf,
    memory: u64,
    state: State,
}

impl<'a> FileLane<'a> {
    pub fn new(disk: &'a dyn Disk, layout: Layout, memory: u64) -> Self {
        Self {
            root: layout.root.clone(),
            desk: Desk::new(Store::new(disk, layout)),
            disk,
            memory,
            state: State::default(),
        }
    }

    fn state(&mut self) -> State {
        self.state.settled = self.desk.settled();
        self.state.second_ok = self.desk.second_ok();
        self.state
    }

    pub fn run(&mut self, job: FileJob, now: i64) -> Option<Done> {
        let mut rng = SystemRandom;
        let world = &mut World {
            physical_memory: self.memory,
            now,
            rng: &mut rng,
        };
        Some(match job {
            FileJob::Look { without_unread } => {
                let look = self.desk.look(without_unread);
                Done::Looked(look.map(|l| (l, self.state())))
            }
            FileJob::Open { copies, pick, key } => {
                Done::Opened(self.open(&copies, pick, key, world))
            }
            FileJob::Enter {
                opened,
                copies,
                by_code,
                password,
            } => {
                let session = self.desk.enter(*opened, &copies, by_code, now);
                Done::Entered(session.map(|s| (Box::new(s), password)))
            }
            FileJob::Create(password) => Done::Created(
                KdfParams::calibrated(None, self.memory, world.rng)
                    .map_err(Error::from)
                    .and_then(|kdf| Session::create(&password, kdf, world))
                    .map(Box::new),
            ),
            FileJob::Save(cipher) => {
                let report = self.desk.save(&cipher, now);
                self.state.backup_missing = report.warnings.backup_not_updated;
                self.state.record_missing = report.warnings.state_not_written;
                self.state.refused = report.warnings.refused;
                Done::Saved(report, self.state())
            }
            FileJob::Retry => {
                if let Ok((_, warnings)) = self.desk.retry() {
                    self.state.record_missing = warnings.state_not_written;
                    self.state.refused = warnings.refused;
                }
                Done::Retried(self.state())
            }
            FileJob::Lock => {
                self.desk.lock();
                return None;
            }
            FileJob::NewPassword {
                session,
                present,
                new,
            } => {
                let old = Some(session.vault().kdf());
                let vault = KdfParams::calibrated(old, self.memory, world.rng)
                    .map_err(Error::from)
                    .and_then(|kdf| {
                        let present = present.as_ref().map(|p| p.as_str());
                        session.with_new_password(present, &new, kdf, world)
                    });
                Done::NewPassword(vault.map(|v| (Box::new(v), new)))
            }
            FileJob::NewCode { session, password } => {
                let code = self.desk.new_code(&session, &password, world);
                Done::NewCode(code.map(Box::new))
            }
            FileJob::CheckCode(session) => {
                self.desk.drop_earlier_codes(&session, now);
                Done::Code(self.desk.has_valid_code(&session, now))
            }
            FileJob::Backups { aside } => {
                let ready = match aside {
                    true => self.desk.set_damaged_aside(now).map(|_| ()),
                    false => Ok(()),
                };
                Done::Backups(ready.and_then(|()| self.desk.backups()))
            }
            FileJob::OpenOther {
                session,
                from,
                password,
            } => Done::Other(self.other(&session, from, password, world)),
            FileJob::ForgetOld(session, password) => {
                Done::Forgot(self.desk.forget_old_periods(&session, &password, world))
            }
            FileJob::SecondLocation(second) => {
                self.desk.set_second(second);
                return None;
            }
            FileJob::Settings(settings) => {
                Done::Settings(settings.store(self.disk, &self.root).is_ok())
            }
            FileJob::SecondDone => {
                // If this is not recorded, the older time stays on show.
                let _ = self.desk.second_done(now);
                Done::Retried(self.state())
            }
        })
    }

    fn open(
        &self,
        copies: &[Copy],
        pick: Option<usize>,
        key: Key,
        world: &mut World,
    ) -> Result<(Box<Opened>, usize, Zeroizing<String>)> {
        let password = match key {
            Key::Password(password) => password,
            Key::Code(code) => {
                let of = match pick {
                    Some(n) => copies.get(n..=n).unwrap_or_default(),
                    None => copies,
                };
                self.desk.password_by_code(of, &code, world)?
            }
            Key::CodeFor(path, code) => {
                let bytes = self.disk.read(&path, MAX_FILE);
                let bytes = bytes.map_err(vault_store::Error::from)?;
                password_from(&bytes, &code, world)?
            }
        };
        let (at, opened) = match pick {
            Some(n) => {
                let copy = copies.get(n).ok_or(Error::WrongPassword)?;
                (n, self.desk.open(copy, &password, world)?)
            }
            None => self.desk.open_first(copies, &password, world)?,
        };
        Ok((Box::new(opened), at, password))
    }

    fn other(
        &self,
        session: &Session,
        from: From,
        password: Option<Zeroizing<String>>,
        world: &mut World,
    ) -> Result<Box<Vault>> {
        let key = password.map(|p| CompositeKey::from_password(&p));
        let open = |file: &Locked, world: &mut World| {
            session
                .vault()
                .open_other(file, key.as_ref(), world.physical_memory, world.rng)
        };
        Ok(Box::new(match from {
            From::Backup(copies, n) => {
                let copy = copies.get(n).ok_or(Error::WrongPassword)?;
                open(copy.file.as_ref().map_err(|e| *e)?, world)?
            }
            From::File(path) => {
                let bytes = self.disk.read(&path, MAX_FILE);
                let bytes = bytes.map_err(vault_store::Error::from)?;
                open(&Locked::parse(&bytes)?, world)?
            }
        }))
    }
}

pub struct DraftLane<'a> {
    drafts: DraftBox<'a>,
    memory: u64,
}

impl<'a> DraftLane<'a> {
    pub fn new(files: Files<'a>, memory: u64) -> Self {
        Self {
            drafts: DraftBox::new(files),
            memory,
        }
    }

    pub fn run(&mut self, job: DraftJob, now: i64) -> Option<Done> {
        match job {
            DraftJob::Load {
                mut session,
                password,
            } => {
                let world = &mut World {
                    physical_memory: self.memory,
                    now,
                    rng: &mut SystemRandom,
                };
                let others = self.drafts.load(&mut session, &password, world);
                Some(Done::Drafts(session, others))
            }
            DraftJob::Put { bytes, replaces } => {
                self.drafts.put(bytes, replaces);
                Some(Done::DraftsWritten(self.drafts.all_written()))
            }
            DraftJob::Finish(name) => {
                self.drafts.finish(name);
                None
            }
            DraftJob::Tidy => {
                self.drafts.tidy();
                None
            }
            DraftJob::Retry => Some(Done::DraftsWritten(self.drafts.retry())),
        }
    }
}

pub fn second(disk: &dyn Disk, layout: Layout, now: i64) -> Done {
    Done::Second(Files::new(disk, layout).sync_second(now).is_ok())
}
