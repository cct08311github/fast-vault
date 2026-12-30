//! Slow work, each kind in a lane of its own: a slow disk must not keep a
//! draft from being written, nor a network share the vault from being saved.
//! Results go back to the window as messages.

use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use vault_core::kdbx::Locked;
use vault_core::kdf::{CompositeKey, KdfParams};
use vault_core::random::SystemRandom;
use vault_core::vault::Vault;
use vault_flow::drafts::{OtherDraft, Replaces};
use vault_flow::recovery::{Stored, password_by_code, password_from};
use vault_flow::{
    Cipher, Copy, Desk, DraftBox, Entered, Error, Facts, Look, Opened, Result, Session, Standing,
    World,
};
use vault_store::backup::Removed;
use vault_store::disk::{Disk, DiskError};
use vault_store::files::Report;
use vault_store::names::Layout;
use vault_store::state::VerifiedSecond;
use vault_store::{Files, Store};
use zeroize::Zeroizing;

use crate::app::Browse;
use crate::lent::Lent;
use crate::settings::Settings;

/// Password or recovery code, as typed.
pub enum Key {
    Password(Zeroizing<String>),
    Code(Zeroizing<String>),
    /// A recovery file picked by hand, and its code.
    CodeFor(Arc<Vec<u8>>, Zeroizing<String>),
}

/// For a new recovery file.
pub struct CodeWork {
    pub session: Session,
    pub password: Zeroizing<String>,
    pub code: Zeroizing<String>,
}

pub struct PasswordWork {
    pub session: Session,
    pub present: Option<Zeroizing<String>>,
    pub new: Zeroizing<String>,
}

/// For the lane that owns the vault file. What holds a key or a password is
/// lent, so that it does not outlast a lock.
pub enum FileJob {
    Look {
        /// Go on although newer content cannot be read.
        without_unread: bool,
    },
    /// Tries the key on one copy, or on each in turn.
    Open {
        copies: Arc<Vec<Copy>>,
        pick: Option<usize>,
        key: Lent<Key>,
    },
    Enter {
        facts: Box<Facts>,
        copies: Arc<Vec<Copy>>,
    },
    Create(Lent<Zeroizing<String>>),
    Save {
        cipher: Box<Cipher>,
        restoring: bool,
    },
    Retry,
    Lock,
    NewPassword(Lent<PasswordWork>),
    NewCode(Standing, Lent<CodeWork>),
    /// Is there a recovery code that works, and are earlier ones to go?
    CheckCode(Standing),
    /// All copies to choose from. A main file that is no vault is set aside.
    Backups {
        aside: bool,
    },
    /// Opens a backup or another file to take from it.
    OpenOther {
        from: From,
        with: Lent<(Session, Option<Zeroizing<String>>)>,
    },
    ForgetOld(Lent<(Session, Zeroizing<String>)>),
    SecondLocation(Option<PathBuf>, u64),
    SecondDone(VerifiedSecond),
    Settings(Settings),
}

pub enum From {
    Backup(Arc<Vec<Copy>>, usize),
    File(Arc<Locked>),
}

/// For the lane that owns the drafts.
pub enum DraftJob {
    /// Opens the drafts while the password is at hand.
    Load(Lent<(Session, Zeroizing<String>)>),
    Put {
        bytes: Zeroizing<Vec<u8>>,
        replaces: Replaces,
    },
    Finish(String),
    Tidy,
    Lock,
    Retry,
}

/// Files the user picked, which may be on a drive that takes for ever.
pub enum OutsideJob {
    Read(Browse, PathBuf),
    CheckSecond(PathBuf),
    Write(PathBuf, Lent<Zeroizing<Vec<u8>>>),
}

pub enum Job {
    File(FileJob),
    Draft(DraftJob),
    /// Bring the second location up to date.
    Second(Layout),
    Outside(OutsideJob),
}

/// What the files are like after a job.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct State {
    pub settled: bool,
    pub backup_missing: bool,
    pub(crate) backup_error: Option<Error>,
    pub record_missing: bool,
    /// Windows does not let the main file be replaced.
    pub refused: bool,
    pub second_ok: Option<i64>,
    pub(crate) second_generation: u64,
}

impl State {
    /// Replies already in the window's queue can predate a destination
    /// change. Keep their other file status, but never restore an old time.
    pub(crate) fn update(&mut self, mut next: State) -> bool {
        if next.second_generation != self.second_generation {
            next.second_generation = self.second_generation;
            next.second_ok = self.second_ok;
        }
        let changed = *self != next;
        *self = next;
        changed
    }
}

/// Which copy it was, with the password.
pub type Found = (Box<Opened>, usize, Zeroizing<String>);

pub enum Done {
    Looked(Result<(Look, State)>),
    Opened(Result<Found>),
    Entered(Result<Entered>),
    Created(Result<Box<Session>>),
    Saved(Report, State),
    Retried(State),
    SecondRecorded(State),
    NewPassword(Result<(Box<Vault>, Zeroizing<String>)>),
    NewCode(Result<Stored>),
    Code(bool),
    Backups(Result<(Vec<Copy>, Option<Error>)>),
    Other(Result<Box<Vault>>),
    Forgot(Result<Removed>),
    Drafts(Box<Session>, Result<Vec<OtherDraft>>),
    /// False while a draft is only in memory.
    DraftsWritten(bool),
    Second(std::result::Result<Option<VerifiedSecond>, vault_store::Error>),
    CheckedSecond(std::result::Result<PathBuf, DiskError>),
    Settings(bool),
    /// Nothing if it could not be read or is too large.
    Read(Browse, PathBuf, Option<Zeroizing<Vec<u8>>>),
    Written(bool),
    Printed(bool),
    /// What it needed was taken back by a lock.
    Dropped,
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
        self.state.record_missing = self.desk.record_missing();
        self.state.refused = self.desk.refused();
        self.state
    }

    pub fn run(&mut self, job: FileJob, now: i64) -> Option<Done> {
        match job {
            FileJob::Lock => self.desk.lock(),
            FileJob::SecondLocation(second, generation) => {
                self.desk.set_second(second);
                self.state.second_generation = generation;
            }
            job => return Some(self.answer(job, now).unwrap_or(Done::Dropped)),
        }
        None
    }

    /// Nothing if a lock came first.
    fn answer(&mut self, job: FileJob, now: i64) -> Option<Done> {
        let mut rng = SystemRandom;
        let world = &mut World {
            physical_memory: self.memory,
            now,
            rng: &mut rng,
        };
        Some(match job {
            FileJob::Look { without_unread } => {
                let look = self.desk.look(without_unread);
                self.state.backup_error = self.desk.backup_error();
                Done::Looked(look.map(|l| (l, self.state())))
            }
            FileJob::Open { copies, pick, key } => {
                Done::Opened(self.open(&copies, pick, &key, world)?)
            }
            FileJob::Enter { facts, copies } => {
                Done::Entered(self.desk.enter(&facts, &copies, now))
            }
            FileJob::Create(password) => Done::Created(password.with(|password| {
                let kdf = KdfParams::calibrated(None, self.memory, world.rng)?;
                Ok(Box::new(Session::create(password, kdf, world)?))
            })?),
            FileJob::Save { cipher, restoring } => {
                let report = if restoring {
                    self.desk.save_for_restore(&cipher, now)
                } else {
                    self.desk.save(&cipher, now)
                };
                self.state.backup_missing = report.warnings.backup_not_updated;
                Done::Saved(report, self.state())
            }
            FileJob::Retry => {
                // What did not work shows in the state.
                let _ = self.desk.retry();
                Done::Retried(self.state())
            }
            FileJob::NewPassword(work) => Done::NewPassword(work.with(|w| {
                let old = Some(w.session.vault().kdf());
                let kdf = KdfParams::calibrated(old, self.memory, world.rng)?;
                let present = w.present.as_ref().map(|p| p.as_str());
                let vault = w.session.with_new_password(present, &w.new, kdf, world)?;
                Ok((Box::new(vault), w.new.clone()))
            })?),
            FileJob::NewCode(standing, work) => {
                let made = match self.desk.in_place(&standing) {
                    false => Err(Error::NotInPlace),
                    true => work.with(|w| w.session.code_file(&w.password, &w.code, world))?,
                };
                drop(work);
                Done::NewCode(made.and_then(|f| self.desk.store_code(&standing, f)))
            }
            FileJob::CheckCode(standing) => {
                self.desk.drop_earlier_codes(&standing, now);
                Done::Code(self.desk.has_valid_code(&standing, now))
            }
            FileJob::Backups { aside } => {
                let ready = match aside {
                    true => self.desk.set_damaged_aside(now).map(|_| ()),
                    false => Ok(()),
                };
                let listed = ready.and_then(|()| self.desk.backups_with_warning());
                self.state.backup_error = listed.as_ref().ok().and_then(|(_, error)| *error);
                Done::Backups(listed)
            }
            FileJob::OpenOther { from, with } => {
                let file = match from {
                    From::Backup(copies, n) => {
                        let copy = copies.get(n).ok_or(Error::WrongPassword);
                        copy.and_then(|c| self.desk.locked(c))
                    }
                    From::File(file) => Ok(file),
                };
                Done::Other(with.with(|(session, password)| {
                    let file = &*file?;
                    let key = password.as_ref().map(|p| CompositeKey::from_password(p));
                    let memory = world.physical_memory;
                    let vault = session.vault();
                    let other = vault.open_other(file, key.as_ref(), memory, world.rng)?;
                    Ok(Box::new(other))
                })?)
            }
            FileJob::ForgetOld(with) => {
                let leave = with.with(|(session, password)| session.forget(password, world))?;
                drop(with);
                Done::Forgot(leave.and_then(|l| self.desk.forget_old_periods(&l)))
            }
            FileJob::Lock | FileJob::SecondLocation(..) => return None,
            FileJob::Settings(settings) => {
                Done::Settings(settings.store(self.disk, &self.root).is_ok())
            }
            FileJob::SecondDone(verified) => {
                // If this is not recorded, the older time stays on show.
                let _ = self.desk.second_done(verified, now);
                Done::SecondRecorded(self.state())
            }
        })
    }

    fn open(
        &self,
        copies: &[Copy],
        pick: Option<usize>,
        key: &Lent<Key>,
        world: &mut World,
    ) -> Option<Result<Found>> {
        let of = match pick {
            Some(n) => copies.get(n..=n).unwrap_or_default(),
            None => copies,
        };
        // Read before the key is used, as the disk may be slow.
        let by_code = key.with(|k| matches!(k, Key::Code(_)))?;
        let files = by_code.then(|| self.desk.recovery_files(of));
        let picked = pick.map(|n| {
            let copy = copies.get(n).ok_or(Error::WrongPassword)?;
            Ok::<_, Error>((n, copy, self.desk.locked(copy)?))
        });
        // Each try takes about a second, so a lock need not wait for all.
        let wanted = || key.is_wanted();
        key.with(|key| {
            let password = match key {
                Key::Password(password) => password.clone(),
                Key::Code(code) => {
                    let files = files.iter().flatten().take_while(|_| wanted());
                    password_by_code(files, code, world)?
                }
                Key::CodeFor(bytes, code) => password_from(bytes, code, world)?,
            };
            let (at, opened) = match picked {
                Some(picked) => {
                    let (n, copy, file) = picked?;
                    (n, self.desk.open_file(copy, &file, &password, world)?)
                }
                None => {
                    let copies = copies.iter().take_while(|_| wanted());
                    self.desk.open_first(copies, &password, world)?
                }
            };
            Ok((Box::new(opened), at, password))
        })
    }
}

pub struct DraftLane<'a> {
    drafts: DraftBox<'a>,
    memory: u64,
}

impl<'a> DraftLane<'a> {
    fn load(&mut self, with: Lent<(Session, Zeroizing<String>)>, now: i64) -> Option<Done> {
        let world = &mut World {
            physical_memory: self.memory,
            now,
            rng: &mut SystemRandom,
        };
        // One that could not be written is to be offered as well.
        self.drafts.retry();
        let others = match self.drafts.read() {
            Ok(read) => {
                with.with(|(session, password)| self.drafts.open(read, session, password, world))?
            }
            Err(e) => Err(e),
        };
        let (session, _) = with.take()?;
        Some(Done::Drafts(Box::new(session), others))
    }

    pub fn new(files: Files<'a>, memory: u64) -> Self {
        Self {
            drafts: DraftBox::new(files),
            memory,
        }
    }

    pub fn run(&mut self, job: DraftJob, now: i64) -> Option<Done> {
        match job {
            DraftJob::Load(with) => Some(self.load(with, now).unwrap_or(Done::Dropped)),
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
            DraftJob::Lock => {
                self.drafts.lock();
                None
            }
            DraftJob::Retry => Some(Done::DraftsWritten(self.drafts.retry())),
        }
    }
}

pub fn second(disk: &dyn Disk, layout: Layout, now: i64) -> Done {
    Done::Second(Files::new(disk, layout).sync_current_to_second(now))
}

pub fn outside(disk: &dyn Disk, job: OutsideJob) -> Done {
    match job {
        OutsideJob::CheckSecond(path) => {
            // A drive can be offline when selected. Every sync still checks
            // the directory again before reading or creating any children.
            Done::CheckedSecond(match disk.check_location(&path) {
                Err(e @ (DiskError::Redirected | DiskError::AlreadyExists)) => Err(e),
                _ => Ok(path),
            })
        }
        OutsideJob::Read(what, path) => {
            let read = || {
                let file = File::open(&path).ok()?;
                let size = file.metadata().ok().filter(|m| m.is_file())?.len();
                let mut bytes = Zeroizing::new(Vec::new());
                // It may still grow.
                let all = usize::try_from(size.min(MAX_FILE)).ok()? + 1;
                bytes.try_reserve_exact(all).ok()?;
                file.take(MAX_FILE + 1).read_to_end(&mut bytes).ok()?;
                (bytes.len() as u64 <= MAX_FILE).then_some(bytes)
            };
            let bytes = read();
            Done::Read(what, path, bytes)
        }
        OutsideJob::Write(path, bytes) => {
            let bytes = bytes.take();
            Done::Written(bytes.is_some_and(|b| write(&path, &b).is_ok()))
        }
    }
}

/// Leaves the file that was there as it is until the new one is complete.
fn write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    // One that could not be removed must not be in the way for ever.
    let mut tries = (0..100).map(|n| {
        let mut tmp = path.as_os_str().to_owned();
        tmp.push(format!(".{}-{n}.partial", std::process::id()));
        File::create_new(&tmp).map(|file| (file, tmp))
    });
    let taken = |e: &io::Error| e.kind() == io::ErrorKind::AlreadyExists;
    let made = tries.find(|t| !t.as_ref().is_err_and(taken));
    let (mut file, tmp) = made.unwrap_or(Err(io::ErrorKind::AlreadyExists.into()))?;
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    let done = written.and_then(|()| std::fs::rename(&tmp, path));
    done.inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}
