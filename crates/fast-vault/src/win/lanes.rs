//! The threads that do the slow work.

use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread;

use vault_store::Store;
use vault_store::disk::Disk;
use vault_store::names::Layout;
use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
use windows::Win32::UI::WindowsAndMessaging::PostMessageW;
use zeroize::Zeroizing;

use super::asks::Printer;
use super::seconds;
use crate::lanes::{Done, DraftLane, FileLane, Job, OutsideJob, outside, second};
use crate::lent::Lent;

type Answer = (u32, Done);

/// A page with a recovery code.
pub struct Paper {
    pub printer: Printer,
    pub about: Vec<String>,
    pub code: Lent<Zeroizing<String>>,
}

/// For the lane that deals with other people's drives and printers.
enum Errand {
    Files(OutsideJob),
    Print(Paper),
}

pub struct Lanes {
    files: Sender<(u32, crate::lanes::FileJob)>,
    drafts: Sender<(u32, crate::lanes::DraftJob)>,
    second: Sender<(u32, Layout)>,
    errands: Sender<(u32, Errand)>,
    pub answers: Receiver<Answer>,
}

/// Tells the window about answers. Handles are plain numbers to other
/// threads, and posting to one is allowed.
#[derive(Clone)]
struct Back {
    window: isize,
    message: u32,
    answers: Sender<Answer>,
}

impl Back {
    fn send(&self, answer: Answer) {
        // If the window has gone, nobody waits.
        if self.answers.send(answer).is_err() {
            return;
        }
        let window = HWND(self.window as *mut _);
        // SAFETY: no pointers are passed; a window that has gone is an error.
        let _ = unsafe { PostMessageW(Some(window), self.message, WPARAM(0), LPARAM(0)) };
    }
}

/// A thread that does one job after the other.
fn lane<J: Send + 'static>(
    back: Back,
    mut run: impl FnMut(J) -> Option<Done> + Send + 'static,
) -> Sender<(u32, J)> {
    let (sender, jobs) = channel::<(u32, J)>();
    thread::spawn(move || {
        for (epoch, job) in jobs {
            if let Some(done) = run(job) {
                back.send((epoch, done));
            }
        }
    });
    sender
}

impl Lanes {
    /// `message` is posted to the window whenever there is an answer.
    pub fn new(
        window: HWND,
        message: u32,
        disk: &'static dyn Disk,
        layout: Layout,
        memory: u64,
    ) -> Self {
        let (answers, receiver) = channel();
        let back = Back {
            window: window.0 as isize,
            message,
            answers,
        };
        let mut files = FileLane::new(disk, layout.clone(), memory);
        let mut drafts = DraftLane::new(Store::new(disk, layout).files(), memory);
        Self {
            files: lane(back.clone(), move |job| files.run(job, seconds())),
            drafts: lane(back.clone(), move |job| drafts.run(job, seconds())),
            second: lane(back.clone(), move |layout| {
                Some(second(disk, layout, seconds()))
            }),
            errands: lane(back, |errand| {
                Some(match errand {
                    Errand::Files(job) => outside(job),
                    Errand::Print(p) => Done::Printed(p.printer.print(&p.about, &p.code)),
                })
            }),
            answers: receiver,
        }
    }

    pub fn send(&self, epoch: u32, job: Job) {
        // The threads last as long as the program.
        let _ = match job {
            Job::File(job) => self.files.send((epoch, job)).is_ok(),
            Job::Draft(job) => self.drafts.send((epoch, job)).is_ok(),
            Job::Second(layout) => self.second.send((epoch, layout)).is_ok(),
            Job::Outside(job) => self.errands.send((epoch, Errand::Files(job))).is_ok(),
        };
    }

    pub fn print(&self, paper: Paper) {
        let _ = self.errands.send((0, Errand::Print(paper)));
    }
}
