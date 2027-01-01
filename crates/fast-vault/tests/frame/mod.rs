//! One-use Windows runner only. Keep the original pictures and log test
//! independent of this run and of every newly created copy.

use std::fs;
use std::io::Write;
use std::os::windows::fs::OpenOptionsExt;
use std::panic::{catch_unwind, resume_unwind};

use vault_store::names::Layout;
use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_READONLY;
use windows::Win32::UI::Controls::EM_CANUNDO;

use super::*;

mod clipboard;
mod idle;
mod screen;
mod second;
mod storage;

const BRANCH: &str = "codex/18-windows-acceptance";

fn hosted() -> bool {
    let is = |name: &str, value: &str| std::env::var(name).as_deref() == Ok(value);
    is("GITHUB_ACTIONS", "true")
        && is("RUNNER_ENVIRONMENT", "github-hosted")
        && is("RUNNER_OS", "Windows")
        && is("GITHUB_REPOSITORY", "cct08311github/fast-vault")
        && is("GITHUB_JOB", "windows")
        && (is("GITHUB_REF_NAME", BRANCH) || is("GITHUB_HEAD_REF", BRANCH))
        && !under_wine()
}

/// The standard test harness captures println! on success. Keep omissions
/// visible even when the other tests pass. Never log a clipboard or field.
fn report(name: &str, status: &str, detail: &str) {
    writeln!(std::io::stdout().lock(), "frame {name} {status} {detail}").unwrap();
}

type Observation = Result<String, &'static str>;
type Check = fn(&Path, &Path) -> Observation;

pub(super) fn run(base: &Path, source: &Path) {
    let checks: [(&str, Check); 7] = [
        ("clipboard-lock", clipboard::lock),
        ("clipboard-timeout", clipboard::timeout),
        ("clipboard-replacement", clipboard::replacement),
        ("read-only-and-failed-save", storage::refusal),
        ("second-local-folder", second::automatic),
        ("idle-one-minute", idle::measure),
        // No more desktop interaction after this check.
        ("Windows-screen-lock", screen::measure),
    ];
    for name in ["clipboard-history", "RDP-disconnect"] {
        report(name, "UNVERIFIED", "not exercised by this test");
    }
    let eligible = hosted();
    for (index, (name, test)) in checks.iter().enumerate() {
        if !eligible {
            report(name, "UNVERIFIED", "outside the designated Windows job");
            continue;
        }
        let dir = base.join(format!(
            "{name}-{}-{}",
            std::process::id(),
            vault_win::idle::now()
        ));
        match catch_unwind(|| {
            fs::create_dir(&dir).unwrap();
            test(&dir, source)
        }) {
            Ok(Ok(detail)) => report(name, "PASS", &detail),
            Ok(Err(why)) => report(name, "UNVERIFIED", why),
            Err(panic) => {
                report(name, "FAIL", "assertion or setup failed");
                for (skipped, _) in &checks[index + 1..] {
                    report(skipped, "UNVERIFIED", "earlier window check failed");
                }
                resume_unwind(panic);
            }
        }
    }
}

/// Only a new encrypted vault and its matching state. In particular, do
/// not carry over drafts, damaged copies or settings from the picture test.
fn fixture(root: &Path, main: &Path, state: &Path, read_only: bool) -> Layout {
    let layout = Layout {
        root: root.to_owned(),
        second: None,
    };
    let mut options = fs::OpenOptions::new();
    if read_only {
        options.attributes(FILE_ATTRIBUTE_READONLY.0);
    }
    options
        .write(true)
        .create_new(true)
        .open(layout.main())
        .unwrap()
        .write_all(&fs::read(main).unwrap())
        .unwrap();
    assert_eq!(
        fs::metadata(layout.main())
            .unwrap()
            .permissions()
            .readonly(),
        read_only
    );
    fs::write(layout.state(), fs::read(state).unwrap()).unwrap();
    layout
}

fn show(root: &Path) -> HWND {
    let hwnd = create(root.into()).unwrap();
    // SAFETY: this thread owns the newly created test window.
    unsafe {
        let _ = ShowWindow(hwnd, SW_SHOW);
        let _ = SetFocus(Some(hwnd));
    }
    wait(|a| matches!(a.screen, Screen::Gate { choose: false, .. }) && a.busy.is_none());
    hwnd
}

fn unlock(hwnd: HWND) {
    assert!(focused() == hwnd);
    write(ONE);
    key(VK_RETURN, false);
    wait(|a| a.busy.is_none() && (a.session.is_some() || a.problem.is_some()));
}

fn open(root: &Path) -> HWND {
    let hwnd = show(root);
    unlock(hwnd);
    hwnd
}

fn start(root: &Path, source: &Path, settings: &str) -> HWND {
    fixture(
        root,
        &source.join("vault.kdbx"),
        &source.join("state"),
        false,
    );
    fs::write(root.join("settings.txt"), settings).unwrap();
    let hwnd = open(root);
    assert!(look(|a| a.session.is_some() && a.lines.0.len() == 1) == Some(true));
    hwnd
}

fn wait(ready: impl Fn(&App) -> bool) {
    let since = Instant::now();
    while look(&ready) != Some(true) {
        assert!(
            since.elapsed() < Duration::from_secs(30),
            "window did not reach the expected state"
        );
        pump();
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn search(hwnd: HWND) -> HWND {
    key(VK_F, true);
    write("伺服");
    wait(|a| a.typed(Slot::Search) == "伺服" && a.lines.0.len() == 1);
    let edit = focused();
    // SAFETY: the test and both controls live on this thread.
    unsafe {
        assert!(IsChild(hwnd, edit).as_bool());
        assert!(IsWindowVisible(edit).as_bool());
        assert!(GetWindowTextLengthW(edit) > 0);
    }
    edit
}

fn edit_entry(hwnd: HWND) -> HWND {
    let edit = search(hwnd);
    key(VK_DOWN, false);
    key(VK_E, true);
    wait(|a| a.editing() == Some(Slot::Title));
    assert!(focused() == edit);
    assert!(
        look(|a| a.typed(Slot::Title) == TITLE
            && a.typed(Slot::Secret) == SECRET
            && !a.typed(Slot::User).is_empty()
            && !a.typed(Slot::Search).is_empty())
            == Some(true)
    );
    edit
}

fn locked(hwnd: HWND, edit: HWND) {
    cleared();
    key(VK_F, true);
    assert!(
        focused() == hwnd && look(|a| a.editing().is_none() && a.session.is_none()) == Some(true)
    );
    hidden(hwnd, edit);
}

fn cleared() {
    assert!(
        look(|a| a.session.is_none()
            && a.vault().is_none()
            && a.inputs.values().all(|input| input.text.is_empty())
            && a.lines.0.is_empty()
            && a.selected().is_none()
            && a.reveal().is_none()
            && a.clip_until().is_none()
            && a.menu.is_none()
            && !a.searching
            && matches!(a.page, Page::Entry))
            == Some(true)
    );
    wait(|a| {
        matches!(
            a.screen,
            Screen::Gate {
                candidate: None,
                ..
            }
        )
    });
}

fn hidden(hwnd: HWND, edit: HWND) {
    // SAFETY: inspect only the previously populated control of this window.
    unsafe {
        assert!(IsChild(hwnd, edit).as_bool());
        assert!(!IsWindowVisible(edit).as_bool());
        assert_eq!(GetWindowTextLengthW(edit), 0);
        assert_eq!(SendMessageW(edit, EM_CANUNDO, None, None).0, 0);
    }
}
