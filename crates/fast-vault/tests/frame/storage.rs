//! A write refused in the editor, a recorded but refused swap, and a
//! restart after the move but before the record was completed.

use fast_vault::app::Alert;
use fast_vault::form::Part;
use fast_vault::pages::{alerts, parts};
use vault_store::Store;
use vault_store::files::{Action, Startup};
use vault_win::disk::WinDisk;
use windows::Win32::Storage::FileSystem::FILE_SHARE_READ;

use super::*;

const REVISED: &str = "已更新的伺服器";

fn startup(layout: &Layout) -> Startup {
    let disk = WinDisk::new(layout.root.clone());
    Store::new(&disk, layout.clone()).startup().unwrap()
}

fn same_file(left: &Path, right: &Path) {
    assert!(fs::read(left).unwrap() == fs::read(right).unwrap());
}

fn recorded_swap(layout: &Layout, source: &Path) -> PathBuf {
    let hwnd = open(&layout.root);
    edit_entry(hwnd);
    key(VK_A, true);
    write(REVISED);
    wait(|a| a.typed(Slot::Title) == REVISED);

    // The read-only fixture cannot be replaced. Keep the record open for
    // reading without FILE_SHARE_DELETE so it cannot be replaced either.
    let held = fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ.0)
        .open(layout.state())
        .unwrap();
    key(VK_S, true);
    wait(|a| a.busy.is_none() && a.problem.is_some());
    assert!(
        look(|a| matches!(a.page, Page::Edit(_))
            && a.typed(Slot::Title) == REVISED
            && a.typed(Slot::Secret) == SECRET
            && parts(a)
                .iter()
                .any(|part| matches!(part, Part::Card(card, _)
            if card.reason.contains("沒有儲存，內容還在畫面上"))))
            == Some(true)
    );
    same_file(&layout.main(), &source.join("vault.kdbx"));
    same_file(&layout.state(), &source.join("state"));
    assert_eq!(startup(layout).action, Action::Open);
    drop(held);

    // Retrying the still-open edit can now record the new file on disk.
    key(VK_S, true);
    wait(|a| a.busy.is_none() && matches!(a.page, Page::Entry));
    assert!(
        look(|a| a.state.refused
            && !a.state.settled
            && alerts(a)
                .iter()
                .any(|(which, text)| *which == Alert::Waiting
                    && text.contains("Windows 不讓它換上正式檔")))
            == Some(true)
    );
    close(hwnd);
    same_file(&layout.main(), &source.join("vault.kdbx"));
    let pending = startup(layout);
    assert_eq!(pending.action, Action::Swap);
    assert_eq!(pending.pending.len(), 1);
    pending.pending[0].path.clone()
}

fn advice(layout: &Layout, pending: &Path) {
    assert_eq!(startup(layout).action, Action::FinishRecord);
    let hwnd = open(&layout.root);
    wait(|a| {
        matches!(
            a.screen,
            Screen::Gate {
                candidate: None,
                ..
            }
        ) && a.busy.is_none()
    });
    assert!(
        look(|a| {
            let shown = parts(a);
            a.session.is_none()
                && a.typed(Slot::Password).is_empty()
                && shown.iter().any(|part| {
                    matches!(part, Part::Card(card, _)
                if card.reason.contains("vault.kdbx")
                    && card.reason.contains("取消「唯讀」")
                    && card.reason.contains("讀寫權限")
                    && card.reason.contains("再解鎖一次")
                    && !card.reason.contains("已處理副本選擇"))
                })
                && shown.iter().any(|part| {
                    matches!(part, Part::Text(text, _, _)
                if text.contains("正式檔與存檔紀錄還沒核對完成"))
                })
        }) == Some(true)
    );
    close(hwnd);
    assert_eq!(startup(layout).action, Action::FinishRecord);
    same_file(&layout.main(), pending);
}

pub(super) fn refusal(root: &Path, source: &Path) -> Observation {
    let layout = fixture(
        root,
        &source.join("vault.kdbx"),
        &source.join("state"),
        true,
    );
    let pending = recorded_swap(&layout, source);

    // Reproduce both post-move starts in fresh directories, never changing
    // file attributes on any existing file. Use the exact same ciphertext.
    let denied = root.join("denied");
    fs::create_dir(&denied).unwrap();
    advice(&fixture(&denied, &pending, &layout.state(), true), &pending);
    let writable = root.join("writable");
    fs::create_dir(&writable).unwrap();
    let retry = fixture(&writable, &pending, &layout.state(), false);
    assert_eq!(startup(&retry).action, Action::FinishRecord);
    let hwnd = open(&retry.root);
    assert!(look(|a| a.state.settled && a.session.is_some() && a.lines.0.len() == 1) == Some(true));
    key(VK_DOWN, false);
    key(VK_E, true);
    wait(|a| a.editing() == Some(Slot::Title));
    assert!(
        look(|a| a.typed(Slot::Title) == REVISED && a.typed(Slot::Secret) == SECRET) == Some(true)
    );
    close(hwnd);
    assert_eq!(startup(&retry).action, Action::Open);
    same_file(&retry.main(), &pending);
    Ok("failed edit retained, refused swap recorded, advice and writable restart checked".into())
}
