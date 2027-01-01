//! What a user does, from the first start on.

mod common;

use std::path::PathBuf;

use common::{ONE, SECRET, Stage, TWO, layout};
use fast_ui::input::Key;
use fast_ui::theme::{DARK, LIGHT};
use fast_vault::app::{Act, Alert, At, Browse, Field, Page, Reveal, Screen, Slot, Want};
use fast_vault::form::Kind;
use vault_core::kdbx::Locked;
use vault_core::kdf::CompositeKey;
use vault_core::random::SystemRandom;
use vault_store::disk::Disk;
use vault_store::fake::FakeDisk;
use zeroize::Zeroizing;

#[test]
fn from_the_first_start_to_a_copied_password() {
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.fill(Slot::New, "short");
    s.key(Key::Enter);
    s.sees("至少要 8 個字");
    let code = s.make_vault(ONE);
    assert_eq!(code.len(), 44);
    s.add("檔案伺服器", "svc_backup", SECRET);
    s.add("路由器", "admin", "other-Pw-1");
    assert_eq!(s.app.lines.0.len(), 2);

    // The secret is on show from one press to the next.
    s.app.search();
    s.type_into(Slot::Search, "SVC_");
    assert_eq!(s.app.lines.0.len(), 1);
    s.key(Key::Down);
    assert_eq!(s.secret_of_selected(), SECRET);
    assert!(!s.words().contains(SECRET));
    s.click(Act::ShowField(Field::Secret));
    assert!(s.words().contains(SECRET));
    s.click(Act::ShowField(Field::Secret));
    assert!(!s.words().contains(SECRET));

    // Copied, and taken back in time.
    s.wants.clear();
    assert!(s.app.chord('C', false));
    s.settle();
    assert!(matches!(s.wants.as_slice(), [Want::Copy(v)] if **v == *SECRET));
    s.pass(15);
    assert_eq!(s.wants.len(), 1);
    s.pass(10);
    assert!(matches!(s.wants.as_slice(), [_, Want::ClearCopy]));

    // Locked after five minutes without anyone.
    s.now.idle = Some(300_000);
    s.settle();
    assert!(s.app.session.is_none() && s.app.lines.0.is_empty());
    assert!(!s.words().contains("檔案伺服器"));
    s.now.idle = Some(0);
    s.unlock(TWO);
    s.sees("主密碼不對");
    s.unlock(ONE);
    assert_eq!(s.app.lines.0.len(), 2);
}

#[test]
fn an_edit_cut_off_by_locking_comes_back() {
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.make_vault(ONE);
    s.add("a", "u", "old-Pw-1");
    s.act(Act::Edit);
    s.fill(Slot::Secret, SECRET);
    // Neither a click on the list nor Escape throws it away.
    s.key(Key::Escape);
    let list = s.app.list.rect();
    s.click_at(list.x + 5.0, list.y + 5.0);
    assert!(matches!(s.app.page, Page::Edit(_)));
    s.lock();
    s.unlock(ONE);
    assert!(matches!(s.app.page, Page::Drafts));
    s.sees("和現在不同的欄位：密碼");
    s.click(Act::DraftApply(0));
    assert_eq!(s.app.typed(Slot::Secret), SECRET);
    s.click(Act::Save);
    assert!(matches!(s.app.page, Page::Entry));
    assert_eq!(s.secret_of_selected(), SECRET);
    s.lock();
    s.unlock(ONE);
    assert!(matches!(s.app.page, Page::Entry));
    assert!(
        !fast_vault::pages::alerts(&s.app)
            .iter()
            .any(|a| a.0 == Alert::Drafts)
    );

    // An editor in which nothing was changed leaves no draft.
    s.app.key(Key::Down, false);
    s.act(Act::Edit);
    s.lock();
    s.unlock(ONE);
    assert!(matches!(s.app.page, Page::Entry));
}

#[test]
fn quitting_waits_for_the_new_edit_even_when_an_older_retry_succeeded() {
    use fast_vault::lanes::Done;

    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.make_vault(ONE);
    s.act(Act::NewEntry);
    s.fill(Slot::Title, "earlier edit");
    disk.set_full(true);
    s.lock();
    assert!(!s.app.drafts_written);
    disk.set_full(false);
    s.unlock(ONE);
    s.act(Act::NewEntry);
    s.fill(Slot::Title, "later edit");

    // The retry succeeded but its answer is still on the way.
    s.now.ms += 10_000;
    s.app.begin(s.now);
    s.app.tick();
    s.work();
    assert!(matches!(
        s.answers.front(),
        Some((_, Done::DraftsWritten(true)))
    ));
    disk.set_full(true);
    s.app.quit();
    s.settle();
    assert!(!s.app.drafts_written);
    assert!(!s.wants.iter().any(|w| matches!(w, Want::Quit)));
    s.sees("還不能結束");

    disk.set_full(false);
    s.pass(10);
    assert!(s.wants.iter().any(|w| matches!(w, Want::Quit)));
    let mut reopened = Stage::new(&disk);
    reopened.unlock(ONE);
    let session = reopened.app.session.as_ref().unwrap();
    assert_eq!(session.drafts().count(), 2);
    assert!(session.drafts().any(|(_, draft)| {
        draft
            .fields
            .iter()
            .any(|field| field.name == "Title" && field.value.as_str() == "later edit")
    }));
}

#[test]
fn a_draft_that_cannot_be_built_stops_the_first_quit_and_shows_why() {
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.make_vault(ONE);
    s.act(Act::NewEntry);
    s.fill(Slot::Title, "unfinished");
    // A draft cannot contain an entry and a group with the same id.
    let Page::Edit(editor) = &mut s.app.page else {
        panic!("not editing")
    };
    editor.entry = editor.group;
    s.app.quit();
    s.settle();
    assert!(s.app.vault().is_none());
    assert!(!s.app.is_quitting());
    assert!(!s.wants.iter().any(|w| matches!(w, Want::Quit)));
    s.sees("編輯中的內容沒能存成草稿");
    s.app.quit();
    s.settle();
    assert!(s.wants.iter().any(|w| matches!(w, Want::Quit)));
}

#[test]
fn a_late_failed_retry_respects_an_explicit_decision_to_discard() {
    use fast_vault::lanes::Done;

    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.make_vault(ONE);
    s.act(Act::NewEntry);
    s.fill(Slot::Title, "unfinished");
    disk.set_full(true);
    s.app.quit();
    s.settle();
    s.sees("還不能結束");
    s.now.ms += 10_000;
    s.app.begin(s.now);
    s.app.tick();
    s.work();
    assert!(matches!(
        s.answers.front(),
        Some((_, Done::DraftsWritten(false)))
    ));
    s.app.act(Act::DropDrafts);
    assert!(!s.app.take_wants().iter().any(|w| matches!(w, Want::Quit)));
    s.settle();
    assert!(!s.app.drafts_written);
    assert!(s.wants.iter().any(|w| matches!(w, Want::Quit)));
}

#[test]
fn an_answer_that_comes_after_locking_opens_nothing() {
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.make_vault(ONE);
    s.lock();
    s.type_into(Slot::Password, ONE);
    s.app.key(Key::Enter, false);
    for _ in 0..2 {
        s.work();
        let late: Vec<_> = s.answers.drain(..).collect();
        assert!(!late.is_empty());
        s.app.lock();
        for (epoch, done) in late {
            s.app.done(epoch, done);
        }
        assert!(s.app.session.is_none());
        s.settle();
        assert!(matches!(s.app.screen, Screen::Gate { .. }));
        s.type_into(Slot::Password, ONE);
        s.app.key(Key::Enter, false);
    }
    s.settle();
    assert!(s.app.session.is_some());
}

#[test]
fn the_recovery_code_leads_to_a_new_password() {
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    let code = s.make_vault(ONE);
    s.add("a", "u", SECRET);
    s.lock();
    s.click(Act::WithCode);
    s.fill(Slot::Password, &code.to_lowercase());
    s.click(Act::Unlock);
    assert!(
        matches!(s.app.page, Page::Password { forced: true }),
        "{}",
        s.words()
    );
    // Nothing else can be done before.
    s.key(Key::Escape);
    s.app.chord('N', false);
    assert!(matches!(s.app.page, Page::Password { forced: true }));
    s.fill(Slot::New, TWO);
    s.fill(Slot::Again, TWO);
    s.click(Act::NewPassword);
    s.confirm_code();
    s.lock();
    s.unlock(ONE);
    assert!(s.app.session.is_none());
    s.unlock(TWO);
    s.app.key(Key::Down, false);
    assert_eq!(s.secret_of_selected(), SECRET);

    // Giving up the old backups takes the present password.
    let old = |disk: &FakeDisk| {
        let files = disk.files().into_iter();
        let old = files.filter(|p| p.to_str().unwrap().contains("recovery-"));
        old.count()
    };
    assert_eq!(old(&disk), 2);
    s.act(Act::NewPassword);
    s.click(Act::ForgetOld);
    s.fill(Slot::Password, ONE);
    s.click(Act::ForgetOld);
    s.sees("主密碼不對");
    assert_eq!(old(&disk), 2);
    s.fill(Slot::Password, TWO);
    s.click(Act::ForgetOld);
    assert_eq!(old(&disk), 1);
}

#[test]
fn a_busy_staged_original_does_not_label_the_installed_copy_as_older() {
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.make_vault(ONE);
    let main = layout().main();
    let initial = disk.get(&main).unwrap();
    disk.set_busy(&main, true);
    s.add("current entry", "u", SECRET);
    disk.set_busy(&main, false);
    drop(s);
    let start = vault_store::Store::new(&disk, layout()).startup().unwrap();
    let revision = start.state.unwrap().current.unwrap().revision;
    let previous = layout()
        .root
        .join(vault_store::names::previous_name(revision).unwrap());
    let waiting = &start.pending[0].path;
    let newest = disk.get(waiting).unwrap();
    disk.put(&previous, &initial);
    disk.put(&main, &newest);
    disk.delete(waiting);
    disk.set_closed(&previous, true);
    let mut s = Stage::new(&disk);
    s.sees("部分存檔資料讀不到");
    s.sees("先開可讀的副本");
    assert!(!s.words().contains("較新的內容"));
    assert!(!s.words().contains("先開舊的"));
    disk.set_closed(&previous, false);
    s.click(Act::Look);
    s.unlock(ONE);
    s.sees("current entry");
    assert_eq!(disk.get(&main).unwrap(), newest);
}

#[test]
fn a_read_only_main_file_explains_how_to_finish_a_swap() {
    use vault_store::files::Action;

    let disk = FakeDisk::new();
    let main = layout().main();
    let mut s = Stage::new(&disk);
    s.make_vault(ONE);
    disk.set_busy(&main, true);
    s.add("current entry", "u", SECRET);
    drop(s);
    disk.set_busy(&main, false);

    // Restart after the move, before the record was updated.
    let startup = || vault_store::Store::new(&disk, layout()).startup().unwrap();
    disk.replace(&startup().pending[0].path, &main).unwrap();
    let newest = disk.get(&main).unwrap();
    disk.set_read_only(&main, true);
    let mut s = Stage::new(&disk);
    s.unlock(ONE);
    assert!(s.app.session.is_none());
    assert_eq!(startup().action, Action::FinishRecord);
    assert_eq!(disk.get(&main).unwrap(), newest);
    s.sees("vault.kdbx");
    s.sees("取消「唯讀」");
    s.sees("再解鎖一次");
    s.sees("正式檔與存檔紀錄還沒核對完成");
    assert!(!s.words().contains("已處理副本選擇"));
    s.sees("讀寫權限");
    assert!(!s.words().contains("正在等待換上正式檔"));

    disk.set_read_only(&main, false);
    s.unlock(ONE);
    s.sees("current entry");
    assert_eq!(startup().action, Action::Open);
    assert_eq!(disk.get(&main).unwrap(), newest);
}

#[test]
fn unread_newer_content_and_a_swapped_vault_are_not_passed_over() {
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.make_vault(ONE);
    let main = layout().main();
    let of_another_day = disk.get(&main).unwrap();
    disk.set_busy(&main, true);
    s.add("a", "u", SECRET);
    disk.set_busy(&main, false);
    let files = disk.files().into_iter();
    let mut waiting = files.filter(|p| p.to_str().unwrap().contains("vault.pending-"));
    let waiting = waiting.next().unwrap();
    disk.set_closed(&waiting, true);
    let mut s = Stage::new(&disk);
    s.sees("部分存檔資料讀不到");
    s.click(Act::Look);
    s.sees("部分存檔資料讀不到");
    disk.set_closed(&waiting, false);
    s.click(Act::Look);
    s.unlock(ONE);
    assert!(s.app.session.is_some());
    drop(s);

    let elsewhere = FakeDisk::new();
    let mut s = Stage::new(&elsewhere);
    s.make_vault(ONE);
    drop(s);
    elsewhere.put(&main, &of_another_day);
    let mut s = Stage::new(&elsewhere);
    if let Screen::Gate { choose: true, .. } = s.app.screen {
        s.click(Act::Pick(0));
    }
    s.unlock(ONE);
    s.sees("這不是這台電腦上次開啟的保險箱");
    s.click(Act::Enter);
    assert!(s.app.session.is_some());
}

#[test]
fn an_older_copy_requires_confirmation_when_a_newer_one_cannot_be_read() {
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.make_vault(ONE);
    s.lock();
    let Screen::Gate { copies, .. } = &mut s.app.screen else {
        panic!("locked")
    };
    let copies = std::sync::Arc::make_mut(copies);
    let mut unreadable = copies[0].clone();
    unreadable.place = vault_flow::Place::Pending;
    unreadable.head = Err(vault_core::error::Error::HeaderDamaged);
    copies.insert(0, unreadable);
    let before = disk.get(&layout().main());
    s.unlock(TWO);
    s.sees("部分副本讀不到");
    s.sees("主密碼可能不對");
    s.unlock(ONE);
    s.sees("有較新的副本讀不到");
    s.sees("用這一份");
    assert!(s.app.session.is_none());
    s.click(Act::Back);
    assert!(s.app.session.is_none());
    assert_eq!(disk.get(&layout().main()), before);
}

#[test]
fn picking_a_waiting_file_by_hand_does_not_imply_it_is_older() {
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.make_vault(ONE);
    s.lock();
    let Screen::Gate { copies, choose, .. } = &mut s.app.screen else {
        panic!("locked")
    };
    let copies = std::sync::Arc::make_mut(copies);
    let mut pending = copies[0].clone();
    pending.place = vault_flow::Place::Pending;
    pending.revision = Some(2);
    copies.push(pending);
    *choose = true;
    s.app.open();
    s.place();
    s.click(Act::Pick(1));
    s.unlock(ONE);
    s.sees("請確認選取的檔案");
    assert!(!s.words().contains("用舊的這份"));
    assert!(!s.words().contains("有較新的副本"));
    assert!(s.app.session.is_none());
}

#[test]
fn a_readable_pending_file_can_be_chosen_when_the_backups_are_busy() {
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.make_vault(ONE);
    disk.set_busy(&layout().main(), true);
    s.add("waiting", "user", SECRET);
    drop(s);
    disk.set_busy(&layout().main(), false);
    disk.delete(&layout().main());
    disk.delete(&layout().state());
    for path in disk.files() {
        if path.starts_with(layout().backups()) {
            disk.set_closed(&path, true);
        }
    }

    let mut s = Stage::new(&disk);
    s.sees("部分備份讀不到");
    s.sees("請選擇要打開哪一份");
    s.click(Act::Pick(0));
    s.unlock(ONE);
    assert!(s.app.session.is_some(), "{}", s.words());
    assert_eq!(s.app.lines.0.len(), 1);
    assert!(disk.get(&layout().main()).is_some());
}

#[test]
fn import_change_and_go_back() {
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.make_vault(ONE);
    let csv = "name,url,username,password\n甲,https://a.example,u1,p-Import-1\n乙,,u2,p-Import-2\n甲,https://a.example,u1,p-Import-1\n";
    let bytes = Zeroizing::new(csv.as_bytes().to_vec());
    s.app
        .take_in(Browse::Import, PathBuf::from("/x/瀏覽器.csv"), bytes);
    s.settle();
    s.sees("讀到 3 筆，會匯入 2 筆。");
    s.click(Act::ImportNow);
    assert_eq!(s.app.lines.0.len(), 2);

    s.app.key(Key::Down, false);
    s.act(Act::ToBin);
    assert_eq!(s.app.lines.0.len(), 1);
    s.act(Act::Copies);
    assert!(matches!(&s.app.page, Page::Backups(Some(c)) if c.len() >= 2));
    s.click(Act::Backup(1));
    s.sees("會變回舊的內容（1 個）");
    s.click(Act::Restore);
    assert_eq!(s.app.lines.0.len(), 2, "{}", s.words());
    s.lock();
    s.unlock(ONE);
    assert_eq!(s.app.lines.0.len(), 2);
    let v = s.app.vault().unwrap();
    for (title, name, pass, url) in [
        ("甲", "u1", "p-Import-1", "https://a.example"),
        ("乙", "u2", "p-Import-2", ""),
    ] {
        let e = v
            .entries()
            .into_iter()
            .find(|e| e.title.as_str() == title)
            .unwrap();
        for (field, expected) in [("UserName", name), ("Password", pass), ("URL", url)] {
            assert_eq!(v.field(&e.id, field).unwrap().as_str(), expected);
        }
    }
}

#[test]
fn holding_a_shortcut_never_repeats_an_app_action_or_steals_native_editing() {
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.make_vault(ONE);
    assert!(s.app.chord_key('N', false, false));
    s.settle();
    s.fill(Slot::Title, "sample");
    for letter in ['Z', 'V', 'X', 'C'] {
        assert!(!s.app.chord_key(letter, false, true));
    }
    for letter in ['N', 'S', 'L', 'F'] {
        assert!(s.app.chord_key(letter, false, true));
        s.settle();
        assert!(matches!(s.app.page, Page::Edit(_)));
        assert_eq!(s.app.typed(Slot::Title), "sample");
        assert!(s.app.lines.0.is_empty());
        assert!(s.app.question.is_none());
    }
    assert!(s.app.chord_key('S', false, false));
    s.settle();
    assert_eq!(s.app.lines.0.len(), 1);
}

#[test]
fn a_missing_notification_source_keeps_the_idle_lock_and_the_warning() {
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.make_vault(ONE);
    s.now.exposed = true;
    assert!(!s.app.begin(s.now));
    assert!(
        fast_vault::pages::alerts(&s.app)
            .iter()
            .any(|(a, _)| *a == Alert::Exposed)
    );
    s.now.idle = Some(s.app.settings.idle * 60_000);
    assert!(s.app.begin(s.now));
    s.settle();
    assert!(s.app.vault().is_none());
}

#[test]
fn restoring_without_writable_undo_backups_keeps_the_page_and_original_file() {
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.make_vault(ONE);
    s.add("first", "sample", SECRET);
    let original = disk.get(&layout().main()).unwrap();
    s.act(Act::Copies);
    s.click(Act::Backup(1));
    assert!(matches!(&s.app.page, Page::Other { .. }));
    // A read-only folder suffices when it already has a readable undo copy.
    // Keep that copy busy so restoring also needs to write a replacement.
    let undo = disk
        .files()
        .into_iter()
        .find(|p| p.starts_with(layout().backups()) && disk.get(p).as_ref() == Some(&original))
        .unwrap();
    disk.set_closed(&undo, true);
    disk.set_read_only(&layout().backups(), true);
    s.click(Act::Restore);
    s.sees("還原未完成");
    assert!(matches!(&s.app.page, Page::Other { .. }));
    assert_eq!(disk.get(&layout().main()).unwrap(), original);
    assert_eq!(s.app.lines.0.len(), 1);
    disk.set_read_only(&layout().backups(), false);
    disk.set_closed(&undo, false);
    s.click(Act::Restore);
    assert!(matches!(&s.app.page, Page::Entry));
    assert!(s.app.lines.0.is_empty());
}

#[test]
fn restore_lists_readable_backups_and_reports_a_missing_location_until_reconnected() {
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.make_vault(ONE);
    let other = PathBuf::from("/second");
    disk.put(&other.join("marker"), b"test marker");
    s.act(Act::PickSecond);
    s.app.picked(Browse::Second, other.clone());
    s.settle();
    disk.set_offline(&other, true);
    s.act(Act::Copies);
    s.sees("部分備份讀不到");
    assert!(matches!(&s.app.page, Page::Backups(Some(copies)) if !copies.is_empty()));
    s.click(Act::Later);
    disk.set_offline(&other, false);
    s.act(Act::Copies);
    assert!(!s.words().contains("部分備份讀不到"));
    let settings = s.app.settings.clone();
    drop(s);
    disk.set_offline(&other, true);
    disk.delete(&layout().main());
    for path in disk.files() {
        if path.starts_with(layout().backups()) {
            disk.delete(&path);
        }
    }
    let mut s = Stage::with_settings(&disk, settings);
    s.sees("重新連接第二個備份位置");
    s.sees("settings.txt");
    s.sees("不要建立新保險箱");
    s.click(Act::Look);
    assert!(matches!(s.app.screen, Screen::Stuck(_)));
    disk.set_offline(&other, false);
    s.click(Act::Look);
    s.sees("請選擇要打開哪一份");
}

#[test]
fn second_copy_mismatch_and_switch_to_an_offline_folder() {
    use fast_vault::lanes::{Done, second};
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.make_vault(ONE);
    s.add("demo", "test-user", "test-only-a");
    let other = PathBuf::from("/second");
    disk.put(&other.join("marker"), b"test marker");
    let mut active = layout();
    active.second = Some(other.clone());
    s.act(Act::PickSecond);
    s.app.picked(Browse::Second, other.clone());
    s.settle();
    assert_eq!(s.app.settings.second, Some(other.clone()));
    let copy = disk
        .files()
        .into_iter()
        .find(|p| p.starts_with(&other) && p.extension().is_some_and(|e| e == "kdbx"))
        .unwrap();
    disk.put(&copy, b"different synthetic copy");
    let files = vault_store::Files::new(&disk, active.clone());
    let count = files.sync_second(s.now.secs).unwrap();
    assert_eq!(count, 1);
    let lane = matches!(
        second(&disk, active.clone(), s.now.secs),
        Done::Second(Ok(Some(_)))
    );
    let before = s.app.state.second_ok;
    s.now.secs += 8;
    s.add("sample", "test-user", "test-only-b");
    let after = s.app.state.second_ok;
    assert_eq!(disk.get(&copy).unwrap(), b"different synthetic copy");
    assert!(!lane);
    assert_eq!(
        s.app.second_error,
        Some(vault_store::Error::SecondDiffers(1))
    );
    s.sees("同名檔案內容不同");
    assert_eq!(after, before);
    let main = layout().main();
    let current = disk.get(&main).unwrap();
    disk.put(&main, b"stale record");
    let done = second(&disk, active, s.now.secs);
    disk.put(&main, &current);
    s.app.done(0, done);
    s.place();
    s.sees("未完整同步");
    s.sees("至少有 1 個同名檔案內容不同");
    assert_eq!(s.app.state.second_ok, before);
    s.act(Act::PickSecond);
    let offline = PathBuf::from("/offline");
    disk.set_offline(&offline, true);
    s.app.picked(Browse::Second, offline);
    s.settle();
    assert!(s.app.second_error.is_some());
    assert!(s.app.state.second_ok.is_none());
}

#[test]
fn a_transfer_while_the_main_file_is_waiting_does_not_report_a_bad_destination() {
    use fast_vault::lanes::{Done, second};
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.make_vault(ONE);
    let other = PathBuf::from("/second");
    disk.put(&other.join("marker"), b"test marker");
    s.act(Act::PickSecond);
    s.app.picked(Browse::Second, other.clone());
    s.settle();
    let before = s.app.state.second_ok;
    assert!(before.is_some());
    s.now.secs += 40;
    disk.set_busy(&layout().main(), true);
    s.add("waiting", "user", SECRET);
    let mut active = layout();
    active.second = Some(other);
    let done = second(&disk, active, s.now.secs);
    assert!(matches!(done, Done::Second(Ok(None))));
    s.app.done(0, done);
    assert!(!s.app.state.settled);
    assert!(s.app.second_error.is_none());
    assert_eq!(s.app.state.second_ok, before);
}

#[test]
fn copying_only_older_backups_does_not_advance_the_success_time() {
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.make_vault(ONE);
    s.add("original", "user", SECRET);
    let dest = PathBuf::from("/second");
    disk.put(&dest.join("marker"), b"test marker");
    s.act(Act::PickSecond);
    s.app.picked(Browse::Second, dest);
    s.settle();
    let before = s.app.state.second_ok;
    assert!(before.is_some());

    s.now.secs += 60;
    disk.set_read_only(&layout().backups(), true);
    s.add("latest", "user", SECRET);
    assert!(s.app.state.backup_missing);
    assert!(s.app.second_error.is_some());
    assert_eq!(s.app.state.second_ok, before);

    disk.set_read_only(&layout().backups(), false);
    s.now.secs += 60;
    s.add("next", "user", SECRET);
    assert!(!s.app.state.backup_missing);
    assert!(s.app.second_error.is_none());
    assert_eq!(s.app.state.second_ok, Some(s.now.secs));
}

#[test]
fn a_redirected_destination_is_explained_without_discarding_the_previous_selection() {
    use fast_vault::lanes::Done;
    use vault_store::disk::DiskError;
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.make_vault(ONE);
    let good = PathBuf::from("/working");
    disk.put(&good.join("marker"), b"test marker");
    s.act(Act::PickSecond);
    s.app.picked(Browse::Second, good.clone());
    s.settle();
    let confirmed = s.app.state.second_ok;
    assert!(confirmed.is_some());
    s.act(Act::PickSecond);
    s.app.picked(Browse::Second, "/redirect".into());
    let (epoch, _) = s.app.take_jobs().pop().unwrap();
    s.app
        .done(epoch, Done::CheckedSecond(Err(DiskError::Redirected)));
    s.place();
    s.sees("請選擇實際資料夾");
    assert_eq!(s.app.settings.second.as_ref(), Some(&good));
    assert_eq!(s.app.state.second_ok, confirmed);
    let mut s = Stage::with_settings(&disk, s.app.settings.clone());
    s.unlock(ONE);
    s.app
        .done(0, Done::Second(Err(DiskError::Redirected.into())));
    s.place();
    s.sees("請選擇實際資料夾");
}

#[test]
fn a_late_backup_time_is_never_shown_for_a_different_destination() {
    use fast_vault::lanes::Done;

    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.make_vault(ONE);
    s.add("sample", "user", SECRET);
    let first = PathBuf::from("/online");
    disk.put(&first.join("marker"), b"test marker");
    s.act(Act::PickSecond);
    s.app.picked(Browse::Second, first);
    s.work();
    let (epoch, selected) = s.answers.pop_front().unwrap();
    assert!(matches!(selected, Done::CheckedSecond(Ok(_))));
    s.app.done(epoch, selected);
    s.work();
    while let Some((epoch, answer)) = s.answers.pop_front() {
        s.app.done(epoch, answer);
    }
    // The first copy succeeded and the file lane recorded it. Hold the reply.
    s.work();
    let (epoch, recorded) = s.answers.pop_front().unwrap();
    assert!(matches!(&recorded, Done::SecondRecorded(state) if state.second_ok.is_some()));
    let other = PathBuf::from("/offline");
    disk.set_offline(&other, true);
    s.app.act(Act::PickSecond);
    s.app.picked(Browse::Second, other.clone());
    s.work();
    // Deliver this choice ahead of other replies, including the held time.
    let at = s
        .answers
        .iter()
        .position(|(_, done)| matches!(done, Done::CheckedSecond(_)))
        .unwrap();
    let (request, selected) = s.answers.remove(at).unwrap();
    assert!(matches!(selected, Done::CheckedSecond(Ok(_))));
    s.app.done(request, selected);
    assert_eq!(s.app.settings.second.as_ref(), Some(&other));
    s.app.done(epoch, recorded);
    assert_eq!(s.app.state.second_ok, None);
    s.settle();
    assert!(s.app.second_error.is_some());
    assert_eq!(s.app.state.second_ok, None);

    disk.set_offline(&other, false);
    disk.put(&other.join("marker"), b"test marker");
    s.now.secs += 60;
    s.add("next", "user", SECRET);
    assert!(s.app.second_error.is_none());
    assert_eq!(s.app.state.second_ok, Some(s.now.secs));
}

#[test]
fn a_new_entry_goes_into_a_new_group() {
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.make_vault(ONE);
    s.act(Act::NewEntry);
    s.fill(Slot::Title, "x");
    s.fill(Slot::Secret, SECRET);
    s.click(Act::EditGroup);
    s.type_into(Slot::Menu, "伺服器");
    s.key(Key::Enter);
    assert!(matches!(s.app.page, Page::Edit(_)));
    assert_eq!(s.app.typed(Slot::Secret), SECRET);
    s.fill(Slot::CustomName, "PIN");
    s.key(Key::Enter);
    s.type_into(Slot::Custom(0), "0420");
    s.click(Act::Save);
    s.sees("伺服器");
    assert_eq!(s.app.value(Field::Custom(0)).unwrap().as_str(), "0420");
    // Enter adds a hidden field, the safer of the two.
    assert!(!s.words().contains("0420"));
}

/// Tab reaches everything and comes round again, on every page.
#[test]
fn the_keyboard_reaches_everything() {
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.make_vault(ONE);
    s.add("a", "u", SECRET);
    for page in [Act::Edit, Act::History, Act::Copies, Act::NewPassword] {
        s.act(page);
        let mut rounds = 0;
        for _ in 0..80 {
            s.app.key(Key::Tab, false);
            rounds += usize::from(s.app.editing() == Some(Slot::Search));
        }
        assert!(rounds >= 2, "{page:?}");
        for _ in 0..80 {
            s.app.key(Key::Tab, true);
        }
        s.app.page = Page::Entry;
        s.app.open();
    }
}

/// Pictures to look at: set FASTVAULT_PICTURES to a folder.
#[test]
fn pictures() {
    let Some(folder) = std::env::var_os("FASTVAULT_PICTURES").map(PathBuf::from) else {
        return;
    };
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    let shot = |s: &mut Stage, name: &str| {
        for (theme, kind) in [(LIGHT, "light"), (DARK, "dark")] {
            let svg = svg(&s.shapes(theme));
            std::fs::write(folder.join(format!("{name}-{kind}.svg")), svg).unwrap();
        }
    };
    shot(&mut s, "01-new");
    s.fill(Slot::New, "short");
    s.key(Key::Enter);
    shot(&mut s, "02-weak");
    s.fill(Slot::New, ONE);
    s.fill(Slot::Again, ONE);
    s.click(Act::Create);
    shot(&mut s, "03-code");
    s.confirm_code();
    shot(&mut s, "04-empty");
    let csv = "name,url,username,password,notes\n檔案伺服器,https://files.example,svc_backup,Pw-1-abc,備援主機在機房 B\n路由器,https://10.0.0.1,admin,Pw-2-abc,\n資料庫,,report_reader,Pw-3-abc,\n監控平台,https://mon.example,ops,Pw-4-abc,\n報表系統,https://bi.example,viewer,Pw-5-abc,\n郵件閘道,https://mail.example,postmaster,,\n報表系統,https://bi.example,viewer,Pw-5-abc,\n";
    let bytes = Zeroizing::new(csv.as_bytes().to_vec());
    s.app
        .take_in(Browse::Import, PathBuf::from("/x/瀏覽器.csv"), bytes);
    s.settle();
    shot(&mut s, "05-import");
    s.click(Act::ImportNow);
    s.app.key(Key::Down, false);
    s.app.key(Key::Down, false);
    s.settle();
    shot(&mut s, "06-entry");
    s.act(Act::Edit);
    s.fill(Slot::CustomName, "PIN");
    s.key(Key::Enter);
    s.type_into(Slot::Custom(0), "0420");
    s.fill(Slot::Title, "路由器（新）");
    shot(&mut s, "07-edit");
    s.click(Act::Save);
    shot(&mut s, "08-saved");
    s.act(Act::History);
    shot(&mut s, "09-history");
    s.app.act(Act::Version(0));
    shot(&mut s, "10-version");
    s.act(Act::Copies);
    shot(&mut s, "11-backups");
    s.click(Act::Backup(1));
    shot(&mut s, "12-restore");
    s.act(Act::Cancel);
    s.act(Act::NewPassword);
    shot(&mut s, "13-password");
    s.act(Act::Warning(Alert::NoSecond));
    shot(&mut s, "14-settings");
    s.act(Act::Later);
    s.act(Act::Menu);
    shot(&mut s, "15-menu");
    s.key(Key::Escape);
    s.act(Act::Edit);
    s.fill(Slot::Notes, "改到一半");
    s.lock();
    shot(&mut s, "16-locked");
    s.unlock(TWO);
    shot(&mut s, "17-wrong");
    s.unlock(ONE);
    shot(&mut s, "18-drafts");
    s.lock();
    s.click(Act::Copies);
    shot(&mut s, "19-choose");
}

fn svg(shapes: &[fast_ui::paint::Shape]) -> String {
    use fast_ui::paint::{Align, Font, Shape};
    use std::fmt::Write;
    let (w, h) = common::SIZE;
    let mut out = format!(r#"<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}">"#);
    let escape = |t: &str| t.replace('&', "&amp;").replace('<', "&lt;");
    let mut clips = 0;
    for shape in shapes {
        let _ = match shape {
            Shape::Fill {
                rect: r,
                radius,
                color,
            } => write!(
                out,
                r##"<rect x="{}" y="{}" width="{}" height="{}" rx="{radius}" fill="#{color:06x}"/>"##,
                r.x,
                r.y,
                r.w.max(0.0),
                r.h.max(0.0)
            ),
            Shape::Frame {
                rect,
                radius,
                color,
                width,
            } => {
                let r = rect.inset(width / 2.0);
                write!(
                    out,
                    r##"<rect x="{}" y="{}" width="{}" height="{}" rx="{radius}" fill="none" stroke="#{color:06x}" stroke-width="{width}"/>"##,
                    r.x,
                    r.y,
                    r.w.max(0.0),
                    r.h.max(0.0)
                )
            }
            Shape::Icon { x, y, icon, color } => {
                let mut d = String::new();
                for stroke in icon.strokes() {
                    for (n, p) in stroke.iter().enumerate() {
                        let _ = write!(
                            d,
                            "{}{} {}",
                            if n == 0 { 'M' } else { 'L' },
                            x + p.0,
                            y + p.1
                        );
                    }
                }
                for c in icon.circles() {
                    let _ = write!(
                        out,
                        r##"<circle cx="{}" cy="{}" r="{}" fill="none" stroke="#{color:06x}" stroke-width="1.5"/>"##,
                        x + c.0,
                        y + c.1,
                        c.2
                    );
                }
                write!(
                    out,
                    r##"<path d="{d}" fill="none" stroke="#{color:06x}" stroke-width="1.5" stroke-linecap="round"/>"##
                )
            }
            Shape::Text(t) => {
                let r = t.rect();
                let align = match t.align() {
                    Align::Start => "left",
                    Align::Center => "center",
                    _ => "right",
                };
                let family = if t.font() == Font::Mono {
                    "monospace"
                } else {
                    "sans-serif"
                };
                let weight = if t.font() == Font::Title { 600 } else { 400 };
                let (space, line) = if t.wraps() {
                    ("pre-wrap;overflow-wrap:anywhere", t.font().line())
                } else {
                    ("pre;text-overflow:ellipsis", r.h)
                };
                write!(
                    out,
                    r##"<foreignObject x="{}" y="{}" width="{}" height="{}"><div xmlns="http://www.w3.org/1999/xhtml" style="font:{weight} {}px/{line}px {family},'Noto Sans CJK TC';color:#{:06x};text-align:{align};white-space:{space};overflow:hidden">{}</div></foreignObject>"##,
                    r.x,
                    r.y,
                    r.w.max(0.0),
                    r.h.max(0.0),
                    t.font().size(),
                    t.color(),
                    escape(t.text())
                )
            }
            Shape::Clip(r) => {
                clips += 1;
                write!(
                    out,
                    r#"<clipPath id="c{clips}"><rect x="{}" y="{}" width="{}" height="{}"/></clipPath><g clip-path="url(#c{clips})">"#,
                    r.x,
                    r.y,
                    r.w.max(0.0),
                    r.h.max(0.0)
                )
            }
            Shape::Unclip => write!(out, "</g>"),
            _ => Ok(()),
        };
    }
    out + "</svg>"
}

/// A waiting candidate or a typed password is as good as an open vault.
#[test]
fn whoever_leaves_before_the_last_word_is_locked_out_too() {
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.make_vault(ONE);
    let old = disk.read(&layout().main(), 1 << 20).unwrap();
    s.add("a", "b", "c");
    s.lock();
    disk.put(&layout().main(), &old);
    s.act(Act::Look);
    s.unlock(ONE);
    let waiting = |s: &Stage| {
        matches!(
            &s.app.screen,
            Screen::Gate {
                candidate: Some(_),
                ..
            }
        )
    };
    assert!(waiting(&s), "{}", s.words());
    s.now.idle = Some(3_600_000);
    s.pass(5);
    assert!(!waiting(&s));
    s.now.idle = Some(0);
    s.type_into(Slot::Password, ONE);
    s.pass(3600);
    assert_eq!(s.app.typed(Slot::Password), "");
    assert!(s.app.session.is_none());
}

#[test]
fn locking_while_the_first_vault_is_made_stops_it() {
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.fill(Slot::New, ONE);
    s.fill(Slot::Again, ONE);
    s.app.act(Act::Create);
    s.work();
    s.app.lock();
    s.settle();
    assert!(s.app.session.is_none());
    assert!(matches!(s.app.screen, Screen::New));
    // Once more, with the job still waiting for its turn.
    s.fill(Slot::New, ONE);
    s.fill(Slot::Again, ONE);
    s.app.act(Act::Create);
    s.app.lock();
    s.settle();
    assert!(s.app.session.is_none());
    s.make_vault(ONE);
}

#[test]
fn a_change_that_was_not_saved_before_a_lock_is_told() {
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.make_vault(ONE);
    s.add("a", "b", "c");
    disk.set_full(true);
    s.app.act(Act::ToBin);
    s.app.quit();
    s.settle();
    s.sees("鎖定前最後一次變更沒有存入");
    // The display goes off, which locks again.
    s.app.lock();
    s.settle();
    s.sees("鎖定前最後一次變更沒有存入");
    assert!(!s.app.is_quitting());
    assert!(!s.wants.iter().any(|w| matches!(w, Want::Quit)));
    disk.set_full(false);
    s.unlock(ONE);
    assert_eq!(s.app.lines.0.len(), 1);
}

#[test]
fn what_refers_to_other_fields_is_copied_only_on_a_second_word() {
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.make_vault(ONE);
    let csv = "name,url,username,password\n甲,,u1,{REF:P@I:0123456789ABCDEF0123456789ABCDEF}\n";
    let bytes = Zeroizing::new(csv.as_bytes().to_vec());
    s.app
        .take_in(Browse::Import, PathBuf::from("/x/a.csv"), bytes);
    s.settle();
    s.click(Act::ImportNow);
    s.app.key(Key::Down, false);
    let copies = |s: &Stage| {
        s.wants
            .iter()
            .filter(|w| matches!(w, Want::Copy(_)))
            .count()
    };
    s.act(Act::CopyField(Field::Secret));
    assert_eq!(copies(&s), 0);
    s.sees("代換語法");
    s.act(Act::CopyField(Field::Secret));
    assert_eq!(copies(&s), 1);
}

#[test]
fn an_attachment_goes_to_the_entry_it_was_picked_for() {
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.make_vault(ONE);
    s.add("a", "u1", "Pw-1");
    s.add("b", "u2", "Pw-2");
    s.app.search();
    s.app.key(Key::Down, false);
    s.app.key(Key::Home, false);
    let asked = s.app.selected().unwrap();
    s.wants.clear();
    s.act(Act::Attach);
    assert!(matches!(s.wants.as_slice(), [Want::Browse(Browse::Attachment(id))] if *id == asked));
    // While the file is read, the arrow keys still work.
    s.app.key(Key::Down, false);
    let other = s.app.selected().unwrap();
    assert_ne!(asked, other);
    let bytes = Zeroizing::new(b"x".to_vec());
    let path = PathBuf::from("/x/att.bin");
    s.app.take_in(Browse::Attachment(asked), path, bytes);
    s.settle();
    let vault = s.app.vault().unwrap();
    assert_eq!(vault.attachment_names(&asked), ["att.bin"]);
    assert!(vault.attachment_names(&other).is_empty());

    // Locked while the window for picking was open: nothing is read.
    s.lock();
    let path = PathBuf::from("/x/att.bin");
    s.app.picked(Browse::Attachment(asked), path);
    assert!(s.app.busy.is_none());

    // Nor is one written that was asked for before a lock.
    s.unlock(ONE);
    let vault = s.app.vault().unwrap();
    assert_eq!(
        vault.attachment(&asked, "att.bin").unwrap().as_slice(),
        b"x"
    );
    assert!(vault.attachment(&other, "att.bin").is_none());
    s.app.search();
    while s.app.selected() != Some(asked) {
        s.app.key(Key::Down, false);
    }
    s.act(Act::SaveAttachment(0));
    let path = || PathBuf::from("/x/out.bin");
    s.lock();
    s.unlock(ONE);
    s.app.save_attachment(&asked, "att.bin", path());
    assert!(!s.app.is_waiting());
    while s.app.selected() != Some(asked) {
        s.app.key(Key::Down, false);
    }
    s.act(Act::SaveAttachment(0));
    s.app.save_attachment(&asked, "att.bin", path());
    assert!(s.app.is_waiting());
}

/// The list goes on showing a group until it is really in the bin.
#[test]
fn a_group_stays_on_show_until_it_is_gone() {
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.make_vault(ONE);
    s.act(Act::NewEntry);
    s.fill(Slot::Title, "x");
    s.click(Act::EditGroup);
    s.type_into(Slot::Menu, "伺服器");
    s.key(Key::Enter);
    s.click(Act::Save);
    let groups = s.app.vault().unwrap().groups();
    let id = groups.iter().find(|g| g.name == "伺服器").unwrap().id;
    s.app.group = Some(id);
    s.app.page = Page::Group(id);
    disk.set_full(true);
    s.act(Act::BinGroup);
    s.sees("沒有存入");
    assert_eq!(s.app.group, Some(id));
    disk.set_full(false);
    s.act(Act::BinGroup);
    assert_eq!(s.app.group, None);
    assert!(s.app.lines.0.is_empty());
}

#[test]
fn a_double_click_leaves_the_keyboard_in_the_search_box() {
    use fast_ui::input::Event;
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.make_vault(ONE);
    let search = &s.app.inputs[&Slot::Search];
    let (x, y) = (0..200u8)
        .map(|n| (100.0, f32::from(n)))
        .find(|(x, y)| search.over(*x, *y))
        .unwrap();
    s.click_at(x, y);
    s.view.mouse(&mut s.app, &Event::DoubleClick(x, y));
    assert_eq!(s.app.editing(), Some(Slot::Search));
}

#[test]
fn the_user_says_which_column_is_what() {
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.make_vault(ONE);
    let csv = "主機,誰,通行碼\n路由器,admin,Pw-1-abc\n交換器,ops,Pw-2-abc\n";
    let bytes = Zeroizing::new(csv.as_bytes().to_vec());
    let path = PathBuf::from("/x/a.csv");
    s.app.take_in(Browse::Import, path, bytes);
    s.settle();
    s.sees("認不出哪一欄是密碼");
    // Nothing of the first row is on show before the user says it holds names.
    assert!(!s.words().contains("通行碼"));
    assert!(s.app.form.button(Act::ImportNow).unwrap().disabled);
    s.click(Act::ImportHeader);
    s.sees("「通行碼」沒有對應");
    for (field, column) in [(0, "主機"), (1, "通行碼"), (2, "通行碼"), (1, "誰")] {
        s.click(Act::ImportColumn(field));
        s.type_into(Slot::Menu, column);
        s.key(Key::Enter);
        assert!(s.app.menu.is_none());
    }
    s.sees("帳號：誰");
    s.sees("密碼：通行碼");
    assert!(!s.words().contains("Pw-1-abc"));
    s.click(Act::ImportNow);
    assert_eq!(s.app.lines.0.len(), 2);
    s.app.search();
    s.type_into(Slot::Search, "路由器");
    s.key(Key::Down);
    assert_eq!(s.secret_of_selected(), "Pw-1-abc");
}

#[test]
fn no_key_leads_past_the_new_password() {
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    let code = s.make_vault(ONE);
    s.add("a", "u1", "Pw-1");
    s.add("b", "u2", "Pw-2");
    s.lock();
    s.click(Act::WithCode);
    s.fill(Slot::Password, &code);
    s.click(Act::Unlock);
    s.wants.clear();
    for shift in [true, false] {
        for _ in 0..12 {
            s.app.key(Key::Tab, shift);
            assert_eq!(s.app.at, At::Form);
            for letter in "BUCEN".chars() {
                s.app.chord(letter, false);
            }
        }
    }
    for act in [
        Act::Edit,
        Act::NewEntry,
        Act::ImportFile,
        Act::PickSecond,
        Act::Copies,
        Act::Menu,
        Act::CopyField(Field::Secret),
    ] {
        s.act(act);
    }
    s.settle();
    assert!(s.wants.is_empty() && s.app.menu.is_none());
    assert!(matches!(s.app.page, Page::Password { forced: true }));
    s.fill(Slot::New, TWO);
    s.click(Act::ShowTyped(Slot::New));
    s.sees(TWO);
    s.click(Act::CopyTyped(Slot::New));
    assert_eq!(copied(&s), [TWO]);
}

#[test]
fn tab_does_not_lead_out_of_an_unfinished_edit() {
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.make_vault(ONE);
    s.add("a", "u1", "Pw-1");
    s.add("b", "u2", "Pw-2");
    s.act(Act::Edit);
    s.fill(Slot::User, "changed");
    for _ in 0..40 {
        s.key(Key::Tab);
        assert_eq!(s.app.at, At::Form);
    }
    assert_eq!(s.app.typed(Slot::User), "changed");
}

#[test]
fn a_page_stays_until_its_change_is_saved() {
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.make_vault(ONE);
    // The code is on paper; confirming it can be tried again.
    s.act(Act::NewCode);
    s.app.act(Act::Warning(Alert::NoCode));
    s.settle();
    s.type_into(Slot::Password, ONE);
    s.click(Act::NewCode);
    let Page::Code(Some(code)) = &s.app.page else {
        panic!("{}", s.words());
    };
    let end = code.code[code.code.len() - 9..].to_owned();
    s.fill(Slot::CodeEnd, &end);
    disk.set_full(true);
    s.click(Act::ConfirmCode);
    s.sees("沒有存入");
    assert!(matches!(s.app.page, Page::Code(Some(_))));
    disk.set_full(false);
    s.click(Act::ConfirmCode);
    assert!(matches!(s.app.page, Page::Entry));
    assert_eq!(s.app.code_ok, Some(true));

    // An import that did not work neither closes nor says to delete the file.
    let csv = "name,username,password\n甲,u1,p-1\n";
    let bytes = Zeroizing::new(csv.as_bytes().to_vec());
    s.app.take_in(Browse::Import, "/x/a.csv".into(), bytes);
    s.settle();
    disk.set_full(true);
    s.click(Act::ImportNow);
    s.sees("沒有存入");
    assert!(matches!(s.app.page, Page::Import(_)));
    disk.set_full(false);
    s.click(Act::ImportNow);
    assert_eq!(s.app.lines.0.len(), 1);

    // The entry being edited does not end up in a group that is not there.
    s.app.key(Key::Down, false);
    s.act(Act::Edit);
    s.fill(Slot::User, "changed");
    disk.set_full(true);
    s.click(Act::EditGroup);
    s.type_into(Slot::Menu, "伺服器");
    s.key(Key::Enter);
    s.sees("沒有儲存");
    disk.set_full(false);
    s.click(Act::Save);
    assert!(matches!(s.app.page, Page::Entry), "{}", s.words());
}

#[test]
fn nothing_picked_before_a_lock_counts_after_it() {
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.make_vault(ONE);
    s.act(Act::PickSecond);
    s.lock();
    s.app.picked(Browse::Second, "/usb".into());
    assert!(s.app.layout.second.is_none());
    s.unlock(ONE);
    s.app.picked(Browse::Second, "/usb".into());
    assert!(s.app.layout.second.is_none());
    s.act(Act::PickSecond);
    s.app.picked(Browse::Second, "/usb".into());
    s.work();
    assert!(s.app.layout.second.is_none());
    s.app.lock();
    s.settle();
    assert!(s.app.layout.second.is_none());
    s.unlock(ONE);
    s.act(Act::PickSecond);
    s.app.picked(Browse::Second, "/usb".into());
    s.settle();
    assert!(s.app.layout.second.is_some());
}

#[test]
fn a_copy_that_fails_leaves_the_last_one_its_time() {
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.make_vault(ONE);
    s.add("a", "u", "Pw-1");
    s.act(Act::CopyField(Field::Secret));
    let until = s.app.clip_until();
    assert!(until.is_some());
    s.pass(5);
    for field in [Field::User, Field::Secret] {
        s.act(Act::CopyField(field));
        s.app.clipboard_failed(false);
        assert_eq!(s.app.clip_until(), until);
    }
}

#[test]
fn an_earlier_version_shows_its_own_fields() {
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.make_vault(ONE);
    s.act(Act::NewEntry);
    s.fill(Slot::Title, "x");
    for (n, (name, value)) in [("PIN", "0420"), ("PUK", "9999")].into_iter().enumerate() {
        s.fill(Slot::CustomName, name);
        s.click(Act::AddCustom);
        s.type_into(Slot::Custom(n), value);
    }
    s.click(Act::Save);
    // Taken away, but locked before it was saved.
    s.act(Act::Edit);
    s.act(Act::RemoveCustom(0));
    s.lock();
    s.unlock(ONE);
    s.sees("會移除的欄位：PIN");
    s.click(Act::DraftApply(0));
    s.click(Act::Save);
    let value = |s: &Stage, n| s.app.value(Field::Custom(n)).map(|v| v.to_string());
    assert_eq!(value(&s, 0).as_deref(), Some("9999"));
    assert_eq!(value(&s, 1), None);
    s.act(Act::History);
    s.act(Act::Version(0));
    assert_eq!(value(&s, 0).as_deref(), Some("0420"));
    assert_eq!(value(&s, 1).as_deref(), Some("9999"));
}

#[test]
fn what_cannot_be_typed_is_not_pasted() {
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.app.paste("\tone\r\ntwo\u{7}\n");
    assert_eq!(s.app.typed(Slot::New), "onetwo");
    // Not cut off either.
    s.app.paste(&"x".repeat(5000));
    assert_eq!(s.app.typed(Slot::New), "onetwo");
    s.sees("貼上的內容太長");
    // What can only not be seen may be meant.
    s.app.paste("three\u{200b}");
    assert_eq!(s.app.typed(Slot::New), "onetwothree\u{200b}");
    s.sees("已照原樣貼上");
    s.app.paste("four\u{200b}\nfive");
    s.sees("已經去掉；另有看不見的字元，照原樣貼上");
}

fn label<'s>(s: &'s Stage<'_>, act: Act) -> &'s str {
    &s.app.form.button(act).unwrap().label
}

/// Moves the selection of the list, as the arrow keys do.
fn in_list(s: &mut Stage, key: Key) {
    s.app.search();
    s.key(key);
}

fn copied<'s>(s: &'s Stage<'_>) -> Vec<&'s str> {
    let text = |w: &'s Want| match w {
        Want::Copy(t) => Some(t.as_str()),
        _ => None,
    };
    s.wants.iter().filter_map(text).collect()
}

fn cleared(s: &Stage) -> bool {
    s.wants.iter().any(|w| matches!(w, Want::ClearCopy))
}

#[test]
fn a_secret_stays_on_show_until_it_is_hidden() {
    use fast_ui::input::Event;
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.make_vault(ONE);
    s.add("a", "u", SECRET);
    let show = Act::ShowField(Field::Secret);
    assert_eq!(label(&s, show), "顯示");
    s.click(show);
    assert_eq!(label(&s, show), "隱藏");
    let r = s.app.form.button(show).unwrap().rect;
    for away in [
        Event::Move(r.x, r.bottom() + 40.0),
        Event::Leave,
        Event::CaptureLost,
        Event::Wheel(-1.0),
    ] {
        s.view.mouse(&mut s.app, &away);
        assert!(s.words().contains(SECRET), "{away:?}");
    }
    s.click(show);
    assert!(!s.words().contains(SECRET));
    assert_eq!(label(&s, show), "顯示");

    // The same with the keyboard, which the click has left on the button.
    s.key(Key::Space);
    assert!(s.words().contains(SECRET));
    s.key(Key::Enter);
    assert!(!s.words().contains(SECRET));
}

#[test]
fn a_secret_hides_by_itself_in_two_minutes() {
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.make_vault(ONE);
    s.add("a", "u", SECRET);
    s.click(Act::ShowField(Field::Secret));
    s.pass(115);
    s.now.ms += 4999;
    s.settle();
    s.app.tick();
    assert!(s.words().contains(SECRET));
    s.now.ms += 1;
    s.settle();
    assert!(s.app.tick());
    assert!(!s.words().contains(SECRET));
    assert_eq!(label(&s, Act::ShowField(Field::Secret)), "顯示");
}

#[test]
fn a_secret_on_show_does_not_outlast_what_it_belongs_to() {
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.make_vault(ONE);
    s.add("a", "u1", SECRET);
    s.add("b", "u2", "other-Pw-1");
    let show = Act::ShowField(Field::Secret);
    in_list(&mut s, Key::Home);
    s.click(show);
    assert!(s.words().contains(SECRET));

    // Another entry, and back.
    in_list(&mut s, Key::End);
    assert!(s.app.reveal().is_none());
    assert!(!s.words().contains("other-Pw-1"));
    in_list(&mut s, Key::Home);
    assert!(!s.words().contains(SECRET));

    // Another page.
    s.click(show);
    s.act(Act::Edit);
    s.act(Act::Cancel);
    assert!(s.app.reveal().is_none());

    s.click(show);
    s.lock();
    assert!(s.app.reveal().is_none());
    s.unlock(ONE);
    in_list(&mut s, Key::Home);
    assert!(!s.words().contains(SECRET));
}

#[test]
fn an_earlier_version_shows_and_copies_only_its_own_password() {
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.make_vault(ONE);
    s.add("a", "u", SECRET);
    s.act(Act::Edit);
    s.fill(Slot::Secret, "newer-Pw-2");
    s.click(Act::Save);
    let show = Act::ShowField(Field::Secret);
    s.click(show);
    s.sees("newer-Pw-2");
    s.act(Act::History);
    s.act(Act::Version(0));
    assert!(s.app.reveal().is_none());
    assert!(!s.words().contains(SECRET));
    s.click(show);
    s.sees(SECRET);
    s.wants.clear();
    s.click(Act::CopyField(Field::Secret));
    assert_eq!(copied(&s), [SECRET]);
    s.act(Act::Back);
    s.act(Act::Back);
    assert!(s.app.reveal().is_none());
    assert!(!s.words().contains("newer-Pw-2"));
}

#[test]
fn only_one_typed_secret_is_on_show_at_a_time() {
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.make_vault(ONE);
    s.act(Act::NewEntry);
    s.fill(Slot::Title, "x");
    s.fill(Slot::Secret, SECRET);
    s.fill(Slot::CustomName, "PIN");
    s.click(Act::AddSecret);
    s.type_into(Slot::Custom(0), "0420-pin");
    s.fill(Slot::CustomName, "PUK");
    s.click(Act::AddSecret);
    s.type_into(Slot::Custom(1), "9999-puk");

    s.click(Act::ShowTyped(Slot::Secret));
    s.sees(SECRET);
    // Typing on leaves it on show.
    s.fill(Slot::Secret, SECRET);
    s.sees(SECRET);
    s.click(Act::ShowTyped(Slot::Custom(0)));
    s.sees("0420-pin");
    assert!(!s.words().contains(SECRET));
    // The next field moves into the box of the one removed.
    s.click(Act::RemoveCustom(0));
    assert!(s.app.reveal().is_none());
    assert!(!s.words().contains("9999-puk"));

    s.wants.clear();
    s.click(Act::CopyTyped(Slot::Secret));
    s.click(Act::CopyTyped(Slot::Custom(0)));
    assert_eq!(copied(&s), [SECRET, "9999-puk"]);

    s.click(Act::ShowTyped(Slot::Secret));
    s.click(Act::Save);
    assert!(s.app.reveal().is_none());
}

#[test]
fn a_new_master_password_can_be_copied_before_there_is_a_vault() {
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    let copy = Act::CopyTyped(Slot::New);
    s.click(copy);
    assert!(s.wants.is_empty() && s.app.clip_until().is_none());
    s.fill(Slot::New, SECRET);
    s.click(Act::ShowTyped(Slot::New));
    s.sees(SECRET);
    s.click(copy);
    assert_eq!(copied(&s), [SECRET]);
    s.sees("已複製，20 秒後從剪貼簿清除");
    s.pass(15);
    assert!(!cleared(&s));
    s.pass(10);
    assert!(cleared(&s));

    // The time runs although the box has been emptied since.
    s.click(copy);
    s.fill(Slot::New, "");
    s.app.toast.hide();
    assert!(!s.app.settled_down());

    // Locking takes the copy back as well.
    s.wants.clear();
    assert!(s.app.chord('L', false));
    s.settle();
    assert!(cleared(&s) && s.app.clip_until().is_none());
    assert!(s.app.settled_down());
}

#[test]
fn nothing_copies_what_opens_the_vault() {
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.make_vault(ONE);
    s.lock();
    s.type_into(Slot::Password, ONE);
    s.wants.clear();
    let copy = Act::CopyTyped(Slot::Password);
    assert!(s.app.form.button(copy).is_none());
    s.act(copy);
    assert!(s.wants.is_empty());
}

#[test]
fn the_recovery_code_can_be_copied_while_it_is_on_show() {
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.fill(Slot::New, ONE);
    s.fill(Slot::Again, ONE);
    s.click(Act::Create);
    let Page::Code(Some(code)) = &s.app.page else {
        panic!("{}", s.words());
    };
    let code = code.code.to_string();
    s.sees("不要和保險箱檔案或備份放在同一個地方");
    s.wants.clear();
    s.click(Act::CopyCode);
    assert_eq!(copied(&s), [code.as_str()]);
    s.sees("已複製，20 秒後從剪貼簿清除");
    s.pass(25);
    assert!(cleared(&s));
    // Its end is still asked for.
    s.confirm_code();

    s.act(Act::Warning(Alert::NoCode));
    s.act(Act::NewCode);
    assert!(matches!(s.app.page, Page::Code(None)));
    s.wants.clear();
    assert!(s.app.form.button(Act::CopyCode).is_none());
    s.act(Act::CopyCode);
    assert!(s.wants.is_empty());
    s.lock();
    s.wants.clear();
    s.act(Act::CopyCode);
    assert!(s.wants.is_empty());
}

#[test]
fn a_modest_new_password_is_asked_about_once() {
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    let asked = "要照用，請再按一次";
    // Everything else comes first.
    s.fill(Slot::New, "x7gq2mzp");
    s.fill(Slot::Again, "x7gq2mzq");
    s.click(Act::Create);
    s.sees("兩次輸入的不一樣");
    assert!(!s.words().contains(asked));
    s.fill(Slot::Again, "x7gq2mzp");
    s.click(Act::Create);
    s.sees(asked);
    s.sees("請再確認一次");
    assert!(!s.words().contains("沒有完成"));
    assert!(matches!(s.app.screen, Screen::New));

    // Changed, so asked anew.
    s.fill(Slot::New, "x7gq2mzq");
    s.fill(Slot::Again, "x7gq2mzq");
    s.click(Act::Create);
    s.sees(asked);
    s.click(Act::Create);
    s.confirm_code();

    // Enter asks on the page for another one as well.
    s.act(Act::NewPassword);
    s.fill(Slot::Password, "x7gq2mzq");
    s.fill(Slot::New, "hw4ncr8j");
    s.fill(Slot::Again, "hw4ncr8j");
    s.key(Key::Enter);
    s.sees(asked);
    assert!(matches!(s.app.page, Page::Password { .. }));
    // Pasted over with the same, it is asked again.
    s.fill(Slot::New, "");
    s.app.paste("hw4ncr8j");
    s.fill(Slot::Again, "hw4ncr8j");
    s.key(Key::Enter);
    s.sees(asked);
    s.key(Key::Enter);
    assert!(matches!(s.app.page, Page::Code(_)), "{}", s.words());
}

#[test]
fn a_generated_password_is_on_show_at_once() {
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.click(Act::SuggestPassword);
    assert_eq!(s.app.reveal(), Some(Reveal::Typed(Slot::New)));
    assert_eq!(label(&s, Act::ShowTyped(Slot::New)), "隱藏");
    let password = s.app.typed(Slot::New).to_owned();
    s.sees(&password);
    s.pass(120);
    assert!(!s.words().contains(&password));
}

#[test]
fn the_buttons_of_a_new_password_fit_a_narrow_window() {
    use fast_ui::paint::Rect;
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    let bounds = Rect::new(0.0, 0.0, 760.0, 480.0);
    s.view.place(&mut s.app, bounds, &common::Fake);
    let acts = [
        Act::SuggestPassword,
        Act::ShowTyped(Slot::New),
        Act::CopyTyped(Slot::New),
    ];
    let at = acts.map(|a| s.app.form.button(a).unwrap().rect);
    for (n, r) in at.iter().enumerate() {
        assert!(r.x >= 0.0 && r.right() <= 760.0, "{r:?}");
        for o in &at[n + 1..] {
            assert!(r.right() <= o.x || r.bottom() <= o.y, "{r:?} {o:?}");
        }
    }
}

#[test]
fn warnings_leave_room_in_a_low_window() {
    use fast_ui::paint::Rect;
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.make_vault(ONE);
    s.now.exposed = true;
    s.settle();
    s.app.code_ok = Some(false);
    s.app.notices.weak_kdf = true;
    s.app.state.settled = false;
    s.app.state.record_missing = true;
    s.app.state.backup_missing = true;
    s.app.settings.second = Some(PathBuf::from("/x"));
    let count = fast_vault::pages::alerts(&s.app).len();
    assert!(count >= 4, "{count}");
    for (w, h) in [(760.0, 480.0), (760.0, 300.0), (1.0, 1.0), (0.0, 0.0)] {
        let bounds = Rect::new(0.0, 0.0, w, h);
        s.view.place(&mut s.app, bounds, &common::Fake);
        let list = s.app.list.rect();
        assert!(list.w >= 0.0 && list.h >= 0.0);
        assert!(h < 480.0 || list.h >= 100.0, "{list:?}");
    }
}

#[test]
fn the_menu_offers_only_what_can_be_done() {
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.make_vault(ONE);
    s.add("a", "u", "Pw-1");
    s.act(Act::Menu);
    s.sees("編輯項目");
    s.key(Key::Escape);
    s.act(Act::ToBin);
    s.act(Act::Groups);
    s.type_into(Slot::Menu, "回收");
    s.key(Key::Enter);
    s.app.key(Key::Down, false);
    assert!(s.app.selected().is_some());
    s.act(Act::Menu);
    s.sees("複製密碼");
    let words = s.words();
    for not in ["編輯項目", "看舊版本", "群組改名或移除"] {
        assert!(!words.contains(not), "{not}");
    }
}

#[test]
fn times_from_files_may_be_anything() {
    let now = fast_vault::app::Now {
        zone: 8 * 3600,
        ..Default::default()
    };
    for (secs, words) in [
        (i64::MAX, "時間不明"),
        (i64::MIN, "時間不明"),
        (0, "1970-01-01 08:00"),
    ] {
        assert_eq!(fast_vault::words::minute(now.local(secs)), words);
    }
}

#[test]
fn an_unreadable_main_copy_is_explained_by_its_own_header() {
    use vault_core::error::Error;
    use vault_flow::desk::Place;

    let disk = FakeDisk::new();
    disk.put(&layout().main(), b"damaged");
    let mut s = Stage::new(&disk);
    let Screen::Gate {
        copies,
        choose: false,
        pick: None,
        ..
    } = &mut s.app.screen
    else {
        panic!("expected the automatic gate");
    };
    let copies = std::sync::Arc::make_mut(copies);
    assert_eq!(copies[0].place, Place::Main);
    copies[0].head = Err(Error::HeaderDamaged);
    let mut pending = copies[0].clone();
    pending.place = Place::Pending;
    pending.head = Err(Error::TooLarge);
    copies.insert(0, pending);
    s.app.open();
    s.place();
    s.sees("正式檔打不開");
    s.sees("檔案已損壞");
    assert!(!s.words().contains("內容太大"));
}

#[test]
fn a_draft_not_yet_written_is_told_on_every_page_of_the_gate() {
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.make_vault(ONE);
    s.lock();
    let path = disk.files().into_iter().find(|p| p.ends_with("vault.kdbx"));
    disk.put(&path.unwrap(), b"damaged");
    let mut s = Stage::new(&disk);
    s.app.drafts_written = false;
    s.app.open();
    s.place();
    s.sees("有一筆草稿還沒寫入磁碟");
    s.sees("正式檔打不開");
    s.app.screen = Screen::Stuck(vault_flow::Error::Unread);
    s.app.open();
    s.sees("有一筆草稿還沒寫入磁碟");
    s.sees("部分存檔資料讀不到");
}

/// The box of this kind, and whether the field is marked to be hidden.
fn custom<'s>(s: &'s Stage<'_>, n: usize) -> (Kind, bool, &'s str) {
    let Page::Edit(editor) = &s.app.page else {
        panic!("not editing");
    };
    let input = &s.app.inputs[&Slot::Custom(n)];
    (input.kind, editor.custom[n].1, &input.text)
}

#[test]
fn the_user_says_whether_a_field_is_hidden() {
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.make_vault(ONE);
    s.act(Act::NewEntry);
    s.fill(Slot::Title, "x");
    s.sees("兩種都會加密存檔");
    s.fill(Slot::CustomName, "plain");
    s.click(Act::AddCustom);
    s.type_into(Slot::Custom(0), "shown-value");
    s.fill(Slot::CustomName, "pin");
    s.click(Act::AddSecret);
    s.type_into(Slot::Custom(1), SECRET);
    assert_eq!(custom(&s, 0), (Kind::Line, false, "shown-value"));
    assert_eq!(custom(&s, 1), (Kind::Secret, true, SECRET));
    s.click(Act::Save);
    s.sees("shown-value");
    assert!(!s.words().contains(SECRET));
    assert!(
        s.app
            .form
            .button(Act::ShowField(Field::Custom(0)))
            .is_none()
    );
    assert!(
        s.app
            .form
            .button(Act::ShowField(Field::Custom(1)))
            .is_some()
    );

    // Both the other way round, with what was typed kept.
    s.act(Act::Edit);
    s.wants.clear();
    assert_eq!(label(&s, Act::SwitchCustom(0)), "改為密文");
    s.click(Act::SwitchCustom(0));
    assert_eq!(label(&s, Act::SwitchCustom(0)), "改為明文");
    assert!(s.wants.iter().any(|w| matches!(w, Want::Wipe)));
    // The keyboard stays on the button, which switches back and forth.
    s.key(Key::Space);
    s.key(Key::Enter);
    s.click(Act::SwitchCustom(1));
    assert_eq!(custom(&s, 0), (Kind::Secret, true, "shown-value"));
    assert_eq!(custom(&s, 1), (Kind::Line, false, SECRET));
    // It is a change, which neither a click on the list nor locking drops.
    let Page::Edit(editor) = &s.app.page else {
        panic!("not editing");
    };
    assert!(s.app.changed(editor));
    s.lock();
    s.unlock(ONE);
    s.sees("和現在不同的欄位：plain、pin");
    s.click(Act::DraftApply(0));
    assert_eq!(custom(&s, 0), (Kind::Secret, true, "shown-value"));
    assert_eq!(custom(&s, 1), (Kind::Line, false, SECRET));
    s.click(Act::Save);
    s.lock();
    s.unlock(ONE);
    in_list(&mut s, Key::Home);
    assert_eq!(
        s.app.custom_fields(),
        [("plain".into(), true), ("pin".into(), false)]
    );
    s.act(Act::History);
    s.sees("改了pin、plain");
}

#[test]
fn the_history_tells_what_was_changed_and_how_often() {
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.make_vault(ONE);
    s.add("a", "u", "Pw-1-old");
    assert_eq!(label(&s, Act::History), "修改歷程");
    s.act(Act::History);
    s.sees("現在的內容");
    s.sees("這個項目還沒有修改歷程");
    s.sees("每個項目最多保留 10 版");
    s.act(Act::Back);

    // Saved without a change, which is no version.
    s.act(Act::Edit);
    s.click(Act::Save);
    assert_eq!(label(&s, Act::History), "修改歷程");

    s.act(Act::Edit);
    s.fill(Slot::Secret, "Pw-2-new");
    s.fill(Slot::Notes, "note");
    s.click(Act::Save);
    assert_eq!(label(&s, Act::History), "修改歷程（1）");
    s.act(Act::Edit);
    s.fill(Slot::User, "v");
    s.click(Act::Save);
    assert_eq!(label(&s, Act::History), "修改歷程（2）");
    s.click(Act::History);
    let words = s.words();
    let at = |what| words.find(what).unwrap_or_else(|| panic!("{words}"));
    assert!(at("現在的內容") < at("改了帳號"));
    assert!(at("改了帳號") < at("改了密碼、備註"));
    assert!(!words.contains("Pw-1-old") && !words.contains("Pw-2-new"));
}

#[test]
fn a_password_we_made_is_never_asked_about() {
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.click(Act::SuggestPassword);
    // Chance rarely makes one that counts as modest, so one is put there
    // behind the back of the box.
    let input = s.app.inputs.get_mut(&Slot::New).unwrap();
    input.text.set("x7gq2mzp");
    s.fill(Slot::Again, "x7gq2mzp");
    s.click(Act::Create);
    s.confirm_code();

    // Typed over, it is the user's own again.
    s.act(Act::NewPassword);
    s.click(Act::SuggestPassword);
    s.fill(Slot::Password, "x7gq2mzp");
    s.fill(Slot::New, "hw4ncr8j");
    s.fill(Slot::Again, "hw4ncr8j");
    s.click(Act::NewPassword);
    s.sees("要照用，請再按一次");
}

#[test]
fn a_value_with_line_breaks_gets_a_box_of_many_lines() {
    let value = "first\nsecond\nthird";
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.make_vault(ONE);
    s.act(Act::NewEntry);
    s.fill(Slot::Title, "x");
    // It starts hidden, where no line break can be typed: one of a single
    // line, made plain, is then given two more in a box of many.
    s.fill(Slot::CustomName, "keys");
    s.key(Key::Enter);
    s.type_into(Slot::Custom(0), "first");
    s.click(Act::SwitchCustom(0));
    assert_eq!(custom(&s, 0), (Kind::Line, false, "first"));
    // As another program would have written it.
    let input = s.app.inputs.get_mut(&Slot::Custom(0)).unwrap();
    input.text.set(value);
    s.click(Act::SwitchCustom(0));
    assert_eq!(custom(&s, 0), (Kind::Secret, true, value));
    s.click(Act::SwitchCustom(0));
    assert_eq!(custom(&s, 0), (Kind::Lines, false, value));
    s.click(Act::Save);
    let saved = |s: &Stage| s.app.value(Field::Custom(0)).unwrap().to_string();
    assert_eq!(saved(&s), value);

    // Opened again, it is in such a box from the start.
    s.act(Act::Edit);
    assert_eq!(custom(&s, 0), (Kind::Lines, false, value));
    // Its box is clicked into, Enter does not save and Tab goes on.
    s.fill(Slot::Custom(0), value);
    assert_eq!(s.app.editing(), Some(Slot::Custom(0)));
    let frame = s.app.form.frame_of(Slot::Custom(0), &s.app.inputs).unwrap();
    let below = s.app.form.button(Act::SwitchCustom(0)).unwrap().rect;
    assert!(frame.h > 2.0 * below.h && frame.bottom() <= below.y);
    s.key(Key::Enter);
    assert!(matches!(s.app.page, Page::Edit(_)));
    s.key(Key::Tab);
    assert_eq!(s.app.editing(), None);
    assert!(s.app.form.has_focus());
    // What the control hands over is taken whole.
    s.fill(Slot::Custom(0), "one\r\ntwo");
    s.click(Act::Save);
    assert_eq!(saved(&s), "one\r\ntwo");
    s.lock();
    s.unlock(ONE);
    in_list(&mut s, Key::Home);
    assert_eq!(saved(&s), "one\r\ntwo");
}

/// Sets, as another program may, how many versions the vault keeps, and comes
/// back to the first entry.
fn keeps(s: &mut Stage, disk: &FakeDisk, versions: &str) {
    s.lock();
    let mut files = disk.files().into_iter();
    let path = files.find(|p| p.ends_with("vault.kdbx")).unwrap();
    let file = Locked::parse(&disk.get(&path).unwrap()).unwrap();
    let password = CompositeKey::from_password(ONE);
    let key = file.kdf().derive(&password, 8 << 30).unwrap();
    let mut db = file.open(&key, &mut SystemRandom).unwrap();
    let meta = db.root.child_mut("Meta").unwrap();
    meta.set_text("HistoryMaxItems", versions);
    disk.put(&path, &db.write(&key, &mut SystemRandom).unwrap());
    // The gate has what was there when it was locked.
    s.act(Act::Look);
    s.unlock(ONE);
    in_list(s, Key::Home);
}

fn versions(s: &Stage) -> usize {
    let id = s.app.selected().unwrap();
    s.app.vault().unwrap().version_times(&id).len()
}

fn attachments(s: &Stage) -> usize {
    let id = s.app.selected().unwrap();
    s.app.vault().unwrap().attachment_names(&id).len()
}

fn attach(s: &mut Stage) {
    let id = s.app.selected().unwrap();
    s.act(Act::Attach);
    let bytes = Zeroizing::new(b"x".to_vec());
    let path = PathBuf::from("/x/att.bin");
    s.app.take_in(Browse::Attachment(id), path, bytes);
    s.settle();
    assert_eq!(attachments(s), 1);
}

/// A vault with an entry that has one earlier version.
fn with_a_version<'a>(disk: &'a FakeDisk) -> Stage<'a> {
    let mut s = Stage::new(disk);
    s.make_vault(ONE);
    s.add("a", "u", "Pw-1-old");
    s.act(Act::Edit);
    s.fill(Slot::Secret, "Pw-2-new");
    s.click(Act::Save);
    in_list(&mut s, Key::Home);
    s
}

const NOT_KEPT: &str = "設定為不保留修改歷程";

#[test]
fn nothing_is_asked_where_there_is_a_history_to_go_back_to() {
    let disk = FakeDisk::new();
    let mut s = with_a_version(&disk);
    s.act(Act::Edit);
    assert!(!s.words().contains(NOT_KEPT));
    s.act(Act::Cancel);
    s.act(Act::History);
    s.act(Act::Version(0));
    s.sees("可以再換回來");
    s.click(Act::RestoreVersion);
    assert!(matches!(s.app.page, Page::Entry));
    assert_eq!(s.secret_of_selected(), "Pw-1-old");
    attach(&mut s);
    s.click(Act::RemoveAttachment(0));
    assert_eq!(attachments(&s), 0);
    s.sees("修改歷程裡還有");
}

#[test]
fn what_cannot_be_brought_back_is_asked_about_first() {
    let disk = FakeDisk::new();
    let mut s = with_a_version(&disk);
    keeps(&mut s, &disk, "0");
    s.act(Act::Edit);
    s.sees("儲存後改掉的內容與先前的版本都不會保留");
    s.act(Act::Cancel);

    s.act(Act::History);
    s.act(Act::Version(0));
    s.sees("只能從較早的備份找回");
    assert!(!s.words().contains("換回來"));
    s.click(Act::RestoreVersion);
    s.sees("請再確認一次");
    s.sees("要照做，請再按一次");
    assert_eq!(versions(&s), 1);
    let id = s.app.selected().unwrap();
    let present = s.app.vault().unwrap().field(&id, "Password").unwrap();
    assert_eq!(present.as_str(), "Pw-2-new");
    // Left and come back to, it is asked again.
    s.act(Act::Back);
    s.act(Act::Version(0));
    s.click(Act::RestoreVersion);
    assert!(matches!(s.app.page, Page::History { .. }));
    s.click(Act::RestoreVersion);
    assert!(matches!(s.app.page, Page::Entry), "{}", s.words());
    assert_eq!(s.secret_of_selected(), "Pw-1-old");
    assert_eq!(versions(&s), 0);
    // With no version left the line stays: a save keeps nothing it changes.
    s.act(Act::Edit);
    s.sees("儲存後改掉的內容與先前的版本都不會保留");
    s.act(Act::Cancel);

    attach(&mut s);
    s.click(Act::RemoveAttachment(0));
    s.sees("要照做，請再按一次");
    assert_eq!(attachments(&s), 1);
    // Something else in between.
    s.act(Act::Edit);
    s.act(Act::Cancel);
    s.click(Act::RemoveAttachment(0));
    assert_eq!(attachments(&s), 1);
    s.click(Act::RemoveAttachment(0));
    assert_eq!(attachments(&s), 0);
    s.sees("附件已移除");
    assert!(!s.words().contains("修改歷程裡還有"));
}

#[test]
fn saving_an_edit_drops_the_versions_that_are_not_to_be_kept() {
    let disk = FakeDisk::new();
    let mut s = with_a_version(&disk);
    keeps(&mut s, &disk, "0");
    assert_eq!(versions(&s), 1);
    s.act(Act::Edit);
    s.sees("儲存後改掉的內容與先前的版本都不會保留");
    s.fill(Slot::User, "v");
    s.click(Act::Save);
    assert_eq!(versions(&s), 0);
}

fn browses(s: &Stage) -> usize {
    let attach = |w: &&Want| matches!(w, Want::Browse(Browse::Attachment(_)));
    s.wants.iter().filter(attach).count()
}

#[test]
fn adding_an_attachment_is_asked_about_where_it_would_drop_versions() {
    let disk = FakeDisk::new();
    let mut s = with_a_version(&disk);
    keeps(&mut s, &disk, "0");
    s.click(Act::Attach);
    s.sees("加入附件後，先前的版本會移除");
    assert_eq!(browses(&s), 0);
    s.click(Act::Attach);
    assert_eq!(browses(&s), 1);
    assert!(!s.words().contains("請再按一次"));
    let id = s.app.selected().unwrap();
    let path = PathBuf::from("/x/new.bin");
    let bytes = Zeroizing::new(b"x".to_vec());
    s.app.take_in(Browse::Attachment(id), path, bytes);
    s.settle();
    assert_eq!((attachments(&s), versions(&s)), (1, 0));
    // No version, but one of the same name would replace this.
    s.click(Act::Attach);
    s.sees("同名的附件會被取代");
    assert_eq!(browses(&s), 1);
    s.click(Act::Attach);
    assert_eq!(browses(&s), 2);
    // With neither there is nothing to drop.
    s.add("b", "u", "Pw-3");
    assert_eq!((attachments(&s), versions(&s)), (0, 0));
    s.click(Act::Attach);
    assert_eq!(browses(&s), 3);
    assert!(!s.words().contains(NOT_KEPT));
}

#[test]
fn a_question_is_not_kept_for_another_entry() {
    let disk = FakeDisk::new();
    let mut s = with_a_version(&disk);
    s.add("b", "u", "Pw-3");
    in_list(&mut s, Key::Home);
    attach(&mut s);
    keeps(&mut s, &disk, "0");
    let first = s.app.selected().unwrap();
    let asked = "要照做，請再按一次";
    let ask = |s: &mut Stage| {
        assert_eq!(s.app.selected(), Some(first));
        s.click(Act::RemoveAttachment(0));
        s.sees(asked);
        assert_eq!(attachments(s), 1);
    };
    let dropped = |s: &mut Stage| assert!(!s.words().contains(asked));

    // By the keyboard.
    ask(&mut s);
    in_list(&mut s, Key::Down);
    assert_ne!(s.app.selected(), Some(first));
    dropped(&mut s);
    in_list(&mut s, Key::Up);
    ask(&mut s);

    // By a search.
    s.app.search();
    s.type_into(Slot::Search, "b");
    assert_ne!(s.app.selected(), Some(first));
    dropped(&mut s);
    s.type_into(Slot::Search, "");
    in_list(&mut s, Key::Home);
    ask(&mut s);

    // By the mouse.
    let list = s.app.list.rect();
    let mut y = list.y + 2.0;
    while s.app.selected() == Some(first) {
        assert!(y < list.bottom(), "no other row");
        s.click_at(list.x + 40.0, y);
        y += 8.0;
    }
    dropped(&mut s);
    in_list(&mut s, Key::Home);
    ask(&mut s);
}

#[test]
fn showing_a_secret_leaves_a_question_and_anything_else_takes_it_off() {
    let disk = FakeDisk::new();
    let mut s = with_a_version(&disk);
    attach(&mut s);
    keeps(&mut s, &disk, "0");
    let asked = "要照做，請再按一次";
    s.click(Act::RemoveAttachment(0));
    s.click(Act::ShowField(Field::Secret));
    s.sees(asked);
    s.click(Act::RemoveAttachment(0));
    assert_eq!(attachments(&s), 0);

    attach(&mut s);
    s.click(Act::RemoveAttachment(0));
    s.sees(asked);
    s.click(Act::CopyField(Field::User));
    assert!(!s.words().contains(asked));
    s.click(Act::RemoveAttachment(0));
    s.sees(asked);
    assert_eq!(attachments(&s), 1);
}

#[test]
fn a_box_that_refers_to_other_fields_is_copied_only_on_a_second_word() {
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.make_vault(ONE);
    s.act(Act::NewEntry);
    s.fill(Slot::CustomName, "token");
    s.click(Act::AddSecret);
    for slot in [Slot::Secret, Slot::Custom(0)] {
        s.fill(slot, "{PASSWORD}");
        s.wants.clear();
        s.click(Act::CopyTyped(slot));
        s.sees("代換語法");
        s.sees("請再確認一次");
        assert!(copied(&s).is_empty());
        // Other text is asked about anew.
        s.fill(slot, "{TITLE}");
        assert!(!s.words().contains("代換語法"));
        s.click(Act::CopyTyped(slot));
        assert!(copied(&s).is_empty());
        s.click(Act::ShowTyped(slot));
        s.sees("代換語法");
        s.click(Act::CopyTyped(slot));
        assert_eq!(copied(&s), ["{TITLE}"]);
        assert!(!s.words().contains("代換語法"));
    }
}

#[test]
fn a_new_master_password_is_copied_at_once_and_takes_the_question_off() {
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    let asked = "要照用，請再按一次";
    s.fill(Slot::New, "{URL}x7gq2m");
    s.click(Act::CopyTyped(Slot::New));
    assert_eq!(copied(&s), ["{URL}x7gq2m"]);
    assert!(!s.words().contains("代換語法"));

    s.fill(Slot::New, "x7gq2mzp");
    s.fill(Slot::Again, "x7gq2mzp");
    s.click(Act::Create);
    s.sees(asked);
    // Gone from the page, so the next press asks again.
    s.click(Act::CopyTyped(Slot::New));
    assert!(!s.words().contains(asked));
    s.click(Act::Create);
    s.sees(asked);
    assert!(matches!(s.app.screen, Screen::New));
    // Typed over, so no longer about what is there.
    s.fill(Slot::New, "x7gq2mzq");
    assert!(!s.words().contains(asked));
}

#[test]
fn a_draft_with_a_new_empty_field_says_which() {
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.make_vault(ONE);
    s.add("a", "u", SECRET);
    s.act(Act::Edit);
    s.fill(Slot::CustomName, "token");
    s.click(Act::AddSecret);
    s.lock();
    s.unlock(ONE);
    s.sees("和現在不同的欄位：token");
}

#[test]
fn a_press_held_while_a_button_is_disabled_never_fires() {
    use fast_ui::input::Event;
    use fast_ui::paint::Rect;
    use fast_ui::widgets::{Button, ButtonKind};
    use fast_vault::form::{Do, Form, Inputs, Part};
    let parts = |disabled| {
        let button = Button::new("儲存", ButtonKind::Primary);
        vec![Part::<u8, u8>::Buttons(vec![
            Do { act: 1, button }.disabled(disabled),
        ])]
    };
    let mut form = Form::default();
    let mut inputs = Inputs::new();
    form.open(parts(false));
    let area = Rect::new(0.0, 0.0, 400.0, 400.0);
    form.place(area, &mut inputs, &common::Fake);
    let r = form.button(1).unwrap().rect;
    let (x, y) = (r.x + 2.0, r.y + 2.0);
    form.event(&Event::Down(x, y), &mut inputs);
    for disabled in [true, false] {
        form.renew(parts(disabled));
        form.place(area, &mut inputs, &common::Fake);
    }
    assert_eq!(form.event(&Event::Up(x, y), &mut inputs), None);
    form.event(&Event::Down(x, y), &mut inputs);
    assert!(form.event(&Event::Up(x, y), &mut inputs).is_some());
}

#[test]
fn what_is_under_a_message_is_not_clicked() {
    use fast_ui::input::Event;
    use fast_ui::paint::Rect;
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    // Low enough for the message to lie over the button.
    let mut bounds = Rect::new(0.0, 0.0, 1080.0, 720.0);
    // The button moves up a little as the window gets lower.
    for _ in 0..8 {
        let button = s.app.form.button(Act::SuggestPassword).unwrap().rect;
        bounds = Rect::new(0.0, 0.0, 1080.0, button.bottom() + 24.0);
        s.view.place(&mut s.app, bounds, &common::Fake);
    }
    let r = s.app.form.button(Act::SuggestPassword).unwrap().rect;
    let (x, y) = (r.x + r.w / 2.0, r.y + r.h / 2.0);
    let say = |s: &mut Stage| {
        s.app.say(&"很長的訊息".repeat(20));
        s.view.place(&mut s.app, bounds, &common::Fake);
        assert!(s.app.toast.rect().contains(x, y));
    };
    let send = |s: &mut Stage, events: &[Event]| {
        for event in events {
            s.view.mouse(&mut s.app, event);
            s.view.place(&mut s.app, bounds, &common::Fake);
        }
    };
    say(&mut s);
    send(
        &mut s,
        &[Event::Move(x, y), Event::Down(x, y), Event::Up(x, y)],
    );
    assert!(s.app.typed(Slot::New).is_empty());

    // Held below when the message comes, and let go on it.
    s.app.toast.hide();
    send(&mut s, &[Event::Move(x, y), Event::Down(x, y)]);
    say(&mut s);
    send(&mut s, &[Event::Up(x, y)]);
    assert!(s.app.typed(Slot::New).is_empty());
    s.app.toast.hide();
    send(&mut s, &[Event::Up(x, y)]);
    assert!(s.app.typed(Slot::New).is_empty());

    send(&mut s, &[Event::Down(x, y), Event::Up(x, y)]);
    assert!(!s.app.typed(Slot::New).is_empty());
}

/// A place on the lock button of the left side.
const LOCK_BUTTON: (f32, f32) = (304.0, 26.0);

#[test]
fn a_button_of_the_side_under_a_message_or_the_menu_lets_go() {
    use fast_ui::input::Event;
    use fast_ui::paint::Rect;
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.make_vault(ONE);
    s.app.toast.hide();
    let (x, y) = LOCK_BUTTON;

    let low = Rect::new(0.0, 0.0, 1080.0, 80.0);
    s.app.say(&"很長的訊息".repeat(20));
    s.view.place(&mut s.app, low, &common::Fake);
    assert!(s.app.toast.rect().contains(x, y));
    for event in [Event::Move(x, y), Event::Down(x, y), Event::Up(x, y)] {
        s.view.mouse(&mut s.app, &event);
    }
    assert!(s.app.session.is_some());
    s.app.toast.hide();

    // The menu opens from the keyboard while the button is held.
    s.place();
    s.view.mouse(&mut s.app, &Event::Down(x, y));
    assert!(s.app.chord('P', true));
    s.place();
    s.view.mouse(&mut s.app, &Event::Up(x, y));
    s.key(Key::Escape);
    s.view.mouse(&mut s.app, &Event::Up(x, y));
    assert!(s.app.session.is_some());
}

#[test]
fn a_double_click_after_an_empty_result_belongs_only_to_the_same_menu() {
    use fast_ui::input::Event;
    use fast_ui::paint::Shape;

    // This checks click behaviour. A fresh CommandList behaves the same without appear().
    // The first click picked nothing. Changing the filter keeps that click,
    // but closing and reopening the menu must forget it.
    for reopen in [true, false] {
        let disk = FakeDisk::new();
        let mut s = Stage::new(&disk);
        s.make_vault(ONE);
        s.act(Act::Menu);
        s.type_into(Slot::Menu, "不存在的指令");
        let empty = s
            .shapes(LIGHT)
            .into_iter()
            .find_map(|shape| match shape {
                Shape::Text(t) if t.text() == "沒有符合的" => Some(t.rect()),
                _ => None,
            })
            .expect("empty command list");
        let (x, y) = (empty.x + empty.w / 2.0, empty.y + empty.h / 2.0);
        s.click_at(x, y);
        assert!(s.app.menu.is_some());
        if reopen {
            s.key(Key::Escape);
            assert!(s.app.menu.is_none());
            s.act(Act::Menu);
            assert!(s.app.menu.is_some());
        }
        s.type_into(Slot::Menu, "設");
        let shapes = s.shapes(LIGHT);
        let input = s.app.menu.as_ref().unwrap().edit_rect().unwrap();
        assert!(!input.contains(x, y));
        assert!(
            !shapes
                .iter()
                .any(|shape| { matches!(shape, Shape::Text(t) if t.text() == "沒有符合的") })
        );
        assert!(shapes.iter().any(|shape| {
            matches!(shape, Shape::Text(t) if t.text() == "設定" && t.rect().contains(x, y))
        }));
        s.view.mouse(&mut s.app, &Event::DoubleClick(x, y));
        assert!(s.app.menu.is_some());
        assert!(!matches!(s.app.page, Page::Settings));
        s.view.mouse(&mut s.app, &Event::Up(x, y));
        if reopen {
            assert!(s.app.menu.is_some());
            assert!(!matches!(s.app.page, Page::Settings));
            s.click_at(x, y);
        }
        assert!(s.app.menu.is_none(), "reopen={reopen}");
        assert!(matches!(s.app.page, Page::Settings), "reopen={reopen}");
    }
}

#[test]
fn the_second_click_that_closed_the_menu_reaches_nothing() {
    use fast_ui::input::Event;
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.make_vault(ONE);
    s.app.toast.hide();
    let (x, y) = LOCK_BUTTON;
    s.act(Act::Menu);
    s.view.mouse(&mut s.app, &Event::Down(x, y));
    assert!(s.app.menu.is_none());
    for event in [Event::Up(x, y), Event::DoubleClick(x, y), Event::Up(x, y)] {
        s.view.mouse(&mut s.app, &event);
        s.place();
    }
    assert!(s.app.session.is_some());
    // The next click is one of its own.
    s.click_at(x, y);
    assert!(s.app.session.is_none());
}

#[test]
fn enter_opens_only_what_has_been_drawn_and_a_search_starts_at_the_top() {
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.make_vault(ONE);
    s.add("a", "same", "Pw-1");
    s.add("b", "same", "Pw-2");
    s.app.search();
    s.words();
    s.key(Key::Down);
    assert_eq!(s.secret_of_selected(), "Pw-2");
    s.words();
    s.type_into(Slot::Search, "same");
    assert_eq!(s.secret_of_selected(), "Pw-1");
    s.key(Key::Enter);
    assert!(matches!(s.app.page, Page::Entry));
    s.words();
    s.key(Key::Enter);
    assert!(matches!(s.app.page, Page::Edit(_)));
}

#[test]
fn a_search_taken_back_keeps_what_was_found_and_another_group_starts_at_the_top() {
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.make_vault(ONE);
    s.act(Act::Groups);
    s.type_into(Slot::Menu, "g");
    s.key(Key::Enter);
    s.add("a", "same", "Pw-1");
    s.add("b", "same", "Pw-2");
    s.app.search();
    s.type_into(Slot::Search, "same");
    s.words();
    s.key(Key::Down);
    assert_eq!(s.secret_of_selected(), "Pw-2");
    s.key(Key::Escape);
    assert!(s.app.typed(Slot::Search).is_empty());
    assert_eq!(s.secret_of_selected(), "Pw-2");
    s.words();
    s.key(Key::Enter);
    assert!(matches!(s.app.page, Page::Edit(_)));
    assert_eq!(s.app.typed(Slot::Title), "b");
    s.act(Act::Cancel);

    s.act(Act::Groups);
    s.type_into(Slot::Menu, "所有");
    s.key(Key::Enter);
    assert_eq!(s.secret_of_selected(), "Pw-1");
}
