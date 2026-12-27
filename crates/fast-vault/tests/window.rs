//! What a user does, from the first start on.

mod common;

use std::path::PathBuf;

use common::{ONE, SECRET, Stage, TWO, layout};
use fast_ui::input::Key;
use fast_ui::theme::{DARK, LIGHT};
use fast_vault::app::{Act, Alert, At, Browse, Field, Page, Screen, Slot, Want};
use vault_store::disk::Disk;
use vault_store::fake::FakeDisk;
use zeroize::Zeroizing;

#[test]
fn from_the_first_start_to_a_copied_password() {
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.fill(Slot::New, "short");
    s.key(Key::Enter);
    s.sees("至少要 12 個字");
    let code = s.make_vault(ONE);
    assert_eq!(code.len(), 44);
    s.add("檔案伺服器", "svc_backup", SECRET);
    s.add("路由器", "admin", "other-Pw-1");
    assert_eq!(s.app.lines.0.len(), 2);

    // The secret is on show only while the button is held.
    s.app.search();
    s.type_into(Slot::Search, "SVC_");
    assert_eq!(s.app.lines.0.len(), 1);
    s.key(Key::Down);
    assert_eq!(s.secret_of_selected(), SECRET);
    assert!(!s.words().contains(SECRET));
    let r = s
        .app
        .form
        .button(Act::ShowField(Field::Secret))
        .unwrap()
        .rect;
    let (x, y) = (r.x + 5.0, r.y + 5.0);
    let down = fast_ui::input::Event::Down(x, y);
    s.view.mouse(&mut s.app, &down);
    assert!(s.words().contains(SECRET));
    let up = fast_ui::input::Event::Up(x, y);
    s.view.mouse(&mut s.app, &up);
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
    s.sees("較新的內容讀不到");
    s.click(Act::Look);
    s.sees("較新的內容讀不到");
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

#[test]
fn a_secret_is_hidden_as_soon_as_the_mouse_leaves_its_button() {
    use fast_ui::input::Event;
    let disk = FakeDisk::new();
    let mut s = Stage::new(&disk);
    s.make_vault(ONE);
    s.add("a", "u", SECRET);
    let button = s.app.form.button(Act::ShowField(Field::Secret));
    let r = button.unwrap().rect;
    let (x, y) = (r.x + 5.0, r.y + 5.0);
    for away in [
        Event::Move(x, r.bottom() + 40.0),
        Event::Leave,
        Event::CaptureLost,
        Event::Wheel(-1.0),
    ] {
        s.view.mouse(&mut s.app, &Event::Move(x, y));
        s.view.mouse(&mut s.app, &Event::Down(x, y));
        s.view.mouse(&mut s.app, &Event::Move(x + 1.0, y));
        assert!(s.words().contains(SECRET), "{away:?}");
        s.view.mouse(&mut s.app, &away);
        assert!(!s.words().contains(SECRET), "{away:?}");
        s.view.mouse(&mut s.app, &Event::Up(x, y));
        s.view.mouse(&mut s.app, &Event::Wheel(100.0));
        s.place();
    }
    // Under a message that comes up meanwhile, or a menu.
    s.view.mouse(&mut s.app, &Event::Down(x, y));
    s.app.act(Act::Menu);
    s.view.mouse(&mut s.app, &Event::Up(x, y));
    assert!(!s.words().contains(SECRET));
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
    s.sees("較新的內容讀不到");
}
