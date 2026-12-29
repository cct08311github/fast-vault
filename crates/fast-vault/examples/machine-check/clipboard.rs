//! A copied text leaves the clipboard in time (design 8), and never gets into
//! the history of the clipboard.

use std::time::Instant;

use windows::ApplicationModel::DataTransfer::{
    Clipboard, ClipboardHistoryItemsResultStatus, StandardDataFormats,
};
use windows::Win32::UI::Input::KeyboardAndMouse::*;

use crate::driver::*;
use crate::report::{Outcome, Report};

/// What the program uses unless the settings say otherwise.
const LIMIT: f32 = 20.0;

/// Seconds until the text is gone, or `None` after `most`.
fn gone(text: &str, most: u64) -> Result<Option<f32>, String> {
    let start = Instant::now();
    loop {
        match read_clipboard()? {
            None => return Ok(Some(start.elapsed().as_secs_f32())),
            Some(value) if value != text => return Err("剪貼簿已被其他內容取代".into()),
            _ if start.elapsed().as_secs() >= most => return Ok(None),
            _ => pause(100),
        }
    }
}

fn timed(report: &mut Report, name: &str, result: Result<Option<f32>, String>, from: f32, to: f32) {
    let took = match result {
        Ok(took) => took,
        Err(why) => return report.check(Outcome::Unverified, name, why),
    };
    let detail = match took {
        Some(s) => format!("{s:.1} 秒後清掉，應在 {from} 到 {to} 秒"),
        None => format!("超過 {to} 秒還在剪貼簿"),
    };
    report.check(
        Outcome::of(took.is_some_and(|s| s >= from && s <= to)),
        name,
        detail,
    );
}

/// Texts in the history, or why it cannot be told.
fn history() -> Result<Vec<String>, String> {
    let ask = || -> windows::core::Result<Result<Vec<String>, String>> {
        if !Clipboard::IsHistoryEnabled()? {
            return Ok(Err("這台電腦沒有開剪貼簿歷程記錄".into()));
        }
        // Something plain has to be there, or an empty list would tell nothing.
        let control = made_up("control");
        if let Err(e) = put_clipboard(&control) {
            return Ok(Err(e));
        }
        pause(2000);
        let result = Clipboard::GetHistoryItemsAsync()?.join()?;
        if result.Status()? != ClipboardHistoryItemsResultStatus::Success {
            return Ok(Err("系統不讓本程式讀歷程記錄".into()));
        }
        let mut texts = Vec::new();
        for item in result.Items()? {
            let content = item.Content()?;
            if content.Contains(&StandardDataFormats::Text()?)? {
                let text = content.GetTextAsync()?.join()?;
                texts.push(text.to_string());
            }
        }
        Ok(match texts.contains(&control) {
            true => Ok(texts),
            false => Err("歷程記錄查不到對照用的文字".into()),
        })
    };
    ask().unwrap_or_else(|e| Err(format!("系統 API 無法使用，{}", win(e))))
}

pub fn run(args: &Args) -> Result<i32, String> {
    let exe = args.exe()?;
    let mut report = Report::new("clipboard");
    report.fact("FastVault.exe SHA-256", program(&exe));
    let trial = new_vault(&exe)?;
    let entry = Entry::made_up();
    trial.add(&entry)?;
    empty_clipboard();
    let app = &trial.app;
    let ctrl = |letter: char| (&[VK_CONTROL] as &[_], VIRTUAL_KEY(letter as u16));
    let plain = |key| (&[] as &[VIRTUAL_KEY], key);

    // 1. Copied out of an input box, and locked at once.
    app.select(&entry.title)?;
    app.ctrl('E')?;
    if app.edit_text().as_deref() != Some(&entry.title) {
        return Err("沒有打開編輯頁".into());
    }
    app.ctrl('C')?;
    let copied = clipboard_text().as_deref() == Some(&entry.title);
    app.ctrl('A')?;
    app.keys(&[ctrl('C'), ctrl('L')])?;
    if args.sabotage {
        pause(1000);
        put_clipboard(&entry.title)?;
    }
    if copied {
        timed(
            &mut report,
            "輸入框複製後立刻鎖定",
            gone(&entry.title, 5),
            0.0,
            3.0,
        );
    } else {
        report.check(
            Outcome::Unverified,
            "輸入框複製後立刻鎖定",
            "輸入框沒有複製到",
        );
    }

    // 2. Copied out of an input box, and at once with a button.
    app.unlock(&trial.master)?;
    app.select(&entry.title)?;
    app.ctrl('E')?;
    // Name, account, password, 顯示, 複製.
    app.keys(&[
        ctrl('C'),
        plain(VK_TAB),
        plain(VK_TAB),
        plain(VK_TAB),
        plain(VK_TAB),
        plain(VK_SPACE),
    ])?;
    if clipboard_text().as_deref() == Some(&entry.password) {
        let took = gone(&entry.password, LIMIT as u64 + 10);
        // The time of the copy before must not end this one's early.
        timed(
            &mut report,
            "輸入框複製後立刻按複製按鈕",
            took,
            LIMIT - 2.0,
            LIMIT + 3.0,
        );
    } else {
        report.check(
            Outcome::Unverified,
            "輸入框複製後立刻按複製按鈕",
            "按鈕沒有複製到密碼",
        );
    }
    app.key(VK_ESCAPE)?;

    // 3. Copied and left until its time.
    app.select(&entry.title)?;
    app.key(VK_TAB)?;
    app.ctrl('C')?;
    if clipboard_text().as_deref() == Some(&entry.password) {
        let took = gone(&entry.password, LIMIT as u64 + 10);
        timed(
            &mut report,
            "按複製後等到時限",
            took,
            LIMIT - 2.0,
            LIMIT + 3.0,
        );
    } else {
        report.check(Outcome::Unverified, "按複製後等到時限", "沒有複製到密碼");
    }

    let secrets = [&entry.title, &entry.password, &trial.code, &trial.master];
    match history() {
        Ok(texts) => {
            let kept = secrets.iter().filter(|s| texts.contains(s)).count();
            report.check(
                Outcome::of(kept == 0),
                "剪貼簿歷程記錄沒有留下",
                format!("{} 筆紀錄中有 {kept} 個測試字串", texts.len()),
            );
        }
        Err(why) => report.check(Outcome::Unverified, "剪貼簿歷程記錄沒有留下", why),
    }
    trial.app.close()?;
    report.finish(&args.out()?)
}
