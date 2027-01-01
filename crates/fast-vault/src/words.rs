//! What is said to the user, where it does not belong to one page.

use crate::app::{Act, Ask};
use fast_log::Cause;
use time::OffsetDateTime;
use vault_core::error::Error as VaultError;
use vault_core::import::ImportError;
use vault_core::master_password::WeakPassword;
use vault_flow::Error;
use vault_store::Error as FileError;
use vault_store::disk::DiskError;
use zeroize::Zeroizing;

pub const NO_COPY: &str = "剪貼簿正被其他程式使用，沒有複製";

/// Whoever tells of an error notes it in the log as well (design 6.4).
#[track_caller]
pub fn error(e: &Error) -> String {
    note(e);
    describe(e)
}

/// For an error that a page shows: once, when it arrives.
#[track_caller]
pub fn note(e: &Error) {
    if let Some((stage, cause)) = unexpected(e) {
        fast_log::error(stage, cause);
    }
}

/// The same for a file of the vault itself that cannot be read.
#[track_caller]
pub fn note_own(e: &VaultError) {
    if let Some((stage, cause)) = unexpected_own(e) {
        fast_log::error(stage, cause);
    }
}

/// The words alone, for pages, which are built anew again and again.
pub fn describe(e: &Error) -> String {
    match e {
        Error::Vault(e) => vault(e).into(),
        Error::Files(e @ (FileError::SecondDiffers(_) | FileError::SecondIncomplete { .. })) => second(*e),
        Error::Files(e) => file(e).into(),
        Error::SaveInProgress => "上一次儲存還沒完成，請稍候。".into(),
        Error::NewPasswordFirst => "請先設定新的主密碼。".into(),
        Error::WrongPassword => "主密碼不對，或這份檔案已損壞。".into(),
        Error::MixedOpenFailure => "部分副本讀不到。其他副本的主密碼可能不對，或檔案已損壞。請先確認檔案可以讀取，再試一次。".into(),
        Error::WeakPassword(w) => weak(*w).into(),
        Error::NotInPlace => "最近的內容還沒換上正式檔，請等「已儲存」之後再試。".into(),
        Error::Unread => "有一份副本或存檔紀錄暫時讀不到，可能正被其他程式使用。請稍後再試。若要先開可讀的副本，請先確認版本。其他副本會保留，之後可再選擇。".into(),
        Error::ChoiceUnconfirmed { reason, state_not_written } => {
            let record = if *state_not_written { "存檔紀錄尚未寫入磁碟。" } else { "" };
            let detail = match reason {
                DiskError::Other(std::io::ErrorKind::PermissionDenied) => {
                    "正式檔可能是唯讀或權限不足。請在 vault.kdbx 上按右鍵，選「內容」取消「唯讀」，並確認讀寫權限。"
                }
                _ => file(&FileError::Disk(*reason)),
            };
            format!("還無法核對正式檔。{record}{detail}處理後請再解鎖一次。")
        }
        Error::RecoveryCode => "復原碼有誤，請照紙上再輸入一次。".into(),
    }
}

/// What to note of an error: names that are written here, and never what it is
/// about. A mistyped password or a wrong choice is none.
fn unexpected(e: &Error) -> Option<(&'static str, Cause)> {
    let vault = |name: &'static str| Some(("Vault", name.into()));
    let files = |name: &'static str| Some(("Files", name.into()));
    match e {
        Error::Vault(e) => match e {
            VaultError::NotKdbx
            | VaultError::UnsupportedVersion { .. }
            | VaultError::Unsupported(_)
            | VaultError::WrongKeyOrDamaged
            | VaultError::WrongPassword
            | VaultError::Placeholder => None,
            VaultError::HeaderDamaged => vault("HeaderDamaged"),
            VaultError::KdfLimits => vault("KdfLimits"),
            VaultError::Damaged(_) => vault("Damaged"),
            VaultError::TooLarge => vault("TooLarge"),
            VaultError::BadXml => vault("BadXml"),
            VaultError::Random => vault("Random"),
            VaultError::SelfCheck => vault("SelfCheck"),
            VaultError::ReadOnly => vault("ReadOnly"),
            VaultError::NotFound => vault("NotFound"),
        },
        Error::Files(e) => match e {
            // Noted where it happened, with the number of Windows.
            FileError::Disk(DiskError::Other(_)) => None,
            FileError::Disk(DiskError::NotFound) => files("NotFound"),
            FileError::Disk(DiskError::AlreadyExists) => files("AlreadyExists"),
            FileError::Disk(DiskError::Redirected) => files("Redirected"),
            FileError::Disk(DiskError::Busy) => files("Busy"),
            FileError::Random => files("Random"),
            FileError::TooLarge | FileError::Disk(DiskError::TooLarge) => files("TooLarge"),
            FileError::Verify => files("Verify"),
            FileError::SecondDiffers(_) => files("SecondDiffers"),
            FileError::SecondIncomplete { .. } => files("SecondIncomplete"),
            FileError::NotCovered => files("NotCovered"),
            FileError::Missing => files("Missing"),
            FileError::NotRecorded => files("NotRecorded"),
        },
        Error::Unread | Error::MixedOpenFailure => files("Unread"),
        Error::ChoiceUnconfirmed { .. } => files("ChoiceUnconfirmed"),
        Error::SaveInProgress
        | Error::NewPasswordFirst
        | Error::WrongPassword
        | Error::WeakPassword(_)
        | Error::NotInPlace
        | Error::RecoveryCode => None,
    }
}

/// A file a person picked may well be of another kind; one of the vault's own
/// may not.
fn unexpected_own(e: &VaultError) -> Option<(&'static str, Cause)> {
    let name = match e {
        VaultError::NotKdbx => "NotKdbx",
        VaultError::UnsupportedVersion { .. } => "UnsupportedVersion",
        VaultError::Unsupported(_) => "Unsupported",
        _ => return unexpected(&Error::Vault(*e)),
    };
    Some(("Vault", name.into()))
}

fn vault(e: &VaultError) -> &'static str {
    match e {
        VaultError::NotKdbx => "這不是 KDBX 檔案。",
        VaultError::UnsupportedVersion { .. } => {
            "這是較舊或較新的 KDBX 版本，只能開啟 KDBX 4。可先用 KeePassXC 轉成 KDBX 4。"
        }
        VaultError::Unsupported(_) => "檔案用了這裡不支援的設定，例如金鑰檔。",
        VaultError::HeaderDamaged | VaultError::Damaged(_) | VaultError::BadXml => {
            "檔案已損壞，請改用備份。"
        }
        VaultError::KdfLimits => "開啟這份檔案需要的記憶體或計算量超過這台電腦的上限。",
        VaultError::WrongKeyOrDamaged | VaultError::WrongPassword => {
            "主密碼不對，或這份檔案已損壞。"
        }
        VaultError::TooLarge => "內容太大，超過上限。",
        VaultError::Random => "系統的亂數產生器沒有回應，請重新開機後再試。",
        VaultError::SelfCheck => "寫出的內容和畫面上的不一致，所以沒有儲存。請回報這個問題。",
        VaultError::ReadOnly => "有項目共用同一個編號，修復之後才能更改。",
        VaultError::NotFound => "找不到這個項目，它可能已經被移除。",
        VaultError::Placeholder => "密碼裡有 {TITLE} 這類寫法，其他密碼軟體會換成別的內容。",
    }
}

pub fn second(error: FileError) -> String {
    match error {
        FileError::SecondDiffers(n) => {
            format!("第二個備份位置有 {n} 個同名檔案內容不同，已保留兩邊的檔案")
        }
        FileError::SecondIncomplete { differs, disk } => {
            let cause = disk.map_or("請確認連線和檔案。", |d| file(&FileError::Disk(d)));
            format!(
                "第二個備份位置未完整同步，至少有 {differs} 個同名檔案內容不同，已保留兩邊的檔案。{cause}"
            )
        }
        FileError::Disk(DiskError::Redirected) => {
            "第二個備份位置不支援連結或掛載資料夾，請選擇實際資料夾".into()
        }
        FileError::Disk(DiskError::Busy) => {
            "第二個備份位置未完整同步，檔案正被其他程式使用，請稍後再試。".into()
        }
        _ => "第二個備份位置未完整同步，請確認連線和檔案".into(),
    }
}

fn file(e: &FileError) -> &'static str {
    match e {
        FileError::Disk(DiskError::NotFound) => "找不到檔案或資料夾。",
        FileError::Disk(DiskError::AlreadyExists) => "已有同名檔案或資料夾，請確認位置。",
        FileError::Disk(DiskError::Redirected) => {
            "不支援轉接點、掛載資料夾或資料夾連結，請選擇實際資料夾。"
        }
        FileError::Disk(DiskError::Busy) => "檔案正被其他程式使用，請稍後再試。",
        FileError::TooLarge | FileError::Disk(DiskError::TooLarge) => {
            "檔案超過 64 MB，無法讀取或寫入。"
        }
        FileError::Disk(_) => "磁碟讀寫失敗，請確認空間足夠、權限正常。",
        FileError::Verify => "寫入後讀回的內容不一樣，這顆磁碟可能有問題。",
        FileError::Random => "系統的亂數產生器沒有回應，請重新開機後再試。",
        _ => "檔案在這段時間內改變了，請再試一次。",
    }
}

/// Said once before a new master password that is only modest is taken.
const MODEST: &str =
    "這個主密碼可以用，但檔案萬一外流，比較容易被猜出。加長會更安全；要照用，請再按一次。";

const AS_IS: &str =
    "這個欄位含有 KeePass 的代換語法，FastVault 不會代換。要照原文複製，請再按一次。";

// Asked where the vault keeps no earlier versions, as another program may
// have set it.
const RESTORE_LOSES: &str = "這個保險箱設定為不保留修改歷程：還原後，現在的內容和其他版本都會移除，只能從較早的備份找回。要照做，請再按一次。";
const REMOVE_LOSES: &str = "這個保險箱設定為不保留修改歷程：移除後，這個附件和先前的版本都會移除，只能從較早的備份找回。要照做，請再按一次。";
const ATTACH_LOSES: &str = "這個保險箱設定為不保留修改歷程：加入附件後，先前的版本會移除，同名的附件會被取代，只能從較早的備份找回。要照做，請再按一次。";

/// What a question says.
pub fn ask(ask: Ask) -> &'static str {
    match ask {
        Ask::Copy(_) | Ask::CopyTyped(_) => AS_IS,
        Ask::Modest => MODEST,
        Ask::Loses(Act::Attach) => ATTACH_LOSES,
        Ask::Loses(Act::RestoreVersion) => RESTORE_LOSES,
        Ask::Loses(_) => REMOVE_LOSES,
    }
}

pub fn weak(w: WeakPassword) -> &'static str {
    match w {
        WeakPassword::Unseen => "夾帶了看不見的字元，之後會打不出來。請用鍵盤輸入",
        WeakPassword::TooShort => "至少要 8 個字",
        WeakPassword::TooGuessable => "太容易猜到。多加幾個不相關的字，或用「產生一組」",
    }
}

pub fn import(e: &ImportError) -> String {
    match e {
        ImportError::TooLarge => "檔案超過 16 MB，請分成幾個檔再匯入。".into(),
        ImportError::TooManyRows => "超過 2 萬列，請分成幾個檔再匯入。".into(),
        ImportError::TooManyColumns => "欄位超過 256 欄。".into(),
        ImportError::Undecodable { row } => {
            format!("第 {row} 列有讀不出的文字，請改選其他編碼。")
        }
        ImportError::UnterminatedQuote { row } => {
            format!("第 {row} 列的引號沒有結尾，請先修正檔案。")
        }
        ImportError::UnknownHeader => {
            "認不出哪一欄是密碼。請把第一列的欄位名稱改成：名稱、帳號、密碼、網址、備註。".into()
        }
    }
}

/// An address that may be opened, as it will be. Names in it that hold a
/// user or that no browser is for are refused.
pub fn web(url: &str) -> Option<String> {
    let url = url.trim();
    let (scheme, rest) = url.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let host = rest.split(['/', '?', '#', '\\']).next()?;
    let plain = |c: char| c.is_ascii_graphic() && !matches!(c, '"' | '<' | '>' | '\\' | '`' | '^');
    let named = !host.is_empty() && !host.contains('@') && host.is_ascii();
    (named && rest.chars().all(plain)).then(|| format!("{scheme}://{rest}"))
}

/// A recovery code in lines of three groups, which are easier to copy by hand.
pub fn code_lines(code: &str, between: &str) -> Vec<Zeroizing<String>> {
    let groups: Vec<&str> = code.split('-').collect();
    let threes = groups.chunks(3).enumerate();
    let line = |(n, part): (usize, &[&str])| {
        // Of its full size at once, as growing would leave copies behind.
        let size = code.len() + part.len() * between.len();
        let mut line = Zeroizing::new(String::with_capacity(size));
        for (m, group) in part.iter().enumerate() {
            line.push_str(if m > 0 { between } else { "" });
            line.push_str(group);
        }
        if (n + 1) * 3 < groups.len() {
            line.push_str(between.trim_end());
        }
        line
    };
    threes.map(line).collect()
}

/// `local` counts from 1970 in local time.
pub fn day(local: i64) -> String {
    let Ok(t) = OffsetDateTime::from_unix_timestamp(local) else {
        return "時間不明".into();
    };
    format!("{}-{:02}-{:02}", t.year(), u8::from(t.month()), t.day())
}

pub fn minute(local: i64) -> String {
    let Ok(t) = OffsetDateTime::from_unix_timestamp(local) else {
        return "時間不明".into();
    };
    format!("{} {:02}:{:02}", day(local), t.hour(), t.minute())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_plain_web_addresses_are_opened() {
        for good in [
            "https://a.example/x?y=1#z",
            " HTTP://a.example:8080 ",
            "https://[::1]/",
        ] {
            assert!(web(good).is_some(), "{good}");
        }
        for bad in [
            "",
            "a.example",
            "cmd://calc",
            "file:///c:/x",
            "javascript:alert(1)",
            "https://",
            "https:///x",
            "https://bank.example@evil.example/",
            "https://a.example\\@evil.example/",
            "https://a.example/\" --x",
            "https://a.example/\nx",
            "https://ｅvil.example/",
        ] {
            assert_eq!(web(bad), None, "{bad}");
        }
        assert_eq!(
            web("HTTP://x.example/A").as_deref(),
            Some("http://x.example/A")
        );
    }

    #[test]
    fn a_code_in_lines() {
        let lines = |between| -> Vec<String> {
            let lines = code_lines("AB-CD-EF-GH-IJ-KL-MN", between);
            lines.iter().map(|l| l.to_string()).collect()
        };
        assert_eq!(lines("-"), ["AB-CD-EF-", "GH-IJ-KL-", "MN"]);
        assert_eq!(lines(" - "), ["AB - CD - EF -", "GH - IJ - KL -", "MN"]);
    }

    #[test]
    fn a_wrong_choice_is_not_noted() {
        for e in [
            Error::WrongPassword,
            Error::WeakPassword(WeakPassword::Unseen),
            Error::WeakPassword(WeakPassword::TooShort),
            Error::WeakPassword(WeakPassword::TooGuessable),
            Error::RecoveryCode,
            Error::Vault(VaultError::WrongPassword),
            Error::Vault(VaultError::WrongKeyOrDamaged),
            // The disk has noted it already.
            Error::Files(FileError::Disk(DiskError::Other(
                std::io::ErrorKind::PermissionDenied,
            ))),
        ] {
            assert_eq!(unexpected(&e), None, "{e:?}");
        }
    }

    #[test]
    fn an_applied_choice_is_not_described_as_a_conflict() {
        for state_not_written in [false, true] {
            let words = describe(&Error::ChoiceUnconfirmed {
                reason: DiskError::Busy,
                state_not_written,
            });
            assert!(words.contains("還無法核對正式檔"));
            assert!(words.contains("再解鎖一次"));
            assert!(words.contains("正被其他程式使用"));
            assert!(!words.contains("唯讀"));
            assert_eq!(words.contains("存檔紀錄尚未寫入"), state_not_written);
            assert!(!words.contains("改變了"));
        }
    }

    #[test]
    fn denied_verification_explains_the_next_unlock_with_or_without_a_record() {
        for state_not_written in [false, true] {
            let words = describe(&Error::ChoiceUnconfirmed {
                reason: DiskError::Other(std::io::ErrorKind::PermissionDenied),
                state_not_written,
            });
            assert!(words.contains("vault.kdbx"));
            assert!(words.contains("取消「唯讀」"));
            assert!(words.contains("讀寫權限"));
            assert!(words.contains("再解鎖一次"));
            assert!(!words.contains("副本選擇"));
            assert_eq!(words.contains("存檔紀錄尚未寫入"), state_not_written);
        }
    }

    #[test]
    fn a_real_error_is_noted_by_name() {
        for (e, stage, name) in [
            (Error::Vault(VaultError::Damaged("")), "Vault", "Damaged"),
            (Error::Files(FileError::Verify), "Files", "Verify"),
            (
                Error::Files(FileError::Disk(DiskError::Busy)),
                "Files",
                "Busy",
            ),
        ] {
            assert_eq!(unexpected(&e), Some((stage, Cause::Name(name))), "{e:?}");
        }
    }

    #[test]
    fn a_file_of_the_vault_that_is_of_another_kind_is_noted() {
        let version = VaultError::UnsupportedVersion { major: 3, minor: 1 };
        for (e, name) in [
            (VaultError::NotKdbx, "NotKdbx"),
            (version, "UnsupportedVersion"),
            (VaultError::Unsupported("a key file"), "Unsupported"),
        ] {
            let wanted = Some(("Vault", Cause::Name(name)));
            assert_eq!(unexpected_own(&e), wanted, "{e:?}");
            // Picked to be imported, it is a wrong choice.
            assert_eq!(unexpected(&Error::Vault(e)), None, "{e:?}");
        }
        assert_eq!(unexpected_own(&VaultError::WrongPassword), None);
    }

    #[test]
    fn times() {
        assert_eq!(minute(1_798_117_227), "2026-12-24 13:00");
        assert_eq!(minute(i64::MAX), "時間不明");
    }
}
