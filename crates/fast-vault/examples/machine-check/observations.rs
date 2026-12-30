//! Decisions made from what the desktop checks could actually observe.

use vault_core::kdbx::Locked;

use crate::checks::{Files, Listing};

pub const CHECK_FOLDER: &str =
    "若已建立 %LOCALAPPDATA%\\FastVault，工具未自動清理，請保留現場並人工核對資料夾後再重試。";

#[derive(Clone, Default)]
pub enum TestFolder<T> {
    #[default]
    Unused,
    Starting,
    Verified(T),
}

impl<T> TestFolder<T> {
    pub fn take_verified(&mut self) -> Result<Option<T>, &'static str> {
        match std::mem::take(self) {
            Self::Unused => Ok(None),
            Self::Starting => Err(CHECK_FOLDER),
            Self::Verified(folder) => Ok(Some(folder)),
        }
    }
}

pub fn active_session(session: Option<(bool, bool)>) -> Result<(), &'static str> {
    match session {
        None => Err("無法確認 Windows 工作階段狀態"),
        Some((false, _)) => Err("Windows 工作階段的連線已中斷"),
        Some((true, true)) => Err("Windows 工作階段已鎖定"),
        Some((true, false)) => Ok(()),
    }
}

pub fn lock_start(search: bool, session: Option<(bool, bool)>) -> Result<(), &'static str> {
    active_session(session)?;
    search.then_some(()).ok_or("解鎖後沒有看到搜尋框")
}

/// The process can exit while waiting for a reply from the window.
pub fn lock_result(
    mut exited: impl FnMut() -> Option<bool>,
    answers: impl FnOnce() -> bool,
    observed: Option<bool>,
    detail: String,
) -> (Option<bool>, String) {
    let before = exited();
    let responsive = before == Some(false) && answers();
    let unknown = |why: &str| (None, format!("{detail}。{why}"));
    match (before, exited()) {
        (Some(true), _) | (_, Some(true)) => {
            (Some(false), "鎖定驗收期間 FastVault 意外結束".into())
        }
        (None, _) | (_, None) => unknown("無法確認 FastVault 是否仍在執行"),
        _ if !responsive => unknown("FastVault 視窗無回應"),
        _ => (observed, detail),
    }
}

/// The local folder may have new files. The reconnected copy must be
/// unchanged until the next save.
pub fn reconnected(before: &Files, local: &Files, second: &Listing) -> Result<usize, &'static str> {
    let original = before
        .iter()
        .all(|(name, hash)| local.get(name) == Some(hash));
    match (original, second.matches(before)) {
        (true, true) => Ok(local.len() - before.len()),
        (false, true) => Err("本機舊檔有缺漏或內容改變"),
        (true, false) => Err("第二位置的內容與取走前不同"),
        (false, false) => Err("本機舊檔及第二位置的內容都與取走前不同"),
    }
}

/// Some is a verdict. None means that the observation was incomplete.
pub fn log(read: Result<(bool, Vec<String>), String>) -> (Option<bool>, String) {
    match read {
        Err(why) => (None, why),
        Ok((_, errors)) if !errors.is_empty() => (Some(false), errors.join("；")),
        Ok((true, _)) => (Some(true), String::new()),
        Ok((false, _)) => (None, "找不到執行中的日誌標記".into()),
    }
}

pub fn idle(
    sabotage: bool,
    observe: impl FnOnce() -> (u64, Option<u64>, bool),
) -> (Option<bool>, bool, u64) {
    let (elapsed, idle, locked) = if sabotage {
        (60_000, Some(60_000), false)
    } else {
        observe()
    };
    (
        crate::checks::idle_lock(elapsed, idle, locked),
        locked,
        elapsed,
    )
}

pub enum SaveProblem {
    Failed(&'static str),
    Unverified(String),
}

// Input, focus and file access errors do not establish a failed save.
impl From<String> for SaveProblem {
    fn from(why: String) -> Self {
        Self::Unverified(why)
    }
}

impl From<SaveProblem> for String {
    fn from(error: SaveProblem) -> Self {
        match error {
            SaveProblem::Failed(why) => why.into(),
            SaveProblem::Unverified(why) => why,
        }
    }
}

pub fn saved(before: Option<[u8; 32]>, after: Option<[u8; 32]>) -> Result<(), SaveProblem> {
    match (before, after) {
        (None, _) => Err(SaveProblem::Unverified("存檔前讀不到正式檔".into())),
        (_, None) => Err(SaveProblem::Unverified("存檔後讀不到正式檔".into())),
        (Some(a), Some(b)) if a == b => Err(SaveProblem::Failed("項目沒有存檔")),
        _ => Ok(()),
    }
}

pub fn saved_file(read: std::io::Result<Vec<u8>>) -> Result<Locked, SaveProblem> {
    let bytes = read.map_err(|e| format!("無法讀取保險箱檔（{}）", e.kind()))?;
    Locked::parse(&bytes).map_err(|_| SaveProblem::Failed("保險箱檔格式錯誤或已損壞"))
}

pub enum SecondSave {
    BeforeDetach,
    Offline,
    AfterAttach,
}

impl SecondSave {
    pub fn check(
        &self,
        saved: Result<bool, SaveProblem>,
        exited: bool,
    ) -> (Option<bool>, &'static str, String) {
        let name = match self {
            Self::BeforeDetach => "第二位置離線前存檔",
            Self::Offline => "第二位置不在時照常存檔",
            Self::AfterAttach => "第二位置接回後存檔",
        };
        let (verdict, mut detail) = match saved {
            Err(SaveProblem::Failed(why)) => (Some(false), why.into()),
            Ok(false) => (Some(false), "正式檔沒有新增的內容".into()),
            _ if exited => (Some(false), "存檔期間 FastVault 意外結束".into()),
            Err(SaveProblem::Unverified(why)) => (None, why),
            Ok(true) => (Some(true), String::new()),
        };
        if verdict != Some(true) && matches!(self, Self::Offline) {
            detail.push_str("。工具尚未接回第二位置，請確認並手動接回");
        }
        (verdict, name, detail)
    }
}

pub fn after_close<T>(check: Result<T, String>, close: Result<(), String>) -> Result<T, String> {
    match (check, close) {
        (Err(why), Err(other)) => Err(format!("{why}。結束程式時也發生錯誤：{other}")),
        (result, Ok(())) => result,
        (Ok(_), Err(why)) => Err(why),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_interruption_before_identification_can_only_leave_a_warning() {
        let mut folder = TestFolder::<u8>::Starting;
        let warning = folder.take_verified().unwrap_err();
        assert!(warning.contains("保留") && warning.contains("人工核對"));
        assert_eq!(folder.take_verified(), Ok(None));
        folder = TestFolder::Verified(7);
        assert_eq!(folder.take_verified(), Ok(Some(7)));
        assert_eq!(folder.take_verified(), Ok(None));
        assert_eq!(TestFolder::<u8>::Unused.take_verified(), Ok(None));
    }

    #[test]
    fn lock_setup_distinguishes_the_session_from_a_missing_search_box() {
        assert_eq!(lock_start(true, Some((true, false))), Ok(()));
        assert!(
            lock_start(false, Some((true, false)))
                .unwrap_err()
                .contains("搜尋框")
        );
        for (session, reason) in [
            (None, "無法確認"),
            (Some((false, false)), "中斷"),
            (Some((false, true)), "中斷"),
            (Some((true, true)), "鎖定"),
        ] {
            for search in [false, true] {
                let why = lock_start(search, session).unwrap_err();
                assert!(why.contains("工作階段") && why.contains(reason));
                assert!(!why.contains("搜尋框"));
                let (verdict, detail) = lock_result(|| Some(false), || false, None, why.into());
                assert_eq!(verdict, None);
                assert!(detail.contains(why) && detail.contains("無回應"));
            }
        }
    }

    #[test]
    fn an_exit_during_a_lock_check_overrides_a_missing_event_or_window() {
        for observed in [Some(true), Some(false), None] {
            let exited = lock_result(
                || Some(true),
                || panic!("window is gone"),
                observed,
                String::new(),
            );
            assert_eq!(exited.0, Some(false));
            assert!(exited.1.contains("意外結束"));
            let mut during = [Some(false), Some(true)].into_iter();
            assert_eq!(
                lock_result(|| during.next().unwrap(), || false, observed, String::new()),
                exited
            );
            assert_eq!(
                lock_result(|| Some(false), || false, observed, String::new()).0,
                None
            );
            assert_eq!(
                lock_result(|| None, || true, observed, String::new()).0,
                None
            );
            let mut lost = [Some(false), None].into_iter();
            assert_eq!(
                lock_result(|| lost.next().unwrap(), || true, observed, "sample".into()).0,
                None
            );
            assert_eq!(
                lock_result(|| Some(false), || true, observed, "sample".into()),
                (observed, "sample".into())
            );
        }
    }

    #[test]
    fn reconnect_distinguishes_changed_local_files_from_changed_copies() {
        let before = Files::from([("old".into(), [1; 32])]);
        let mut local = before.clone();
        let mut second = Listing {
            files: before.clone(),
            empty_period: false,
        };
        assert_eq!(reconnected(&before, &local, &second), Ok(0));
        local.insert("new".into(), [2; 32]);
        assert_eq!(reconnected(&before, &local, &second), Ok(1));
        local.insert("old".into(), [3; 32]);
        let why = reconnected(&before, &local, &second).unwrap_err();
        assert!(why.contains("本機") && !why.contains("第二位置"));
        local.clear();
        assert_eq!(reconnected(&before, &local, &second), Err(why));
        second.files.clear();
        let both = reconnected(&before, &local, &second).unwrap_err();
        assert!(both.contains("本機") && both.contains("第二位置"));
        let why = reconnected(&before, &before, &second).unwrap_err();
        assert!(why.contains("第二位置") && !why.contains("本機"));
        second.files = before.clone();
        second.empty_period = true;
        assert_eq!(reconnected(&before, &before, &second), Err(why));
    }

    #[test]
    fn known_errors_matter_even_without_the_running_marker() {
        for running in [true, false] {
            let errors = vec!["kind=test".to_owned()];
            let (verdict, detail) = log(Ok((running, errors)));
            assert_eq!(verdict, Some(false));
            assert_eq!(detail, "kind=test");
        }
        assert_eq!(log(Ok((false, vec![]))).0, None);
        assert_eq!(log(Err("read failed".into())).0, None);
        assert_eq!(log(Ok((true, vec![]))).0, Some(true));
    }

    #[test]
    fn idle_sabotage_tests_an_unlocked_vault_at_the_expected_time() {
        let sample = idle(true, || panic!("synthetic observation"));
        assert_eq!(sample, (Some(false), false, 60_000));
        assert_eq!(idle(false, || (60_000, Some(60_000), true)).0, Some(true));
        assert_eq!(idle(false, || (60_000, None, false)).0, None);
    }

    #[test]
    fn a_readable_unchanged_file_fails_but_a_missing_observation_does_not_decide() {
        let before = Some([1; 32]);
        assert!(matches!(saved(before, before), Err(SaveProblem::Failed(_))));
        assert!(matches!(
            saved(before, None),
            Err(SaveProblem::Unverified(_))
        ));
        assert!(matches!(
            saved(None, before),
            Err(SaveProblem::Unverified(_))
        ));
        assert!(saved(before, Some([2; 32])).is_ok());
    }

    #[test]
    fn an_invalid_save_is_different_from_a_file_we_cannot_read() {
        let denied = Err(std::io::ErrorKind::PermissionDenied.into());
        assert!(matches!(
            saved_file(denied),
            Err(SaveProblem::Unverified(_))
        ));
        assert!(matches!(
            saved_file(Ok(b"broken".to_vec())),
            Err(SaveProblem::Failed(_))
        ));
    }

    #[test]
    fn each_second_location_save_keeps_its_verdict_and_original_error() {
        use SecondSave::*;
        for stage in [BeforeDetach, Offline, AfterAttach] {
            let before = Some([1; 32]);
            let unchanged = || saved(before, before).map(|()| true);
            let unreadable = || Err(SaveProblem::from("read failed".to_owned()));
            let (verdict, title, detail) = stage.check(Ok(true), false);
            assert_eq!(verdict, Some(true));
            assert!(!title.is_empty());
            assert!(detail.is_empty());
            for exited in [false, true] {
                let (verdict, _, detail) = stage.check(unchanged(), exited);
                assert_eq!(verdict, Some(false));
                assert!(detail.starts_with("項目沒有存檔"));
                assert_eq!(detail.contains("未接回"), matches!(stage, Offline));
                let (verdict, _, detail) =
                    stage.check(Err(SaveProblem::Failed("cannot open")), exited);
                assert_eq!(verdict, Some(false));
                assert!(detail.starts_with("cannot open"));
                assert_eq!(stage.check(Ok(false), exited).0, Some(false));
            }
            let (verdict, _, detail) = stage.check(unreadable(), false);
            assert_eq!(verdict, None);
            assert!(detail.starts_with("read failed"));
            assert_eq!(detail.contains("未接回"), matches!(stage, Offline));
            assert_eq!(stage.check(unreadable(), true).0, Some(false));
            assert_eq!(stage.check(Ok(true), true).0, Some(false));
        }
    }

    #[test]
    fn closing_cannot_hide_the_original_error_or_allow_cleanup_after_failure() {
        let check = || Err::<(), _>("check error".to_owned());
        let close = || Err("close error".to_owned());
        let both = after_close(check(), close()).unwrap_err();
        assert!(both.starts_with("check error"));
        assert!(both.contains("close error"));
        assert_eq!(after_close(check(), Ok(())), check());
        assert_eq!(after_close(Ok(()), close()), close());
        assert_eq!(after_close(Ok(7), Ok(())), Ok(7));
        assert_eq!(after_close(Ok(None::<u8>), Ok(())), Ok(None));
        assert!(after_close(Ok(Some(7)), close()).is_err());
    }
}
