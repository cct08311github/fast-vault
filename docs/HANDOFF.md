# FastVault 交接

**接力棒：** 可接手，Codex 已交棒，2026-12-29 19:14（台灣時間），分支 `codex/13-fast-common-windows`，[Issue #13](https://github.com/cct08311github/fast-vault/issues/13)。

**目前用候選版，等 fast-common 定案**。定案前不可合併到 `main`，也不可發佈。`main`（`1e9e05f`）已先合併 1.0 準備工作，未通過全版審查前不可發佈。

## 本次換版

- `fast-log`、`fast-look`、`fast-ui` 一起固定在 [fast-common 候選提交 `f4ea945`](https://github.com/cct08311github/fast-common/commit/f4ea94599a9e471a42a49176963c5c0e99c1e6f5)。已同步 `Cargo.lock` 與 `licenses/third-party.txt`，其他依賴未變。
- 開選單時呼叫 `CommandList::appear`。空清單點過一次，結果出現後第二下放開才選取。重開不沿用前次點擊，仍可正常單擊。
- 舊版 `395b251`（無 `appear()`）在同一選單放開第二下後 `s.app.menu.is_none()` 失敗。候選版有無呼叫均通過，因每次均建立新選單。fast-ui 另有 2 項測試通過，含重用面板時的重設。
- 測試只用虛構資料。`f7966b7` 在 macOS 通過格式、Clippy（含 Windows MSVC 目標）、授權清單、`cargo deny` 及 330 項測試。Linux Wine 視窗與雙擊各 1 項通過，日誌由 Windows 驗證。
- [Windows 完整檢查 `3690a97`](https://github.com/cct08311github/fast-vault/actions/runs/52505842753) 370 項通過，含雙擊、日誌及存檔時終止程序 500 次。另跑 KeePassXC 2.8.0 與 pykeepass 4.2.0 互通 7 項全過。兩次受測提交只差本檔。

## 下一步

1. 合併及建草稿前須人工核對 fast-common 定案提交已入主線，與三個套件鎖定值相同。**若提交不同，三個套件須再換版、同步鎖定檔與授權清單，重跑本機、Wine、Windows 完整檢查和互通測試。** 公開內容檢查的 hook 另依 fast-common 定案與 Windows 驗證結果更新。
2. FastVault 1.0 全部程式碼（含安全）**待審**。依 [待審清單](reviews/pending.md) 補齊涵蓋範圍，用 `ai-review` 全版審查，處理屬實意見並複查。Gemini 訂閱版審過 `3690a97` 的 FastVault 差異，不含 fast-common 原始碼。核實定案版本、全版收據及必要檢查後才可合併。
3. 合併後依 [README](../README.md#發佈新版) 在 `main` 執行 Check 的 `publish` 建立不公開草稿。核對分支、提交、兩個工作結果、執行紀錄的 SHA-256 及出處證明。長期保留同次建置的程式與符號檔。分支產物只供測試。
4. 1.0 已獲有條件發佈同意。必須用**同一份草稿**完成[真機檢查](machine-check.md)，通過後才可公開。用虛構資料按[原驗收條件](https://github.com/cct08311github/fast-vault/blob/1e9e05f4caf20f2503934e7bf4bc13208348a7de/docs/HANDOFF.md#下一步)驗證啟動、鎖定、完整傾印（解鎖時先找到測試密碼作對照，鎖定後以 UTF-8、UTF-16 均找不到主密碼和項目密碼）、連續複製與立即鎖定、剪貼簿歷程、各第二備份位置重新接回後補齊、配置失敗、24 小時模糊測試與存檔中斷電 20 次。

## 已定案，不重議

[設計](design.md)第 1、3、5、9 節仍有效。採 KDBX 4，紙本復原碼須搭配復原檔。主密碼與復原碼都沒有就無法開啟，不留後門。不和筆記共用主密碼。FastRemote 保留原有加密儲存，不自動搬移密碼。1.0 不供應密碼。第 9 節記載原方案不可行的原因及待補測的連線隔離條件，重新設計及評審前不可動工。另須等 FastPdf 使用隔離的 FastPage 才可開放。

## 未解決與待確認

- [進度](progress.md)及歷次紀錄不可代替本版驗證。
- 前次試用回饋與 1Password CSV 欄名仍待核對。只看標題列，不提交匯出檔。
- 請 fast-common 主責方在 fast-log 提供只接受固定名稱與原因的致命錯誤紀錄，記為 `kind=crash`、不受 200 行上限影響，寫完清除 `running`。提供後再由 `memory.rs` 的 `Decrypt`、`Encrypt`、`NoMemory` 三處採用。
