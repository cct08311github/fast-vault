# FastVault 交接

**接力棒：** 進行中：Codex，2026-12-29 18:34（台灣時間），分支 `codex/13-fast-common-windows`，[Issue #13](https://github.com/cct08311github/fast-vault/issues/13)。

**目前用候選版，等 fast-common 定案**。定案前不可合併到 `main`，也不可發佈。舊工作分支的 1.0 準備工作已納入 `main`，本分支從 `1e9e05f` 接續。

## 本次換版

- `fast-log`、`fast-look`、`fast-ui` 一起固定在 [fast-common 候選提交 `f4ea945`](https://github.com/cct08311github/fast-common/commit/f4ea94599a9e471a42a49176963c5c0e99c1e6f5)。完整編號為 `f4ea94599a9e471a42a49176963c5c0e99c1e6f5`。已同步 `Cargo.lock` 與 `licenses/third-party.txt`，其他依賴未變。
- 每次開啟選單時呼叫 `CommandList::appear`。第一次點擊時若清單仍空白，同一選單顯示結果後，第二次點擊要等放開才選取。關閉再重開不沿用先前的點擊。回歸測試在舊版 `395b251` 失敗，在候選版通過。
- 本機格式檢查、Clippy（含 Windows MSVC 目標）、授權清單與 `cargo deny` 通過。工作區測試 330 項通過，7 項互通測試另跑。
- 待驗證本次提交的 Wine 視窗測試、Windows 完整檢查及 KeePassXC、pykeepass 互通。只用虛構資料。

## 下一步

1. 核對 fast-common 正式公布且可從其主線取得的定案提交。**若提交不同，三個套件必須再換一次編號、同步鎖定檔與授權清單，重跑本機、Wine、Windows 完整檢查和互通測試。** 公開內容檢查的 hook 另依 fast-common 定案與 Windows 驗證結果更新。
2. FastVault 1.0 全部程式碼（含安全）**待審**。依 [待審清單](reviews/pending.md) 補齊涵蓋範圍，用 `ai-review` 全版審查，處理屬實意見並複查。差異收據僅適用各自的提交。核實定案版本、全版收據及必要檢查後才可合併。
3. 合併後依 [README](../README.md#發佈新版) 在 `main` 執行 Check 的 `publish` 建立不公開草稿。核對分支、提交、兩個工作結果、執行紀錄的 SHA-256 及出處證明。長期保留同次建置的程式與符號檔。分支產物只供測試。
4. 1.0 已獲有條件發佈同意。必須用**同一份草稿**完成[真機檢查](machine-check.md)，通過後才可公開。用虛構資料驗證啟動、鎖定、記憶體、剪貼簿、各種第二備份位置、配置失敗、24 小時模糊測試與存檔中斷電 20 次。未驗證項不得算通過。

   另按[原驗收條件](https://github.com/cct08311github/fast-vault/blob/1e9e05f4caf20f2503934e7bf4bc13208348a7de/docs/HANDOFF.md#下一步)核對解鎖與鎖定後的完整傾印（UTF-8、UTF-16）、連續複製與立即鎖定、剪貼簿歷程，以及第二位置斷開後重新接回的補齊結果。

## 未解決與待確認

- 功能與設計差異見 [progress.md](progress.md)，歷次測試與審查範圍見[舊版交接紀錄](https://github.com/cct08311github/fast-vault/blob/1e9e05f4caf20f2503934e7bf4bc13208348a7de/docs/HANDOFF.md)。舊結果不可替代新版本驗證。
- 保留 KDBX 4、紙本復原碼搭配復原檔的設計。設計第 9 節的密碼供應不在 1.0 範圍，不可動工。前次試用回饋與 1Password CSV 欄名仍待核對。
- fast-common 需求由共用元件主責方處理。fast-log 待提供只接受固定名稱與原因的致命錯誤紀錄，記為 `kind=crash`、不受一般錯誤行數上限影響，寫完清除 `running`。提供後再由 `memory.rs` 的 `Decrypt`、`Encrypt`、`NoMemory` 三處採用。
