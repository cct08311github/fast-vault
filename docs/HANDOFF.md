# FastVault 交接

**接力棒：** 可接手，Codex，2026-12-29 19:14（台灣時間），分支 `codex/13-fast-common-windows`，[Issue #13](https://github.com/cct08311github/fast-vault/issues/13)。

**目前用候選版，等 fast-common 定案**。定案前不可合併到 `main`，也不可發佈。`main`（`1e9e05f`）已先合併 1.0 準備工作，仍待全版審查，不可發佈。

## 本次換版

- `fast-log`、`fast-look`、`fast-ui` 固定在 [fast-common `f4ea945`](https://github.com/cct08311github/fast-common/commit/f4ea94599a9e471a42a49176963c5c0e99c1e6f5)。同步 `Cargo.lock` 及 `licenses/third-party.txt`，其餘依賴未變。
- 開選單時呼叫 `CommandList::appear`。空清單點過一次，結果出現後第二下放開才選取，重開不沿用。
- 舊版 `395b251`（無 `appear()`）在同一選單放開第二下後 `s.app.menu.is_none()` 失敗。候選版有無呼叫均通過，因選單每次重建。fast-ui 另有 2 項測試通過，含重用面板時的重設。
- 全程用虛構資料。`f7966b7` 在 macOS 通過格式、Clippy（含 Windows MSVC 目標）、授權清單、`cargo deny` 及 330 項測試。Linux Wine 視窗與雙擊各 1 項通過，日誌由 Windows 驗證。
- [Windows 完整檢查 `3690a97`](https://github.com/cct08311github/fast-vault/actions/runs/52505842753) 370 項通過，含雙擊、日誌及存檔時終止程序 500 次。另跑 KeePassXC 2.8.0 與 pykeepass 4.2.0 互通 7 項全過。兩次受測提交只差本檔。

## 下一步

1. fast-common 須用 merge commit，不可 squash 或 rebase。合併及建草稿前核對三套件均鎖定其主線定案提交。**若提交不同，三個套件須再換版、同步鎖定檔與授權清單，重跑本機、Wine、Windows 完整檢查和互通測試。** 公開內容檢查 hook 待定案並通過 Windows 驗證才更新。
2. FastVault 1.0 [全版（含安全）待審](reviews/pending.md)，用 `ai-review` 審查、修正並複查。Gemini 訂閱版 `1e9e05f..3690a97` 差異收據已核實（摘要前綴 `ea52c4afa37b7a75`），不含後續提交及 fast-common 原始碼。核實定案版本、全版收據及必要檢查後才可合併。
3. 合併後依 [README](../README.md#發佈新版) 在 `main` 跑 `publish` 建不公開草稿。核對分支、提交、兩項工作、執行紀錄的 SHA-256 及出處證明。長存同次建置的程式與符號檔。分支產物只供測試。
4. 1.0 已獲有條件同意。須用**同一份草稿**做[真機檢查](machine-check.md)，通過後才可公開。
   - 冷開機及忙碌時啟動正常。Win+L、遠端斷線、閒置均鎖定。完整傾印先在解鎖時找到測試密碼，鎖定後 UTF-8、UTF-16 均找不到主密碼及項目密碼。
   - 輸入框複製後立即鎖定或再按複製，皆按時清空且歷程無殘留。第二備份在 NTFS 隨身碟、exFAT、不同帳號網路共用須逐位元組相同，接回後補齊。
   - 配置失敗不留傾印。`FASTVAULT_FUZZ=86400` 跑 24 小時。存檔中斷電 20 次。

## 已定案，不重議

[設計](design.md)第 1、3、5、9 節仍有效。KDBX 4，紙本復原碼須搭配復原檔。主密碼與復原碼都沒有就無法開啟，不留後門。不和筆記共用主密碼。FastRemote 加密儲存照舊，不自動搬移密碼。1.0 不供應密碼。第 9 節列出原案停用原因及隔離待測項目，重新設計及評審前不可動工。須等 FastPdf 採用隔離的 FastPage 才可開放。

## 未解決與待確認

- [進度](progress.md)與[歷次收據、審查範圍及模糊測試](https://github.com/cct08311github/fast-vault/blob/1e9e05f4caf20f2503934e7bf4bc13208348a7de/docs/HANDOFF.md#現況)。
- 待核對試用回饋及 1Password CSV 欄名。只看標題列，不提交匯出檔。
- fast-common 需求留給主責方。fast-log 致命錯誤只收固定名稱和原因，寫 `kind=crash`，不受 200 行上限影響，清除 `running`。提供後由 `memory.rs` 的 `Decrypt`、`Encrypt`、`NoMemory` 採用。
