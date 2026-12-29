# FastVault 交接

**接力棒：** 進行中，Claude，2026-12-30 00:40（台灣時間），分支 `claude/project-thread-15mdqj`（從 `codex/14-vault-review` 開出，完成後併回），只把 fast-common 換成定案版，[Issue #14](https://github.com/cct08311github/fast-vault/issues/14)。

**審查規則已更新（使用者 2026-12-29）：** 最多三輪，只剩低風險時列清單一次決定，合併和發佈前先問。見 [AGENTS.md](../AGENTS.md) 的「審查與交付」。

**目前用候選版，等 fast-common 定案**。`main` 仍為 `1e9e05f`。定案前不合併、不發佈。

## [候選版換版 #13](https://github.com/cct08311github/fast-vault/issues/13) 與全版審查

- `fast-log`、`fast-look`、`fast-ui` 固定在 [fast-common `f4ea945`](https://github.com/cct08311github/fast-common/commit/f4ea94599a9e471a42a49176963c5c0e99c1e6f5)。同步 `Cargo.lock` 及 `licenses/third-party.txt`，其餘依賴未變。
- [fast-common 公告](https://github.com/cct08311github/fast-common/pull/1) 另列候選 `268d260`，保留指定的 `f4ea945`。
- `982ce4d` 換版差異審查、[Windows 370 項及互通 7 項](https://github.com/cct08311github/fast-vault/actions/runs/52511932038)通過。1.0 全版 15 段已有意見，尚未取得通過收據。
- #14 從 `main` 開分支，`62f9ed6` 整合 #13。`739ce69` 整批提交資料往返、存檔與備份、介面及驗收工具修正。尚未合併到 `main`，未建草稿或發佈。
- 本機已做整批 Code Review 與安全檢查。只用虛構資料。格式、Clippy（含 Windows MSVC）、授權、cargo deny 通過。macOS 一般與最佳化各 349 項、驗收工具 4 項通過。
- Wine 視窗、雙擊、換檔各 1 項通過。[Windows 檢查](https://github.com/cct08311github/fast-vault/actions/runs/52532173857)的 KeePassXC 與 pykeepass 互通 7 項通過。Windows 仍在執行，先查結果。
- 本輪已清點全版與預檢三段差異，尚未送複審。三項資產與清單已確認。

## 下一步

1. fast-common 須以 merge commit 定案。合併與建草稿前核對三套件。若編號不同，更新版本、鎖定檔與授權清單，重跑本機、Wine、Windows 完整檢查與互通。公開內容 hook 待定案及 Windows 通過才更新。
2. [1.0 全版含安全待審](reviews/pending.md)。核對前次意見，修正後重做 Code Review、驗證及安全檢查，再用 `ai-review` 整批複審最終版本。須核實全版、整合差異、共用來源收據及必要檢查才可合併。
3. 合併後依 [README](../README.md#發佈新版) 在 `main` 跑 `publish` 建不公開草稿。核對提交、兩項工作、SHA-256 與出處證明，保留同次建置的程式及符號檔。
4. 1.0 已獲有條件同意，公開前再問一次。須用**同一份草稿**做[真機檢查](machine-check.md)，通過後才可公開。
   - 冷開機及忙碌時啟動正常。Win+L、遠端斷線、閒置均鎖定。完整傾印先在解鎖時找到測試密碼，鎖定後 UTF-8、UTF-16 均找不到主密碼及項目密碼。
   - 輸入框複製後立即鎖定或再按複製，皆按時清空且歷程無殘留。第二備份在 NTFS 隨身碟、exFAT、不同帳號網路共用須逐位元組相同，接回後補齊。
   - 配置失敗不留傾印。`FASTVAULT_FUZZ=86400` 跑 24 小時。存檔中斷電 20 次。

## 已定案，不重議

[設計](design.md)第 1、3、5、9 節仍有效。KDBX 4，紙本復原碼須搭配復原檔。主密碼與復原碼都沒有就無法開啟，不留後門。不和筆記共用主密碼。FastRemote 加密儲存照舊，不自動搬移密碼。1.0 不供應密碼。第 9 節列出原案停用原因及隔離待測項目，重新設計及評審前不可動工。須等 FastPdf 採用隔離的 FastPage 才可開放。

## 未解決與待確認

- [進度](progress.md)與[歷次收據、審查範圍及模糊測試](https://github.com/cct08311github/fast-vault/blob/1e9e05f4caf20f2503934e7bf4bc13208348a7de/docs/HANDOFF.md#現況)。
- 待核對試用回饋及 1Password CSV 欄名。只看標題列，不提交匯出檔。
- fast-common 需求留給主責方。fast-log 致命錯誤只收固定名稱和原因，寫 `kind=crash`，不受 200 行上限影響，清除 `running`。提供後由 `memory.rs` 的 `Decrypt`、`Encrypt`、`NoMemory` 採用。
