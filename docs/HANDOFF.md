# FastVault 交接

**接力棒：** 進行中：Codex，2026-12-30 11:28（台灣時間），分支 `codex/14-vault-review`，[Issue #14](https://github.com/cct08311github/fast-vault/issues/14)。

## 目前版本

- 目標 `main`（`1e9e05f`）。#14 尚未合併，1.0.0 未建草稿或發佈。**全版含安全待審，整合差異待複審**。合併、建草稿及公開前分別核對授權範圍與交付條件，見 [AGENTS.md](../AGENTS.md)。
- `62f9ed6` 整合 #13，[PR #16](https://github.com/cct08311github/fast-vault/pull/16) 換用 fast-common 定案版 `f60e38a`。`c07f5c0`、`900ba8f` 更新草稿處理、備份與驗收工具。[先前交接與 410 項 Windows 檢查紀錄](https://github.com/cct08311github/fast-vault/blob/9721d7ce81c0434c302440660d04fc59312352e1/docs/HANDOFF.md)。
- `cacf515` 起新保險箱、復原檔與草稿用 AES-256-CBC。既有 ChaCha20 不自動換設定，KeePassXC 偶爾無法存檔時見使用說明第 8 節。
- `4cf272c` 限定 `chrono` 維護公告的例外只適用測試用 `keepass@0.18.9`，正式建置另查一般與建置相依套件。未改鎖定檔及授權清單。
- `92ddbc4` 及後續修正已整合至 `22b0f0e`，涵蓋存檔與復原、第二位置備份、桌面操作、使用說明及驗收工具。非作者 Code Review 已審至 `22b0f0e` 並通過。已做本機安全檢查。[公開內容檢查](https://github.com/cct08311github/fast-vault/actions/runs/52693387338)通過，本機未載入私人詞表。
- `22b0f0e` 格式、Clippy（含 MSVC）、授權清單及 Python 3 項通過。macOS 一般及最佳化各 381 項，驗收工具各 12 項通過。[同一提交的 Windows 檢查](https://github.com/cct08311github/fast-vault/actions/runs/52693413179)通過 441 項，含存檔時中斷程式 500 次。互通另 7 項全過，已核對 51 個指定案例。三份分支產物與各自的 SHA-256 相符。同次建置的四份主程式、兩份符號檔各自相同，說明及授權檔已核對。

## 下一步

1. 整合差異首輪（`9721d7c`，三段）及第二輪（`7fe7296`，四段）報告已收齊，意見已處理。第三輪結果與實際提交的收據以 #14 及對應 PR 為準。第三輪仍有必修就暫停交付，僅剩低風險時列清單一次決定。
2. [待審清單](reviews/pending.md)。`982ce4d` 全版 15 段待核對原報告及處置，三項資產已逐檔核對，仍待確認依據。待執行 `cargo deny check` 及 Linux 的 `scripts/wine-test.sh`。舊版測試及收據均不能直接視為本版通過。
3. `fast-log`、`fast-look`、`fast-ui` 對應的 49 個檔案（含共用設定）已核對定案提交的 9 段收據。主程式整合另審。合併與建草稿前再查定案提交仍在上游主線。換版須同步鎖定檔、授權清單及重驗。公開內容檢查的 hook 仍等上游實測。
4. 通過後依 [README](../README.md#發佈新版) 在 `main` 驗證同次建置的草稿、程式、符號、SHA-256 及出處證明。用**同一份草稿**做[真機檢查](machine-check.md)與[設計第 12 節](design.md#12-驗證)驗收。Windows 真機驗收、24 小時測試及存檔期間虛擬機斷電 100 次仍待完成。略過檢查後需重建基準。分支產物只供前期檢查。

## 範圍與待確認

- KDBX 4。紙本復原碼必須搭配復原檔，不與其他工具共用主密碼。1.0 不供應密碼。依設計第 9 節，須重新設計、評審並滿足隔離條件。1.0.0 不支援 `--request`，啟動中心需改用直接啟動，狀態待主責方核實。
- [開發進度](progress.md)。試用回饋、1Password CSV 標題列待核實，勿提交匯出檔。共用日誌需求仍由上游主責方處理，詳見先前交接。
