# FastVault 交接

**接力棒：** 進行中：Codex，2026-12-30 11:28（台灣時間），分支 `codex/14-vault-review`，[Issue #14](https://github.com/cct08311github/fast-vault/issues/14)。

## 目前版本

- 目標 `main`（`1e9e05f`）。#14 尚未合併，1.0.0 未建草稿或發佈。**全版含安全與整合差異待審**。合併、建草稿及公開前分別確認授權，見 [AGENTS.md](../AGENTS.md)。
- `62f9ed6` 整合 #13，`739ce69` 修正資料往返、存檔、備份、介面及驗收工具。[先前交接與測試](https://github.com/cct08311github/fast-vault/blob/0235f2f10e62213a8fb70dc14879c931436cc624/docs/HANDOFF.md)。
- [PR #16](https://github.com/cct08311github/fast-vault/pull/16) 換用 fast-common 定案版 `f60e38a`。同一提交 `c30744b` 的[單獨互通](https://github.com/cct08311github/fast-vault/actions/runs/52566068112)通過，[完整檢查](https://github.com/cct08311github/fast-vault/actions/runs/52566064055)有一項互通失敗，兩次執行不同。
- `cacf515` 起新保險箱、復原檔與草稿用 AES-256-CBC。既有 ChaCha20 不自動換設定，KeePassXC 偶爾無法存檔時見使用說明第 8 節。`cacf515` 的 Wine 視窗測試通過。`1b8d1d9` 的 [Windows 397 項與互通 7 項](https://github.com/cct08311github/fast-vault/actions/runs/52572647071)通過。
- `4cf272c` 將 `chrono` 維護公告 `RUSTSEC-2026-0543` 的例外限定於測試用的 `keepass@0.18.9`，正式建置會檢查一般與建置相依套件。未改鎖定檔及授權清單。
- `c07f5c0`、`900ba8f` 更新退出時的草稿處理、備份核對、待換檔選擇與真機驗收工具。格式、Clippy（含 MSVC）、授權清單與 3 項 Python 測試通過。macOS 一般及最佳化各 358 項通過，驗收工具各 8 項通過，本機略過的 7 項互通另在 Windows 執行。[同一提交的 Windows 檢查](https://github.com/cct08311github/fast-vault/actions/runs/52677809002)通過 410 項，互通另 7 項全過。三份分支產物的 SHA-256 與各自的紀錄相符。同次建置的四份程式與兩份符號檔各自相同，說明及授權檔已核對。

## 下一步

1. 獨立 Code Review 已審至 `900ba8f`（初審及兩次補審），六項皆結案。程式差異已做本機安全檢查。待以 `cargo deny check` 確認 `deny.toml`，並在 Linux 補跑 `scripts/wine-test.sh`。先前版本結果不能替代。
2. [待審清單](reviews/pending.md)。`982ce4d` 全版 15 段仍待核對原報告及處置。三項資產已逐檔核對，確認依據仍待查。整合差異目前預檢為三段，尚未正式送審。送審前核對最新版本與完整範圍，舊版收據不可視作本版通過。依規定至多三輪，剩低風險時列清單一次決定。
3. `fast-log`、`fast-look`、`fast-ui` 對應的 49 個檔案（含共用設定）已核對定案提交的 9 段收據。主程式整合另審。合併與建草稿前再查定案提交仍在上游主線。換版須同步鎖定檔、授權清單及重驗。公開內容檢查的 hook 仍等上游實測。
4. 通過後依 [README](../README.md#發佈新版) 在 `main` 驗證同次建置的草稿、程式、符號、SHA-256 及出處證明。用**同一份草稿**做[真機檢查](machine-check.md)與[設計第 12 節](design.md#12-驗證)驗收。Windows 真機驗收、24 小時測試及存檔中斷電 20 次仍待確認。分支產物只供前期檢查。

## 範圍與待確認

- KDBX 4。紙本復原碼必須搭配復原檔，不與其他工具共用主密碼。1.0 不供應密碼。依設計第 9 節，須重新設計、評審並滿足隔離條件。1.0.0 不支援 `--request`，啟動中心需改用直接啟動，狀態待主責方核實。
- [開發進度](progress.md)。試用回饋、1Password CSV 標題列待核實，勿提交匯出檔。共用日誌需求仍由上游主責方處理，詳見先前交接。
