# FastVault 交接

**接力棒：** 進行中，Codex，2027-01-01 09:18（UTC+8）。從 `main`（`5cc9ea2`）建立 `codex/23-readonly-vault`，處理 [#23](https://github.com/cct08311github/fast-vault/issues/23) 的唯讀主檔開啟流程與回歸測試。待審。

**1.0.0.0（2026-12-31）：** 使用者決定先發佈，全版審查與下面的驗收在發佈後補做，待辦在 [#18 到 #21](https://github.com/cct08311github/fast-vault/issues)。只限這一次，之後的版本仍要先審完、先問使用者。以下「不可發佈」的舊敘述以這段為準。版本號規則見 [release.md](release.md#版本號)。

## 目前版本

- 目標 `main`（`1e9e05f`）。#14 尚未合併，1.0.0 未建草稿或發佈。**全版含安全待審，整合差異待複審**。合併、建草稿及公開前分別核對授權範圍與交付條件，見 [AGENTS.md](../AGENTS.md)。
- #13 已整合。[PR #16](https://github.com/cct08311github/fast-vault/pull/16) 換用 fast-common 定案版 `f60e38a`。[先前的交接與驗證紀錄](https://github.com/cct08311github/fast-vault/blob/9996febecfb9e3a30c3a521b0212e2f5b340e5c4/docs/HANDOFF.md)。
- `cacf515` 起新保險箱、復原檔與草稿用 AES-256-CBC。既有 ChaCha20 不自動換設定，KeePassXC 偶爾無法存檔時見使用說明第 8 節。
- `4cf272c` 限定 `chrono` 維護公告的例外只適用測試用 `keepass@0.18.9`，正式建置另查一般與建置相依套件。未改鎖定檔及授權清單。
- `8472426` 已整合換檔與復原選擇、第二位置備份、桌面提示及驗收紀錄調整。非作者 Code Review 已通過至此提交。已做本機安全檢查與[公開內容檢查](https://github.com/cct08311github/fast-vault/actions/runs/52723246648)，本機及 GitHub 都未載入私人詞表。
- `8472426` 格式、Clippy（含 MSVC）、授權清單、Python 3 項與 `cargo deny check` 通過。macOS 一般及最佳化各 397 項，驗收工具各 23 項。Wine 視窗與 15 項補測通過。Wine 的 `icacls` 無實作，權限繼承及日誌以 Windows 核對。[Windows](https://github.com/cct08311github/fast-vault/actions/runs/52723279244) 通過 470 項，含 500 次存檔期間中斷程式，互通另 7 項。已逐項核對 420 項本機案例與 50 項 Windows 專屬案例，含 93 項指定回歸測試。三份分支產物的 SHA-256 相符，同次建置的四份主程式、兩份符號檔各自相同。

## 下一步

1. 首三輪差異審查共 11 段。已獲准集中修正，再加一次複審。最後一輪仍有必修就停止交付。僅剩低風險時列清單一次決定。最新結果看 [#14](https://github.com/cct08311github/fast-vault/issues/14) 及對應 PR。
2. [待審清單](reviews/pending.md)。已核對 `982ce4d` 全版 15 段原始報告、處置及三項資產確認依據。舊收據仍待確認，交付前須核對本版全程式碼覆蓋及實際差異的有效收據。
3. `fast-log`、`fast-look`、`fast-ui` 對應的 49 個檔案（含共用設定）已核對定案提交的 9 段收據。主程式整合另審。合併與建草稿前再查定案提交仍在上游主線。換版須同步鎖定檔、授權清單及重驗。公開內容檢查的上游實測狀態另核。
4. 通過後依 [README](../README.md#發佈新版) 在 `main` 驗證同次建置的草稿、程式、符號、SHA-256 及出處證明。用**同一份草稿**做[真機檢查](machine-check.md)與[設計第 12 節](design.md#12-驗證)驗收。Windows 真機驗收、24 小時測試及存檔期間虛擬機斷電 100 次仍待完成。略過檢查後需重建基準。分支產物只供前期檢查。

## 範圍與待確認

- KDBX 4。紙本復原碼必須搭配復原檔，不與其他工具共用主密碼。1.0 不供應密碼。依設計第 9 節，須重新設計、評審並滿足隔離條件。1.0.0 不支援 `--request`，啟動中心需改用直接啟動，狀態待主責方核實。
- [開發進度](progress.md)。試用回饋、1Password CSV 標題列待核實，勿提交匯出檔。共用日誌需求仍由上游主責方處理，詳見先前交接。
