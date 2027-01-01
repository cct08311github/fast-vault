# FastVault 交接

**接力棒：** 進行中。Codex，2027-01-01 23:03 +08:00。[#18 登記](https://github.com/cct08311github/fast-vault/issues/18#issuecomment-8283841878)，分支 `codex/18-windows-acceptance`。由 `27c5cdb` 接續 Windows 驗收，僅用合成資料。必驗項目未齊不發佈。

**1.0.0.0（2026-12-31）：** 使用者決定先發佈，全版審查與下面的驗收在發佈後補做，待辦在 [#18 到 #21](https://github.com/cct08311github/fast-vault/issues)。只限這一次，之後的版本仍要先審完、先問使用者。以下「不可發佈」的舊敘述以這段為準。版本號規則見 [release.md](release.md#版本號)。

## 目前版本

- [#19](https://github.com/cct08311github/fast-vault/issues/19) 已取消 Windows 24 小時損壞檔耐久測試和 10 次虛擬機斷電驗收。前者未執行，後者本輪為 0／10。兩項都不列為通過。保留舊報告、Linux 手動測試及 500 次程序中止測試。
- 本批至台北時間 2027-01-03 16:00 前，依授權免做 ai-review 全版與差異審查，未執行項目不列為通過。獨立複核、安全檢查及驗收照常。結果見各票與對應 PR。

- [PR #17](https://github.com/cct08311github/fast-vault/pull/17) 已合併，1.0.0.0 的主線是 [PR #22](https://github.com/cct08311github/fast-vault/pull/22) 的 `5cc9ea2`。#23 沿用此基準，發佈說明保持「尚未發佈」。
- 核對正式檔時若存取遭拒，會提示檢查唯讀屬性與讀寫權限，處理後須再解鎖。自動處理副本時不再誤稱使用者選了副本。未改換檔、備份或解鎖規則。
- `e57a8c6` 已通過本機、Wine、[Windows 與互通檢查](https://github.com/cct08311github/fast-vault/actions/runs/53089661926)。獨立 Code Review、安全檢查已完成。差異審查第一輪的提示文字已修正並補測。全版及補審未完成部分經本批限時豁免，未列為通過。整合後結果見該票 PR。
- #13 已整合。[PR #16](https://github.com/cct08311github/fast-vault/pull/16) 換用 fast-common 定案版 `f60e38a`。[先前的交接與驗證紀錄](https://github.com/cct08311github/fast-vault/blob/9996febecfb9e3a30c3a521b0212e2f5b340e5c4/docs/HANDOFF.md)。
- `cacf515` 起新保險箱、復原檔與草稿用 AES-256-CBC。既有 ChaCha20 不自動換設定，KeePassXC 偶爾無法存檔時見使用說明第 8 節。
- `4cf272c` 限定 `chrono` 維護公告的例外只適用測試用 `keepass@0.18.9`，正式建置另查一般與建置相依套件。未改鎖定檔及授權清單。
- [先前驗收與待審紀錄](https://github.com/cct08311github/fast-vault/blob/5cc9ea272bdb5956a2c9a17f7ce6771b2c2bc861/docs/HANDOFF.md) 及[歷史審查清單](reviews/pending.md)保留，舊收據不能代替本版驗證。

## 下一步

1. 本票合併後核對主線檢查與 `FastVault-release-main-<提交>`、符號、摘要及出處證明。依[發佈流程](release.md)使用同次建置的成品做[真機檢查](machine-check.md)，不再先建草稿。分支產物只供前期檢查。
2. `3198abe` 已通過 [Windows 互通 8 項](https://github.com/cct08311github/fast-vault/actions/runs/53151840205)，含 KeePassXC 2.8.0 圖形版合成資料互存 20 輪。其餘驗收見 #18、#20。發佈前核對同版證據，發佈後重驗下載檔。
3. [#14](https://github.com/cct08311github/fast-vault/issues/14) 的整合複驗已結案。共用元件仍固定 `f60e38a`。若要換版，須另行核對鎖定檔、授權清單與整合測試。

## 範圍與待確認

- KDBX 4。紙本復原碼必須搭配復原檔，不與其他工具共用主密碼。1.0 不供應密碼。依設計第 9 節，須重新設計、評審並滿足隔離條件。1.0.0 不支援 `--request`，啟動中心需改用直接啟動，狀態待主責方核實。
- [開發進度](progress.md)。試用回饋、1Password CSV 標題列待核實，勿提交匯出檔。共用日誌需求仍由上游主責方處理，詳見先前交接。
