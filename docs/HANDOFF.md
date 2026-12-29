# FastVault 交接

**接力棒：** 可接手，上棒 Claude，2026-12-30 01:40（台灣時間），分支 `codex/14-vault-review`，[Issue #14](https://github.com/cct08311github/fast-vault/issues/14)。如果是在 `claude/project-thread-15mdqj` 讀到這一行，代表還沒併回，仍由 Claude 進行中。

**審查規則已更新（使用者 2026-12-29）：** 最多三輪，只剩低風險時列清單一次決定，合併和發佈前先問。見 [AGENTS.md](../AGENTS.md) 的「審查與交付」。

**fast-common 已換成定案版 `f60e38a`**（2026-12-30）。`main` 仍為 `1e9e05f`。全版複審通過前不合併到 `main`、不發佈。

## 換版與全版審查

- `fast-log`、`fast-look`、`fast-ui` 固定在 fast-common 定案版 [`f60e38a`](https://github.com/cct08311github/fast-common/commit/f60e38acaaefc259b5db16d2c0125065ba5cc706)（[公告](https://github.com/cct08311github/fast-common/pull/1)）。只有這三個套件與它們用到的工作區設定，和先前的候選版 `f4ea945` 相同，程式不用改；兩個提交的其他部分不同。在 fast-common 對兩個提交各執行 `git ls-tree <提交> ui look log Cargo.toml Cargo.lock rust-toolchain.toml LICENSE`，七項都存在，物件編號逐一相同。`f60e38a` 已用 merge commit `46eab4b` 進入 fast-common 的 `main`（2026-12-30 查過）。保險箱沒有用到 `--request`、具名管道、`sandbox` 與 `read`。
- 換版提交 `c30744b`：Linux 349 項、Clippy（含 Windows MSVC）、授權清單、Wine 視窗測試通過。[Windows 完整檢查](https://github.com/cct08311github/fast-vault/actions/runs/52566064055)的 `windows` 工作通過，測試 394 項。[互通 7 項](https://github.com/cct08311github/fast-vault/actions/runs/52566068112)通過。獨立 Code Review 與安全檢查通過，範圍 `c6a38d1..c30744b`，由沒參與撰寫的審查者做，沒有正式收據。
- `cargo deny` 的來源、授權、禁用套件通過，但 2026-12-30 起多一項公告：`chrono` 停止維護（RUSTSEC-2026-0543）。它只經由測試對照用的 `keepass` 進來，不在成品裡，換版前就有。發佈前要處理。
- **新檔的外層加密改用 AES-256-CBC**（使用者 2026-12-30 同意；新保險箱、復原檔、草稿檔）。原因是 KeePassXC 的錯誤：外層是 ChaCha20 而且內容長度剛好是 1,024 的倍數時，它存不了檔，回報 `Cannot process 0 length data`。`c30744b` 的完整檢查因此有 1 項 `interop` 失敗。
  - 在 Linux 用 KeePassXC 2.7.6 重現：內容不壓縮，逐一改變長度各存一次，ChaCha20 的 2,048 次裡剛好每隔 1,024 失敗 1 次，磁碟上的原檔沒有變；AES-256 的 1,024 次都成功。2.8.0 是讀原始碼確認有同樣的問題。
  - 既有的 ChaCha20 保險箱照設計第 4.1 節保留原設定，不自動轉換。來源是 1.0 以前的測試版，或使用者在別的程式選了 ChaCha20。這是 KeePassXC 的錯誤，不擋 1.0。相同內容重存仍會失敗，要先改一點內容；做法與改用 AES-256 的步驟寫在使用說明第 8 節。
  - 提交 `1b8d1d9` 的結果：Linux 352 項、Clippy（含 Windows MSVC）通過；Wine 視窗測試在 `cacf515` 通過，之後沒有改到程式。[Windows 完整檢查](https://github.com/cct08311github/fast-vault/actions/runs/52572647071)通過，測試 397 項與互通 7 項。獨立 Code Review 與安全檢查通過，範圍 `a635178..cacf515`，由沒參與撰寫的審查者做，沒有正式收據；其中的低風險意見已修（補一項測試與文件）。
- `982ce4d` 換版差異審查、[Windows 370 項及互通 7 項](https://github.com/cct08311github/fast-vault/actions/runs/52511932038)通過。1.0 全版 15 段已有意見，尚未取得通過收據。
- #14 從 `main` 開分支，`62f9ed6` 整合 #13。`739ce69` 整批提交資料往返、存檔與備份、介面及驗收工具修正。尚未合併到 `main`，未建草稿或發佈。
- 本機已做整批 Code Review 與安全檢查。只用虛構資料。格式、Clippy（含 Windows MSVC）、授權、cargo deny 通過。macOS 一般與最佳化各 349 項、驗收工具 4 項通過。
- Wine 視窗、雙擊、換檔各 1 項通過。[Windows 檢查](https://github.com/cct08311github/fast-vault/actions/runs/52532173857)全部通過，含 KeePassXC 與 pykeepass 互通 7 項。
- 本輪已清點全版與預檢三段差異，尚未送複審。三項資產與清單已確認。

## 下一步

1. 處理 `cargo deny` 的 `chrono` 公告：查 `keepass` 有沒有不用 `chrono` 的版本；沒有就在 `deny.toml` 只為這一項寫明理由的例外，連同全版送審。
   - `.githooks/pre-push` 還沒換：fast-common 要先在 Windows 實際推送測試，再依它的交接文件更新。
   - 啟動中心會把 1.0.0 起的 FastVault 當成支援 `--request`，用它開啟視窗。FastVault 還沒接 `fast-protocol`，從啟動中心開啟時會等到逾時（啟動中心那邊回報最多 15 秒）並顯示沒有回應。發佈前要先接上，或請 fast-hub 調高 `takes_requests` 的門檻。
2. [1.0 全版含安全待審](reviews/pending.md)。核對前次意見，修正後重做 Code Review、驗證及安全檢查，再用 `ai-review` 整批複審最終版本。須核實全版、整合差異、共用來源收據及必要檢查才可合併。
   - 合併到 `main` 及建草稿前，再確認固定的 fast-common 提交仍在它的 `main` 上。若改用別的編號，三個套件重新換版，更新鎖定檔與授權清單，重跑本機、Wine、Windows 完整檢查與互通。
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
