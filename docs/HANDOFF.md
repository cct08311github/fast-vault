# FastVault 交接

**接力棒：** 可接手（Claude 於 2026-12-25 15:05 台灣時間停下，用量將盡；預計 12-27 16:00 後接續）。工作分支：claude/project-thread-o4c3qq。

最後更新：2026-12-25，Claude。接手與交棒的步驟見 [AGENTS.md](../AGENTS.md)。

## 現況

- **錯誤日誌**（2026-12-27，分支 `claude/project-thread-pj7jzu`，PR 目標是工作分支）：見 `docs/design.md` 6.4，位置是 `%LOCALAPPDATA%\FastVault\Logs\`。用 fast-common 的 `fast-log`（固定用 `aeecc28`，在它的 PR 13），格式與「不記什麼」見它的 `log/SPEC.md`。只有 `words::error`、`vault-win` 的磁碟與程序部分，以及視窗會寫；只收寫死的字與數字，不可加入任意文字。密碼打錯不記。`frames` 要用同一次 `check-release` 留下的 `symbols` 才看得懂。Linux 測試通過；Fable 與 Gemini 都還沒審。
- 還不能使用。視窗與它底下的部分都寫好了。280 項測試中，275 項平時執行，在 Linux 全過；其餘 5 項是互通測試，也通過。
- Windows：提交 `8ab82d2` 的全部測試通過（執行 [51728817877](https://github.com/cct08311github/fast-vault/actions/runs/51728817877)），包括真正的視窗從建立保險箱、輸入、存檔、鎖定到重開後找回草稿；實際畫面看過，排版、中文與圖示正常。clippy 與正式版建置在 `e0f2163` 通過。
- Gemini 審查：全部程式碼與設計第 9 節分十份看過一輪（提交 `3b56205`），屬實的都已修正，每一項的處理在 [reviews/gemini-code-1.md](reviews/gemini-code-1.md)。Gemini 複查完五份（提交 `a061265`），屬實的已修正，見 [reviews/gemini-code-1-recheck.md](reviews/gemini-code-1-recheck.md)；**其餘五份還沒複查，這次的修正也還沒複查**。具名對話都在 Mac mini，複查要在同一個對話進行。
- 完成、未完成與設計第 5 版還沒寫進程式的部分，逐項列在 `docs/progress.md`，這裡不重複。
- 審查：設計經 Fable 三輪、Gemini 三輪審查。之後補進設計的低風險細節還沒複查。**程式碼：Fable 看過兩次並複查，摘要在 `docs/reviews/`；第 3 次複查到 `9169a83`，發現的五個小項已修正，修正已由 Fable 複查有效，但還沒在 Windows 跑過（沒有改 Windows 專用的程式；等 Gemini 複查的修正收齊再一起跑）。**
- Windows 檢查要花錢，標籤與規則見 AGENTS.md。

## 下一步

停下時工作區沒有未提交的內容，提交 `f883bc0` 的 Linux、Wine 與互通測試都通過，**但還沒在 Windows 跑過**。依序做：

1. 其餘五份 Gemini 複查：`vault-win`、`vault-app`、`vault-window`、`vault-pages`、`vault-core-import`；再請第一批的 `vault-flow`、`vault-store`、`vault-core-crypto`、`vault-core-tree` 確認這次的修正。材料已在 Mac mini 的專案目錄備好（`.work/gemini-code-1-r2c` 與 `r3`），還沒送出。只有 Claude 這邊能送；Codex 接手時先跳過，不可當成已審查。
2. 逐項查證並修正，記在 `docs/reviews/gemini-code-1-recheck.md`。
3. 請 Fable 複查 `4c3bf5e` 之後的修改。
4. 修正收齊、本機與 Wine 都通過後，貼一次 `check` 標籤。


照 `docs/progress.md` 的「下一步」。第 9 節依 Gemini 與 Fable 的意見改為第 8 版，待複查；通過評審與實驗前不寫程式。

## 已定案，不重議

| 決定 | 原因 |
|---|---|
| 採用 KDBX 4，自己寫格式層 | 可以改用 KeePassXC 開啟；現成套件寫入仍屬實驗性質 |
| 忘記主密碼靠紙本復原碼；兩者都沒有就打不開 | 不留後門 |
| FastRemote 的加密儲存照舊，不自動搬移密碼 | 由使用者決定 |
| 不和筆記共用主密碼 | 一邊外洩會連累另一邊 |

## 未解決與待確認

- 第 9 節，憑證：FastRemote 已證實，憑證不符時密碼本身沒有送出，但登入的前半段已送到伺服器，可以拿去離線猜密碼，所以原來的做法不成立。在同一條連線上先核對憑證的做法，也因為 AppContainer 連不到容器外的本機位址而卡住（fast-remote `88c8875`）；剩下的候選寫在設計第 9.0 節條件 3。1.0 不含供應密碼。
- 第 9 節，連線之間的隔離：每條連線一個 AppContainer 大致可行；掛鉤、按鍵、模擬輸入與剪貼簿還沒有定論，等 FastRemote 補測。
- 另外要等 FastPdf 改用隔離的 FastPage，才開放供應密碼。
- 使用者已確認公司同意加密儲存主機密碼；其他系統的密碼能否放進來，正式使用前要問。
