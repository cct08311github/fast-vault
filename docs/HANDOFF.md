# FastVault 交接

**接力棒：** 進行中，Claude（2026-12-27 13:55 台灣時間起）。工作分支：claude/project-thread-o4c3qq。

最後更新：2026-12-27，Claude。接手與交棒的步驟見 [AGENTS.md](../AGENTS.md)。

## 現況

- **錯誤日誌**（2026-12-27，分支 `claude/project-thread-pj7jzu`，PR 目標是工作分支）：見 `docs/design.md` 6.4，位置是 `%LOCALAPPDATA%\FastVault\Logs\`。用 fast-common 的 `fast-log`（固定用 `f40aa5c`，在它的 PR 13），格式與「不記什麼」見它的 `log/SPEC.md`。只有 `words::error`、`vault-win` 的磁碟與程序部分，以及視窗會寫；只收寫死的字與數字，不可加入任意文字。密碼打錯不記。`frames` 要用同一次 `check-release` 留下的 `symbols` 才看得懂。Fable 與 Gemini 看過 `aeecc28` 與 `6eb4471`，意見都已修正，還沒複查。
- 還不能使用。視窗與它底下的部分都寫好了。平時執行的測試在 Linux 全過；另外 5 項是互通測試，也通過。
- Windows：提交 `ac04797` 的 `check-release` 全部通過（執行 [52062524297](https://github.com/cct08311github/fast-vault/actions/runs/52062524297)），包括全部測試、真正的視窗流程、clippy 與正式版建置。
- Gemini 審查：全部程式碼第二輪在 2026-12-27 看完（提交 `975958b`），沒有高嚴重度的問題；屬實的都已修正，每一項見 [reviews/gemini-code-1-confirm.md](reviews/gemini-code-1-confirm.md)。`975958b` 之後的修正已由 Fable 看過，Gemini 還要看一次差異。
- 完成、未完成與設計第 5 版還沒寫進程式的部分，逐項列在 `docs/progress.md`，這裡不重複。
- 審查：設計經 Fable 三輪、Gemini 三輪審查。之後補進設計的低風險細節還沒複查。程式碼由 Fable 看過五次，摘要在 `docs/reviews/`。
- 錯誤日誌在草稿 PR 7（目標是本分支），用到 fast-common 的草稿 PR 13。Fable 與 Gemini 都已複查，沒有高或中等的未處理問題。要先以 merge commit 合併 PR 13，那要使用者同意。

## 下一步

依序做：

1. `975958b` 之後的修正：Fable 已看過，見 [第 5 次](reviews/fable-code-5.md)；Gemini 送審中。Gemini 照使用者的 ai-review 技能送，額度用完就換技能的下一層，不等重置；只有 Claude 這邊能送。由 Claude 代審的要標明，正式發佈前仍要 Gemini 看過。
2. 屬實的修正後，貼一次 `check-release` 標籤。
3. 使用者同意後合併 fast-common PR 13，再合併 PR 7。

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
- 工作上的密碼能否放進來，由使用者依所屬單位的規定決定。
