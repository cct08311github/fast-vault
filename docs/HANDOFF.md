# FastVault 交接

**接力棒：** 進行中（Claude，2026-12-27 19:20 台灣時間）。工作分支：claude/project-thread-o4c3qq；目前在 claude/project-thread-rk9967 合入錯誤日誌。

最後更新：2026-12-27 19:20，Claude。

## 現況

- 功能都寫好了，還沒有發佈，也還沒給使用者測試。逐項的完成情形與設計差異在 [progress.md](progress.md)。
- 測試：`4b81c10` 在 Linux 287 項、互通 5 項與 Wine 視窗測試都通過；Windows `check-release` 301 項全過（執行 [52081520094](https://github.com/cct08311github/fast-vault/actions/runs/52081520094)）。`cargo deny check` 通過。
- 審查：全部程式碼到 `4b81c10` 為止，Fable 與 Gemini 都看完，沒有未處理的問題。紀錄在 [reviews/](reviews/)，最新的是 `fable-code-5.md` 與 `gemini-code-1-confirm.md`。
- `4b81c10` 之後，主程式沒有其他修改，只改了文件與 `.github/workflows/check.yml`（正式版建置後留下試用檔 `FastVault-trial`）。`348c010` 的 `check-release` 301 項全過，試用檔確實產生（執行 [52095949779](https://github.com/cct08311github/fast-vault/actions/runs/52095949779)），但還不含錯誤日誌。
- 錯誤日誌（原 PR 7，`757ef47`）已在 claude/project-thread-rk9967 和工作分支合好，取得審查收據後合入。說明見 `docs/design.md` 6.4，位置是 `%LOCALAPPDATA%\FastVault\Logs\`；只收寫死的字與數字，不可加入任意文字，密碼打錯不記。`frames` 要用同一次 `check-release` 留下的 `symbols` 才看得懂。
- 日誌固定用 fast-common 的 `f40aa5c`，所以 fast-common 進 `main` 時要用 merge commit，不可 squash。
- 日誌的差異（`348c010` 到 `3aecf4a`）由 Fable 看過，沒有高或中等的問題，低度意見已處理；之後的小修改還沒給 Fable 看。Gemini 看過日誌的早期版本，之後的修改待 Gemini 審查，正式發佈前要補。

## 下一步

1. 日誌的合併取得審查收據並合入。
2. 合入後貼 `check-release`，取得含日誌的 `FastVault-trial`。
3. 真機檢查，只用虛構資料：
   - 鎖定後取完整傾印，以 UTF-8 與 UTF-16 都搜不到主密碼與項目密碼；解鎖時的傾印先搜得到，證明搜尋有效。
   - Win+L、中斷遠端連線與閒置都會鎖定。輸入框複製後馬上鎖定、輸入框複製後馬上按複製按鈕，內容都按時清除，剪貼簿歷程記錄沒有留下。這段串接沒有自動測試。
   - 第二位置放在 exFAT 與不同帳號的網路共用：逐位元組相同，拿走再接上會補齊。
   - `fuzz.exe` 跑 24 小時（`FASTVAULT_FUZZ=86400`）。
   - 存檔中斷電 20 次。這要使用者另外同意。
4. 請使用者測試一次：給下載連結與短清單，並問工作上的密碼能不能放進來。
5. 正式發佈前，之後改過的程式要由 Fable 與 Gemini 各看差異，而且要使用者同意。發佈那一次的 `symbols` 要長期保存（GitHub 只留 90 天），否則日後讀不懂日誌的 `frames`。

第 9 節（供應密碼給其他程式）不可動工，1.0 不含。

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
