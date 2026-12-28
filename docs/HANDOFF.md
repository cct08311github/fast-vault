# FastVault 交接

**接力棒：** 進行中（Claude，2026-12-28 13:20 台灣時間）。工作分支：claude/project-thread-o4c3qq；使用者試用意見的修改在 claude/project-thread-rk9967。

最後更新：2026-12-28，Claude。

## 現況

- 使用者試用後要求的修改在 `claude/project-thread-rk9967`，內容見 [progress.md](progress.md)。前三輪審查的意見都已修正，見 [fable-code-6.md](reviews/fable-code-6.md) 文末；最後一輪的結果與 Windows 檢查看合併用的 PR。
- 功能都寫好了，還沒有發佈。測試版（`94539ae`）已交給使用者測試；上述修改合併後會換一份新的。發佈前要用最終版重做啟動與真機檢查。逐項的完成情形與設計差異在 [progress.md](progress.md)。
- 測試：`d2ab5bd` 在 Windows 的正式版檢查全過（執行 [52139364863](https://github.com/cct08311github/fast-vault/actions/runs/52139364863)）；之後若改了程式，要重跑一次 Check。`check-release` 與手動執行會附試用檔與符號檔；`3a48492` 起名稱有來源（`main` 或 `branch`）與提交編號，只有 `main` 的可以用來發佈。試用檔的內容資訊與日誌都有建置的提交編號，找符號檔時對照它。Linux 290 項通過。`cargo deny check` 通過。互通 6 項與 `cargo deny` 2026-12-28 在工作分支的程式上重跑通過；Wine 視窗測試不含日誌那一段（Wine 的程序都算提高權限，日誌會拒絕）。
- 審查：全部程式碼到 `4b81c10` 為止，Fable 與 Gemini 都看完，沒有未處理的問題（沒送審的檔案見 [reviews/pending.md](reviews/pending.md)）。紀錄在 [reviews/](reviews/)，最新的是 `fable-code-6.md` 與 `gemini-code-1-confirm.md`。
- 錯誤日誌（原 PR 7）說明見 `docs/design.md` 6.4，位置是 `%LOCALAPPDATA%\FastVault\Logs\`；只收寫死的字與數字，不可加入任意文字，密碼打錯不記。`frames` 要用同一次 `check-release` 留下的符號檔才看得懂。
- 日誌固定用 fast-common 的 `f40aa5c`，所以 fast-common 進 `main` 時要用 merge commit，不可 squash。
- 日誌的差異：Fable 看完 `348c010` 到 `096dda7`，沒有高或中等的問題，低度意見的處理見 [fable-code-6.md](reviews/fable-code-6.md)。Gemini 看完 `348c010` 到 `94539ae`（訂閱版，請求型號 gemini-4-neon-medium，有收據）。之後的程式修正 Fable 複查到 `3a48492`。`096dda7` 之後的差異用 `ai-review` 送審，每次的提交、結果與處理記在同一份紀錄；沒有寫到的提交一律視為**待審**。

## 下一步

1. 使用者測試新的測試版，問題修好後再審那段差異。使用者 2026-12-28 確認工作上的密碼可以放進保險箱；發佈前仍只用虛構資料。
2. 真機檢查，用發佈的那一版，只用虛構資料：
   - 冷開機後與電腦忙碌時各啟動數次：能正常打開，沒有出現保護不完整的提示。
   - 鎖定後取完整傾印，以 UTF-8 與 UTF-16 都搜不到主密碼與項目密碼；解鎖時的傾印先搜得到，證明搜尋有效。
   - Win+L、中斷遠端連線與閒置都會鎖定。輸入框複製後馬上鎖定、輸入框複製後馬上按複製按鈕，內容都按時清除，剪貼簿歷程記錄沒有留下。這段串接沒有自動測試。
   - 第二位置放在 exFAT 與不同帳號的網路共用：逐位元組相同，拿走再接上會補齊。
   - 故意讓記憶體配置失敗，確認沒有留下傾印（這時程式不經過自己的當機處理）。
   - `fuzz.exe` 跑 24 小時（`FASTVAULT_FUZZ=86400`）。
   - 存檔中斷電 20 次。這要使用者另外同意。
3. 正式發佈前，全部程式碼要用 `ai-review` 技能審過（含安全；使用者 2026-12-27 決定以它通過為準），而且要使用者同意。還沒審過的部分列在 [reviews/pending.md](reviews/pending.md)。

   貼標籤的檢查只建置分支本身，所以發佈用的建置要在合併後的 `main` 上以 `workflow_dispatch` 執行。產物名稱只用來防止拿錯，不能證明來源：發佈前要在該次執行的頁面核對分支是 `main`、觸發方式、提交編號，並把下載檔案的 SHA-256 和該次執行紀錄裡印出的值比對（不可只比同一包裡的 `sha256.txt`，整包拿錯時兩者仍會相符）。發佈那一次的符號檔要長期保存（GitHub 只留 90 天），否則日後讀不懂日誌的 `frames`。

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
- 要改 fast-common 的 fast-log：加一個記「致命錯誤」的函式，只收寫死的字與原因，寫成 `kind=crash`，不受 200 行上限，寫完清掉 `running`。`memory.rs` 的 `Decrypt`、`Encrypt`、`NoMemory` 三處改用它。現在這三種錯誤記成 `kind=error`，下次啟動又多一行中斷。
