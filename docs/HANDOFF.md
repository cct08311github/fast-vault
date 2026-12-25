# FastVault 交接

**接力棒：** 進行中，Claude（2026-12-25 10:15 台灣時間起）。工作分支：claude/project-thread-o4c3qq。

最後更新：2026-12-24，Claude。接手與交棒的步驟見 [AGENTS.md](../AGENTS.md)。

## 現況

- 工作分支在 `803203e`，程式和 `94fa58d` 相同，還不能使用。
- `vault-core` 54 項測試全過；`vault-store` 52 項通過、2 項失敗。兩項都在存檔流程，原因未查，可能是存檔邏輯的錯。2026-12-24 在 Linux 重跑，也是同樣這 2 項失敗。
- 完成、未完成與設計第 5 版還沒寫進程式的部分，逐項列在 `docs/progress.md`，這裡不重複。
- 審查：設計經 Fable 三輪、Gemini 兩輪審查，意見都已併入第 5 版。Gemini 第 3 輪已回覆，還沒處理，原文在 `docs/reviews/gemini-design-v5-round3.md`；結論是核心與存檔可以動工，另有四點低風險細節待查證。程式碼完全沒審過。

## 下一步

1. 查明 2 項失敗的測試並修正：`step_seven_failing_without_a_record_reports_the_change`、`saving_on_with_a_state_that_is_never_writable`。不可刪除或略過。
2. 查證並處理 Gemini 第 3 輪的四點細節。
3. 取回 `e468a29` 的檔案並接上，再照 `docs/progress.md` 的「下一步」。
4. 加上 GitHub Actions，讓 Windows 與 Linux 都測。
5. 重做設計第 9 節，方向見下方，完成後先送審再寫程式。

## 已定案，不重議

| 決定 | 原因 |
|---|---|
| 採用 KDBX 4，自己寫格式層 | 可以改用 KeePassXC 開啟；現成套件寫入仍屬實驗性質 |
| 忘記主密碼靠紙本復原碼；兩者都沒有就打不開 | 不留後門 |
| FastRemote 的加密儲存照舊，不自動搬移密碼 | 由使用者決定 |
| 不和筆記共用主密碼 | 一邊外洩會連累另一邊 |

## 未解決與待確認

- 第 9 節重做的方向（建議，未定案），依據 FastRemote 的隔離實驗：
  - 保險箱的檔案與程序也加上 NO_READ_UP 標籤；FAT32 設定會假成功，設定後一定要讀回確認。
  - 主程式只取單次、單組密碼，經只繼承指定控制代碼的匿名管道交給連線程序。
  - 該條連線的密碼仍會被攻破的連線程序看到；使用者的其他檔案、Windows 認證管理員、剪貼簿與畫面也擋不住。
  - 受限權杖登入時會當掉；AppContainer 未證實。FastRemote 主程式內的 SSH 與終端解析還沒移出。
- 另外要等 FastPdf 改用隔離的 FastPage，才開放供應密碼。
- 使用者已確認公司同意加密儲存主機密碼；其他系統的密碼能否放進來，正式使用前要問。
