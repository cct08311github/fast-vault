# 發佈 FastVault

做法比照 FastPdf：合併到 `main` 後，由 GitHub Actions 發佈通過檢查的同一份檔案，不在自己的電腦打包或上傳。

## 什麼時候會發佈

下列條件都成立才會自動發佈：

1. 提交已進 `main`，而且`check.yml` 的 `windows` 與 `interop` 通過。
2. `tools/release-notes.md` 的第一行是 `## A.B.C.D`，和程式版本（`.cargo/config.toml` 的 `FAST_VERSION`）相同。後面可以加一個全形空格和標題。
3. 這個版本還沒發佈過。

第一行是 `## 尚未發佈` 時，合併不會發佈任何東西。寫成其他內容，或版本號不一致，打包或檢查就會失敗。

**把第一行改成版本號，就等於決定發佈。** 自動流程不會檢查審查結果，也不知道使用者是否同意，所以要先完成下面的步驟。

## 版本號

版本號有四碼：`主版本.大功能.小功能或改進.修正`。

| 哪一碼 | 什麼時候進 |
|---|---|
| 第一碼 | 整體改版，或資料、操作和舊版不相容。要使用者同意 |
| 第二碼 | 新增一項完整的大功能 |
| 第三碼 | 小功能，或改進現有功能 |
| 第四碼 | 只修正問題（含安全與效能），沒有新功能 |

一次發佈只看最大的那一項，只進一次，後面的碼歸零。變更累積成一批再發佈，測試版不進號。每碼是 0 到 65535，不補零。

## 步驟

1. 完成該版的功能、測試和 Windows 檢查。
2. 依 [AGENTS.md](../AGENTS.md) 完成全版 `ai-review`（含安全審查）並核對收據。
3. 更新程式版本（`.cargo/config.toml` 寫四碼，`Cargo.toml` 和 `Cargo.lock` 寫前三碼），把 `tools/release-notes.md` 的第一行改成 `## A.B.C.D　標題`，下面寫給使用者看的變更、更新方式和已知限制。這次修改也要在審查與檢查的範圍內。
   發佈的 PR 不可修改 `.github/workflows/`，否則 GitHub 可能拒絕建立版本。流程要改時，先以 `## 尚未發佈` 另外合併。
4. 取得使用者對這個版本的發佈同意，再合併到 `main`。發佈完成前不要再合併其他變更。
5. 發佈後下載一次，核對指紋和來源：

   ```powershell
   Get-FileHash FastVault-A.B.C.D-win-x64.zip -Algorithm SHA256
   gh attestation verify FastVault-A.B.C.D-win-x64.zip --repo cct08311github/fast-vault
   ```

6. 開始下一版時，把第一行改回 `## 尚未發佈`。

## 發佈的內容

`FastVault-A.B.C.D-win-x64.zip`、`.zip.sha256` 和分析錯誤日誌用的 `FastVault-A.B.C.D-symbols.zip`，由 `check.yml` 的 `windows` 製作，下載檔附 GitHub 的來源證明。檢查時的同一份檔案在成品 `FastVault-release-main-<提交>`。程式沒有數位簽章。

## 失敗時

- 檢查不穩定而失敗時，先查明原因，再重跑失敗的工作。已發佈的版本不會重複發佈。
- 出現「There is a draft」或「The tag … exists」，代表前一次發佈做到一半。先看清楚草稿或 tag 的內容，刪除前要問使用者。
- 已發佈的版本不更換檔案。有問題就修正並發佈新的版本號。

## 這個工具要注意的事

- 改版本號時，`Cargo.lock` 和使用說明裡的檔名要一起更新，並執行 `python tools/licenses.py` 與 `cargo deny check`。
- 不再先建草稿，所以[真機檢查](machine-check.md)要在發佈前做完。先以 `## 尚未發佈` 合併到 `main`，用那次的成品 `FastVault-release-main-<提交>` 驗收。通過後再開一個只改版本說明的 PR 來發佈。
- 發佈時會重新建置一次，檔案的雜湊和真機檢查用的那一份不同。發佈的 PR 不可夾帶程式變更，發佈後再用公開的下載檔確認能開啟與解鎖。
