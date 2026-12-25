# FastVault：給開發代理的說明

Codex 直接讀這份檔案；Claude Code 經由 `CLAUDE.md` 讀同一份。只改這裡，不要在 `CLAUDE.md` 另外寫規則。

> 這是私人儲存庫，內容不可轉貼到公開的 fast-pdf、fast-common、fast-files、fast-edit。

離線密碼保險箱，採用公開的 KDBX 4 格式。Rust，在 `crates/` 下分五層：`vault-core`（格式與加密，不碰檔案）、`vault-store`（存檔與備份，不碰金鑰）、`vault-flow`（把前兩者接成流程）、`vault-win`（檔案權限、程序與剪貼簿的 Windows 部分）、`fast-vault`（視窗；`src/win` 以外都能在 Linux 測試）。設計的唯一版本是工作分支的 `docs/design.md`（第 5 版），程式進度是 `docs/progress.md`。

**主責：** Claude

**工作分支：** claude/project-thread-o4c3qq（草稿 PR 1，目標 main）

**現況與下一步：** [docs/HANDOFF.md](docs/HANDOFF.md)

## 建置與測試

- `cargo fmt --check`、`cargo clippy --locked --workspace --all-targets -- -D warnings`、`cargo test --locked --workspace --no-fail-fast`。
- 在 Linux 或 Mac 上另外檢查 Windows 的程式碼（免費）：`cargo clippy --locked --workspace --all-targets --target x86_64-pc-windows-msvc -- -D warnings`。
- 視窗測試先在 Linux 用 Wine 跑：`scripts/wine-test.sh`。
- 真正的 Windows 檢查在 `.github/workflows/check.yml`。它要花錢，額度由四個私人儲存庫共用，所以只在 PR 加上標籤時才跑（已有就先拿掉再加）：`check-window` 只跑視窗測試，`check` 跑全部測試，`check-release` 再加 clippy 與正式版建置。

## 這個儲存庫要注意的事

- 節省 GitHub 額度：同一輪的修改收齊、本機與 Wine 都通過後才貼標籤；只改文件或檢查設定時不貼；連續兩次失敗就先在本機查原因。Wine 通過不能代替 Windows。發佈的那個提交一定要通過 `check-release`。
- **設計第 9 節（供應密碼給 FastRemote）不可動工，要重新設計並再評審。**
- 密碼學運算用現成套件，不自創。`keepass` 套件只當測試對照。
- FastVault 自己的資料只能放 KDBX 的 CustomData：KeePassXC 存檔會丟掉不認得的 XML 元素；合併資料庫時，連 Meta 的 CustomData 也可能整組移除（實測 2.7.6 命令列版）。
- 真實的主機名稱、帳號或密碼不可放進儲存庫，測試資料也一樣。
- 自動清理不可刪除復原檔：忘記主密碼時，紙本復原碼要搭配它才有用。
- 發佈前執行 `cargo deny check`（規則在 `deny.toml`）：每個第三方元件都要來源可查、授權相容、沒有已知漏洞，也不可含網路元件。

## 接力規則（八個儲存庫相同）

Claude 與 Codex 輪流開發，只靠儲存庫內容交接。對話、記憶與本機檔案對方都看不到，沒推上 GitHub 就等於沒做。

使用者只說「接手」時，照「接手」的步驟做，再從 `docs/HANDOFF.md` 的下一步開始；只說「交棒」時，照「交棒」的步驟收尾。

**接手**

1. `git fetch origin`，切到上面寫的工作分支。分支裡還沒有 `AGENTS.md` 時，先合併 `origin/main`。
2. 讀工作分支上的 `docs/HANDOFF.md`。它和 `main` 上的不同時，以工作分支為準。
3. 看最上面的「接力棒」：
   - 「可接手」：把它改成「進行中」，寫上自己（Claude 或 Codex）與日期時間，單獨提交並立刻推送。推送被拒絕，代表對方先接了，停下來重讀。
   - 「進行中」而且不是自己：不要在這個分支提交。請使用者確認對方已停下，才可以接手。
4. 跑一次測試，確認起點和交接文件寫的一樣；不一樣就先查原因，並寫進文件。

**進行中**

- 小步提交，每完成一段就推送。用量用完時，已推送的部分才接得下去。
- 沿用工作分支與它的 PR。工具只能推自己的分支時，從工作分支開 `codex/<主題>` 或 `claude/<主題>`，PR 的目標設為工作分支，不是 `main`，並把分支名稱寫進接力棒。GitHub 上只有 PR 與 `main` 會跑檢查。
- 不強制推送，不改寫已推送的歷史，不刪對方的分支。
- 每個儲存庫有一個主責方，寫在本檔開頭。另一方不主動開工；主責方額度用完並交棒後，才可以接手。
- 需要改 `fast-common` 時，Codex 把需求寫進自己儲存庫 `docs/HANDOFF.md` 的「未解決與待確認」，由 Claude 統一改。
- 功能完成後，Claude 與 Codex 先互看對方的程式，再送 Fable 與 Gemini 審查。任何一方都不可自行發佈。
- 不同儲存庫可以同時由不同工具進行；同一個儲存庫一次只有一方。

**交棒**

1. 測試通過後推送。沒通過也可以交棒，但要寫明哪一項失敗、查到哪裡，不可略過或刪除測試。
2. 更新 `docs/HANDOFF.md`：現況、下一步、已試過不要重做的事、哪些還沒審查。只寫確認過的事，推測要標明。
3. 把接力棒改成「可接手」，提交並推送。

## 使用者的長期規則（八個儲存庫相同）

- 用繁體中文回覆使用者。複雜工作先給步驟計畫；交付前自我檢查並修正。
- 安全是必要條件，做不到就不交付該功能。不說「沒有弱點」，只說通過哪些測試、還剩什麼風險。
- 每個正式版本發佈前，要由 Fable 與 Gemini 各自獨立審查全部程式碼，包括安全審查；屬實的問題修正並複查後才發佈。Codex 寫的程式也一樣。無法呼叫其中一方時，在交接文件標明「待 Fable 審查」或「待 Gemini 審查」，不可發佈。Codex 自己的審查可以另外加做，但不能取代這兩方。
- 直接推進，不逐步請使用者確認。只有安全或資料損壞問題、不可復原的動作、只有使用者能做的事才打擾。
- 功能完整、介面精緻，而且審查完成後，才請使用者測試一次，並附一份短清單。
- 架構保持簡潔：每件功能只有一個負責的工具，共用的放 `fast-common`，不重複做，也不預先做用不到的抽象。
- 速度要用實測數字，並附上環境；沒有同機比較前，不說比某軟體快幾倍。
- PR 說明與提交訊息不寫使用者的名字或電子郵件。提交用 GitHub 的 noreply 信箱。
- 公司名稱、個人資料、主機位址、帳號、密碼、使用者貼過的工作內容，任何儲存庫都不可放。測試資料一律自造。
- 所有操作都在專案目錄內，不用系統的暫存目錄。工具鏈與暫存放在不提交的 `.work/` 或 `artifacts/`。
- 下列動作要先得到使用者同意：合併到 `main`、發佈、改變儲存庫的公開狀態或規則、建立或更換金鑰。

## 全家桶

| 儲存庫 | 內容 | 語言 | 公開 |
|---|---|---|---|
| fast-pdf | PDF 閱讀與編輯 | C# | 是 |
| fast-files | 檔案管理 | C# | 是 |
| fast-edit | 文字編輯，含大型表格檢視 | Rust | 是 |
| fast-common | 溝通格式、外觀、隔離讀取程式、共用畫面元件 | Rust、C# | 是 |
| fast-remote | 遠端桌面管理 | C# | 否 |
| fast-notes | 離線筆記與部門工作管理 | Rust | 否 |
| fast-hub | 啟動中心與安裝程式 FastSetup | Rust | 否 |
| fast-vault | 離線密碼保險箱 | Rust | 否 |

整體設計與各工具的完整計畫在私人儲存庫 fast-hub 的 `docs/suite.md` 與 `docs/plans/`。看不到時，依本儲存庫的文件進行。溝通格式只以 fast-common 的 `protocol/SPEC.md` 為準。
