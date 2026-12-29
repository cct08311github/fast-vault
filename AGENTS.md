# FastVault：給開發代理的說明

Codex 直接讀這份檔案；Claude Code 經由 `CLAUDE.md` 讀同一份。只改這裡，不要在 `CLAUDE.md` 另外寫規則。

> **這是公開儲存庫。** 程式、提交、PR、測試輸出與文件任何人都看得到。不可出現公司名稱、個人資料、使用者電腦的細節或內部路徑，也不可寫出未修正的安全問題。

離線密碼保險箱，採用公開的 KDBX 4 格式。Rust，在 `crates/` 下分五層：`vault-core`（格式與加密，不碰檔案）、`vault-store`（存檔與備份，不碰金鑰）、`vault-flow`（把前兩者接成流程）、`vault-win`（檔案權限、程序與剪貼簿的 Windows 部分）、`fast-vault`（視窗；`src/win` 以外都能在 Linux 測試）。設計的唯一版本是工作分支的 `docs/design.md`（第 5 版），程式進度是 `docs/progress.md`。

**主責：** Codex

**工作分支：** `codex/13-fast-common-windows`（[Issue #13](https://github.com/cct08311github/fast-vault/issues/13)，目標 `main`）

**現況與下一步：** [docs/HANDOFF.md](docs/HANDOFF.md)

## 建置與測試

- `cargo fmt --check`、`cargo clippy --locked --workspace --all-targets -- -D warnings`、`cargo test --locked --workspace --no-fail-fast`。
- 在 Linux 或 Mac 上另外檢查 Windows 的程式碼（免費）：`cargo clippy --locked --workspace --all-targets --target x86_64-pc-windows-msvc -- -D warnings`。
- 視窗測試先在 Linux 用 Wine 跑：`scripts/wine-test.sh`。
- 真正的 Windows 檢查在 `.github/workflows/check.yml`。平常只在 PR 加上標籤時才跑（已有就先拿掉再加）：`check-window` 只跑視窗測試，`check` 跑全部測試，`check-release` 再加 clippy、正式版建置與互通測試，`check-interop` 只跑和 KeePassXC、pykeepass 的互通測試。也可以手動執行（workflow_dispatch），`run` 選 `release`、`interop` 或 `fuzz-day`（七種模糊測試各累積 24 小時，約 3 小時跑完）。

## 這個儲存庫要注意的事

- 同一輪的修改收齊、本機與 Wine 都通過後才貼標籤；只改文件或檢查設定時不貼；連續兩次失敗就先在本機查原因。Wine 通過不能代替 Windows。發佈的那個提交一定要通過 `check-release`。
- **設計第 9 節（供應密碼給 FastRemote）不可動工，要重新設計並再評審。**
- 密碼學運算用現成套件，不自創。`keepass` 套件只當測試對照。
- FastVault 自己的資料只能放 KDBX 的 CustomData：KeePassXC 存檔會丟掉不認得的 XML 元素；合併資料庫時，連 Meta 的 CustomData 也可能整組移除（實測 2.7.6 命令列版）。
- 真實的主機名稱、帳號或密碼不可放進儲存庫，測試資料也一樣。
- 自動清理不可刪除復原檔：忘記主密碼時，紙本復原碼要搭配它才有用。
- 發佈前執行 `cargo deny check`（規則在 `deny.toml`）：每個第三方元件都要來源可查、授權相容、沒有已知漏洞，也不可含網路元件。

## 接力規則（八個儲存庫相同）

Claude 與 Codex 輪流開發，只靠儲存庫內容交接；沒推上 GitHub 就等於沒做。使用者說「接手」或「交棒」，或第一次在這裡開工時，先讀 [docs/relay.md](docs/relay.md) 並照步驟做。平常記住：

- 先看工作分支 `docs/HANDOFF.md` 的「接力棒」。寫著對方進行中，就不要在這個分支提交。
- 推送前要啟用檢查：`git config core.hooksPath .githooks`。被擋下時改掉那個提交，不可用 `--no-verify` 跳過。
- 小步提交並推送。不強制推送，不改寫已推送的歷史，不刪對方的分支。
- 任何一方都不可自行發佈。
- `docs/HANDOFF.md` 只寫現況、下一步與待確認，目標 4 KB 內；歷程放別的檔案。

## 使用者的長期規則（八個儲存庫相同）

- 用繁體中文回覆使用者。複雜工作先給步驟計畫；交付前自我檢查並修正。
- 安全是必要條件，做不到就不交付該功能。不說「沒有弱點」，只說通過哪些測試、還剩什麼風險。
- 每個正式版本發佈前，要用使用者的 `ai-review` 技能審完該版全部程式碼（包括安全審查）並通過；由技能選用哪一個模型都可以，不另外要求其他審查方。寫程式的對話自己檢查不算。記錄審查方、涵蓋的提交與結果，屬實的問題修正並複查後才發佈。Codex 寫的程式也一樣。還沒完成時，在交接文件標明「待審」，不可發佈。
- 直接推進，不逐步請使用者確認。只有安全或資料損壞問題、不可復原的動作、只有使用者能做的事才打擾。
- 功能完整、介面精緻，而且審查完成後，才請使用者測試一次，並附一份短清單。
- 架構保持簡潔：每件功能只有一個負責的工具，共用的放 `fast-common`，不重複做，也不預先做用不到的抽象。
- 速度要用實測數字，並附上環境；沒有同機比較前，不說比某軟體快幾倍。
- 回報完成前要實際驗證：照本檔「建置與測試」跑過，回報寫出跑了哪些指令與各自的結果。只能在 Windows 檢查的項目還沒跑時，寫「未在 Windows 驗證」，不可寫成完成。
- 現況要實際去查（儲存庫、PR、檢查結果、交接文件），不憑記憶。判斷失準時，先確認缺了什麼資訊，並寫出來。
- 有量化目標時，自己量測、修改、再量測，直到達標；達不到時寫明差多少、卡在哪裡。
- 不因為困難就縮小範圍。先做完整的版本；確實做不到時，說明卡在哪裡、缺什麼，不可默默交付縮小後的版本。
- 發現重複出現的維護工作（不穩定的測試、沒用到的程式、過期的文件、變慢的檢查），主動向使用者提出改成定期執行。
- 使用者的任務通常只有一句：目標、依據、徹底程度、頻率（例行工作才有）。收到後照本節的規則直接進行，不回頭問步驟。
- PR 說明與提交訊息不寫使用者的名字或電子郵件。提交用 GitHub 的 noreply 信箱。
- 公司名稱、個人資料、主機位址、帳號、密碼、使用者貼過的工作內容，任何儲存庫都不可放。測試資料一律自造。
- 所有操作都在專案目錄內，不用系統的暫存目錄。工具鏈與暫存放在不提交的 `.work/` 或 `artifacts/`。
- 下列動作要先得到使用者同意：合併到 `main`、發佈、改變儲存庫的公開狀態或規則、建立或更換金鑰。

## 全家桶

八個儲存庫都是公開的。整體設計、各工具的內容與計畫在 fast-hub 的 `docs/suite.md` 與 `docs/plans/`。溝通格式只以 fast-common 的 `protocol/SPEC.md` 為準。
