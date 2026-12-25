# 進度：2026-12-25

還不能使用，也沒有任何版本。程式碼**沒有經過審查**（Fable、Gemini 與安全審查都還沒做）。

## 做到哪裡

| 部分 | 狀態 | 在哪裡 |
|---|---|---|
| KDBX 4 格式：讀寫、金鑰推導、XML、記憶體內加密 | 大致完成，未審查 | `crates/vault-core` |
| 供應核准解析、CSV 匯入、復原碼、主密碼檢查、替換語法偵測 | 已取回並接上，未審查 | `crates/vault-core` |
| 檔案存放：存檔、等待換檔、備份、草稿、狀態檔 | 大致完成，未審查；還沒有 Windows 的實作 | `crates/vault-store` |
| 保險箱操作、解鎖與鎖定的流程、和 KeePassXC、pykeepass 互通的測試 | 沒開始（只有和 `keepass` 這個 Rust 套件互讀的 1 項） | 無 |

## 最後一次測試（Linux，2026-12-25）

全部 150 項通過，clippy 與 rustfmt 沒有問題。Windows：已觸發第一次檢查，結果待填。

先前失敗的 2 項，查明是測試的期待寫錯，存檔邏輯沒有問題：

- `step_seven_failing_without_a_record_reports_the_change`：別的程式在新檔**換上之後**才寫入，這次存檔確實完成了。測試改成確認內容在備份裡，而且下一次存檔會回報「在別處被改過」；換上之前的改動仍必須回報。
- `saving_on_with_a_state_that_is_never_writable`：斷電可能讓已刪除的舊待換上檔重新出現。測試改成確認這時一定詢問，不會蓋掉較新的內容。設計第 7.1.1 節也補上這一點。

## 已知問題

- 沒做過：KeePassXC 與 pykeepass 互通、`cargo deny`、長時間模糊測試。
- `vault-store` 目前只有介面、測試用的假磁碟，以及只供開發測試的一般磁碟實作。`vault-win` 還沒開始，設計第 7.1 節要求的檔案權限、不跟隨連結、不允許取代的改名都要在那裡做。
- 供應核准只有解析，沒有寫出。
- CSV 匯入沒有用真正的匯出檔試過；Edge 與 1Password 的欄位名稱尚未確認。

## 設計沒寫明、先採較安全做法的地方

- 內層串流是 Salsa20 或「無」就拒絕（第 5 版已寫入設計）。
- 不認得的外層檔頭欄位就拒絕；不認得的內層欄位原樣保留。
- 核准資料上限 256 KiB。欄位名稱（`version`、`account`、`hosts` 內的 `id`、`protocol`、`address`、`port`、`fingerprint`）、UUID 的文字格式與 RDP 的 `key_type` 是暫定的，需要設計確認。
- 復原碼用 A–Z 去掉 I、O，加上 2–9。
- 新主密碼只用前 100 個字元評分。
- CSV 最多 256 欄；Big5 與 GB18030 靠猜測，呼叫端可以指定。

## 設計第 5 版還沒寫進程式的部分

- KeyCheck、KeyId 的判定，以及改主密碼與調整 Argon2 參數
- 重複 UUID 的檢查與修復、核准的清理
- 復原碼檔案、還原、匯入到保險箱、草稿的內容
- 解鎖、鎖定與存檔的整合流程

第 9 節（供應密碼給其他程式）要重新設計，不可動工。

## 下一步

1. 做保險箱操作與解鎖流程（上一節的各項），逐條對照設計第 5 版。
2. 做 KeePassXC 與 pykeepass 的互通測試。
3. 做 `vault-win`，然後送審。

## 工具鏈

只裝在開發用的 Mac 上，全部在專案的 `.work/`，不進 git。在專案根目錄執行：

```bash
. .work/env.sh
```

```bash
cargo test --offline --no-fail-fast
```

- 互通測試用的 KeePassXC 指令列程式：`.work/kpx-2.8.0`（可執行）與 `.work/kpx-2.7.12`（還沒執行過），都在各自的 `KeePassXC/KeePassXC.app/Contents/MacOS/keepassxc-cli`。
- Python（pykeepass、argon2-cffi）：`.work/venv/bin/python`
- 各部分的工作說明：`.work/brief/`

`.work/` 與 `artifacts/` 都不在 git 裡，只從 GitHub 接手的人看不到。需要的東西請自行準備：`rust-toolchain.toml` 指定的 Rust、`keepassxc-cli`、`pykeepass` 與 `argon2-cffi`。

## 設計審查的現況

- Gemini 第 3 輪原文：[reviews/gemini-design-v5-round3.md](reviews/gemini-design-v5-round3.md)。它認為前一輪的問題都已解決，沒有中、高嚴重度的新問題，核心與存檔可以動工，第 9 節不可動工。
- 它另列的低風險細節，核心與存檔的三點已併入設計；測試要含 SSH 那一點留到重做第 9 節時處理。
- PR 自動安全審查的三點低風險項目也已寫進設計第 3.3 與 7.1 節，要等 `vault-win` 與介面完成才算做到。

## 第 9 節重新設計的依據

以下是 fast-remote 提交 `4873c04` 的實驗回報，這裡沒有重做過：

- 連線程序用低完整性等級，加上 NO_READ_UP 標籤，可以登入，也讀不到加了標籤的檔案與主程式記憶體。FAT32 設定標籤會回報成功但沒有作用，設定後要讀回確認。
- 擋不住使用者的其他檔案、Windows 認證管理員、剪貼簿、畫面，以及用 DPAPI 解開已拿到的密文。
- 受限權杖在登入時當掉；AppContainer 還沒有登入成功的證據。
- 未定案的方向：保險箱的檔案與程序也加上標籤；一次只取一組密碼，經只繼承指定控制代碼的匿名管道交給連線程序。
- 未解決：FastRemote 的 SSH 與終端解析還在主程式內；被攻破的連線程序仍看得到該條連線的密碼。
