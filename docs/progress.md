# 進度：2026-12-25

還不能使用，也沒有任何版本。Fable 看過視窗以外的程式一次，沒有嚴重問題；發現的事項已修正，還沒複查。視窗還沒有人審查，Gemini 還沒看過任何程式碼。

## 做到哪裡

| 部分 | 狀態 | 在哪裡 |
|---|---|---|
| KDBX 4 格式、金鑰、項目、匯入、復原碼、草稿 | 完成，Fable 看過一次 | `crates/vault-core` |
| 存檔、等待換檔、備份、狀態檔 | 完成，Fable 看過一次 | `crates/vault-store` |
| 流程：解鎖、選擇副本、存檔、改主密碼、復原碼、草稿、還原、自動鎖定 | 完成，Fable 看過一次 | `crates/vault-flow` |
| Windows：檔案權限與換檔、剪貼簿、程序保護、金鑰所在的記憶體頁 | 完成，Fable 看過一次 | `crates/vault-win` |
| 視窗：各頁內容、鍵盤滑鼠、鎖定 | 完成，在 Linux 測過，未審查 | `crates/fast-vault` |
| 視窗接上 Windows：輸入法、檔案視窗、列印、工作階段鎖定與休眠 | 寫好，未審查 | `crates/fast-vault/src/win` |

第一次審查的結論與每一項的處理：[reviews/fable-code-1.md](reviews/fable-code-1.md)。

## 最後一次測試（2026-12-25）

- Linux：219 項全部通過，clippy 與 rustfmt 沒有問題。流程的測試在存檔、改主密碼、建立復原碼的每一步模擬斷電，重開後都打得開，已回報存好的內容都在。
- 互通測試 4 項在上午通過（之後改過的程式還沒重跑）：和 `keepassxc-cli` 2.7.6、`pykeepass` 4.2.0 各輪流存檔 20 次，內容、附件、歷史與自訂欄位都在；KeePassXC 換主密碼、移進回收筒後能正確判定；復原檔可用印出的文字以 KeePassXC 開啟。平時不跑，要執行 `cargo test -p vault-core --test programs -- --ignored`。
- `cargo deny check` 通過：沒有已知漏洞，沒有網路元件。
- Windows：結果見 [HANDOFF.md](HANDOFF.md)。

## 已知問題

- 沒做過：KeePassXC 圖形版（2.8.0）互通、合併資料庫的自動測試、長時間模糊測試。
- `keepassxc-cli` 建立的新檔是 KDBX 3.1，我們照設計拒絕開啟；KeePassXC 圖形版建立的檔沒有試過。
- `vault-store` 目前只有介面、測試用的假磁碟，以及只供開發測試的一般磁碟實作。設計第 7.1 節要求的檔案權限、不跟隨連結、不允許取代的改名在 `vault-win`。
- 視窗：沒有支援螢幕報讀程式；CSV 欄位對不上時不能手動指定；執行檔還沒有圖示與版本資訊；開啟檔案的系統視窗會把其他軟體的檔案總管擴充載進本程式；很大的匯入檔或附件在網路磁碟上時，讀取期間畫面會停住。
- 供應核准只有解析，沒有寫出。
- CSV 匯入沒有用真正的匯出檔試過；Edge 與 1Password 的欄位名稱尚未確認。

## 設計沒寫明、先採較安全做法的地方

- 內層串流是 Salsa20 或「無」就拒絕（第 5 版已寫入設計）。
- 不認得的外層檔頭欄位就拒絕；不認得的內層欄位原樣保留。
- 核准資料上限 256 KiB。欄位名稱（`version`、`account`、`hosts` 內的 `id`、`protocol`、`address`、`port`、`fingerprint`）、UUID 的文字格式與 RDP 的 `key_type` 是暫定的，需要設計確認。
- 復原碼用 A–Z 去掉 I、O，加上 2–9。
- 新主密碼只用前 100 個字元評分。
- CSV 最多 256 欄；Big5 與 GB18030 靠猜測，呼叫端可以指定。

## 設計還沒寫進程式的部分

第 9 節（供應密碼給其他程式）要重新設計，不可動工。

## 下一步

1. 視窗在 Windows 上通過測試，看過實際畫面並修正。
2. Fable 複查修正，並審查 `crates/fast-vault`；之後送 Gemini 審查全部程式碼。
3. 第 9 節重新設計並單獨送審，通過前不寫程式。
4. 設計第 12 節剩下的檢查：合併資料庫互通、24 小時模糊測試、500 次強制結束（`FASTVAULT_KILLS=500`）、虛擬機斷電、記憶體傾印掃描、第二位置在 NTFS 隨身碟、exFAT 與不同帳號的網路共用。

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
