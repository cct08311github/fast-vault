# 進度：2026-12-25

還不能使用，也沒有任何版本。Fable 看過全部程式，沒有嚴重問題；第三次是複查 `9169a83`，沒有會遺失資料的問題，發現的五個小項已修正。Gemini 看過兩輪，屬實的都已修正；到 `4b81c10` 的修正也由 Fable 與 Gemini 看過。

## 做到哪裡

| 部分 | 狀態 | 在哪裡 |
|---|---|---|
| KDBX 4 格式、金鑰、項目、匯入、復原碼、草稿 | 完成，Fable 看過兩次 | `crates/vault-core` |
| 存檔、等待換檔、備份、狀態檔 | 完成，Fable 看過兩次 | `crates/vault-store` |
| 流程：解鎖、選擇副本、存檔、改主密碼、復原碼、草稿、還原、自動鎖定 | 完成，Fable 看過兩次 | `crates/vault-flow` |
| Windows：檔案權限與換檔、剪貼簿、程序保護、金鑰所在的記憶體頁 | 完成，Fable 看過兩次 | `crates/vault-win` |
| 視窗：各頁內容、鍵盤滑鼠、鎖定 | 完成，Fable 看過一次 | `crates/fast-vault` |
| 視窗接上 Windows：輸入法、檔案視窗、列印、工作階段鎖定與休眠 | 完成，Fable 看過一次 | `crates/fast-vault/src/win` |

審查的結論與每一項的處理：Fable [第 1 次](reviews/fable-code-1.md)、[第 2 次](reviews/fable-code-2.md)、[第 3 次](reviews/fable-code-3.md)，[Gemini](reviews/gemini-code-1.md)、[Gemini 複查](reviews/gemini-code-1-recheck.md)、[Gemini 第二輪](reviews/gemini-code-1-confirm.md)。

## 依試用意見的修改（2026-12-28，審查狀況見 [HANDOFF.md](HANDOFF.md)）

- 主密碼改為至少 8 字，偏弱的提醒一次（設計 3.4）；產生的改為 3 組小寫。
- 「按住顯示」改為按一下顯示；新主密碼、編輯中的密碼與復原碼可以複製。
- 「舊版本」改稱「修改歷程」，列出每次改了哪些欄位。
- 保留份數是 0 的保險箱，會移除內容的動作照實說明；還原舊版、移除與加入附件先確認，一般儲存只說明、不詢問。附件比對能不解開就不解開。
- 自訂欄位可選明文或密文。新增時按「加入明文欄位」或「加入密文欄位」，在名稱框按 Enter 仍是密文；有換行的明文值用多行框。

## 最後一次測試

- Windows：2026-12-28，提交 `ba85d41` 的 `check-release`（執行 52240121767），358 項通過、0 項失敗、5 項略過。之後的提交見 [HANDOFF.md](HANDOFF.md)。
- 流程的測試在存檔、改主密碼、建立復原碼的每一步模擬斷電，重開後都打得開，已回報存好的內容都在。

以下兩項 2026-12-28 在 Linux 重跑過，程式是 `ba85d41` 加上第三輪審查後的修改：

- 互通測試 6 項通過：和 `keepassxc-cli` 2.7.6、`pykeepass` 4.2.0 各輪流存檔 20 次，內容、附件、歷史與自訂欄位都在；自訂欄位的明文與密文互換後，兩者讀到的值與保護標記都正確，它們存檔後我們讀回也不變；KeePassXC 換主密碼、移進回收筒後能正確判定；復原檔可用印出的文字以 KeePassXC 開啟；用 KeePassXC 合併新舊兩份、別的保險箱與它自己建立的檔之後，兩邊的項目都在，較舊的紀錄會被認出來。KeePassXC 合併後留下哪一邊的紀錄無法預料，兩種結果都檢查過（合併測試重複 50 次）。平時不跑，要執行 `cargo test -p vault-core --test programs -- --ignored`。
- `cargo deny check` 通過：沒有已知漏洞，沒有網路元件。

## 已知問題

- 模糊測試：檔頭、內層檔頭、內容、XML、CSV、核准資料與參數共七種，各連續一小時沒有當機或失敗（2026-12-25，Linux，提交 `8ab82d2` 前後的程式）。
- 沒做過：KeePassXC 圖形版（2.8.0）互通、24 小時模糊測試。
- `keepassxc-cli` 建立的新檔是 KDBX 3.1，我們照設計拒絕開啟；KeePassXC 圖形版建立的檔沒有試過。
- `vault-store` 目前只有介面、測試用的假磁碟，以及只供開發測試的一般磁碟實作。設計第 7.1 節要求的檔案權限、不跟隨連結、不允許取代的改名在 `vault-win`。
- 視窗：沒有支援螢幕報讀程式；開啟檔案的系統視窗會把其他軟體的檔案總管擴充載進本程式；選到沒有回應的網路磁碟時，要等 Windows 放棄或自行鎖定才能繼續。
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

第 9 節（供應密碼給其他程式，第 8 版）待複查與實驗，不可動工。

## 下一步

1. 兩邊的程式碼審查都完成了（Fable [第 5 次](reviews/fable-code-5.md)）；之後的修改要再各看一次。
2. 請 FastRemote 做設計第 9.7 節的實驗；成立並通過複查前，第 9 節不寫程式。
3. 兩邊都沒有未處理的屬實問題後，請使用者測試一次。
4. 設計第 12 節剩下的檢查：24 小時模糊測試（`FASTVAULT_FUZZ=86400 cargo test --release -p vault-core --test fuzz`）、500 次強制結束（貼 `check-release` 標籤時會跑）、虛擬機斷電、記憶體傾印掃描、第二位置在 NTFS 隨身碟、exFAT 與不同帳號的網路共用。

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
