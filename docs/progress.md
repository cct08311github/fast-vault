# 進度：2026-12-24 暫停

工作暫停中，還不能使用，也沒有任何版本。程式碼**沒有經過審查**（Fable、Gemini 與安全審查都還沒做）。

## 做到哪裡

| 部分 | 狀態 | 在哪裡 |
|---|---|---|
| KDBX 4 格式：讀寫、金鑰推導、XML、記憶體內加密 | 大致完成，未審查 | `crates/vault-core` |
| 檔案存放：存檔、等待換檔、備份、草稿、狀態檔 | 未完成，有 2 項測試沒過 | `crates/vault-store` |
| 供應核准解析、CSV 匯入、復原碼、主密碼檢查、替換語法偵測 | 依設計第 4 版寫完，**不在目前的檔案樹裡** | 提交 `e468a29` |
| 保險箱操作、解鎖與鎖定的流程、和 KeePassXC、pykeepass 互通的測試 | 沒開始（只有和 `keepass` 這個 Rust 套件互讀的 1 項） | 無 |

第三列的程式用了另一種亂數來源型別，和格式部分放在一起無法編譯，所以合併時只保留歷史。取回的方法：

```bash
git restore --source e468a29 -- crates/vault-core/src/{grant,import,master_password,placeholder,recovery_code}.rs crates/vault-core/tests/{grant,import,master_password,placeholder,recovery_code}.rs
```

取回後要在 `lib.rs` 宣告這五個模組、補上 `csv`、`encoding_rs`、`serde`、`serde_json`、`zxcvbn` 相依，並把 `RandomError` 改成 `error::Error`。Git 認為該分支已經合併，再合併一次不會帶回檔案。

## 最後一次測試（macOS，2026-12-24）

| 範圍 | 通過 | 失敗 |
|---|---|---|
| `vault-core`（合併後） | 54 | 0 |
| `vault-store`（合併後） | 52 | 2 |
| 提交 `e468a29`（在它自己的分支上，合併前） | 42 | 0 |

合併後的 clippy 與 rustfmt 沒有問題。

## 已知問題

- `crates/vault-store/tests/save.rs` 有 2 項失敗，原因還沒查，不能排除是存檔邏輯的錯：
  - `step_seven_failing_without_a_record_reports_the_change`
  - `saving_on_with_a_state_that_is_never_writable`
- 沒做過：Windows 建置與測試、KeePassXC 與 pykeepass 互通、`cargo deny`、長時間模糊測試。
- `vault-store` 目前只有介面與測試用的假磁碟，沒有真正的 Windows 檔案操作。
- 供應核准只有解析，沒有寫出。
- CSV 匯入沒有用真正的匯出檔試過；Edge 與 1Password 的欄位名稱尚未確認。

### PR 自動安全審查列出的低風險項目（2026-12-25，對照程式屬實，尚未處理）

- `vault-store/src/disk.rs` 的 `create_new` 沒有設定檔案權限，新檔沿用資料夾的權限。Windows 的實作要限制只有自己能讀；設計文件也還沒寫明這點。
- 同檔的 `rename` 先看目標在不在才改名，中間有空檔。Windows 要用不覆蓋的改名；讀檔也要決定遇到符號連結時怎麼處理。
- `vault-core/src/kdf.rs` 在驗證前就依檔案內的參數計算金鑰，惡意檔案可讓電腦忙上一段時間。已有上限；開啟外來檔案時，介面要先提示並能取消。設計說的「不超過實體記憶體一半」這裡也還沒做。

## 設計沒寫明、先採較安全做法的地方

- 內層串流是 Salsa20 或「無」就拒絕（第 5 版已寫入設計）。
- 不認得的外層檔頭欄位就拒絕；不認得的內層欄位原樣保留。
- 核准資料上限 256 KiB。欄位名稱（`version`、`account`、`hosts` 內的 `id`、`protocol`、`address`、`port`、`fingerprint`）、UUID 的文字格式與 RDP 的 `key_type` 是暫定的，需要設計確認。
- 復原碼用 A–Z 去掉 I、O，加上 2–9。
- 新主密碼只用前 100 個字元評分。
- CSV 最多 256 欄；Big5 與 GB18030 靠猜測，呼叫端可以指定。

## 設計第 5 版還沒寫進程式的部分

格式部分已依第 5 版調整內層金鑰長度與金鑰的清除方式。`vault-store` 沒有逐條對過第 5 版，`e468a29` 只到第 4 版。確定還沒有的：

- KeyCheck、KeyId 的判定，以及改主密碼與調整 Argon2 參數
- 重複 UUID 的檢查與修復、核准的清理
- 復原碼檔案、還原、匯入到保險箱、草稿的內容
- 解鎖、鎖定與存檔的整合流程

第 9 節（供應密碼給其他程式）要重新設計，不可動工。

## 下一步

1. 查明並修正 2 項失敗的測試，不可刪除或略過。
2. 取回 `e468a29` 的檔案並接上。
3. 用設計第 5 版逐條核對三個部分。
4. 做保險箱操作、解鎖流程，再做互通測試。
5. Windows 建置，然後送審。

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
- 它另列四點低風險細節，**還沒查證，也還沒併入設計**：存檔中立刻鎖定時的金鑰、重啟後刪舊草稿的判斷、清理核准後存檔失敗的處理、日後供應密碼的測試要含 SSH。接手存檔部分時先處理前三點。

## 第 9 節重新設計的依據

以下是 fast-remote 提交 `4873c04` 的實驗回報，這裡沒有重做過：

- 連線程序用低完整性等級，加上 NO_READ_UP 標籤，可以登入，也讀不到加了標籤的檔案與主程式記憶體。FAT32 設定標籤會回報成功但沒有作用，設定後要讀回確認。
- 擋不住使用者的其他檔案、Windows 認證管理員、剪貼簿、畫面，以及用 DPAPI 解開已拿到的密文。
- 受限權杖在登入時當掉；AppContainer 還沒有登入成功的證據。
- 未定案的方向：保險箱的檔案與程序也加上標籤；一次只取一組密碼，經只繼承指定控制代碼的匿名管道交給連線程序。
- 未解決：FastRemote 的 SSH 與終端解析還在主程式內；被攻破的連線程序仍看得到該條連線的密碼。
