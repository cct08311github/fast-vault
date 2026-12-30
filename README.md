# FastVault

Windows 用的離線密碼保險箱，採用公開的 KDBX 4 格式，可以用 KeePassXC 開啟（驗證過 2.8.0 命令列版）。

## 下載

從 [Releases](https://github.com/cct08311github/fast-vault/releases) 下載 `FastVault-<版本>-win-x64.zip`，解壓縮後執行 `FastVault\FastVault.exe`。用法見壓縮檔裡的 `使用說明.txt`（原始檔在 [tools/](tools/使用說明.txt)）。

程式沒有數位簽章，Windows 可能顯示警告。執行前先核對下載：

```powershell
Get-FileHash FastVault-<版本>-win-x64.zip -Algorithm SHA256   # 和同名 .sha256 檔比對
gh attestation verify FastVault-<版本>-win-x64.zip --repo cct08311github/fast-vault
```

## 安全設計摘要

完整內容、剩下的風險與哪些已驗證，見 [docs/design.md](docs/design.md)。

- 主密碼經 Argon2id 衍生金鑰，密碼學運算全部用現成套件。解鎖後不保留主密碼。
- 復原靠紙本復原碼加上備份資料夾裡的復原檔；沒有後門。
- 閒置、鎖定 Windows、睡眠等情況自動鎖定；複製的密碼定時從剪貼簿清除。
- 存檔前用讀取路徑核對，再換上正式檔；本機保留備份，可另設第二個位置。
- 程式不引用網路元件（`deny.toml`）。
- **不在防護範圍**：同一個 Windows 帳號下執行的惡意程式、系統管理員。

## 建置與測試

需要 `rust-toolchain.toml` 指定的 Rust。

```bash
cargo fmt --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace --no-fail-fast
python tools/test_licenses.py
python tools/licenses.py --check
# 在 Linux 或 Mac 上檢查 Windows 的程式碼
cargo clippy --locked --workspace --all-targets --target x86_64-pc-windows-msvc -- -D warnings
# 在 Linux 用 Wine 跑視窗測試
scripts/wine-test.sh
```

正式建置與 Windows 檢查由 `.github/workflows/check.yml` 執行。改了依賴後要重新產生授權清單：`python tools/licenses.py`。

`keepass` 與它所需的 `chrono` 只供測試對照。產生或核對授權清單時也會檢查 Windows 正式建置的相依套件，包含建置工具與程序巨集。若其中出現這兩個套件的任何一個，檢查就會失敗。

`deny.toml` 使用 [cargo-deny 0.21.0 起支援的 `ignore.allow`](https://embarkstudios.github.io/cargo-deny/checks/advisories/cfg.html#allow)，把單項例外限定在指定版本的 `keepass`。更新 `keepass` 時須重查並移除不再需要的例外。

## 發佈新版

1. 改 `Cargo.toml` 的版本號（`Cargo.lock` 跟著更新）、`tools/release-notes.md`（標題要是 `# FastVault <版本>`）與使用說明裡的檔名；執行 `python tools/licenses.py` 與 `cargo deny check`。
2. 全部程式碼的審查通過（見 [AGENTS.md](AGENTS.md)），合併到 `main`。
3. 在 Actions 手動執行 Check，分支選 `main`，`run` 選 `publish`。兩個檢查工作都成功後，`publish` 工作替 zip 做出處證明，建立**草稿** Release。版本的 tag 或 Release 已存在就會失敗。
4. 人工核對草稿（提交編號、SHA-256 和執行紀錄印出的值相同、出處證明）後才公開。
5. 另外保存 `FastVault-<版本>-symbols.zip`，之後讀日誌的呼叫位置要用它。

## 授權

[MIT](LICENSE)。第三方元件的授權見 [licenses/third-party.txt](licenses/third-party.txt)。
