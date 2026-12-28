# FastVault 1.0.0

Windows (x64) 用的離線密碼保險箱，採用公開的 KDBX 4 格式。不連網路、不需要帳號。

## 怎麼用

下載 `FastVault-1.0.0-win-x64.zip`，整個解壓縮後執行 `FastVault\FastVault.exe`。詳細步驟見裡面的 `使用說明.txt`。

建立保險箱後請務必把復原碼抄下或列印，並設定第二個備份位置。忘記主密碼又沒有復原碼和復原檔，就打不開。

程式沒有數位簽章，Windows 可能顯示警告；請先核對下載。

## 核對下載

```powershell
Get-FileHash FastVault-1.0.0-win-x64.zip -Algorithm SHA256   # 和 .sha256 檔的值相同
gh attestation verify FastVault-1.0.0-win-x64.zip --repo cct08311github/fast-vault
```

`FastVault-1.0.0-symbols.zip` 只在分析錯誤日誌時需要。

## 已知限制

- 未簽章，Windows 可能出現警告。
- 不支援螢幕報讀程式。
- 不提供密碼給其他程式，不自動輸入，沒有同步，不匯出明文檔。
- 不支援 KDBX 3.1 與金鑰檔。
- 擋不住在同一個 Windows 帳號下執行的惡意程式或系統管理員。
- 1Password 的 CSV 匯入只照第三方文件做過，沒有用真正的匯出檔驗證。Bitwarden 一筆有多個網址時，全部留在同一格。

## 測試過什麼

- Windows 上的自動測試，包括存檔途中程式被強制結束，以及用假磁碟模擬存檔、改主密碼、建立復原碼時各步斷電。
- 和 KeePassXC 2.8.0 命令列版、`pykeepass` 4.2.0 輪流開啟與存檔。KeePassXC 圖形版沒有試過。
- 對檔案格式解析做隨機損壞測試：七種各累積 24 小時（在較早的提交上，Linux，多個程序合計），沒有當機或失敗。

## 還沒在真實電腦上驗證

- 鎖定後記憶體裡是否還有密碼殘留。
- 鎖定與剪貼簿清除的整段流程（Win+L、中斷遠端連線、閒置、剪貼簿歷程記錄）。
- 第二個備份位置放在 exFAT 隨身碟或網路共用資料夾。
- 存檔中真實斷電。
- 在 Windows 上連續 24 小時的損壞檔測試。
