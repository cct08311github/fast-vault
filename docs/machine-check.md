# 真機檢查

`machine-check.exe` 從外面操作正式的 `FastVault.exe`（正式程式不改，也沒有測試用的入口），資料全部自造。原始碼在 `crates/fast-vault/examples/machine-check/`。在專用的 Windows Server 2022 測試機上跑。

## 準備

- 從 `check-release`（或手動的 `release`）產生的 `FastVault-trial-…` 成品取 `FastVault.exe`、`machine-check.exe`，放在同一個資料夾，並對照 `sha256.txt`。
- 使用沒有用過 FastVault 的帳號：`%LOCALAPPDATA%\FastVault` 已存在或 FastVault 正在執行時，檢查會直接停止，不動既有資料。
- 結果印在畫面上，也存成 JSON 到程式旁的 `machine-check-results`（`--out` 可改）。結束碼：0 PASS、1 FAIL、2 未驗證。未驗證不算通過。
- `--sabotage` 故意弄壞受檢的條件，用來確認該項真的會 FAIL。
- `--as-is` 讓 FastVault 沿用測試程式的權限，只供 Wine 使用，真機不要加。

## 需要登入桌面（遠端桌面即可）

請用同一個帳號與同一版工具完成整輪驗收。舊版準備的資料夾不可沿用。執行期間不要碰鍵盤與滑鼠，不要遮住或最小化視窗。

| 指令 | 內容與備註 |
|---|---|
| `machine-check memory` | 在系統管理員主控台執行；FastVault 以一般權限啟動。解鎖中與鎖定後搜尋整個程序記憶體，只印代號與次數。鎖定後主密碼、沒顯示過的密碼與主密碼雜湊必須是 0，其餘次數供人判讀。 |
| `machine-check clipboard` | 鎖定時、按鈕複製後、等到時限三種清空情況，以及剪貼簿歷程記錄。 |
| `machine-check lock idle` | 閒置 1 分鐘後鎖定。測試結束前不要操作。無干擾時，早於 55 秒、晚於 75 秒或未鎖定都記為失敗。測試期間偵測到輸入、視窗無回應或無法確認工作階段時記為未驗證。 |
| `machine-check lock screen` | 會鎖定 Windows，重新登入後看結果。 |
| `machine-check lock disconnect` | 依提示關掉遠端桌面視窗（不要登出），約 30 秒後連回來。 |
| `machine-check second --dir <資料夾>` | 第二備份位置，見下節。 |
| `machine-check start prepare`，重新開機，開機後 15 分鐘內登入並執行 `start run`，最後 `start clean` | 冷開機後與忙碌時各啟動 10 次。`start all` 不重開機一次跑完，冷開機那項會是未驗證。 |

剪貼簿歷程記錄要先開啟才驗得到（沒開就是未驗證）：在「設定 → 系統 → 剪貼簿」開啟，或把 `HKCU\Software\Microsoft\Clipboard` 的 `EnableClipboardHistory` 設為 1。檢查完改回原值並清除歷程記錄。

## 第二備份位置

第二位置經由正式程式的 `settings.txt`（`second=`）指定，走的就是使用者的路徑。`--dir` 要是已存在的空資料夾。工具在裡面建立本輪專用子資料夾，接回後核對磁碟、資料夾識別碼及標記，再比對所有備份與復原檔。核對失敗時保留第二位置的檔案供檢查。沒給 `--detach`、`--attach` 時，程式會停下來等人拿走或接回，再按 Enter。程式在存檔後才複製，所以接回後是在下一次存檔補齊。

每次存檔後最多等 60 秒。兩邊清單都能讀取，檔案仍有缺漏或內容不一致就記為 FAIL。若無法確認資料夾或讀取清單，記為「未驗證」。`--sabotage` 只改記憶體中的比對清單，會在第一次比對回報 FAIL 並保留現場。

**exFAT**（系統管理員）。把下面五行存成 `make.txt`，執行 `diskpart /s make.txt`（`X` 換成沒用到的代號）：

```
create vdisk file=C:\fvcheck\exfat.vhdx maximum=256 type=expandable
attach vdisk
create partition primary
format fs=exfat quick
assign letter=X
```

`detach.txt` 兩行：`select vdisk file=C:\fvcheck\exfat.vhdx`、`detach vdisk`。`attach.txt` 兩行：同樣的第一行、`attach vdisk`。然後：

```
mkdir X:\copy
machine-check second --dir X:\copy --detach "diskpart /s detach.txt" --attach "diskpart /s attach.txt"
```

不要用磁碟根目錄，它不是空的。結束後執行 `diskpart /s detach.txt`，再刪掉 `C:\fvcheck`。

**另一帳號擁有的 SMB 共用**：在另一台機器或另一個帳號建立共用。測試帳號用 `cmdkey /add:<主機> /user:<帳號> /pass` 儲存認證，在一般（非系統管理員）主控台執行 `machine-check second --dir \\<主機>\<共用>\copy`。拿走與接回請在分享端停止、恢復分享（只中斷本機連線會自動重連）。結束後 `cmdkey /delete:<主機>`，並移除共用。

## 斷電（舊版紀錄）

依 [#19](https://github.com/cct08311github/fast-vault/issues/19)，斷電驗收已取消，不再是發佈條件。以下保留舊版操作及報告判讀方式，無須執行。

全部用系統管理員執行。不開視窗，走 `vault-flow`、`vault-store` 的存檔路徑。

1. 執行 `machine-check power install --target 10`，建立測試保險箱與以 SYSTEM 執行的開機工作 `FastVaultPowerCheck`。安裝位置固定為 `%ProgramFiles%\FastVaultCheck`。如需另存成功紀錄，請用 `--ack-dir` 指定測試資料夾以外的位置，工具會在該處建立本輪專用的子資料夾。
2. 正常重新開機一次，存檔迴圈開始。這次只建立基準，從下一次開機起才計入斷電次數。
3. 每次開機後等 3 分鐘以上，確認同一個存檔程序仍在執行，且兩次觀察之間成功存檔數持續增加。在控制端執行 `az vm stop --skip-shutdown -g <群組> -n <虛擬機>`，再 `az vm start -g <群組> -n <虛擬機>`。
4. 存檔期間可執行 `machine-check power status`。工具沿用舊版判定方式，須有有效基準、沒有失敗，且通過的非正常關機次數達到指定目標及至少 10 次。目標小於 10 時會另列試跑進度，未滿 10 次仍為未驗證。明訂較高目標的舊紀錄仍按原目標判讀。
5. 確認已留存結果後，執行 `machine-check power remove`。工具先核對本機資料夾、標記及開機工作的程式與參數，再移除本輪工作。同名工作無法確認時會停止。若外接紀錄碟離線，本機工作可先移除，資料仍會保留。接回原磁碟後再執行相同指令。

正式計數只採用本次開機的 Windows 系統事件。以 Kernel-General 12 的時間為起點，用開機後經過時間交叉核對。Kernel-Power 41 和 EventLog 6008 都要在起點之後，且時序相符。41 可能早於以經過時間回推的開機時刻。事件矛盾、查詢失敗或證據不全時不計次。每次還要通過保險箱、成功存檔紀錄和備份的核對。同次開機重啟存檔程序不算另一次斷電。

如使用遠端一次性命令，可以 `power init --dir <全新目錄> --target 10` 取代安裝開機工作。正常開機後用 `power loop --dir <同一目錄>` 建立基準，每次重新開機後用相同指令驗證並繼續存檔。另開命令用 `power status --dir <同一目錄>` 留存結果。標準和等待時間相同。

**安裝中斷時**，請依錯誤提示先留存結果。初始化、複製程式、寫入安裝標記或註冊工作失敗後，執行 `machine-check power remove`，確認清理完成再重試。若用 `power init --dir <測試目錄>` 自訂位置，須先建立可讀取、非轉接點的上層資料夾，最末一層由工具建立。清理時請帶相同的 `--dir`。

**清理中斷時**，請保留 `removing.marker` 等標記與兩端資料。每次清理都會先核對本機、測試保險箱、備份及本輪紀錄子目錄的檔案清單。預檢發現未知項目或紀錄仍被占用而讀不到時，工具會停止並保留兩端檔案。刪除檔案時若遇到占用，工具會短暫重試。核對完畢、排除占用後，再用同一指令繼續清理。

工具同步寫入標記後才改名。若只留下完整的 `power.marker.new` 或 `removing.marker.new`，工具會核對目錄身分和剩餘內容。安裝標記 `installed` 或 `installed.new` 只寫了一部分時，須確認沒有同名工作，且內容符合預期開頭，才能清理。若目錄標記缺失、不完整或互相衝突，即使只剩空目錄也請保留現場，人工核對原磁碟區和資料夾身分、兩端內容及同名工作的程式與參數。無法確認時，請勿刪除或重裝。

| 停止代碼 | 要核對的項目 |
|---|---|
| `UNVERIFIED saved-log`、`UNVERIFIED results-log` | 存檔或開機紀錄能否完整讀寫、順序是否正確 |
| `UNVERIFIED boot-time`、`UNVERIFIED target`、`UNVERIFIED stop-record` | 開機時間、目標次數或停止標記 |
| `FAIL count-mismatch` | 核對實際次數 `actual`、已回報次數 `reported` 與是否故意測試失敗 `sabotage` |
| `FAIL open` | 讀取、選擇及解鎖保險箱，或開啟後換檔和讀取計數。例如 `counter` 代表讀不到計數 |
| `FAIL save` | 修改計數、準備存檔、寫入及換檔。例如 `timeout` 代表等候換檔逾時 |
| `FAIL backup` | 檔案清單和備份能否完整讀取。例如 `extra` 代表多出檔案，`stale` 代表找不到與主檔相同的備份 |

新紀錄以固定代碼細分失敗原因，例如 `FAIL backup extra`。停止代碼不含路徑、檔名或檔案內容。舊版未細分的失敗仍算失敗。

每次開機先確認保險箱打得開、最後回報存好的內容仍在。如果斷電前已存好一次但未回報，工具會先補記這一次，才開始下一次存檔。新存檔與備份都核對成功才記為通過。失敗後停止存檔，保留現場。

**末行未寫完時**，請保留原檔及所有續測檔，不要手動補字、截斷或改名。`power status` 只讀取紀錄。開機工作會核對資料夾、完整紀錄和開機順序。已有基準且只有一份紀錄末行中斷時，以下情況可另建 `.resume-` 續測檔。

- 成功紀錄末行符合下一個次數的開頭，而且保險箱確實比已回報次數多一次。
- 開機紀錄末行可辨識為略過檢查，或已完整寫到 `PASS count=… backups=`，且次數與最後一筆成功紀錄相符。

續測檔名含前一檔全部內容、檔名及所在資料夾識別資料計算出的 SHA-256。再次中斷時逐檔核對。未寫完的回合不算通過，恢復後第一次成功只重建基準，先前已核對的通過次數保留。明確失敗仍為 FAIL。中段損壞、末行可能是失敗、紀錄來源無法核對或推算的開機時間倒退至少 60 秒時停止存檔，結果為未驗證。請留存整輪紀錄與停止原因，查明後再清理及重新開始。

開機後若外接紀錄磁碟尚未就緒，工具會等候約 60 秒。仍無法確認原資料夾時，工具在完整的本機開機紀錄中記下略過並結束。如果末行未寫完，等接回原磁碟才能核對續測條件。用 `power status` 確認略過次數，接回原磁碟後重新開機。恢復後第一次檢查通過只重建基準，從下一次非正常關機後檢查通過才繼續累計。略過前已通過的次數保留。開機校時可能讓 Windows 的非正常關機事件落在本次開機範圍以外，遇到少計時以實際記錄的通過次數為準。

成功紀錄以 `FILE_FLAG_WRITE_THROUGH` 寫入。報告依安裝時的測試資料夾與紀錄資料夾標示「同目錄」、「同磁碟區」或「不同磁碟區」。磁碟區識別無法證明實體磁碟不同。若磁碟或主機快取沒有照實寫入，紀錄與保險箱仍可能一起倒退。已確認有獨立磁碟時可用 `--ack-dir` 指定。虛擬機強制停止也不等於拔掉實體電源。

## 做完要復原

斷電排程與資料夾（`power remove`）、剪貼簿歷程記錄設定、VHD 檔、儲存的 SMB 認證與共用、`machine-check-results`（留存後刪除）。
