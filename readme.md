[繁體中文](#繁體中文) | [English](#english)

---

<a id="繁體中文"></a>
# 截圖自動壓縮歸檔工具 (Screenshot Auto Archiver) v3.3

![Version](https://img.shields.io/badge/Version-v3.3-blue)
![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11-0078D6)
![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB)
![Network](https://img.shields.io/badge/Network-100%25%20Offline%20%7C%20Zero--Network-2EA44F)

專為解決電腦長期累積大量螢幕截圖佔用空間而設計的**純離線自動化歸檔工具**。程式可依「每天固定時間」或「自訂間隔時間」自動將截圖原檔壓縮為以日期範圍命名的 ZIP 檔案，並具備智慧去重、壓縮包存在性雙向驗證、專屬資料夾集中管理，以及實體零網路與多層防禦性資安機制。

---

https://github.com/user-attachments/assets/85881e4a-9213-4923-ad70-78377ae20461

---

## ✨ 核心功能特色

* **彈性自動排程**：支援「每天定時（24 小時制 `HH:MM`）」或「自訂間隔（分鐘／小時／天）」，可透過視窗內計時器監控，或一鍵註冊 Windows 工作排程器在背景靜默執行（關閉視窗仍會定時運作）。
* **日期範圍自動命名**：自動讀取該批次截圖的實際拍攝／修改時間，以 `YYYY-MM-DD_to_YYYY-MM-DD.zip` 格式命名壓縮包（若同日有多批壓縮，會自動依序加上 `_2`、`_3` 避免覆蓋）。
* **智慧去重 ＋ 壓縮包存在性雙向驗證**：透過「檔案路徑指紋 ＋ SHA-256 內容雜湊 ＋ 目標 ZIP 實體路徑」建立去重索引（`archived_index.json`）。
  * **防止重複打包**：即使打包後將原檔留在截圖資料夾內，下次定時執行仍會自動略過已打包的圖片。
  * **遺失自動重打包**：若原本壓縮好的 `.zip` 檔已被刪除或損毀，而截圖原檔仍留在資料夾內，下次執行時會自動偵測並將該批圖片重新打包一次。
* **專屬資料夾集中管理**：所有設定檔、打包紀錄、去重索引與執行日誌皆集中存放於單一專屬資料夾（預設為程式旁的 `ScreenshotArchiver_Data`），介面內可隨時指定或新建資料夾並自動遷移舊檔。
* **安全審核與原檔清理**：壓縮完成後強制進行 ZIP 完整性（CRC）校驗；預設採用「先保留原檔，人工確認沒問題後再一鍵移至 Windows 資源回收桶」，亦支援自動移至回收桶、自動永久刪除或永遠保留原檔。

---

## 🔒 資安設計與合規防護（v3.3 強化重點）

本工具在程式碼架構與建置流程上遵循最小權限與深度防禦（Defense-in-Depth）原則，並針對防毒軟體誤報特徵進行徹底最佳化：

1. **實體零網路模組隔離**：100% 僅使用離線 Python 標準函式庫；v3.3 移除 `uuid` 改採 `secrets` 產生識別碼，並在打包階段徹底排除 `socket`、`_socket`、`ssl`、`http`、`urllib.request` 等網路模組，確保成品在二進位層級完全不具備任何網路連線能力。
2. **無釋放器（Non-Dropper）與低熵值建置**：`build_exe.bat` 預設採用 `--onedir` 獨立資料夾結構並強制啟用 `--noupx` 與內嵌 PE 版本中繼資料（`version_info.txt`），執行時不在系統暫存區解壓釋放 `.pyd`/`.dll` 檔案，從根源消除防毒靜態 AI 與沙盒的「木馬釋放器（Dropper）」誤報。
3. **系統核心目錄與磁碟根目錄封鎖**：內建 `is_dangerous_system_dir()` 防護，嚴格禁止將來源、輸出或程式資料夾設為磁碟根目錄（如 `C:\`、`D:\`）或 `Windows`、`Program Files`、`ProgramData`、`Users` 等系統敏感目錄。
4. **全路徑鏈符號連結與 NTFS 連接點防護**：透過 `os.lstat()` 與 Win32 `FILE_ATTRIBUTE_REPARSE_POINT`（`0x0400`）檢查來源目錄、輸出目錄、所有父層路徑鏈與每張圖片，防止透過符號連結或目錄連接點（Junction）跨目錄讀取或刪除檔案。
5. **原檔清理前 SHA-256 防竄改校驗與 Win32 API 加固**：將已打包圖片移至資源回收桶前，強制重新計算原檔 SHA-256 並與打包紀錄比對（防止 `history.json` 遭竄改或檔案被替換）；呼叫 `SHFileOperationW` 時強制啟用 `FOF_FILESONLY | FOF_NORECURSION` 並分批處理。
6. **原子獨佔寫入與跨行程檔案鎖**：所有 JSON 設定、紀錄、索引與暫存 ZIP 皆透過 `O_CREAT | O_EXCL` 獨佔建立高熵隨機暫存檔，經 `fsync` 與完整性校驗後以 `os.replace()` 原子替換（防範 CWE-377 與 TOCTOU）；並透過 `ArchiveJobLock` 防止背景排程與手動操作併發衝突。
7. **系統執行檔絕對路徑與嚴格命令列過濾（防範 CWE-427 / 注入）**：呼叫 `schtasks.exe` 與 `explorer.exe` 一律解析並驗證 `%SystemRoot%\System32` 與 `%SystemRoot%` 下的實體執行檔；嚴格過濾排程命令列特殊字元（`" % & | < > ^ ; !`），工作排程僅以一般使用者最小權限註冊。

---

## 🖼️ 支援圖片格式

`.png`、`.jpg`、`.jpeg`、`.bmp`、`.webp`、`.gif`、`.tif`、`.tiff`、`.heic`、`.avif`

---

## 🛠️ 環境需求與打包為 EXE

### 方式一：直接以 Python 執行
* 需安裝 **Python 3.9 或以上版本**（無需安裝任何第三方套件）。
* 執行指令開啟圖形介面：
  ```bash
  python screenshot_auto_archiver.py
  ```

### 方式二：封裝為獨立 Windows 執行檔（推薦）
1. 確認 `screenshot_auto_archiver.py` 與 `build_exe.bat` 位於同一個資料夾內。
2. 雙擊執行 `build_exe.bat`（腳本會清除環境變數污染、建立隔離虛擬環境 `.build_venv`、安裝鎖定版本的 `pyinstaller==6.11.1`，並嵌入版本資訊且排除所有網路模組）。
3. 打包完成後，主程式位於 `dist\ScreenshotAutoArchiver\ScreenshotAutoArchiver.exe`。
4. 建置腳本結束時會自動呼叫系統 `certutil.exe` 顯示成品的 **SHA-256 雜湊值**供內部安全稽核備查。

> [!TIP]
> 採用 `--onedir` 建置時，請將整個 `ScreenshotAutoArchiver` 資料夾完整複製或搬移使用，**切勿單獨抽離 `.exe` 檔案**。

---

## 📖 使用說明

### 1. 圖形介面操作
1. **路徑與專用資料夾設定**：雙擊開啟 `ScreenshotAutoArchiver.exe`，在「排程與設定」分頁確認 **截圖來源資料夾**、**ZIP 輸出資料夾** 與 **程式紀錄與設定資料夾**（可直接輸入新資料夾路徑，儲存時會自動建立；系統會自動阻擋磁碟根目錄與 Windows 系統目錄）。
2. **設定排程與清理策略**：選擇「每天定時」或「自訂間隔時間」，並選擇打包後的原檔處理方式（建議維持預設的「先保留原檔，確認沒問題再移至資源回收桶」）。
3. **啟動排程或手動測試**：
   * 點擊 **「立即手動打包」** 可立刻測試壓縮流程。
   * 點擊 **「一鍵註冊 Windows 背景自動排程」** 可將任務寫入 Windows 工作排程器，之後無需保持視窗開啟也會按時自動執行。
4. **審核紀錄與清理原檔**：切換至「打包紀錄、統計與審核清理」分頁，可檢視各批次的壓縮節省空間統計、開啟 ZIP 所在資料夾檢查內容；確認無誤後點擊 **「確認本次打包沒問題 → 將原檔全數移至資源回收桶」**（系統會先核對原檔 SHA-256 雜湊後再安全移入回收桶）。

### 2. 命令列／外部呼叫參數
支援透過批次檔、快捷鍵或排程工具以無介面靜默模式直接呼叫執行：

```bat
:: 執行一次打包（讀取預設或已設定的專屬資料夾）
ScreenshotAutoArchiver.exe --run-once

:: 指定特定的設定與紀錄專屬資料夾執行一次打包
ScreenshotAutoArchiver.exe --run-once --data-dir "D:\MyTools\ScreenshotArchiverData"
```

---

## 📂 專屬資料夾檔案一覽

程式啟用後，所有相關資料皆集中保存於專屬資料夾（預設為 `ScreenshotArchiver_Data\`）內，不會在程式主目錄產生雜檔：

| 檔案名稱 | 說明 |
| :--- | :--- |
| `config.json` | 儲存截圖來源、ZIP 輸出路徑、排程時間與各項功能開關設定 |
| `archived_index.json` | 記錄已打包圖片的 SHA-256 雜湊與對應 ZIP 路徑，用於防止重複打包與偵測遺失重打包 |
| `history.json` | 記錄每次執行的時間、狀態、壓縮前後大小統計與該批次包含的圖片明細（含原檔 SHA-256） |
| `archiver.log` | 完整的文字執行日誌與錯誤追蹤紀錄 |
| `.archiver.lock` | 跨行程執行鎖定檔，防止背景排程與手動操作同時執行造成資料衝突 |

---

## ❓ 常見問題

* **為什麼截圖原檔還留在資料夾，下次執行卻顯示「略過」？**
  程式已將這批圖片記錄於 `archived_index.json`，且確認對應的 `.zip` 檔仍完整存在，因此不會重複建立相同的壓縮包。若想清空紀錄重新全部打包，可至「打包紀錄」分頁右上角點擊 **「重設去重索引」**。
* **如果我不小心把已經壓縮好的 `.zip` 檔刪除了怎麼辦？**
  只要截圖原檔還留在資料夾內，下次排程或手動打包時，程式會自動偵測到原壓縮包已不存在，並將這些圖片重新納入打包清單補建一份新的 ZIP。
* **為什麼審核清理時提示「檔案內容已異動，與打包時雜湊不符」？**
  v3.3 在將原檔移至資源回收桶前會重新驗證檔案的 SHA-256 雜湊值；若您在打包後修改過該圖片（或紀錄檔遭外部竄改），程式基於資料保護原則會自動攔截該檔案不予移動。
* **移動 `ScreenshotAutoArchiver` 資料夾的位置後，背景排程還能運作嗎？**
  若移動了程式所在資料夾，請開啟新位置的 `ScreenshotAutoArchiver.exe`，重新點擊一次 **「一鍵註冊 Windows 背景自動排程」** 以更新排程指向的執行檔路徑。

---

## ⚠️ 開發者免責聲明（Disclaimer）

> [!WARNING]
> **免責聲明（As Is）**：本軟體按**「現狀」（AS IS）**提供，不附帶任何明示或默示之擔保（包括但不限於適售性、特定用途適用性及無侵權之擔保）。原作者對因使用、誤用或無法使用本軟體所導致之任何直接、間接、附帶、特殊或衍生性損害（包含但不限於資料遺失、檔案誤刪、系統異常或營業中斷）**均不負任何擔保或損害賠償責任，所有使用風險概由使用者自行承擔**。

* 本工具涉及本機檔案之壓縮、移動至資源回收桶及刪除操作。強烈建議使用者於正式啟用自動清理或永久刪除模式前，先使用預設的**「打包後保留原檔、人工確認無誤再移至資源回收桶」**模式進行測試，並妥善做好重要圖片的異地備份。

[⬆️ 回到頂部 (Back to Top)](#繁體中文)

---
---

<a id="english"></a>
# Screenshot Auto Archiver v3.3

![Version](https://img.shields.io/badge/Version-v3.3-blue)
![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11-0078D6)
![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB)
![Network](https://img.shields.io/badge/Network-100%25%20Offline%20%7C%20Zero--Network-2EA44F)

A **100% offline automated archiving utility** designed to reclaim disk space from large accumulations of screenshots over time. It automatically compresses original screenshot files into date-range-named ZIP archives at a daily scheduled time or custom interval, featuring smart deduplication, two-way archive existence verification, centralized dedicated folder management, physical zero-network isolation, and multi-layered defensive security mechanisms.

---

https://github.com/user-attachments/assets/85881e4a-9213-4923-ad70-78377ae20461

---

## ✨ Key Features

* **Flexible Auto-Scheduling**: Supports a "Daily Fixed Time" (24-hour `HH:MM` format) or "Custom Interval" (minutes/hours/days). Can be monitored via the in-app countdown timer or registered with a single click in the Windows Task Scheduler to run silently in the background (continues running on schedule even when the window is closed).
* **Automatic Date-Range Naming**: Automatically reads the actual capture/modification timestamps of each screenshot batch and names the archive in `YYYY-MM-DD_to_YYYY-MM-DD.zip` format (if multiple batches are archived on the same day, `_2`, `_3`, etc. are automatically appended to prevent overwriting).
* **Smart Deduplication + Two-Way Archive Verification**: Builds a deduplication index (`archived_index.json`) using "File Path Fingerprint + SHA-256 Content Hash + Target ZIP Physical Path":
  * **Prevent Duplicate Archiving**: Even if original files remain in the screenshot folder after archiving, subsequent scheduled runs automatically skip already-archived images.
  * **Automatic Re-Archiving on Missing Files**: If an existing `.zip` archive is deleted or corrupted while the original screenshots remain in the source folder, the next run automatically detects the missing archive and re-packages that batch of images.
* **Centralized Dedicated Folder Management**: All configuration files, archiving history, deduplication indexes, and execution logs are stored in a single dedicated folder (defaulting to `ScreenshotArchiver_Data` alongside the executable). You can specify or create a new folder anytime within the UI with automatic migration of existing data files.
* **Safe Review & Source Cleanup**: Enforces ZIP integrity (CRC) verification immediately after compression. Defaults to "Keep original files first, then move to the Windows Recycle Bin in one click after manual review," while also supporting automatic move to Recycle Bin, automatic permanent deletion, or keeping original files indefinitely.

---

## 🔒 Security Architecture & Hardening (v3.3 Highlights)

This tool follows the Principle of Least Privilege and Defense-in-Depth across both its codebase architecture and build pipeline, and is thoroughly optimized to prevent false-positive detections by antivirus software:

1. **Physical Zero-Network Module Isolation**: Uses 100% offline Python standard libraries only. In v3.3, `uuid` was replaced with `secrets` for identifier generation, and network modules such as `socket`, `_socket`, `ssl`, `http`, and `urllib.request` are strictly excluded at build time, ensuring the compiled binary has zero network capability at the binary level.
2. **Non-Dropper & Low-Entropy Build**: `build_exe.bat` defaults to a `--onedir` standalone directory structure with `--noupx` enforced and embedded PE version metadata (`version_info.txt`). It does not extract `.pyd`/`.dll` files into the system temporary directory at runtime, eliminating "Trojan Dropper" false positives from static AI and sandbox antivirus engines at the root.
3. **System Core & Drive Root Directory Blocking**: Built-in `is_dangerous_system_dir()` protection strictly prohibits setting the source, output, or application data folders to drive roots (such as `C:\`, `D:\`) or sensitive system directories including `Windows`, `Program Files`, `ProgramData`, and `Users`.
4. **Full Path-Chain Symlink & NTFS Junction Protection**: Uses `os.lstat()` and Win32 `FILE_ATTRIBUTE_REPARSE_POINT` (`0x0400`) to inspect the source directory, output directory, every parent directory along the path chain, and each individual image file, preventing cross-directory file reads or deletions via symbolic links or directory junctions.
5. **Pre-Cleanup SHA-256 Anti-Tampering Check & Win32 API Hardening**: Before moving archived images to the Recycle Bin, the tool recalculates the SHA-256 hash of each original file and verifies it against the archive record (preventing `history.json` tampering or file substitution). Calls to `SHFileOperationW` enforce `FOF_FILESONLY | FOF_NORECURSION` and execute in batches.
6. **Atomic Exclusive Writes & Cross-Process File Locking**: All JSON configurations, history logs, indexes, and temporary ZIP files are exclusively created via `O_CREAT | O_EXCL` using high-entropy random temporary filenames, flushed via `fsync`, verified for integrity, and atomically swapped using `os.replace()` (mitigating CWE-377 and TOCTOU). `ArchiveJobLock` prevents concurrency conflicts between scheduled background tasks and manual runs.
7. **Absolute System Executable Paths & Strict CLI Filtering (Mitigating CWE-427 / Injection)**: Invocations of `schtasks.exe` and `explorer.exe` always resolve and verify physical executables under `%SystemRoot%\System32` and `%SystemRoot%`. Special shell characters (`" % & | < > ^ ; !`) are strictly filtered from scheduled command lines, and scheduled tasks are registered exclusively under standard user least-privilege permissions.

---

## 🖼️ Supported Image Formats

`.png`, `.jpg`, `.jpeg`, `.bmp`, `.webp`, `.gif`, `.tif`, `.tiff`, `.heic`, `.avif`

---

## 🛠️ Requirements & Building the EXE

### Option 1: Run Directly with Python
* Requires **Python 3.9 or higher** (no third-party packages needed).
* Run the following command to launch the GUI:
  ```bash
  python screenshot_auto_archiver.py
  ```

### Option 2: Package as a Standalone Windows Executable (Recommended)
1. Ensure `screenshot_auto_archiver.py` and `build_exe.bat` are located in the same folder.
2. Double-click `build_exe.bat` to run it (the script clears environment variable pollution, creates an isolated virtual environment `.build_venv`, installs a pinned version of `pyinstaller==6.11.1`, embeds version metadata, and excludes all network modules).
3. Once built, the main executable is located at `dist\ScreenshotAutoArchiver\ScreenshotAutoArchiver.exe`.
4. At the end of the build, the script automatically invokes the system `certutil.exe` to display the **SHA-256 hash** of the compiled executable for internal security auditing.

> [!TIP]
> When using the `--onedir` build, copy or move the entire `ScreenshotAutoArchiver` folder as a whole. **Do not extract or move the `.exe` file by itself.**

---

## 📖 Usage Guide

### 1. GUI Usage
1. **Path & Dedicated Folder Setup**: Double-click `ScreenshotAutoArchiver.exe`. Under the "Schedule & Settings" tab, verify the **Screenshot Source Folder**, **ZIP Output Folder**, and **App Logs & Config Folder** (you can type a new folder path directly, and it will be created automatically upon saving; drive roots and Windows system directories are automatically blocked).
2. **Configure Schedule & Cleanup Policy**: Choose between "Daily Fixed Time" or "Custom Interval," and select your post-archiving source file handling policy (recommended: keep the default "Keep original files first, then move to Recycle Bin after manual review").
3. **Start Schedule or Run Manual Test**:
   * Click **"Archive Now (Manual)"** to immediately test the compression workflow.
   * Click **"Register Windows Background Auto-Schedule"** to add the task to the Windows Task Scheduler so it runs automatically on schedule without needing to keep the app window open.
4. **Review Records & Clean Up Originals**: Switch to the "Archive History, Stats & Cleanup Review" tab to view storage savings per batch and open the ZIP output folder to inspect the archives. Once verified, click **"Confirm Archive OK → Move All Original Files to Recycle Bin"** (the tool re-verifies each original file's SHA-256 hash before safely moving it to the Recycle Bin).

### 2. CLI / External Automation Arguments
Supports headless silent execution via batch scripts, shortcuts, or external schedulers:

```bat
:: Run a single archive pass (uses default or configured dedicated data folder)
ScreenshotAutoArchiver.exe --run-once

:: Run a single archive pass using a specific dedicated config & log folder
ScreenshotAutoArchiver.exe --run-once --data-dir "D:\MyTools\ScreenshotArchiverData"
```

---

## 📂 Dedicated Folder File Structure

Once launched, all application data is stored centrally inside the dedicated folder (default: `ScreenshotArchiver_Data\`), keeping the main program directory clean:

| File Name | Description |
| :--- | :--- |
| `config.json` | Stores screenshot source path, ZIP output path, schedule settings, and feature toggles |
| `archived_index.json` | Records SHA-256 hashes and corresponding ZIP paths of archived images to prevent duplicate archiving and detect missing archives for re-packaging |
| `history.json` | Logs execution timestamps, status, before/after compression size statistics, and per-batch file details (including original file SHA-256 hashes) |
| `archiver.log` | Complete plain-text execution log and error trace history |
| `.archiver.lock` | Cross-process lock file preventing data conflicts between background scheduled tasks and manual runs |

---

## ❓ FAQ

* **Why do subsequent runs show "Skipped" even though the original screenshots are still in the folder?**
  The tool has already recorded this batch of images in `archived_index.json` and verified that the corresponding `.zip` archive still exists intact, so it avoids creating duplicate archives. If you want to clear the history and re-archive everything from scratch, click **"Reset Deduplication Index"** in the top-right corner of the "Archive History" tab.
* **What happens if I accidentally delete an already-created `.zip` file?**
  As long as the original screenshots remain in the source folder, the next scheduled or manual run will automatically detect that the original ZIP archive is missing and re-include those images to rebuild a new ZIP file.
* **Why does the cleanup review say "File content modified; hash does not match archive record"?**
  Before moving original files to the Recycle Bin, v3.3 re-verifies each file's SHA-256 hash. If an image was modified after archiving (or the log file was externally tampered with), the tool automatically blocks moving that file to protect your data.
* **Will the background schedule still work if I move the `ScreenshotAutoArchiver` folder to another location?**
  If you move the application folder, launch `ScreenshotAutoArchiver.exe` from the new location and click **"Register Windows Background Auto-Schedule"** once more to update the executable path in the Windows Task Scheduler.

---

## ⚠️ Disclaimer

> [!WARNING]
> **Disclaimer (As Is)**: This software is provided **"AS IS"**, without warranty of any kind, express or implied, including but not limited to the warranties of merchantability, fitness for a particular purpose, and non-infringement. In no event shall the author be liable for any direct, indirect, incidental, special, or consequential damages (including, without limitation, data loss, accidental file deletion, system malfunctions, or business interruption) arising out of the use, misuse, or inability to use this software. **All risks associated with using this software are assumed solely by the user.**

* This tool performs local file compression, Recycle Bin transfers, and file deletion operations. Users are strongly advised to test the workflow using the default **"Keep original files after archiving, move to Recycle Bin after manual review"** mode and maintain off-site backups of important images before enabling automatic cleanup or permanent deletion modes.

[⬆️ Back to Top](#繁體中文)
