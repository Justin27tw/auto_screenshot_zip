<a id="top"></a>

[繁體中文](#繁體中文) | [English](#english)

---

<a id="繁體中文"></a>
# 截圖自動壓縮歸檔工具 (Screenshot Auto Archiver) v4.0

[![Version](https://img.shields.io/badge/Version-v4.0-blue)](#v40-多語系自動偵測與雙語介面)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11-0078D6)](#環境需求與打包為-exe)
[![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB)](#環境需求與打包為-exe)
[![Language](https://img.shields.io/badge/Language-%E7%B9%81%E9%AB%94%E4%B8%AD%E6%96%87%20%7C%20English-8957E5)](#v40-多語系自動偵測與雙語介面)
[![Network](https://img.shields.io/badge/Network-100%25%20Offline%20%7C%20Zero--Network-2EA44F)](#資安設計與合規防護v33-強化重點)
[![Author](https://img.shields.io/badge/Author-Justin27tw-24292F?logo=github)](https://github.com/Justin27tw)

專為解決電腦長期累積大量螢幕截圖佔用空間而設計的**純離線自動化歸檔工具**。程式可依「每天固定時間」或「自訂間隔時間」自動將截圖原檔壓縮為以日期範圍命名的 ZIP 檔案，承襲 **v3.3** 實體零網路與多層防禦性資安架構，並於 **v4.0** 全面升級**系統語系自動偵測與中英雙語防迷路介面**，同時具備智慧去重、壓縮包存在性雙向驗證與專屬資料夾集中管理功能。

---

https://github.com/user-attachments/assets/85881e4a-9213-4923-ad70-78377ae20461

---

## ✨ 核心功能特色

* **系統語系自動偵測與雙語防迷路設計（v4.0 新增）**：啟動時自動偵測作業系統顯示語系——繁體中文環境（台灣／香港／澳門）自動顯示繁體中文，其餘語系自動對應為英文；語系設定列與提示皆採中英雙語並列顯示，隨時可即時切換套用。
* **彈性自動排程**：支援「每天定時（24 小時制 `HH:MM`）」或「自訂間隔（分鐘／小時／天）」，可透過視窗內計時器監控，或一鍵註冊 Windows 工作排程器在背景靜默執行（關閉視窗仍會定時運作）。
* **日期範圍自動命名**：自動讀取該批次截圖的實際拍攝／修改時間，以 `YYYY-MM-DD_to_YYYY-MM-DD.zip` 格式命名壓縮包（同日多批壓縮會自動依序加上 `_2`、`_3` 避免覆蓋）。
* **智慧去重 ＋ 壓縮包存在性雙向驗證**：透過「檔案路徑指紋 ＋ SHA-256 內容雜湊 ＋ 目標 ZIP 實體路徑」建立去重索引（`archived_index.json`）：
  * **防止重複打包**：原檔留在截圖資料夾內時，下次執行仍會自動略過已打包的圖片。
  * **遺失自動重打包**：若原本壓縮好的 `.zip` 檔已遭刪除或損毀，而截圖原檔仍在資料夾內，下次執行會自動偵測並將該批圖片重新打包。
* **專屬資料夾集中管理**：所有設定檔、打包紀錄、去重索引與執行日誌皆集中存放於單一專屬資料夾（預設為程式旁的 `ScreenshotArchiver_Data`），可於介面內隨時指定或新建資料夾並自動遷移舊檔。
* **安全審核與原檔清理**：壓縮完成後強制進行 ZIP 完整性（CRC）校驗；預設採用「先保留原檔，人工確認無誤再一鍵移至 Windows 資源回收桶」，亦支援自動移至回收桶、自動永久刪除或永遠保留原檔。

---

<a id="v40-多語系自動偵測與雙語介面"></a>
## 🌐 v4.0 更新重點：雙語系自動偵測與介面優化

v4.0 以 **100% 純標準函式庫（無外部翻譯套件、維持零網路隔離）** 導入完整的繁體中文／英文多語系引擎，涵蓋圖形介面、即時執行紀錄、錯誤提示與命令列輸出：

### 1. 系統語系多層自動偵測機制
啟動時依序透過系統原生介面判斷使用者作業系統環境：
1. **Win32 UI 顯示語言（優先）**：呼叫 `kernel32.dll` 的 `GetUserDefaultUILanguage` 讀取 Windows 實際介面顯示語系；若 LCID 屬於繁體中文（`0x0404` 台灣、`0x0C04` 香港、`0x1404` 澳門、`0x7C04` 繁體中性）即顯示**繁體中文**，其餘語系（含英文、簡體中文、日文等）自動對應為**英文**。
2. **多層備援偵測**：若無法取得 UI 語系，依序回退至 Win32 `GetUserDefaultLocaleName`、環境變數（`LC_ALL` / `LC_MESSAGES` / `LANG`）與 Python `locale.getlocale()` 進行判斷。

### 2. 語系套用優先順序

| 優先序 | 來源 | 說明 |
| :---: | :--- | :--- |
| **1** | 命令列參數 `--lang` | 單次啟動覆寫（`auto`、`zh_TW`、`en`），連同 `--help` 說明亦同步套用 |
| **2** | 設定檔 `config.json` | 介面選擇「繁體中文」或「English」並儲存後，後續啟動皆沿用該設定 |
| **3** | 系統環境自動偵測（預設 `auto`） | 依 Windows 系統語系自動切換，不需手動設定即可開箱即用 |

### 3. 雙語並列防迷路設計與即時切換
* **中英並列對照**：無論目前介面顯示繁體中文或英文，語系設定列的左側標籤（`介面顯示語言 (Language)`）、下拉選單全部選項與右側系統偵測結果提示皆同時顯示中英文，並明確標示當下應點擊的套用按鈕名稱（`儲存設定`／`Save Settings`），徹底避免誤切語系後找不到切回入口。
* **儲存即套用（免重啟程式）**：在下拉選單變更語系後點擊「儲存設定」，主視窗會自動重載介面立即生效。
* **跨語系歷史紀錄向下相容**：`history.json` 內部改用標準化狀態碼（`success` / `failed` / `skipped` 與清理狀態碼），並完整向下相容 v3.3 舊版中文紀錄，切換語系後歷史表格與明細皆會即時以當前語言顯示。

---

<a id="資安設計與合規防護v33-強化重點"></a>
## 🔒 資安設計與合規防護（v3.3 強化重點）

本工具在程式碼架構與建置流程上遵循**最小權限**與**深度防禦（Defense-in-Depth）**原則，v4.0 完整延續 v3.3 針對資安合規與防毒軟體誤報特徵所做的底層強化：

| 防護面向 | 核心實作機制 | 安全與防誤報效益 |
| :--- | :--- | :--- |
| **1. 實體零網路隔離** | 100% 僅用離線標準函式庫；移除 `uuid` 改採 `secrets`，打包時排除 `socket`、`_socket`、`ssl`、`http`、`urllib.request` | 二進位層級完全無網路連線能力，杜絕外連疑慮與沙盒告警 |
| **2. 無釋放器低熵值建置** | `build_exe.bat` 預設 `--onedir`、`--noupx` 並內嵌 PE 版本資訊（`version_info.txt`） | 執行時不在系統暫存區釋放 `.pyd`/`.dll`，消除「木馬釋放器（Dropper）」誤報 |
| **3. 系統目錄與根目錄封鎖** | 內建 `is_dangerous_system_dir()` 檢查機制 | 嚴禁將來源、輸出或程式資料夾設為 `C:\`、`D:\` 或 `Windows`、`Program Files`、`ProgramData`、`Users` |
| **4. 全路徑鏈符號連結防護** | 以 `os.lstat()` 與 Win32 `FILE_ATTRIBUTE_REPARSE_POINT`（`0x0400`）檢驗目錄、父層鏈與單檔 | 防止透過 Symlink 或 NTFS 連接點（Junction）跨目錄讀取或誤刪檔案 |
| **5. 清理前 SHA-256 防竄改** | 移至回收桶前重算原檔 SHA-256 比對紀錄；`SHFileOperationW` 強制啟用 `FOF_FILESONLY \| FOF_NORECURSION` 分批執行 | 防止 `history.json` 遭竄改或原檔被替換，並確保僅刪除指定實體圖片檔 |
| **6. 原子獨佔寫入與檔案鎖** | 以 `O_CREAT \| O_EXCL` 建高熵暫存檔，經 `fsync` 與驗證後 `os.replace()` 原子替換；搭配 `ArchiveJobLock` | 防範 CWE-377／TOCTOU 競態條件，避免背景排程與手動操作併發毀損索引 |
| **7. 受信任執行檔與指令過濾** | 固定解析 `%SystemRoot%\System32\schtasks.exe` 與 `%SystemRoot%\explorer.exe`；封鎖 `" % & \| < > ^ ; !` | 防範 CWE-427 搜尋路徑劫持與指令注入，排程僅以一般使用者最小權限註冊 |

---

## 🖼️ 支援圖片格式

`.png`、`.jpg`、`.jpeg`、`.bmp`、`.webp`、`.gif`、`.tif`、`.tiff`、`.heic`、`.avif`

---

<a id="環境需求與打包為-exe"></a>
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
4. 建置結束時會自動呼叫系統 `certutil.exe` 輸出成品的 **SHA-256 雜湊值**，供內部安全稽核備查。

> [!TIP]
> 採用 `--onedir` 建置時，請將整個 `ScreenshotAutoArchiver` 資料夾完整複製或搬移使用，**切勿單獨抽離 `.exe` 檔案**。

---

<a id="使用說明"></a>
## 📖 使用說明

### 1. 圖形介面操作
1. **路徑、語系與專用資料夾設定**：雙擊開啟 `ScreenshotAutoArchiver.exe`，在「排程與設定」分頁確認 **截圖來源資料夾**、**ZIP 輸出資料夾**、**程式紀錄與設定資料夾**（可直接輸入新路徑，儲存時自動建立）與 **介面顯示語言 (Language)**（預設自動偵測系統語系；手動切換後點「儲存設定」立即套用）。
2. **設定排程與清理策略**：選擇「每天定時」或「自訂間隔時間」，並選擇打包後的原檔處理方式（建議維持預設的「先保留原檔，確認沒問題再移至資源回收桶」）。
3. **啟動排程或手動測試**：
   * 點擊 **「立即手動打包」** 立刻測試壓縮流程。
   * 點擊 **「一鍵註冊 Windows 背景自動排程」** 寫入 Windows 工作排程器，關閉視窗後仍會按時自動執行。
4. **審核紀錄與清理原檔**：切換至「打包紀錄、統計與審核清理」分頁，檢視各批次的節省空間統計並開啟 ZIP 資料夾檢查內容；確認無誤後點擊 **「確認本次打包沒問題 → 將原檔全數移至資源回收桶」**（系統會先核對原檔 SHA-256 雜湊再移入回收桶）。

### 2. 命令列／外部呼叫參數
支援透過批次檔、快捷鍵或排程工具以無介面靜默模式或指定語系啟動：

```bat
:: 執行一次靜默打包（讀取預設或已設定的專屬資料夾）
ScreenshotAutoArchiver.exe --run-once

:: 指定特定的設定與紀錄專屬資料夾執行一次打包
ScreenshotAutoArchiver.exe --run-once --data-dir "D:\MyTools\ScreenshotArchiverData"

:: 覆寫顯示語系（支援 auto、zh_TW、en）
ScreenshotAutoArchiver.exe --lang en
ScreenshotAutoArchiver.exe --run-once --lang zh_TW
```

---

## 📂 專屬資料夾檔案一覽

程式啟用後，所有相關資料集中保存於專屬資料夾（預設為 `ScreenshotArchiver_Data\`），不在程式主目錄產生雜檔：

| 檔案名稱 | 說明 |
| :--- | :--- |
| `config.json` | 儲存截圖來源、ZIP 輸出路徑、排程時間、介面語系設定（`auto` / `zh_TW` / `en`）與各項功能開關 |
| `archived_index.json` | 記錄已打包圖片的 SHA-256 雜湊與對應 ZIP 路徑，用於去重與偵測遺失重打包 |
| `history.json` | 記錄每次執行的時間、標準化狀態碼、壓縮前後統計與圖片明細（含原檔 SHA-256，跨語系與 v3.3 向下相容） |
| `archiver.log` | 完整的文字執行日誌與錯誤追蹤紀錄 |
| `.archiver.lock` | 跨行程執行鎖定檔，防止背景排程與手動操作同時執行造成資料衝突 |

---

## ❓ 常見問題

* **自動偵測語系的判斷標準是什麼？如果在其他語系 Windows 上會顯示什麼？**
  程式會讀取 Windows 系統介面語言（`GetUserDefaultUILanguage`）：台灣、香港、澳門與繁體中文環境自動顯示繁體中文；英文、簡體中文、日文等其他系統環境皆自動顯示英文。若需固定為特定語言，可隨時在介面中手動切換並儲存。
* **介面語言可以手動切換嗎？切錯語言怎麼辦？**
  可以在「排程與設定」分頁的 **介面顯示語言 (Language)** 下拉選單中選擇「自動偵測」、「繁體中文」或「英文」，點擊「儲存設定」即可立即套用。語系選單與右側提示皆採中英雙語顯示，即使誤切為另一種語言也能輕鬆辨識切回。
* **為什麼截圖原檔還留在資料夾，下次執行卻顯示「略過」？**
  程式已將這批圖片記錄於 `archived_index.json` 且確認對應 `.zip` 檔仍完整存在，因此不會重複建立相同壓縮包。若想清空紀錄重新全部打包，請至「打包紀錄」分頁右上角點擊 **「重設去重索引」**。
* **如果不小心把已經壓縮好的 `.zip` 檔刪除了怎麼辦？**
  只要截圖原檔還留在資料夾內，下次排程或手動打包時，程式會自動偵測原壓縮包不存在，並將這些圖片重新納入打包清單補建一份新的 ZIP。
* **為什麼審核清理時提示「檔案內容已異動，與打包時雜湊不符」？**
  自 v3.3 起，程式在將原檔移至資源回收桶前會重新驗證 SHA-256 雜湊值；若打包後修改過該圖片（或紀錄檔遭外部竄改），程式基於資料保護原則會自動攔截該檔案不予移動。
* **移動 `ScreenshotAutoArchiver` 資料夾的位置後，背景排程還能運作嗎？**
  若移動了程式資料夾，請開啟新位置的 `ScreenshotAutoArchiver.exe`，重新點擊一次 **「一鍵註冊 Windows 背景自動排程」** 更新排程指向的執行檔路徑。

---

## 👤 創作者與免責聲明

* **創作者（Author）**：[Justin27tw (GitHub)](https://github.com/Justin27tw)

> [!WARNING]
> **免責聲明（As Is）**：本軟體按**「現狀」（AS IS）**提供，不附帶任何明示或默示之擔保（包括但不限於適售性、特定用途適用性及無侵權之擔保）。原作者對因使用、誤用或無法使用本軟體所導致之任何直接、間接、附帶、特殊或衍生性損害（包含但不限於資料遺失、檔案誤刪、系統異常或營業中斷）**均不負任何擔保或損害賠償責任，所有使用風險概由使用者自行承擔**。

* 本工具涉及本機檔案之壓縮、移動至資源回收桶及刪除操作。強烈建議於正式啟用自動清理或永久刪除模式前，先使用預設的**「打包後保留原檔、人工確認無誤再移至資源回收桶」**模式進行測試，並妥善做好重要圖片的異地備份。

[⬆️ 回到頂部 (Back to Top)](#top)

---
---

<a id="english"></a>
# Screenshot Auto Archiver v4.0

[![Version](https://img.shields.io/badge/Version-v4.0-blue)](#v40-bilingual-auto-detection)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11-0078D6)](#requirements--building-the-exe)
[![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB)](#requirements--building-the-exe)
[![Language](https://img.shields.io/badge/Language-%E7%B9%81%E9%AB%94%E4%B8%AD%E6%96%87%20%7C%20English-8957E5)](#v40-bilingual-auto-detection)
[![Network](https://img.shields.io/badge/Network-100%25%20Offline%20%7C%20Zero--Network-2EA44F)](#security-architecture--hardening-v33-highlights)
[![Author](https://img.shields.io/badge/Author-Justin27tw-24292F?logo=github)](https://github.com/Justin27tw)

A **100% offline automated archiving utility** designed to reclaim disk space from large accumulations of screenshots over time. It automatically compresses original screenshot files into date-range-named ZIP archives at a daily scheduled time or custom interval—inheriting the **v3.3** physical zero-network and multi-layered defensive security architecture while introducing **v4.0 automatic OS language detection and a bilingual fail-safe UI**, alongside smart deduplication, two-way archive verification, and centralized dedicated folder management.

---

https://github.com/user-attachments/assets/85881e4a-9213-4923-ad70-78377ae20461

---

## ✨ Key Features

* **Automatic OS Language Detection & Bilingual Switcher (New in v4.0)**: Detects your OS display language at startup—Traditional Chinese environments (Taiwan / Hong Kong / Macau) automatically display Traditional Chinese, while all other locales default to English. Language labels, dropdown options, and OS detection hints always show both languages side by side and apply immediately upon saving.
* **Flexible Auto-Scheduling**: Supports a "Daily Fixed Time" (24-hour `HH:MM`) or "Custom Interval" (minutes / hours / days). Monitor via the in-app countdown timer or register with one click in Windows Task Scheduler to run silently in the background even when the window is closed.
* **Automatic Date-Range Naming**: Reads the actual capture/modification timestamps of each batch and names the archive `YYYY-MM-DD_to_YYYY-MM-DD.zip` (appending `_2`, `_3`, etc. if multiple batches occur on the same date).
* **Smart Deduplication + Two-Way Archive Verification**: Tracks archived images in `archived_index.json` using File Path Fingerprint + SHA-256 Content Hash + Target ZIP Physical Path:
  * **Prevent Duplicate Archiving**: Automatically skips already-archived images even if originals remain in the source folder.
  * **Automatic Re-Archiving on Missing ZIPs**: If an existing `.zip` archive is deleted or corrupted while the original screenshots remain, the next run automatically detects and re-archives that batch.
* **Centralized Dedicated Folder Management**: Stores all configs, history records, deduplication indexes, and logs in a single dedicated folder (default: `ScreenshotArchiver_Data` beside the app). Switch or create a new folder anytime from the UI with automatic file migration.
* **Safe Review & Source Cleanup**: Enforces ZIP integrity (CRC) verification immediately after compression. Defaults to "Keep originals first, move to the Windows Recycle Bin in one click after manual review," while also supporting automatic Recycle Bin transfer, permanent deletion, or indefinite retention.

---

<a id="v40-bilingual-auto-detection"></a>
## 🌐 v4.0 Highlights: Automatic OS Language Detection & Bilingual UI

v4.0 introduces a complete Traditional Chinese / English localization engine built with **100% Python standard libraries** (zero third-party i18n dependencies, preserving physical zero-network isolation) across the GUI, live execution logs, dialogs, and CLI output:

### 1. Multi-Tier OS Language Auto-Detection
At startup, the application inspects the operating system locale in order:
1. **Win32 UI Display Language (Primary)**: Calls `GetUserDefaultUILanguage` from `kernel32.dll` to detect the active Windows UI language. Traditional Chinese LCIDs (`0x0404` Taiwan, `0x0C04` Hong Kong, `0x1404` Macau, `0x7C04` Traditional neutral) select **Traditional Chinese**; all other locales (English, Simplified Chinese, Japanese, etc.) automatically default to **English**.
2. **Fallback Detection**: If the Win32 UI language is unavailable, detection gracefully falls back to Win32 `GetUserDefaultLocaleName`, environment variables (`LC_ALL` / `LC_MESSAGES` / `LANG`), and Python's `locale.getlocale()`.

### 2. Language Resolution Priority

| Priority | Source | Behavior |
| :---: | :--- | :--- |
| **1** | CLI Argument `--lang` | Per-run override (`auto`, `zh_TW`, `en`), including localized `--help` output |
| **2** | Config File `config.json` | Uses the saved manual selection (`zh_TW` or `en`) on subsequent launches |
| **3** | OS Auto-Detection (Default `auto`) | Automatically matches the OS display language out of the box |

### 3. Bilingual Fail-Safe Controls & Instant Switching
* **Side-by-Side Bilingual Display**: Regardless of whether the active UI is English or Traditional Chinese, the language label (`Interface Language (介面顯示語言)`), every dropdown option, and the two-line OS detection hint display both languages simultaneously—and explicitly reference the active save button text (`Save Settings` / `儲存設定`) so you can always switch back effortlessly.
* **Instant Reload on Save**: Selecting a new language and clicking **Save Settings** immediately reloads the UI in the chosen language without manually restarting the application.
* **Cross-Language History Compatibility**: `history.json` uses standardized internal status codes (`success` / `failed` / `skipped` and cleanup codes) while remaining fully backward-compatible with legacy v3.3 Traditional Chinese records, dynamically translating history tables and details when switching languages.

---

<a id="security-architecture--hardening-v33-highlights"></a>
## 🔒 Security Architecture & Hardening (v3.3 Highlights)

Built around the **Principle of Least Privilege** and **Defense-in-Depth**, v4.0 retains all v3.3 security hardening and antivirus anti-false-positive engineering:

| Security Layer | Implementation Details | Security & Anti-FP Benefit |
| :--- | :--- | :--- |
| **1. Physical Zero-Network Isolation** | 100% offline Python stdlib only; replaced `uuid` with `secrets`; excludes `socket`, `_socket`, `ssl`, `http`, `urllib.request` at build time | Zero network capability at the binary level; eliminates outbound risk and sandbox alerts |
| **2. Non-Dropper Low-Entropy Build** | `build_exe.bat` defaults to `--onedir`, `--noupx`, and embeds PE version metadata (`version_info.txt`) | No runtime extraction of `.pyd`/`.dll` into `%TEMP%`, preventing "Trojan Dropper" static AI/sandbox false positives |
| **3. System & Root Dir Blocking** | Built-in `is_dangerous_system_dir()` validation | Blocks drive roots (`C:\`, `D:\`) and core system folders (`Windows`, `Program Files`, `ProgramData`, `Users`) |
| **4. Full Path-Chain Reparse Defense** | Checks source, output, all parent directories, and every image via `os.lstat()` & Win32 `FILE_ATTRIBUTE_REPARSE_POINT` (`0x0400`) | Prevents cross-directory reads or deletions via symlinks or NTFS directory junctions |
| **5. Pre-Cleanup SHA-256 & API Hardening** | Recomputes SHA-256 before moving files to Recycle Bin; enforces `FOF_FILESONLY \| FOF_NORECURSION` in batched `SHFileOperationW` calls | Defends against `history.json` tampering or file replacement; ensures only targeted regular image files are recycled |
| **6. Atomic Exclusive Writes & Locking** | Uses `O_CREAT \| O_EXCL` with high-entropy temp files, `fsync`, verification, and `os.replace()`; guarded by `ArchiveJobLock` | Mitigates CWE-377 / TOCTOU race conditions and prevents concurrent conflicts between background tasks and manual runs |
| **7. Trusted System Exes & CLI Filtering** | Resolves verified `%SystemRoot%\System32\schtasks.exe` & `%SystemRoot%\explorer.exe`; blocks `" % & \| < > ^ ; !` | Mitigates CWE-427 search path hijacking and command injection; registers tasks under standard user least privilege |

---

## 🖼️ Supported Image Formats

`.png`, `.jpg`, `.jpeg`, `.bmp`, `.webp`, `.gif`, `.tif`, `.tiff`, `.heic`, `.avif`

---

<a id="requirements--building-the-exe"></a>
## 🛠️ Requirements & Building the EXE

### Option 1: Run Directly with Python
* Requires **Python 3.9 or higher** (no third-party packages required).
* Launch the GUI:
  ```bash
  python screenshot_auto_archiver.py
  ```

### Option 2: Package as a Standalone Windows Executable (Recommended)
1. Place `screenshot_auto_archiver.py` and `build_exe.bat` in the same folder.
2. Double-click `build_exe.bat` (clears environment pollution, creates an isolated `.build_venv`, installs pinned `pyinstaller==6.11.1`, embeds version metadata, and excludes all network modules).
3. Find the compiled executable at `dist\ScreenshotAutoArchiver\ScreenshotAutoArchiver.exe`.
4. Upon completion, the script invokes system `certutil.exe` to print the **SHA-256 hash** of the binary for security auditing.

> [!TIP]
> With `--onedir` builds, always copy or move the entire `ScreenshotAutoArchiver` folder as a whole. **Do not move the `.exe` file out by itself.**

---

<a id="usage-guide"></a>
## 📖 Usage Guide

### 1. GUI Usage
1. **Paths, Language & Dedicated Folder Setup**: Open `ScreenshotAutoArchiver.exe`. Under **Schedule & Settings**, verify the **Screenshot Source Folder**, **ZIP Output Folder**, **App Logs & Config Folder** (type a new path to auto-create upon saving), and **Interface Language (介面顯示語言)** (auto-detects OS language by default; click **Save Settings** to apply manual changes immediately).
2. **Configure Schedule & Cleanup Policy**: Choose **Daily fixed time** or **Custom interval**, and pick your post-archiving cleanup mode (recommended: keep the default manual review mode).
3. **Run Manually or Register Background Task**:
   * Click **Archive Now (Manual)** to test archiving immediately.
   * Click **Register Windows Background Auto-Schedule** to register a Windows Task Scheduler job that runs even when the app is closed.
4. **Review Records & Clean Up Originals**: Switch to **Archive History, Stats & Cleanup Review** to check storage savings and inspect the ZIP folder. Once verified, click **Confirm Archive OK -> Move All Original Files to Recycle Bin** (re-verifies SHA-256 hashes before moving originals to the Recycle Bin).

### 2. CLI / Automation Arguments
Supports headless execution and language overrides via batch scripts, shortcuts, or external schedulers:

```bat
:: Run a single silent archive pass (uses default or configured dedicated data folder)
ScreenshotAutoArchiver.exe --run-once

:: Run a single pass using a specific dedicated config & log folder
ScreenshotAutoArchiver.exe --run-once --data-dir "D:\MyTools\ScreenshotArchiverData"

:: Override UI/CLI display language (auto, zh_TW, en)
ScreenshotAutoArchiver.exe --lang zh_TW
ScreenshotAutoArchiver.exe --run-once --lang en
```

---

## 📂 Dedicated Folder File Structure

All application data is centralized inside the dedicated folder (default: `ScreenshotArchiver_Data\`):

| File Name | Description |
| :--- | :--- |
| `config.json` | Stores source/output paths, schedule settings, interface language preference (`auto` / `zh_TW` / `en`), and feature toggles |
| `archived_index.json` | Tracks SHA-256 hashes and corresponding ZIP paths for deduplication and missing-archive detection |
| `history.json` | Stores run timestamps, standardized status codes, size savings, and per-file details (including SHA-256 hashes; cross-language & v3.3 backward-compatible) |
| `archiver.log` | Full plain-text execution log and error traces |
| `.archiver.lock` | Cross-process lock file preventing conflicts between scheduled tasks and manual runs |

---

## ❓ FAQ

* **How does automatic OS language detection decide which language to show?**
  The app queries Windows' UI language via `GetUserDefaultUILanguage`: Taiwan, Hong Kong, Macau, and Traditional Chinese locales display Traditional Chinese; English, Simplified Chinese, Japanese, and all other locales default to English. You can override this manually anytime in Settings.
* **Can I switch the interface language manually? What if I switch by mistake?**
  Yes. In the **Schedule & Settings** tab, choose **Auto**, **Traditional Chinese**, or **English** under **Interface Language (介面顯示語言)** and click **Save Settings**. Both the dropdown options and the OS detection hint show English and Traditional Chinese simultaneously so you can always switch back effortlessly.
* **Why do subsequent runs show "Skipped" when original screenshots are still in the folder?**
  Those images are recorded in `archived_index.json` with verified intact `.zip` archives, preventing redundant compression. To clear the index and re-archive everything, click **Reset Dedup Index** in the top-right corner of the **Archive History** tab.
* **What happens if I accidentally delete a created `.zip` file?**
  As long as the original screenshots remain in the source folder, the next scheduled or manual run detects the missing archive and automatically re-queues those images into a new ZIP.
* **Why does cleanup say "file content modified; hash does not match archive record"?**
  Since v3.3, the tool re-verifies each file's SHA-256 hash before moving originals to the Recycle Bin. If an image was edited after archiving (or the log was externally altered), cleanup is blocked to protect your data.
* **Will background scheduling still work after moving the `ScreenshotAutoArchiver` folder?**
  After relocating the folder, open `ScreenshotAutoArchiver.exe` from the new location and click **Register Windows Background Auto-Schedule** again to update the executable path in Task Scheduler.

---

## 👤 Author & Disclaimer

* **Author**: [Justin27tw (GitHub)](https://github.com/Justin27tw)

> [!WARNING]
> **Disclaimer (As Is)**: This software is provided **"AS IS"**, without warranty of any kind, express or implied, including but not limited to the warranties of merchantability, fitness for a particular purpose, and non-infringement. In no event shall the author be liable for any direct, indirect, incidental, special, or consequential damages (including, without limitation, data loss, accidental file deletion, system malfunctions, or business interruption) arising out of the use, misuse, or inability to use this software. **All risks associated with using this software are assumed solely by the user.**

* This tool performs local file compression, Recycle Bin transfers, and file deletion operations. Users are strongly advised to test the workflow using the default **"Keep originals first; move to Recycle Bin after manual review"** mode and maintain off-site backups of important images before enabling automatic cleanup or permanent deletion.

[⬆️ Back to Top](#top)