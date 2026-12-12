#!/usr/bin/env python3
"""
截圖自動壓縮歸檔工具 (Screenshot Auto Archiver) v4.0 
==================================================================
優化重點：
1. 自動偵測系統環境語系：啟動時透過 Win32 GetUserDefaultUILanguage 判斷系統語言，
   繁體中文環境（台灣／香港／澳門）顯示繁體中文，其餘語系自動對應為英文。
2. 實體零網路隔離：移除 uuid 改用 secrets.token_hex，配合打包排除網路模組，
   成品不再夾帶 _socket.pyd / _ssl.pyd，從底層杜絕網路外連與沙盒誤報。
3. 全面路徑鏈與系統目錄防護：補齊來源目錄父層 Junction/Symlink 檢查、子路徑
   全鏈節點檢驗，並封鎖磁碟根目錄與 Windows 系統目錄避免災難性誤刪。
4. 原子獨佔寫入與檔案大小上限：使用 O_CREAT|O_EXCL 建立暫存檔（防 CWE-377），
   並對 JSON 設定與索引檔強制容量上限防範 DoS。
5. 跨行程獨佔鎖定（ArchiveJobLock）：防止背景排程與手動打包同時執行造成索引損毀。
6. Win32 API 安全加固：SHFileOperationW 補齊 FOF_FILESONLY | FOF_NORECURSION、
   32/64-bit ABI 對齊與顯式型別宣告；清理前強制比對原檔 SHA-256 防竄改。
7. 嚴格命令列字元過濾：封鎖所有 Shell 特殊字元與環境變數展開符號。
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import locale
import logging
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import threading
import zipfile
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

if sys.platform == "win32":
    import msvcrt

IMAGE_EXTENSIONS = {
    ".png",
    ".jpg",
    ".jpeg",
    ".bmp",
    ".webp",
    ".gif",
    ".tif",
    ".tiff",
    ".heic",
    ".avif",
}

VALID_SCHEDULE_MODES = {"daily", "interval"}
VALID_INTERVAL_UNITS = {"minutes", "hours", "days"}
VALID_DELETE_MODES = {"manual_review", "recycle", "delete", "keep"}
VALID_LANGUAGES = {"auto", "zh_TW", "en"}
TIME_HHMM_PATTERN = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")
UNSAFE_CLI_CHARS = set('"%&|<>^;!\r\n\0')

TASK_NAME = "ScreenshotAutoArchiver"
DEFAULT_DATA_FOLDER_NAME = "ScreenshotArchiver_Data"
FILE_ATTRIBUTE_REPARSE_POINT = 0x0400

MAX_CONFIG_BYTES = 1 * 1024 * 1024      # 1 MB
MAX_DATA_JSON_BYTES = 32 * 1024 * 1024  # 32 MB

# Windows 繁體中文 LCID（台灣、香港、澳門、繁體中性）
TRADITIONAL_CHINESE_LCIDS = {
    0x0404,  # zh-TW
    0x0C04,  # zh-HK
    0x1404,  # zh-MO
    0x7C04,  # zh-Hant
}

# 標準化內部狀態碼（與舊版 v4.0 中文紀錄向下相容）
STATUS_SUCCESS = "success"
STATUS_FAILED = "failed"
STATUS_SKIPPED = "skipped"

LEGACY_STATUS_MAP = {
    "成功": STATUS_SUCCESS,
    "失敗": STATUS_FAILED,
    "略過": STATUS_SKIPPED,
    STATUS_SUCCESS: STATUS_SUCCESS,
    STATUS_FAILED: STATUS_FAILED,
    STATUS_SKIPPED: STATUS_SKIPPED,
}

CLEANUP_NONE = "none"
CLEANUP_PENDING = "pending_review"
CLEANUP_KEPT = "kept"
CLEANUP_RECYCLED = "recycled"
CLEANUP_DELETED = "deleted"
CLEANUP_MISSING = "originals_missing"

LEGACY_CLEANUP_MAP = {
    "無須清理": CLEANUP_NONE,
    "待確認清理": CLEANUP_PENDING,
    "保留原檔": CLEANUP_KEPT,
    "已移至資源回收桶": CLEANUP_RECYCLED,
    "已永久刪除": CLEANUP_DELETED,
    "原檔已不存在": CLEANUP_MISSING,
    CLEANUP_NONE: CLEANUP_NONE,
    CLEANUP_PENDING: CLEANUP_PENDING,
    CLEANUP_KEPT: CLEANUP_KEPT,
    CLEANUP_RECYCLED: CLEANUP_RECYCLED,
    CLEANUP_DELETED: CLEANUP_DELETED,
    CLEANUP_MISSING: CLEANUP_MISSING,
}


# ============================================================
# 多語系偵測與翻譯系統（100% 純標準函式庫，無外部依賴）
# ============================================================

TRANSLATIONS: Dict[str, Dict[str, str]] = {
    "zh_TW": {
        "app_title": "截圖自動壓縮歸檔工具 v4.0 (Screenshot Auto Archiver)",
        "label_data_dir": "程式紀錄與設定資料夾",
        "label_source_dir": "截圖來源資料夾",
        "label_output_dir": "ZIP 輸出資料夾",
        "err_reparse_chain": "安全攔截：路徑鏈中包含符號連結或目錄連接點（{path}）。",
        "err_work_dir_reparse": "安全攔截：{label}不得為符號連結或連接點（{path}）。",
        "err_work_dir_system": "安全攔截：{label}不得設為磁碟根目錄或系統核心目錄（{path}），請改選一般使用者子資料夾。",
        "err_file_too_large": "安全攔截：檔案 {name} 超過大小上限（{size} bytes）。",
        "err_target_reparse": "安全攔截：目標檔案不得為符號連結或連接點（{path}）。",
        "err_target_reparse_race": "安全攔截：目標檔案在寫入期間變為符號連結（{path}）。",
        "err_lock_reparse": "安全攔截：鎖定檔不得為符號連結（{path}）。",
        "err_trusted_exe_missing": "安全攔截：找不到受信任的系統執行檔 {path}",
        "err_not_a_dir": "指定路徑不是資料夾：{path}",
        "err_invalid_time": "時間格式無效，必須為 24 小時制 HH:MM（例如 23:00）。",
        "err_recycle_win_only": "資源回收桶功能僅支援 Windows 系統。",
        "err_recycle_api_failed": "移至資源回收桶失敗（Windows 錯誤碼：{code}）",
        "err_file_still_exists": "檔案仍存在（可能被其他程式鎖定）：{path}",
        "err_source_not_found": "找不到截圖來源資料夾：{path}",
        "err_zip_not_found": "找不到有效的 ZIP 檔案：{path}",
        "err_zip_ext": "檔案副檔名不是 .zip：{path}",
        "err_zip_corrupt": "ZIP 內部檔案損毀：{name}",
        "err_zip_count_mismatch": "檔案數量不符（預期 {expected}，實際 {actual}）",
        "msg_zip_verify_ok": "驗證通過！ZIP 完整無損（共 {count} 個檔案）。",
        "err_zip_verify_failed": "ZIP 驗證失敗：{err}",
        "err_source_invalid": "來源資料夾不存在或無效：{path}",
        "rej_symlink": "已略過符號連結／非實體檔案：{path}",
        "rej_non_image": "已略過非圖片檔案：{path}",
        "rej_outside_source": "安全攔截（路徑超出截圖資料夾範圍）：{path}",
        "rej_hash_mismatch": "安全攔截（檔案內容已異動，與打包時雜湊不符）：{name}",
        "rej_hash_read_failed": "無法校驗檔案雜湊 {name}：{err}",
        "err_record_not_found": "找不到指定的打包紀錄。",
        "err_cleanup_success_only": "僅能清理狀態為「成功」的打包紀錄。",
        "err_zip_missing_cancel": "找不到有效的對應壓縮包（{path}），為保護資料已取消移至回收桶。",
        "err_cleanup_rejected_header": "偵測到不合安全規則或內容已異動的檔案，已攔截並取消清理：",
        "msg_originals_already_gone": "此批次的原檔皆已不存在（可能先前已清理或手動移除）。",
        "err_cleanup_failed_log": "清理失敗：{err}",
        "err_recycle_exception": "移至資源回收桶時發生錯誤：{err}",
        "err_recycle_partial": "已移動 {moved}/{total} 個檔案，但有部分檔案失敗：",
        "msg_recycle_success": "已成功將本次打包範圍內的 {count} 個原檔全數移至資源回收桶！",
        "msg_job_locked": "偵測到另一個打包工作正在進行中，已略過本次執行以防止資料衝突。",
        "msg_scan_start": "開始掃描截圖資料夾：{path}",
        "err_scan_failed": "掃描來源資料夾失敗：{err}",
        "msg_no_images": "資料夾內目前沒有截圖圖片，略過本次壓縮。",
        "warn_read_file_skipped": "無法讀取檔案 {name}，已略過：{err}",
        "msg_requeued_detected": "偵測到 {count} 張圖片原本對應的 ZIP 壓縮包已不存在，已自動重新納入本次打包清單。",
        "msg_all_skipped": "資料夾內共 {count} 張圖片皆已打包過（且對應壓縮包皆存在），沒有新截圖，略過本次壓縮。",
        "note_skipped": "已略過 {count} 張已打包圖片",
        "note_requeued": "含 {count} 張因原壓縮包被刪除而重打包",
        "note_sep": "；",
        "note_wrap": "（{text}）",
        "msg_packing_start": "準備打包 {count} 張截圖{note}｜範圍：{start} 至 {end}｜原始大小：{size}，開始壓縮...",
        "err_output_reparse": "安全攔截：輸出目標檔案不得為符號連結或連接點。",
        "err_symlink_during_zip": "安全攔截：壓縮期間偵測到符號連結（{path}）。",
        "err_zip_bad_file": "ZIP 完整性驗證失敗，損毀檔案：{name}",
        "err_zip_failed": "壓縮或驗證失敗，已保留所有原檔：{err}",
        "err_delete_blocked": "安全攔截，未刪除：{name}",
        "err_delete_failed": "無法刪除 {name}：{err}",
        "err_auto_recycle_failed": "自動移至資源回收桶失敗：{err}",
        "msg_pack_summary": "打包完成！{zip_name}｜本次打包 {count} 張{note}｜{orig_size} → {zip_size}（節省 {saved_size} / {saved_pct:.1f}%）｜狀態：{cleanup}",
        "warn_cleanup_partial": "清理原檔時發生部分警告：{details}",
        "err_cli_unsafe_chars": "路徑包含不安全的命令列控制字元（如 \" % & | < > ^ ; !）。",
        "err_cli_root_dir": "路徑不得直接設為磁碟根目錄（例如 C:\\ 或 D:\\），請建立子資料夾。",
        "err_interval_min_max": "分鐘間隔上限為 1439 分鐘，請改用小時或天。",
        "err_interval_hour_max": "小時間隔上限為 23 小時，請改用「天」。",
        "err_interval_day_max": "天數間隔上限為 365 天。",
        "err_interval_unit_invalid": "不支援的間隔時間單位。",
        "err_task_win_only": "一鍵註冊工作排程僅支援 Windows 系統。",
        "msg_task_registered": "已成功註冊 Windows 背景排程「{task}」（一般使用者最小權限）！",
        "err_task_register_failed": "註冊失敗：{err}",
        "err_win_only_feature": "此功能僅支援 Windows 系統。",
        "msg_task_removed": "已移除 Windows 背景排程「{task}」。",
        "err_task_remove_failed": "移除失敗（可能尚未註冊）：{err}",
        "err_open_zip_blocked": "安全攔截：僅允許開啟有效的 .zip 檔案位置（{path}）。",
        "err_open_folder_invalid": "無法開啟無效資料夾：{path}",
        "status_success": "成功",
        "status_failed": "失敗",
        "status_skipped": "略過",
        "cleanup_none": "無須清理",
        "cleanup_pending_review": "待確認清理",
        "cleanup_kept": "保留原檔",
        "cleanup_recycled": "已移至資源回收桶",
        "cleanup_deleted": "已永久刪除",
        "cleanup_originals_missing": "原檔已不存在",
        "cleanup_partial_recycled": "部分已移至回收桶 ({ratio})",
        "cleanup_partial_deleted": "部分已刪除 ({ratio})",
        "unit_minutes": "分鐘",
        "unit_hours": "小時",
        "unit_days": "天",
        "lang_opt_auto": "自動偵測（依系統語言 / Auto）",
        "lang_opt_zh_TW": "繁體中文 (Traditional Chinese)",
        "lang_opt_en": "英文 (English)",
        "lang_name_zh_TW": "繁體中文",
        "lang_name_en": "英文",
        "lang_auto_hint": (
            "目前偵測系統語言：{detected_zh}（變更後點「儲存設定」立即套用）\n"
            "Detected OS: {detected_en} (Click '儲存設定' to apply)"
        ),
        "status_idle": "背景計時器：未啟動（純離線本機執行，實體零網路模組）",
        "status_stopped": "背景計時器：已停止",
        "status_monitoring": "監控中｜下次自動打包：{time}（倒數 {h:02d}:{m:02d}:{s:02d}）",
        "tab_settings": "  排程與設定  ",
        "tab_history": "  打包紀錄、統計與審核清理  ",
        "err_data_dir_empty": "程式紀錄與設定資料夾不得為空白。",
        "msg_data_dir_switched": "已切換並建立程式專屬資料夾：{path}",
        "err_interval_positive_int": "間隔時間必須為正整數。",
        "msg_settings_saved": "設定已儲存至：{path}",
        "dlg_settings_error": "設定錯誤",
        "dlg_browse_data_dir": "選擇或新建「程式紀錄與設定檔」專用資料夾",
        "dlg_cannot_open": "無法開啟",
        "frame_folders": "1. 路徑、語系與程式專用資料夾設定",
        "lbl_source_dir": "截圖來源資料夾：",
        "lbl_output_dir": "ZIP 輸出資料夾：",
        "lbl_data_dir": "程式紀錄與設定資料夾：",
        "lbl_language": "介面顯示語言 (Language)：",
        "btn_browse": "瀏覽...",
        "btn_browse_or_new": "瀏覽／新建...",
        "btn_open_folder": "開啟資料夾",
        "hint_data_dir": "（可直接輸入新資料夾路徑，儲存時會自動建立；系統安全機制會封鎖磁碟根目錄與 Windows 核心目錄）",
        "chk_skip_archived": "【防止重複】略過已打包且壓縮包仍存在的圖片（原檔留著不重複壓縮；若原壓縮包被刪除則自動重打包）",
        "chk_include_sub": "同時包含子資料夾內的圖片（自動排除輸出資料夾、程式資料夾與符號連結／連接點）",
        "frame_schedule": "2. 自動打包排程設定",
        "rad_daily": "每天定時打包，時間（24小時制 HH:MM）：",
        "hint_daily_time": "（例如 23:00）",
        "rad_interval": "自訂間隔時間，每隔：",
        "lbl_interval_suffix": " 自動打包一次",
        "frame_cleanup": "3. 打包完成後的原檔處理方式",
        "rad_manual_review": "【推薦】打包後先保留原檔，由我在「打包紀錄」確認沒問題再一鍵移至資源回收桶（原檔留著也不會重複打包）",
        "rad_recycle": "自動移至 Windows 資源回收桶（ZIP 驗證通過後自動執行）",
        "rad_delete": "自動永久刪除原檔（最省空間；僅在 ZIP 驗證通過後執行）",
        "rad_keep": "永遠保留原檔（僅建立日期範圍 ZIP 備份，已打包的圖片下次自動略過）",
        "msg_archiving_busy": "目前正在壓縮中，請稍候...",
        "dlg_archive_error": "打包發生錯誤",
        "btn_start_scheduler": "啟動視窗內定時監控",
        "btn_stop_scheduler": "停止視窗內定時監控",
        "msg_scheduler_stopped": "已停止視窗內定時監控。",
        "msg_scheduler_started": "已啟動視窗內定時監控。",
        "dlg_bg_task": "背景排程",
        "btn_run_now": "立即手動打包",
        "btn_save_settings": "儲存設定",
        "btn_register_task": "一鍵註冊 Windows 背景自動排程（關視窗也會跑）",
        "btn_remove_task": "移除 Windows 背景排程",
        "frame_log": "即時執行紀錄",
        "stats_empty": "累計統計：尚無打包紀錄",
        "stats_overall": "累計統計：成功 {runs} 次｜已歸檔 {files} 張｜有效去重索引 {tracked} 張｜累計節省 {saved}｜錯誤 {failed} 次",
        "dlg_dedup_index": "去重索引",
        "msg_dedup_empty": "目前沒有已記錄的圖片索引。",
        "dlg_reset_dedup": "重設已打包圖片索引",
        "msg_reset_dedup_confirm": "目前已記錄 {count} 張「已打包過」的圖片。\n\n確定要清除這份去重索引嗎？\n（清除後，仍留在截圖資料夾裡的圖片在下次打包時將會重新被納入壓縮）",
        "msg_dedup_cleared": "已清除去重索引（archived_index.json）。",
        "dlg_done": "已完成",
        "msg_dedup_reset_done": "已重設去重索引。",
        "btn_refresh_history": "重新整理紀錄",
        "btn_reset_dedup": "重設去重索引",
        "col_timestamp": "執行時間",
        "col_status": "狀態",
        "col_zip_name": "ZIP 檔名",
        "col_date_range": "截圖日期範圍",
        "col_count": "打包張數",
        "col_saved": "節省空間",
        "col_cleanup": "原檔清理狀態",
        "frame_detail": "本次打包統計與內容明細",
        "detail_select_prompt": "請從上方選擇一筆打包紀錄以檢視詳細內容。",
        "col_file_name": "圖片檔名",
        "col_file_mtime": "拍攝／修改時間",
        "col_file_size": "檔案大小",
        "col_file_exists": "原檔目前狀態",
        "dlg_info": "提示",
        "msg_no_zip_for_record": "這筆紀錄沒有對應的 ZIP 檔案。",
        "msg_select_zip_record": "請先選擇一筆包含 ZIP 的紀錄。",
        "dlg_zip_verify": "ZIP 完整性檢查",
        "msg_select_record_first": "請先從上方選擇一筆打包紀錄。",
        "dlg_cannot_cleanup": "無法清理",
        "dlg_security_blocked": "安全攔截",
        "msg_cleanup_rejected_gui": "偵測到紀錄中包含不安全路徑或原檔內容與打包時不符，已拒絕清理：\n\n{details}",
        "dlg_no_files_to_cleanup": "無原檔可清理",
        "msg_no_files_to_cleanup": "此批次的原檔皆已不存在或先前已清理完成。",
        "dlg_confirm_recycle": "確認移至資源回收桶",
        "msg_confirm_recycle": "您已確認「{zip_name}」打包沒問題嗎？\n\n來源資料夾：{source}\n即將把本次打包範圍內的 {count} 張原檔（共 {size}，已通過 SHA-256 雜湊比對）全數移至 Windows 資源回收桶。\n（移至回收桶後若需還原仍可從資源回收桶救回）",
        "dlg_cleanup_result": "原檔清理結果",
        "btn_recycle_default": "確認本次打包沒問題 → 將原檔全數移至資源回收桶",
        "btn_recycle_with_count": "確認本次打包沒問題 → 將 {count} 張原檔移至資源回收桶",
        "btn_recycle_none": "確認本次打包沒問題 → 將原檔全數移至資源回收桶（無待清理原檔）",
        "btn_open_zip_folder": "開啟 ZIP 所在資料夾（檢查內容）",
        "btn_verify_zip": "重新驗證 ZIP 完整性",
        "banner_warning": "⚠ 錯誤／警告訊息：{msg}",
        "detail_extra_skipped": "略過已打包：{count} 張",
        "detail_extra_requeued": "因原壓縮包被刪除而重打包：{count} 張",
        "detail_success": "ZIP 檔案：{zip_path}\n日期範圍：{start} 至 {end}｜本次打包：{count} 張{extra}｜原檔總計：{orig_size} → 壓縮後：{zip_size}（節省 {saved_size} / {saved_pct:.1f}%）｜清理狀態：{cleanup}{cleaned_at}",
        "detail_failed": "執行時間：{timestamp}｜來源資料夾：{source}｜狀態：失敗",
        "detail_skipped_dedup": "執行時間：{timestamp}｜來源資料夾：{source}｜資料夾內 {count} 張截圖皆已打包過（且對應 ZIP 仍存在），無新增圖片。",
        "detail_skipped_empty": "執行時間：{timestamp}｜來源資料夾：{source}｜本次無符合條件的截圖圖片。",
        "file_exists_yes": "仍在資料夾中",
        "file_exists_no": "已清理／移除",
        "range_error": "發生錯誤",
        "range_skipped": "略過已打包 {count} 張",
        "range_no_images": "無圖片",
        "msg_app_ready": "程式已就緒（v4.0 資安與零網路強化版｜語系：{lang}）。設定與紀錄集中儲存於：{path}",
        "cli_desc": "截圖自動壓縮歸檔工具 v4.0",
        "cli_help_run_once": "以無介面靜默模式執行一次打包（供 Windows 工作排程器或腳本呼叫）。",
        "cli_help_data_dir": "指定程式設定、紀錄、去重索引與日誌的專屬資料夾（選填）。",
        "cli_help_lang": "指定顯示語系（auto、zh_TW、en；預設 auto 依系統環境自動偵測）。",
        "cli_out_error": "錯誤：{msg}",
        "cli_out_skipped_msg": "略過：{msg}",
        "cli_out_skipped_dedup": "略過：無新圖片（已略過 {count} 張先前已打包圖片）",
        "cli_out_success": "成功：{zip_name}（本次打包 {count} 張，略過 {skipped} 張，重打包 {requeued} 張）",
        "footer_author": "創作者 Github Justin27tw",
    },
    "en": {
        "app_title": "Screenshot Auto Archiver v4.0",
        "label_data_dir": "App Logs & Config Folder",
        "label_source_dir": "Screenshot Source Folder",
        "label_output_dir": "ZIP Output Folder",
        "err_reparse_chain": "Security Blocked: Path chain contains a symbolic link or directory junction ({path}).",
        "err_work_dir_reparse": "Security Blocked: {label} cannot be a symbolic link or junction ({path}).",
        "err_work_dir_system": "Security Blocked: {label} cannot be a drive root or core system directory ({path}). Please choose a regular user subfolder.",
        "err_file_too_large": "Security Blocked: File {name} exceeds the maximum allowed size ({size} bytes).",
        "err_target_reparse": "Security Blocked: Target file cannot be a symbolic link or junction ({path}).",
        "err_target_reparse_race": "Security Blocked: Target file became a symbolic link during write ({path}).",
        "err_lock_reparse": "Security Blocked: Lock file cannot be a symbolic link ({path}).",
        "err_trusted_exe_missing": "Security Blocked: Trusted system executable not found: {path}",
        "err_not_a_dir": "Specified path is not a folder: {path}",
        "err_invalid_time": "Invalid time format. Must be 24-hour HH:MM (e.g. 23:00).",
        "err_recycle_win_only": "Recycle Bin feature is only supported on Windows.",
        "err_recycle_api_failed": "Failed to move files to Recycle Bin (Windows error code: {code})",
        "err_file_still_exists": "File still exists (may be locked by another application): {path}",
        "err_source_not_found": "Screenshot source folder not found: {path}",
        "err_zip_not_found": "Valid ZIP file not found: {path}",
        "err_zip_ext": "File extension is not .zip: {path}",
        "err_zip_corrupt": "Corrupted file inside ZIP archive: {name}",
        "err_zip_count_mismatch": "File count mismatch (expected {expected}, actual {actual})",
        "msg_zip_verify_ok": "Verification passed! ZIP archive is intact ({count} files).",
        "err_zip_verify_failed": "ZIP verification failed: {err}",
        "err_source_invalid": "Source folder does not exist or is invalid: {path}",
        "rej_symlink": "Skipped symbolic link / non-regular file: {path}",
        "rej_non_image": "Skipped non-image file: {path}",
        "rej_outside_source": "Security Blocked (path outside screenshot folder): {path}",
        "rej_hash_mismatch": "Security Blocked (file content modified; hash does not match archive record): {name}",
        "rej_hash_read_failed": "Unable to verify file hash for {name}: {err}",
        "err_record_not_found": "Specified archive record was not found.",
        "err_cleanup_success_only": "Cleanup is only allowed for records with 'Success' status.",
        "err_zip_missing_cancel": "Valid corresponding ZIP archive not found ({path}). Move to Recycle Bin cancelled to protect your data.",
        "err_cleanup_rejected_header": "Files violating security rules or modified after archiving were detected. Cleanup cancelled:",
        "msg_originals_already_gone": "Original files in this batch no longer exist (already cleaned or manually removed).",
        "err_cleanup_failed_log": "Cleanup failed: {err}",
        "err_recycle_exception": "Error moving files to Recycle Bin: {err}",
        "err_recycle_partial": "Moved {moved}/{total} files, but some failed:",
        "msg_recycle_success": "Successfully moved all {count} original files from this batch to the Recycle Bin!",
        "msg_job_locked": "Another archiving job is currently running. Skipping this run to prevent data conflicts.",
        "msg_scan_start": "Scanning screenshot folder: {path}",
        "err_scan_failed": "Failed to scan source folder: {err}",
        "msg_no_images": "No screenshot images found in folder. Skipping compression.",
        "warn_read_file_skipped": "Cannot read file {name}, skipped: {err}",
        "msg_requeued_detected": "Detected {count} image(s) whose original ZIP archive is missing. Automatically re-queued for archiving.",
        "msg_all_skipped": "All {count} image(s) in folder are already archived (and their ZIP files still exist). No new screenshots; skipping.",
        "note_skipped": "skipped {count} already-archived",
        "note_requeued": "includes {count} re-queued due to missing ZIP",
        "note_sep": "; ",
        "note_wrap": " ({text})",
        "msg_packing_start": "Preparing to archive {count} screenshot(s){note} | Range: {start} to {end} | Original size: {size}. Compressing...",
        "err_output_reparse": "Security Blocked: Output target file cannot be a symbolic link or junction.",
        "err_symlink_during_zip": "Security Blocked: Symbolic link detected during compression ({path}).",
        "err_zip_bad_file": "ZIP integrity verification failed; corrupted file: {name}",
        "err_zip_failed": "Compression or verification failed; all original files kept: {err}",
        "err_delete_blocked": "Security Blocked, not deleted: {name}",
        "err_delete_failed": "Cannot delete {name}: {err}",
        "err_auto_recycle_failed": "Auto move to Recycle Bin failed: {err}",
        "msg_pack_summary": "Archive complete! {zip_name} | Packed {count} file(s){note} | {orig_size} -> {zip_size} (Saved {saved_size} / {saved_pct:.1f}%) | Status: {cleanup}",
        "warn_cleanup_partial": "Partial warnings during source cleanup: {details}",
        "err_cli_unsafe_chars": "Path contains unsafe command-line control characters (such as \" % & | < > ^ ; !).",
        "err_cli_root_dir": "Path cannot be a drive root (e.g. C:\\ or D:\\). Please create a subfolder.",
        "err_interval_min_max": "Maximum minute interval is 1439 minutes. Please use hours or days instead.",
        "err_interval_hour_max": "Maximum hour interval is 23 hours. Please use days instead.",
        "err_interval_day_max": "Maximum day interval is 365 days.",
        "err_interval_unit_invalid": "Unsupported interval unit.",
        "err_task_win_only": "One-click Task Scheduler registration is only supported on Windows.",
        "msg_task_registered": "Successfully registered Windows background task '{task}' (standard user least-privilege)!",
        "err_task_register_failed": "Registration failed: {err}",
        "err_win_only_feature": "This feature is only supported on Windows.",
        "msg_task_removed": "Removed Windows background task '{task}'.",
        "err_task_remove_failed": "Removal failed (may not be registered): {err}",
        "err_open_zip_blocked": "Security Blocked: Only valid .zip file locations can be opened ({path}).",
        "err_open_folder_invalid": "Cannot open invalid folder: {path}",
        "status_success": "Success",
        "status_failed": "Failed",
        "status_skipped": "Skipped",
        "cleanup_none": "N/A",
        "cleanup_pending_review": "Pending Review",
        "cleanup_kept": "Originals Kept",
        "cleanup_recycled": "Moved to Recycle Bin",
        "cleanup_deleted": "Permanently Deleted",
        "cleanup_originals_missing": "Originals Missing",
        "cleanup_partial_recycled": "Partially Recycled ({ratio})",
        "cleanup_partial_deleted": "Partially Deleted ({ratio})",
        "unit_minutes": "Minutes",
        "unit_hours": "Hours",
        "unit_days": "Days",
        "lang_opt_auto": "Auto (System Language)",
        "lang_opt_zh_TW": "繁體中文 (Traditional Chinese)",
        "lang_opt_auto": "Auto - System (自動偵測)",
        "lang_opt_zh_TW": "Traditional Chinese (繁體中文)",
        "lang_opt_en": "English (英文)",
        "lang_name_zh_TW": "Traditional Chinese",
        "lang_name_en": "English",
        "lang_auto_hint": (
            "Detected OS: {detected_en} (Click 'Save Settings' to apply)\n"
            "目前偵測系統語言：{detected_zh}（變更後點「Save Settings」立即套用）"
        ),
        "status_idle": "In-App Timer: Stopped (100% offline local execution, zero network modules)",
        "status_stopped": "In-App Timer: Stopped",
        "status_monitoring": "Monitoring | Next Auto-Archive: {time} (Countdown {h:02d}:{m:02d}:{s:02d})",
        "tab_settings": "  Schedule & Settings  ",
        "tab_history": "  Archive History, Stats & Cleanup Review  ",
        "err_data_dir_empty": "App Logs & Config Folder cannot be empty.",
        "msg_data_dir_switched": "Switched to and created dedicated app folder: {path}",
        "err_interval_positive_int": "Interval value must be a positive integer.",
        "msg_settings_saved": "Settings saved to: {path}",
        "dlg_settings_error": "Settings Error",
        "dlg_browse_data_dir": "Select or Create Dedicated App Logs & Config Folder",
        "dlg_cannot_open": "Cannot Open",
        "frame_folders": "1. Paths, Language & Dedicated App Folder",
        "lbl_source_dir": "Screenshot Source Folder:",
        "lbl_output_dir": "ZIP Output Folder:",
        "lbl_data_dir": "App Logs & Config Folder:",
        "lbl_language": "Interface Language (介面顯示語言):",
        "btn_browse": "Browse...",
        "btn_browse_or_new": "Browse / New...",
        "btn_open_folder": "Open Folder",
        "hint_data_dir": "(You can type a new folder path directly; drive roots and Windows system folders are blocked for safety)",
        "chk_skip_archived": "[Deduplicate] Skip images already archived with intact ZIPs (auto re-archives if the ZIP was deleted)",
        "chk_include_sub": "Include images in subfolders (automatically excludes output/app folders and symlinks/junctions)",
        "frame_schedule": "2. Auto-Archive Schedule Settings",
        "rad_daily": "Daily fixed time (24-hour HH:MM):",
        "hint_daily_time": "(e.g. 23:00)",
        "rad_interval": "Custom interval, every:",
        "lbl_interval_suffix": " auto-archive once",
        "frame_cleanup": "3. Post-Archiving Original File Handling",
        "rad_manual_review": "[Recommended] Keep originals first; move to Recycle Bin in one click after review in History (won't re-archive)",
        "rad_recycle": "Auto move to Windows Recycle Bin (after ZIP CRC verification passes)",
        "rad_delete": "Auto permanently delete originals (maximum space savings; only after ZIP verification passes)",
        "rad_keep": "Always keep originals (date-range ZIP backup only; archived images are skipped next time)",
        "msg_archiving_busy": "Archiving is already in progress, please wait...",
        "dlg_archive_error": "Archiving Error",
        "btn_start_scheduler": "Start In-App Timer",
        "btn_stop_scheduler": "Stop In-App Timer",
        "msg_scheduler_stopped": "In-app scheduled monitoring stopped.",
        "msg_scheduler_started": "In-app scheduled monitoring started.",
        "dlg_bg_task": "Background Schedule",
        "btn_run_now": "Archive Now (Manual)",
        "btn_save_settings": "Save Settings",
        "btn_register_task": "Register Windows Background Auto-Schedule (Runs When Closed)",
        "btn_remove_task": "Remove Windows Background Schedule",
        "frame_log": "Live Execution Log",
        "stats_empty": "Overall Stats: No archive records yet",
        "stats_overall": "Stats: {runs} Success | {files} Archived | {tracked} Indexed | Saved {saved} | {failed} Errors",
        "dlg_dedup_index": "Deduplication Index",
        "msg_dedup_empty": "No indexed images recorded yet.",
        "dlg_reset_dedup": "Reset Archived Image Index",
        "msg_reset_dedup_confirm": "Currently tracking {count} archived image(s).\n\nAre you sure you want to clear the deduplication index?\n(After clearing, images still in the source folder will be archived again on the next run.)",
        "msg_dedup_cleared": "Cleared deduplication index (archived_index.json).",
        "dlg_done": "Done",
        "msg_dedup_reset_done": "Deduplication index has been reset.",
        "btn_refresh_history": "Refresh Records",
        "btn_reset_dedup": "Reset Dedup Index",
        "col_timestamp": "Timestamp",
        "col_status": "Status",
        "col_zip_name": "ZIP Filename",
        "col_date_range": "Screenshot Date Range",
        "col_count": "Files",
        "col_saved": "Space Saved",
        "col_cleanup": "Cleanup Status",
        "frame_detail": "Batch Statistics & File Details",
        "detail_select_prompt": "Select an archive record above to view its details.",
        "col_file_name": "Image Filename",
        "col_file_mtime": "Capture / Modified Time",
        "col_file_size": "File Size",
        "col_file_exists": "Original Status",
        "dlg_info": "Notice",
        "msg_no_zip_for_record": "This record has no associated ZIP archive.",
        "msg_select_zip_record": "Please select a record that contains a ZIP archive.",
        "dlg_zip_verify": "ZIP Integrity Check",
        "msg_select_record_first": "Please select an archive record from the list above first.",
        "dlg_cannot_cleanup": "Cannot Clean Up",
        "dlg_security_blocked": "Security Blocked",
        "msg_cleanup_rejected_gui": "Unsafe file paths or modified originals were detected. Cleanup refused:\n\n{details}",
        "dlg_no_files_to_cleanup": "No Originals to Clean Up",
        "msg_no_files_to_cleanup": "Original files in this batch no longer exist or have already been cleaned up.",
        "dlg_confirm_recycle": "Confirm Move to Recycle Bin",
        "msg_confirm_recycle": "Have you verified that '{zip_name}' archived properly?\n\nSource Folder: {source}\nThis will move {count} original file(s) ({size}, verified via SHA-256 hash) to the Windows Recycle Bin.\n(You can still restore them from the Recycle Bin if needed.)",
        "dlg_cleanup_result": "Cleanup Result",
        "btn_recycle_default": "Confirm Archive OK -> Move All Original Files to Recycle Bin",
        "btn_recycle_with_count": "Confirm Archive OK -> Move {count} Original File(s) to Recycle Bin",
        "btn_recycle_none": "Confirm Archive OK -> Move Originals to Recycle Bin (None Remaining)",
        "btn_open_zip_folder": "Open ZIP Folder (Inspect)",
        "btn_verify_zip": "Re-Verify ZIP Integrity",
        "banner_warning": "⚠ Error / Warning: {msg}",
        "detail_extra_skipped": "Skipped already-archived: {count}",
        "detail_extra_requeued": "Re-queued (missing ZIP): {count}",
        "detail_success": "ZIP File: {zip_path}\nDate Range: {start} to {end} | Packed: {count} file(s){extra} | Original: {orig_size} -> ZIP: {zip_size} (Saved {saved_size} / {saved_pct:.1f}%) | Cleanup: {cleanup}{cleaned_at}",
        "detail_failed": "Timestamp: {timestamp} | Source Folder: {source} | Status: Failed",
        "detail_skipped_dedup": "Timestamp: {timestamp} | Source Folder: {source} | All {count} screenshot(s) already archived (ZIPs intact); no new files.",
        "detail_skipped_empty": "Timestamp: {timestamp} | Source Folder: {source} | No matching screenshot images found.",
        "file_exists_yes": "In Source Folder",
        "file_exists_no": "Cleaned / Removed",
        "range_error": "Error",
        "range_skipped": "Skipped {count} archived",
        "range_no_images": "No images",
        "msg_app_ready": "Ready (v4.0 Security & Zero-Network Edition | Language: {lang}). App data stored in: {path}",
        "cli_desc": "Screenshot Auto Archiver v4.0",
        "cli_help_run_once": "Run a single archive pass headlessly (for Windows Task Scheduler or scripts).",
        "cli_help_data_dir": "Specify dedicated folder for config, history, dedup index, and logs (optional).",
        "cli_help_lang": "Override UI/CLI language (auto, zh_TW, en; default: auto-detect from OS).",
        "cli_out_error": "ERROR: {msg}",
        "cli_out_skipped_msg": "SKIPPED: {msg}",
        "cli_out_skipped_dedup": "SKIPPED: No new images (skipped {count} already-archived image(s))",
        "cli_out_success": "SUCCESS: {zip_name} (packed {count}, skipped {skipped}, re-queued {requeued})",
        "footer_author": "Author: Github Justin27tw",
    },
}


def _is_traditional_chinese_tag(tag: str) -> bool:
    """判斷語系字串是否屬於繁體中文（zh-TW / zh-HK / zh-MO / zh-Hant）。"""
    norm = tag.strip().lower().split(".", 1)[0].split("@", 1)[0].replace("_", "-")
    if not norm:
        return False
    if norm in {"zh-tw", "zh-hk", "zh-mo", "zh-hant"}:
        return True
    if norm.startswith(("zh-hant-", "zh-tw-", "zh-hk-", "zh-mo-")):
        return True
    if "chinese" in norm and (
        "traditional" in norm
        or "taiwan" in norm
        or "hong kong" in norm
        or "macao" in norm
        or "macau" in norm
    ):
        return True
    return False


def detect_system_language() -> str:
    """
    自動偵測使用者安裝／執行環境所屬語言：
    - 繁體中文環境（Windows LCID 0x0404/0x0C04/0x1404/0x7C04 或 zh-TW/zh-HK/zh-MO/zh-Hant）-> "zh_TW"
    - 其他所有非繁體中文環境（含英文、簡體中文、日文等）-> "en"
    """
    if sys.platform == "win32":
        # 優先讀取 Windows 使用者介面顯示語言（最準確反映使用者安裝之 OS 語系）
        try:
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            get_ui_lang = kernel32.GetUserDefaultUILanguage
            get_ui_lang.argtypes = []
            get_ui_lang.restype = ctypes.c_uint16
            lang_id = int(get_ui_lang())
            if lang_id != 0:
                return "zh_TW" if lang_id in TRADITIONAL_CHINESE_LCIDS else "en"
        except Exception:
            pass

        # 備援：讀取 Windows 地區名稱（例如 zh-TW / en-US / zh-CN）
        try:
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            get_locale_name = kernel32.GetUserDefaultLocaleName
            get_locale_name.argtypes = [ctypes.c_wchar_p, ctypes.c_int]
            get_locale_name.restype = ctypes.c_int
            buf = ctypes.create_unicode_buffer(85)
            if get_locale_name(buf, len(buf)) > 0:
                return "zh_TW" if _is_traditional_chinese_tag(buf.value) else "en"
        except Exception:
            pass

    for env_key in ("LC_ALL", "LC_MESSAGES", "LANG"):
        val = os.environ.get(env_key, "").strip()
        if val:
            return "zh_TW" if _is_traditional_chinese_tag(val) else "en"

    try:
        loc_name, _ = locale.getlocale()
        if loc_name:
            return "zh_TW" if _is_traditional_chinese_tag(loc_name) else "en"
    except Exception:
        pass

    return "en"


_ACTIVE_LANGUAGE: str = detect_system_language()


def resolve_language(setting: str) -> str:
    if setting in ("zh_TW", "en"):
        return setting
    return detect_system_language()


def set_active_language(setting: str) -> str:
    global _ACTIVE_LANGUAGE
    _ACTIVE_LANGUAGE = resolve_language(setting)
    return _ACTIVE_LANGUAGE


def get_active_language() -> str:
    return _ACTIVE_LANGUAGE


def t(key: str, **kwargs: Any) -> str:
    lang_map = TRANSLATIONS.get(_ACTIVE_LANGUAGE, TRANSLATIONS["en"])
    template = lang_map.get(key) or TRANSLATIONS["en"].get(key, key)
    if kwargs:
        return template.format(**kwargs)
    return template


def normalize_status(status: str) -> str:
    return LEGACY_STATUS_MAP.get(status, status)


def display_status(status: str) -> str:
    norm = normalize_status(status)
    if norm == STATUS_SUCCESS:
        return t("status_success")
    if norm == STATUS_FAILED:
        return t("status_failed")
    if norm == STATUS_SKIPPED:
        return t("status_skipped")
    return status


def normalize_cleanup_status(cleanup_status: str) -> str:
    return LEGACY_CLEANUP_MAP.get(cleanup_status, cleanup_status)


def display_cleanup_status(cleanup_status: str) -> str:
    if not cleanup_status:
        return "—"
    norm = LEGACY_CLEANUP_MAP.get(cleanup_status)
    if norm:
        return t(f"cleanup_{norm}")
    if cleanup_status.startswith("partial_recycled:"):
        return t("cleanup_partial_recycled", ratio=cleanup_status.split(":", 1)[1])
    if cleanup_status.startswith("partial_deleted:"):
        return t("cleanup_partial_deleted", ratio=cleanup_status.split(":", 1)[1])
    m_rec = re.match(r"^部分已移至回收桶 \((\d+/\d+)\)$", cleanup_status)
    if m_rec:
        return t("cleanup_partial_recycled", ratio=m_rec.group(1))
    m_del = re.match(r"^部分已刪除 \((\d+/\d+)\)$", cleanup_status)
    if m_del:
        return t("cleanup_partial_deleted", ratio=m_del.group(1))
    return cleanup_status


# ============================================================
# 核心安全與檔案系統功能
# ============================================================

def safe_print(message: str, error: bool = False) -> None:
    """相容無主控台視窗模式（stdout/stderr 可能為 None）。"""
    stream = sys.stderr if error else sys.stdout
    if stream is not None:
        try:
            print(message, file=stream)
        except Exception:
            pass


def is_reparse_or_symlink(path: Path) -> bool:
    """嚴格檢查路徑是否為符號連結 (Symlink) 或 Windows NTFS 連接點 (Junction / Reparse Point)。"""
    try:
        if path.is_symlink():
            return True
        if hasattr(path, "is_junction") and path.is_junction():
            return True
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode):
            return True
        if sys.platform == "win32":
            attrs = getattr(st, "st_file_attributes", 0)
            if attrs & FILE_ATTRIBUTE_REPARSE_POINT:
                return True
    except FileNotFoundError:
        return False
    except OSError:
        return True
    return False


def ensure_no_reparse_in_parents(path: Path, stop_at: Optional[Path] = None) -> None:
    """檢查目標路徑及其所有父層目錄（直到 stop_at）均不包含符號連結或 Junction。"""
    current = path
    stop_resolved = stop_at.resolve() if (stop_at and stop_at.exists()) else None
    visited = set()
    while True:
        key = str(current)
        if key in visited:
            break
        visited.add(key)
        if current.exists() and is_reparse_or_symlink(current):
            raise PermissionError(t("err_reparse_chain", path=current))
        if stop_resolved is not None:
            try:
                if current.exists() and current.resolve() == stop_resolved:
                    break
            except OSError:
                pass
        parent = current.parent
        if parent == current:
            break
        current = parent


def is_dangerous_system_dir(path: Path) -> bool:
    """封鎖磁碟根目錄與關鍵系統目錄，防止因誤操作或設定檔竄改導致系統檔案遭掃描或刪除。"""
    try:
        resolved = path.expanduser().resolve()
    except OSError:
        return True

    if resolved == resolved.parent:
        return True

    if sys.platform == "win32":
        norm = str(resolved).rstrip("\\").lower()
        protected_roots = set()
        for env_key in ("SystemRoot", "WINDIR", "ProgramFiles", "ProgramFiles(x86)", "ProgramData"):
            val = os.environ.get(env_key)
            if val:
                protected_roots.add(str(Path(val).resolve()).rstrip("\\").lower())
        sys_drive = os.environ.get("SystemDrive", "C:").rstrip("\\").lower()
        protected_exact = {
            f"{sys_drive}\\users",
            f"{sys_drive}\\windows",
            f"{sys_drive}\\program files",
            f"{sys_drive}\\program files (x86)",
            f"{sys_drive}\\programdata",
        }
        if norm in protected_exact:
            return True
        for root in protected_roots:
            if norm == root or norm.startswith(root + "\\"):
                return True
    else:
        norm = str(resolved)
        for prefix in ("/bin", "/sbin", "/usr", "/etc", "/lib", "/proc", "/sys", "/dev", "/boot"):
            if norm == prefix or norm.startswith(prefix + "/"):
                return True

    return False


def assert_safe_work_dir(path: Path, label: str) -> None:
    """驗證工作目錄不屬於系統敏感目錄且整條路徑鏈不含符號連結／連接點。"""
    expanded = path.expanduser()
    if is_reparse_or_symlink(expanded):
        raise PermissionError(t("err_work_dir_reparse", label=label, path=expanded))
    ensure_no_reparse_in_parents(expanded)
    if is_dangerous_system_dir(expanded):
        raise PermissionError(t("err_work_dir_system", label=label, path=expanded))


def safe_read_json(path: Path, max_bytes: int = MAX_DATA_JSON_BYTES) -> Any:
    """安全讀取 JSON：拒絕符號連結並限制最大檔案大小，防範記憶體 DoS。"""
    if not path.exists() or is_reparse_or_symlink(path) or not path.is_file():
        return None
    ensure_no_reparse_in_parents(path.parent)
    size = path.stat().st_size
    if size > max_bytes:
        raise ValueError(t("err_file_too_large", name=path.name, size=size))
    return json.loads(path.read_text(encoding="utf-8"))


def atomic_write_text(target_path: Path, content: str, encoding: str = "utf-8") -> None:
    """透過 O_CREAT|O_EXCL 獨佔建立同目錄隨機暫存檔 + fsync + os.replace() 原子寫入。"""
    if is_reparse_or_symlink(target_path):
        raise PermissionError(t("err_target_reparse", path=target_path))
    ensure_no_reparse_in_parents(target_path.parent)
    target_path.parent.mkdir(parents=True, exist_ok=True)

    tmp_name = f".{target_path.name}.{secrets.token_hex(8)}.tmp"
    tmp_path = target_path.parent / tmp_name
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW

    fd: Optional[int] = None
    try:
        fd = os.open(str(tmp_path), flags, 0o600)
        with os.fdopen(fd, "w", encoding=encoding, newline="\n") as f:
            fd = None
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        if is_reparse_or_symlink(target_path):
            raise PermissionError(t("err_target_reparse_race", path=target_path))
        os.replace(tmp_path, target_path)
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_path.exists() and not is_reparse_or_symlink(tmp_path):
            try:
                tmp_path.unlink()
            except OSError:
                pass


class ArchiveJobLock:
    """跨行程檔案鎖：避免背景排程（--run-once）與 GUI 手動打包同時寫入索引與壓縮檔。"""

    def __init__(self, data_dir: Path) -> None:
        self.lock_path = data_dir / ".archiver.lock"
        self._fh: Optional[Any] = None

    def acquire(self) -> bool:
        if is_reparse_or_symlink(self.lock_path):
            raise PermissionError(t("err_lock_reparse", path=self.lock_path))
        ensure_no_reparse_in_parents(self.lock_path.parent)
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            self._fh = self.lock_path.open("a+b")
            if sys.platform == "win32":
                self._fh.seek(0)
                msvcrt.locking(self._fh.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(self._fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except OSError:
            self.release()
            return False

    def release(self) -> None:
        if self._fh is not None:
            try:
                if sys.platform == "win32":
                    self._fh.seek(0)
                    msvcrt.locking(self._fh.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(self._fh.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                self._fh.close()
            except OSError:
                pass
            self._fh = None


def get_windows_system_exe(exe_name: str, sub_dir: str = "System32") -> str:
    """取得 Windows 系統內建執行檔的絕對路徑（防範 CWE-427 搜尋路徑劫持）。"""
    if sys.platform != "win32":
        return exe_name

    sys_root_raw = os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows"
    sys_root = Path(sys_root_raw)
    if not sys_root.is_absolute() or is_reparse_or_symlink(sys_root):
        sys_root = Path(r"C:\Windows")

    target = (sys_root / sub_dir / exe_name) if sub_dir else (sys_root / exe_name)
    if not target.exists() or not target.is_file() or is_reparse_or_symlink(target):
        raise FileNotFoundError(t("err_trusted_exe_missing", path=target))
    return str(target.resolve())


def get_app_dir() -> Path:
    """取得 .py 或封裝後 .exe 所在的真實資料夾。"""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def get_bootstrap_path() -> Path:
    """儲存使用者自訂「程式資料夾路徑」的導向設定檔。"""
    if sys.platform == "win32":
        base = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local"))
        return base / "ScreenshotAutoArchiver" / "bootstrap.json"
    return Path.home() / ".config" / "ScreenshotAutoArchiver" / "bootstrap.json"


def load_saved_data_dir() -> Path:
    """讀取使用者設定的專屬資料夾；若尚未自訂，預設為程式旁的 ScreenshotArchiver_Data。"""
    default_dir = get_app_dir() / DEFAULT_DATA_FOLDER_NAME
    bootstrap = get_bootstrap_path()
    try:
        data = safe_read_json(bootstrap, max_bytes=MAX_CONFIG_BYTES)
        if isinstance(data, dict):
            raw_dir = data.get("data_dir")
            if isinstance(raw_dir, str) and raw_dir.strip():
                candidate = Path(raw_dir).expanduser()
                assert_safe_work_dir(candidate, t("label_data_dir"))
                return candidate
    except Exception:
        pass
    return default_dir


def save_bootstrap_data_dir(data_dir: Path) -> None:
    """將自訂的專屬資料夾路徑以原子寫入方式保存至本機導向設定檔。"""
    assert_safe_work_dir(data_dir, t("label_data_dir"))
    bootstrap = get_bootstrap_path()
    atomic_write_text(
        bootstrap,
        json.dumps({"data_dir": str(data_dir.resolve())}, ensure_ascii=False, indent=2),
    )


def safe_copy_file_if_missing(src: Path, dst: Path) -> None:
    """安全遷移檔案：確認來源與目標皆非符號連結／連接點，且目標尚不存在。"""
    if not src.exists() or not src.is_file() or is_reparse_or_symlink(src):
        return
    if dst.exists() or is_reparse_or_symlink(dst):
        return
    ensure_no_reparse_in_parents(dst.parent)
    try:
        shutil.copy2(src, dst)
    except OSError:
        pass


@dataclass
class AppDataPaths:
    """集中管理所有程式相關設定檔、紀錄檔、去重索引與日誌的路徑。"""
    data_dir: Path

    def __post_init__(self) -> None:
        self.data_dir = Path(self.data_dir).expanduser()
        assert_safe_work_dir(self.data_dir, t("label_data_dir"))
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.data_dir = self.data_dir.resolve()

    @property
    def config_path(self) -> Path:
        return self.data_dir / "config.json"

    @property
    def history_path(self) -> Path:
        return self.data_dir / "history.json"

    @property
    def index_path(self) -> Path:
        return self.data_dir / "archived_index.json"

    @property
    def log_path(self) -> Path:
        return self.data_dir / "archiver.log"

    def migrate_legacy_v2_files_if_needed(self) -> None:
        app_dir = get_app_dir()
        if app_dir.resolve() == self.data_dir:
            return
        legacy_map = [
            (app_dir / "screenshot_archiver_config.json", self.config_path),
            (app_dir / "screenshot_archiver_history.json", self.history_path),
            (app_dir / "screenshot_archiver.log", self.log_path),
        ]
        for old_p, new_p in legacy_map:
            safe_copy_file_if_missing(old_p, new_p)


def switch_data_dir(current_paths: AppDataPaths, new_dir: Path) -> AppDataPaths:
    """切換或新建程式專屬資料夾，並安全遷移現有的設定、紀錄、去重索引與日誌。"""
    target = Path(new_dir).expanduser()
    assert_safe_work_dir(target, t("label_data_dir"))
    if target.exists() and not target.is_dir():
        raise NotADirectoryError(t("err_not_a_dir", path=target))

    new_paths = AppDataPaths(target)
    if new_paths.data_dir != current_paths.data_dir:
        file_pairs = [
            (current_paths.config_path, new_paths.config_path),
            (current_paths.history_path, new_paths.history_path),
            (current_paths.index_path, new_paths.index_path),
            (current_paths.log_path, new_paths.log_path),
        ]
        for src, dst in file_pairs:
            safe_copy_file_if_missing(src, dst)

    save_bootstrap_data_dir(new_paths.data_dir)
    return new_paths


def is_path_within(child: Path, parent: Path) -> bool:
    """嚴格檢查 child 位於 parent 目錄內，且中間路徑鏈完全不含符號連結或 Junction。"""
    try:
        if is_reparse_or_symlink(child) or is_reparse_or_symlink(parent):
            return False
        ensure_no_reparse_in_parents(child, stop_at=parent)
        child_resolved = child.resolve()
        parent_resolved = parent.resolve()
        return child_resolved.is_relative_to(parent_resolved) and child_resolved != parent_resolved
    except (OSError, ValueError, PermissionError):
        return False


def normalize_path_key(path: Path) -> str:
    resolved = str(path.resolve())
    return resolved.lower() if sys.platform == "win32" else resolved


def compute_file_sha256(file_path: Path, chunk_size: int = 1024 * 1024) -> str:
    hasher = hashlib.sha256()
    with file_path.open("rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def validate_time_hhmm(value: str) -> str:
    text = value.strip()
    parts = text.split(":")
    if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
        h, m = int(parts[0]), int(parts[1])
        if 0 <= h <= 23 and 0 <= m <= 59:
            normalized = f"{h:02d}:{m:02d}"
            if TIME_HHMM_PATTERN.match(normalized):
                return normalized
    raise ValueError(t("err_invalid_time"))


def detect_default_screenshot_dir() -> str:
    home = Path.home()
    candidates = [
        home / "Pictures" / "Screenshots",
        home / "OneDrive" / "Pictures" / "Screenshots",
        home / "OneDrive" / "圖片" / "螢幕擷取畫面",
        home / "Pictures" / "螢幕擷取畫面",
        home / "Desktop",
    ]
    for path in candidates:
        if path.exists() and path.is_dir() and not is_reparse_or_symlink(path):
            return str(path)
    return str(home / "Pictures" / "Screenshots")


@dataclass
class ArchiverConfig:
    source_dir: str = ""
    output_dir: str = ""
    schedule_mode: str = "daily"
    daily_time: str = "23:00"
    interval_value: int = 7
    interval_unit: str = "days"
    delete_mode: str = "manual_review"
    include_subfolders: bool = False
    skip_already_archived: bool = True
    compression_level: int = 9
    language: str = "auto"  # "auto" | "zh_TW" | "en"
    last_run_at: str = ""
    last_zip_path: str = ""

    def __post_init__(self) -> None:
        if not self.source_dir:
            self.source_dir = detect_default_screenshot_dir()
        if not self.output_dir:
            self.output_dir = str(Path(self.source_dir) / "Archived_Zips")
        if self.schedule_mode not in VALID_SCHEDULE_MODES:
            self.schedule_mode = "daily"
        if self.interval_unit not in VALID_INTERVAL_UNITS:
            self.interval_unit = "days"
        if self.delete_mode not in VALID_DELETE_MODES:
            self.delete_mode = "manual_review"
        if self.language not in VALID_LANGUAGES:
            self.language = "auto"
        try:
            self.daily_time = validate_time_hhmm(str(self.daily_time))
        except ValueError:
            self.daily_time = "23:00"
        try:
            self.interval_value = max(1, min(1439, int(self.interval_value)))
        except (TypeError, ValueError):
            self.interval_value = 7
        try:
            self.compression_level = max(0, min(9, int(self.compression_level)))
        except (TypeError, ValueError):
            self.compression_level = 9
        self.include_subfolders = bool(self.include_subfolders)
        self.skip_already_archived = bool(self.skip_already_archived)

    def validate_directories(self) -> None:
        """驗證來源與輸出路徑皆合法且非系統核心目錄。"""
        assert_safe_work_dir(Path(self.source_dir), t("label_source_dir"))
        assert_safe_work_dir(Path(self.output_dir), t("label_output_dir"))

    @classmethod
    def load(cls, path: Path) -> "ArchiverConfig":
        try:
            data = safe_read_json(path, max_bytes=MAX_CONFIG_BYTES)
            if isinstance(data, dict):
                valid_keys = {f.name for f in cls.__dataclass_fields__.values()}
                filtered = {k: v for k, v in data.items() if k in valid_keys}
                return cls(**filtered)
        except Exception:
            pass
        return cls()

    def save(self, path: Path) -> None:
        self.validate_directories()
        atomic_write_text(
            path,
            json.dumps(asdict(self), ensure_ascii=False, indent=2),
        )


@dataclass
class PackedFileInfo:
    name: str
    path: str
    size: int
    mtime: str
    sha256: str = ""


@dataclass
class HistoryRecord:
    record_id: str
    timestamp: str
    status: str  # "success", "failed", "skipped" (backward-compatible with legacy zh_TW)
    source_dir: str
    zip_name: str = ""
    zip_path: str = ""
    start_date: str = ""
    end_date: str = ""
    file_count: int = 0
    skipped_count: int = 0
    requeued_count: int = 0
    original_bytes: int = 0
    zip_bytes: int = 0
    saved_bytes: int = 0
    saved_percent: float = 0.0
    cleanup_status: str = ""
    cleaned_at: str = ""
    error_message: str = ""
    files: List[Dict[str, Any]] = field(default_factory=list)


class ArchivedIndex:
    """已打包圖片去重索引（含壓縮包存在性雙向驗證）。"""

    def __init__(
        self,
        by_sha256: Optional[Dict[str, Dict[str, Any]]] = None,
        by_path: Optional[Dict[str, Dict[str, Any]]] = None,
    ) -> None:
        self.by_sha256: Dict[str, Dict[str, Any]] = by_sha256 or {}
        self.by_path: Dict[str, Dict[str, Any]] = by_path or {}
        self._zip_valid_cache: Dict[str, bool] = {}
        self._dirty: bool = False

    @property
    def total_tracked(self) -> int:
        return len(self.by_sha256)

    @classmethod
    def load(cls, path: Path, history_path: Optional[Path] = None) -> "ArchivedIndex":
        try:
            raw = safe_read_json(path, max_bytes=MAX_DATA_JSON_BYTES)
            if isinstance(raw, dict):
                by_sha = raw.get("by_sha256", {})
                by_path = raw.get("by_path", {})
                if isinstance(by_sha, dict) and isinstance(by_path, dict):
                    return cls(by_sha256=by_sha, by_path=by_path)
        except Exception:
            pass

        index = cls()
        if not path.exists() and history_path and history_path.exists():
            index.seed_from_history(load_history(history_path))
            if index.total_tracked > 0:
                index.save(path)
        return index

    def save(self, path: Path) -> None:
        payload = {
            "version": 2,
            "updated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "by_sha256": self.by_sha256,
            "by_path": self.by_path,
        }
        atomic_write_text(path, json.dumps(payload, ensure_ascii=False, indent=2))
        self._dirty = False

    def clear(self, path: Path) -> None:
        self.by_sha256.clear()
        self.by_path.clear()
        self._zip_valid_cache.clear()
        self.save(path)

    def _is_single_zip_valid(self, zip_file: Path) -> bool:
        cache_key = str(zip_file)
        if cache_key in self._zip_valid_cache:
            return self._zip_valid_cache[cache_key]

        valid = False
        try:
            if (
                zip_file.exists()
                and not is_reparse_or_symlink(zip_file)
                and zip_file.is_file()
                and zip_file.stat().st_size > 0
                and zipfile.is_zipfile(zip_file)
            ):
                valid = True
        except Exception:
            valid = False

        self._zip_valid_cache[cache_key] = valid
        return valid

    def is_entry_archive_valid(
        self,
        entry: Dict[str, Any],
        output_dir: Optional[Path] = None,
    ) -> bool:
        raw_zip_path = entry.get("zip_path")
        if isinstance(raw_zip_path, str) and raw_zip_path.strip():
            if self._is_single_zip_valid(Path(raw_zip_path)):
                return True
        raw_zip_name = entry.get("zip_name")
        if output_dir and isinstance(raw_zip_name, str) and raw_zip_name.strip():
            candidate = output_dir / Path(raw_zip_name).name
            if self._is_single_zip_valid(candidate):
                return True
        return False

    def _remove_stale_digest(self, digest: str) -> None:
        if digest in self.by_sha256:
            del self.by_sha256[digest]
            self._dirty = True
        stale_keys = [
            k for k, v in self.by_path.items()
            if isinstance(v, dict) and v.get("sha256") == digest
        ]
        for k in stale_keys:
            del self.by_path[k]
            self._dirty = True

    def prune_missing_zips(self, output_dir: Optional[Path] = None) -> int:
        self._zip_valid_cache.clear()
        stale_digests = [
            digest
            for digest, entry in self.by_sha256.items()
            if not isinstance(entry, dict) or not self.is_entry_archive_valid(entry, output_dir)
        ]
        for digest in stale_digests:
            self._remove_stale_digest(digest)
        return len(stale_digests)

    def seed_from_history(self, records: List[HistoryRecord]) -> int:
        added = 0
        for rec in records:
            if normalize_status(rec.status) != STATUS_SUCCESS or not rec.zip_path:
                continue
            zip_p = Path(rec.zip_path)
            if not self._is_single_zip_valid(zip_p):
                continue
            for item in rec.files:
                raw_path = item.get("path")
                if not raw_path or not isinstance(raw_path, str):
                    continue
                p = Path(raw_path)
                if not p.exists() or is_reparse_or_symlink(p) or not p.is_file():
                    continue
                try:
                    st = p.stat()
                    digest = item.get("sha256") or compute_file_sha256(p)
                    self.mark_archived(
                        file_path=p,
                        sha256=digest,
                        size=st.st_size,
                        mtime_ns=st.st_mtime_ns,
                        zip_path=zip_p,
                        record_id=rec.record_id,
                        archived_at=rec.timestamp,
                    )
                    added += 1
                except OSError:
                    continue
        return added

    def check_file(
        self,
        file_path: Path,
        output_dir: Optional[Path] = None,
    ) -> Tuple[bool, str, int, int, bool]:
        st = file_path.stat()
        size = st.st_size
        mtime_ns = st.st_mtime_ns
        norm_key = normalize_path_key(file_path)

        cached = self.by_path.get(norm_key)
        if cached and cached.get("size") == size and cached.get("mtime_ns") == mtime_ns:
            digest = str(cached.get("sha256", ""))
            entry = self.by_sha256.get(digest)
            if digest and isinstance(entry, dict):
                if self.is_entry_archive_valid(entry, output_dir):
                    return True, digest, size, mtime_ns, False
                self._remove_stale_digest(digest)
                return False, digest, size, mtime_ns, True

        digest = compute_file_sha256(file_path)
        entry = self.by_sha256.get(digest)
        if isinstance(entry, dict):
            if self.is_entry_archive_valid(entry, output_dir):
                self.by_path[norm_key] = {
                    "size": size,
                    "mtime_ns": mtime_ns,
                    "sha256": digest,
                }
                self._dirty = True
                return True, digest, size, mtime_ns, False

            self._remove_stale_digest(digest)
            return False, digest, size, mtime_ns, True

        return False, digest, size, mtime_ns, False

    def mark_archived(
        self,
        file_path: Path,
        sha256: str,
        size: int,
        mtime_ns: int,
        zip_path: Path,
        record_id: str,
        archived_at: str,
    ) -> None:
        norm_key = normalize_path_key(file_path)
        resolved_zip = zip_path.resolve()
        self.by_sha256[sha256] = {
            "path": str(file_path.resolve()),
            "size": size,
            "mtime_ns": mtime_ns,
            "zip_name": resolved_zip.name,
            "zip_path": str(resolved_zip),
            "record_id": record_id,
            "archived_at": archived_at,
        }
        self.by_path[norm_key] = {
            "size": size,
            "mtime_ns": mtime_ns,
            "sha256": sha256,
        }
        self._zip_valid_cache[str(resolved_zip)] = True
        self._dirty = True


def load_history(path: Path) -> List[HistoryRecord]:
    try:
        raw = safe_read_json(path, max_bytes=MAX_DATA_JSON_BYTES)
        if not isinstance(raw, list):
            return []
        valid_keys = {f.name for f in HistoryRecord.__dataclass_fields__.values()}
        records: List[HistoryRecord] = []
        for item in raw:
            if not isinstance(item, dict):
                continue
            filtered = {k: v for k, v in item.items() if k in valid_keys}
            records.append(HistoryRecord(**filtered))
        return records
    except Exception:
        return []


def save_history(records: List[HistoryRecord], path: Path) -> None:
    trimmed = records[:200]
    atomic_write_text(
        path,
        json.dumps([asdict(r) for r in trimmed], ensure_ascii=False, indent=2),
    )


def append_history(record: HistoryRecord, path: Path) -> List[HistoryRecord]:
    records = load_history(path)
    records.insert(0, record)
    save_history(records, path)
    return records


def setup_logger(log_path: Path) -> logging.Logger:
    logger = logging.getLogger("ScreenshotAutoArchiver")
    logger.setLevel(logging.INFO)
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        try:
            handler.close()
        except Exception:
            pass

    if not is_reparse_or_symlink(log_path):
        ensure_no_reparse_in_parents(log_path.parent)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        formatter = logging.Formatter(
            "%(asctime)s [%(levelname)s] %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )
        file_handler = logging.FileHandler(log_path, encoding="utf-8")
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)
    return logger


def format_size(num_bytes: int) -> str:
    size = float(max(0, num_bytes))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024.0 or unit == "TB":
            return f"{size:.2f} {unit}"
        size /= 1024.0
    return f"{size:.2f} TB"


def move_to_recycle_bin_windows(file_paths: List[Path]) -> Tuple[int, List[str]]:
    """使用 Windows Shell API 安全將單一實體檔案移至資源回收桶（強制非遞迴、僅限檔案）。"""
    existing = [
        p for p in file_paths
        if p.exists()
        and p.is_file()
        and not is_reparse_or_symlink(p)
        and "*" not in str(p)
        and "?" not in str(p)
    ]
    if not existing:
        return 0, []

    if sys.platform != "win32":
        raise RuntimeError(t("err_recycle_win_only"))

    class SHFILEOPSTRUCTW(ctypes.Structure):
        if ctypes.sizeof(ctypes.c_void_p) == 4:
            _pack_ = 1
        _fields_ = [
            ("hwnd", ctypes.c_void_p),
            ("wFunc", ctypes.c_uint),
            ("pFrom", ctypes.c_wchar_p),
            ("pTo", ctypes.c_wchar_p),
            ("fFlags", ctypes.c_uint16),
            ("fAnyOperationsAborted", ctypes.c_int),
            ("hNameMappings", ctypes.c_void_p),
            ("lpszProgressTitle", ctypes.c_wchar_p),
        ]

    FO_DELETE = 0x0003
    FOF_SILENT = 0x0004
    FOF_NOCONFIRMATION = 0x0010
    FOF_ALLOWUNDO = 0x0040
    FOF_FILESONLY = 0x0080
    FOF_NOERRORUI = 0x0400
    FOF_NORECURSION = 0x1000

    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    sh_file_op = shell32.SHFileOperationW
    sh_file_op.argtypes = [ctypes.POINTER(SHFILEOPSTRUCTW)]
    sh_file_op.restype = ctypes.c_int

    moved_total = 0
    errors: List[str] = []
    batch_size = 50
    for i in range(0, len(existing), batch_size):
        batch = existing[i:i + batch_size]
        joined = "\0".join(str(p.resolve()) for p in batch) + "\0\0"
        op = SHFILEOPSTRUCTW()
        op.hwnd = None
        op.wFunc = FO_DELETE
        op.pFrom = joined
        op.pTo = None
        op.fFlags = (
            FOF_ALLOWUNDO
            | FOF_NOCONFIRMATION
            | FOF_SILENT
            | FOF_NOERRORUI
            | FOF_FILESONLY
            | FOF_NORECURSION
        )

        result = sh_file_op(ctypes.byref(op))
        if result != 0 or bool(op.fAnyOperationsAborted):
            raise OSError(t("err_recycle_api_failed", code=result))

        remaining = [str(p) for p in batch if p.exists()]
        moved_total += len(batch) - len(remaining)
        errors.extend(t("err_file_still_exists", path=p) for p in remaining)

    return moved_total, errors


def collect_screenshot_files(
    source_dir: Path,
    output_dir: Path,
    data_dir: Optional[Path] = None,
    include_subfolders: bool = False,
) -> List[Path]:
    """收集來源資料夾中的所有圖片原檔：全路徑鏈檢驗、封鎖系統目錄並排除輸出與程式資料夾。"""
    assert_safe_work_dir(source_dir, t("label_source_dir"))
    if not source_dir.exists() or not source_dir.is_dir():
        raise FileNotFoundError(t("err_source_not_found", path=source_dir))

    resolved_source = source_dir.resolve()
    excluded_dirs = [output_dir.resolve()]
    if data_dir is not None:
        excluded_dirs.append(data_dir.resolve())

    def is_excluded(path: Path) -> bool:
        try:
            rp = path.resolve()
        except OSError:
            return True
        for ex in excluded_dirs:
            if rp == ex or is_path_within(path, ex):
                return True
        return False

    files: List[Path] = []

    if include_subfolders:
        for root_str, dirnames, filenames in os.walk(resolved_source, followlinks=False):
            root_path = Path(root_str)
            if is_reparse_or_symlink(root_path):
                dirnames.clear()
                continue
            dirnames[:] = [
                d for d in dirnames
                if not is_reparse_or_symlink(root_path / d) and not is_excluded(root_path / d)
            ]
            for fname in filenames:
                item = root_path / fname
                if is_reparse_or_symlink(item) or not item.is_file():
                    continue
                if item.suffix.lower() not in IMAGE_EXTENSIONS:
                    continue
                if not is_path_within(item, resolved_source):
                    continue
                if is_excluded(item):
                    continue
                files.append(item)
    else:
        for item in resolved_source.iterdir():
            if is_reparse_or_symlink(item) or not item.is_file():
                continue
            if item.suffix.lower() not in IMAGE_EXTENSIONS:
                continue
            if not is_path_within(item, resolved_source):
                continue
            if is_excluded(item):
                continue
            files.append(item)

    files.sort(key=lambda p: p.stat().st_mtime)
    return files


def build_unique_zip_path(output_dir: Path, start_date: str, end_date: str) -> Path:
    base_name = f"{start_date}_to_{end_date}"
    candidate = output_dir / f"{base_name}.zip"
    counter = 2
    while candidate.exists() or is_reparse_or_symlink(candidate):
        candidate = output_dir / f"{base_name}_{counter}.zip"
        counter += 1
    return candidate


def verify_zip_integrity(zip_path: Path, expected_count: Optional[int] = None) -> Tuple[bool, str]:
    if not zip_path.exists() or is_reparse_or_symlink(zip_path):
        return False, t("err_zip_not_found", path=zip_path)
    if zip_path.suffix.lower() != ".zip":
        return False, t("err_zip_ext", path=zip_path)
    try:
        with zipfile.ZipFile(zip_path, mode="r") as zf:
            bad_file = zf.testzip()
            if bad_file is not None:
                return False, t("err_zip_corrupt", name=bad_file)
            actual_count = len(zf.namelist())
            if expected_count is not None and actual_count != expected_count:
                return False, t("err_zip_count_mismatch", expected=expected_count, actual=actual_count)
            return True, t("msg_zip_verify_ok", count=actual_count)
    except Exception as exc:
        return False, t("err_zip_verify_failed", err=exc)


def validate_cleanup_targets(
    file_entries: List[Dict[str, Any]],
    allowed_source_dir: Path,
    verify_sha256: bool = True,
) -> Tuple[List[Path], List[str]]:
    """安全驗證待清理檔案清單（路徑邊界 + 副檔名白名單 + 系統目錄阻擋 + 雜湊防竄改）。"""
    safe_paths: List[Path] = []
    rejected: List[str] = []

    try:
        assert_safe_work_dir(allowed_source_dir, t("label_source_dir"))
    except PermissionError as exc:
        return [], [str(exc)]

    if not allowed_source_dir.exists() or not allowed_source_dir.is_dir():
        return [], [t("err_source_invalid", path=allowed_source_dir)]

    for entry in file_entries:
        raw_path = entry.get("path")
        if not raw_path or not isinstance(raw_path, str):
            continue
        p = Path(raw_path)
        if not p.exists():
            continue
        if is_reparse_or_symlink(p) or not p.is_file():
            rejected.append(t("rej_symlink", path=p))
            continue
        if p.suffix.lower() not in IMAGE_EXTENSIONS:
            rejected.append(t("rej_non_image", path=p))
            continue
        if not is_path_within(p, allowed_source_dir):
            rejected.append(t("rej_outside_source", path=p))
            continue
        expected_hash = entry.get("sha256")
        if verify_sha256 and isinstance(expected_hash, str) and len(expected_hash) == 64:
            try:
                actual_hash = compute_file_sha256(p)
                if actual_hash != expected_hash:
                    rejected.append(t("rej_hash_mismatch", name=p.name))
                    continue
            except OSError as exc:
                rejected.append(t("rej_hash_read_failed", name=p.name, err=exc))
                continue
        safe_paths.append(p)

    return safe_paths, rejected


def recycle_record_files(
    record_id: str,
    history_path: Path,
    recycle_fn: Callable[[List[Path]], Tuple[int, List[str]]] = move_to_recycle_bin_windows,
) -> Tuple[bool, str, Optional[HistoryRecord]]:
    records = load_history(history_path)
    target = next((r for r in records if r.record_id == record_id), None)
    if target is None:
        return False, t("err_record_not_found"), None
    if normalize_status(target.status) != STATUS_SUCCESS:
        return False, t("err_cleanup_success_only"), target

    zip_p = Path(target.zip_path) if target.zip_path else None
    if not zip_p or not zip_p.exists() or is_reparse_or_symlink(zip_p) or zip_p.suffix.lower() != ".zip":
        return False, t("err_zip_missing_cancel", path=target.zip_path), target

    allowed_source = Path(target.source_dir).expanduser()
    safe_paths, rejected = validate_cleanup_targets(target.files, allowed_source, verify_sha256=True)

    if rejected:
        warn_text = t("err_cleanup_rejected_header") + "\n" + "\n".join(rejected)
        target.error_message = warn_text
        save_history(records, history_path)
        return False, warn_text, target

    if not safe_paths:
        target.cleanup_status = CLEANUP_MISSING
        target.cleaned_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        save_history(records, history_path)
        return True, t("msg_originals_already_gone"), target

    try:
        moved_count, errors = recycle_fn(safe_paths)
    except Exception as exc:
        target.error_message = t("err_cleanup_failed_log", err=exc)
        save_history(records, history_path)
        return False, t("err_recycle_exception", err=exc), target

    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    if errors:
        target.cleanup_status = f"partial_recycled:{moved_count}/{len(safe_paths)}"
        target.cleaned_at = now_str
        target.error_message = "\n".join(errors)
        save_history(records, history_path)
        return False, t("err_recycle_partial", moved=moved_count, total=len(safe_paths)) + "\n" + "\n".join(errors), target

    target.cleanup_status = CLEANUP_RECYCLED
    target.cleaned_at = now_str
    save_history(records, history_path)
    return True, t("msg_recycle_success", count=moved_count), target


def run_archive_job(
    config: ArchiverConfig,
    data_paths: AppDataPaths,
    logger: Optional[logging.Logger] = None,
    progress_callback: Optional[Callable[[str], None]] = None,
) -> HistoryRecord:
    """執行一次完整的截圖掃描、去重過濾、日期範圍壓縮、驗證與索引更新（含跨行程鎖定）。"""
    def emit(msg: str, level: str = "info") -> None:
        if logger:
            getattr(logger, level, logger.info)(msg)
        if progress_callback:
            progress_callback(msg)

    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    source_dir = Path(config.source_dir).expanduser()
    output_dir = Path(config.output_dir).expanduser()
    record_id = secrets.token_hex(6)

    job_lock = ArchiveJobLock(data_paths.data_dir)
    if not job_lock.acquire():
        msg = t("msg_job_locked")
        emit(msg, level="warning")
        return HistoryRecord(
            record_id=record_id,
            timestamp=now_str,
            status=STATUS_SKIPPED,
            source_dir=str(source_dir),
            cleanup_status=CLEANUP_NONE,
            error_message=msg,
        )

    try:
        try:
            emit(t("msg_scan_start", path=source_dir))
            config.validate_directories()
            all_files = collect_screenshot_files(
                source_dir=source_dir,
                output_dir=output_dir,
                data_dir=data_paths.data_dir,
                include_subfolders=config.include_subfolders,
            )
        except Exception as exc:
            err_msg = t("err_scan_failed", err=exc)
            emit(err_msg, level="error")
            rec = HistoryRecord(
                record_id=record_id,
                timestamp=now_str,
                status=STATUS_FAILED,
                source_dir=str(source_dir),
                cleanup_status=CLEANUP_NONE,
                error_message=err_msg,
            )
            append_history(rec, data_paths.history_path)
            return rec

        if not all_files:
            emit(t("msg_no_images"))
            rec = HistoryRecord(
                record_id=record_id,
                timestamp=now_str,
                status=STATUS_SKIPPED,
                source_dir=str(source_dir),
                cleanup_status=CLEANUP_NONE,
            )
            append_history(rec, data_paths.history_path)
            return rec

        index = ArchivedIndex.load(data_paths.index_path, history_path=data_paths.history_path)
        files_to_pack: List[Tuple[Path, str, int, int]] = []
        skipped_count = 0
        requeued_count = 0

        for f in all_files:
            try:
                if config.skip_already_archived:
                    already_done, digest, size, mtime_ns, was_requeued = index.check_file(
                        f, output_dir=output_dir
                    )
                    if already_done:
                        skipped_count += 1
                        continue
                    if was_requeued:
                        requeued_count += 1
                    files_to_pack.append((f, digest, size, mtime_ns))
                else:
                    st = f.stat()
                    digest = compute_file_sha256(f)
                    files_to_pack.append((f, digest, st.st_size, st.st_mtime_ns))
            except OSError as exc:
                emit(t("warn_read_file_skipped", name=f.name, err=exc), level="warning")

        if requeued_count > 0:
            emit(t("msg_requeued_detected", count=requeued_count))

        if not files_to_pack:
            emit(t("msg_all_skipped", count=skipped_count))
            if index._dirty:
                index.save(data_paths.index_path)
            rec = HistoryRecord(
                record_id=record_id,
                timestamp=now_str,
                status=STATUS_SKIPPED,
                source_dir=str(source_dir.resolve()),
                skipped_count=skipped_count,
                cleanup_status=CLEANUP_NONE,
            )
            append_history(rec, data_paths.history_path)
            return rec

        packed_info: List[Dict[str, Any]] = []
        mtimes: List[float] = []
        original_bytes = 0
        resolved_source = source_dir.resolve()
        files_only: List[Path] = []

        for f, digest, size, mtime_ns in files_to_pack:
            mtime_sec = mtime_ns / 1_000_000_000
            mtimes.append(mtime_sec)
            original_bytes += size
            files_only.append(f)
            packed_info.append(
                asdict(
                    PackedFileInfo(
                        name=str(f.relative_to(resolved_source)),
                        path=str(f.resolve()),
                        size=size,
                        mtime=datetime.fromtimestamp(mtime_sec).strftime("%Y-%m-%d %H:%M:%S"),
                        sha256=digest,
                    )
                )
            )

        start_date = datetime.fromtimestamp(min(mtimes)).strftime("%Y-%m-%d")
        end_date = datetime.fromtimestamp(max(mtimes)).strftime("%Y-%m-%d")

        output_dir.mkdir(parents=True, exist_ok=True)
        target_zip = build_unique_zip_path(output_dir, start_date, end_date)
        temp_zip = output_dir / f".{target_zip.stem}.{secrets.token_hex(8)}.zip.tmp"

        notes: List[str] = []
        if skipped_count:
            notes.append(t("note_skipped", count=skipped_count))
        if requeued_count:
            notes.append(t("note_requeued", count=requeued_count))
        note_str = t("note_wrap", text=t("note_sep").join(notes)) if notes else ""

        emit(
            t(
                "msg_packing_start",
                count=len(files_only),
                note=note_str,
                start=start_date,
                end=end_date,
                size=format_size(original_bytes),
            )
        )

        try:
            if is_reparse_or_symlink(temp_zip) or is_reparse_or_symlink(target_zip):
                raise PermissionError(t("err_output_reparse"))

            comp_level = max(0, min(9, int(config.compression_level)))
            with zipfile.ZipFile(
                temp_zip,
                mode="x",
                compression=zipfile.ZIP_DEFLATED,
                compresslevel=comp_level,
            ) as zf:
                for file_path in files_only:
                    if is_reparse_or_symlink(file_path):
                        raise PermissionError(t("err_symlink_during_zip", path=file_path))
                    arcname = file_path.relative_to(resolved_source)
                    zf.write(file_path, arcname=arcname)

            with zipfile.ZipFile(temp_zip, mode="r") as zf:
                bad_file = zf.testzip()
                if bad_file is not None:
                    raise zipfile.BadZipFile(t("err_zip_bad_file", name=bad_file))
                if len(zf.namelist()) != len(files_only):
                    raise RuntimeError(
                        t("err_zip_count_mismatch", expected=len(files_only), actual=len(zf.namelist()))
                    )

            os.replace(temp_zip, target_zip)
            zip_bytes = target_zip.stat().st_size
        except Exception as exc:
            if temp_zip.exists() and not is_reparse_or_symlink(temp_zip):
                try:
                    temp_zip.unlink()
                except OSError:
                    pass
            if index._dirty:
                index.save(data_paths.index_path)
            err_msg = t("err_zip_failed", err=exc)
            emit(err_msg, level="error")
            rec = HistoryRecord(
                record_id=record_id,
                timestamp=now_str,
                status=STATUS_FAILED,
                source_dir=str(resolved_source),
                zip_name=target_zip.name,
                zip_path=str(target_zip),
                start_date=start_date,
                end_date=end_date,
                file_count=len(files_only),
                skipped_count=skipped_count,
                requeued_count=requeued_count,
                original_bytes=original_bytes,
                cleanup_status=CLEANUP_NONE,
                error_message=err_msg,
                files=packed_info,
            )
            append_history(rec, data_paths.history_path)
            return rec

        for f, digest, size, mtime_ns in files_to_pack:
            index.mark_archived(
                file_path=f,
                sha256=digest,
                size=size,
                mtime_ns=mtime_ns,
                zip_path=target_zip,
                record_id=record_id,
                archived_at=now_str,
            )
        index.save(data_paths.index_path)

        cleanup_status = CLEANUP_PENDING
        cleanup_errors: List[str] = []
        cleaned_at = ""

        if config.delete_mode == "manual_review":
            cleanup_status = CLEANUP_PENDING
        elif config.delete_mode == "keep":
            cleanup_status = CLEANUP_KEPT
        elif config.delete_mode == "delete":
            deleted = 0
            for file_path in files_only:
                if is_reparse_or_symlink(file_path) or not is_path_within(file_path, resolved_source):
                    cleanup_errors.append(t("err_delete_blocked", name=file_path.name))
                    continue
                try:
                    file_path.unlink()
                    deleted += 1
                except OSError as exc:
                    cleanup_errors.append(t("err_delete_failed", name=file_path.name, err=exc))
            cleanup_status = (
                CLEANUP_DELETED if not cleanup_errors else f"partial_deleted:{deleted}/{len(files_only)}"
            )
            cleaned_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        elif config.delete_mode == "recycle":
            try:
                moved, errs = move_to_recycle_bin_windows(files_only)
                cleanup_errors.extend(errs)
                cleanup_status = (
                    CLEANUP_RECYCLED
                    if not cleanup_errors
                    else f"partial_recycled:{moved}/{len(files_only)}"
                )
                cleaned_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            except Exception as exc:
                cleanup_errors.append(t("err_auto_recycle_failed", err=exc))
                cleanup_status = CLEANUP_PENDING

        saved_bytes = max(0, original_bytes - zip_bytes)
        saved_percent = (saved_bytes / original_bytes * 100.0) if original_bytes > 0 else 0.0

        config.last_run_at = now_str
        config.last_zip_path = str(target_zip)
        config.save(data_paths.config_path)

        rec = HistoryRecord(
            record_id=record_id,
            timestamp=now_str,
            status=STATUS_SUCCESS,
            source_dir=str(resolved_source),
            zip_name=target_zip.name,
            zip_path=str(target_zip),
            start_date=start_date,
            end_date=end_date,
            file_count=len(files_only),
            skipped_count=skipped_count,
            requeued_count=requeued_count,
            original_bytes=original_bytes,
            zip_bytes=zip_bytes,
            saved_bytes=saved_bytes,
            saved_percent=round(saved_percent, 1),
            cleanup_status=cleanup_status,
            cleaned_at=cleaned_at,
            error_message="\n".join(cleanup_errors),
            files=packed_info,
        )
        append_history(rec, data_paths.history_path)

        summary = t(
            "msg_pack_summary",
            zip_name=target_zip.name,
            count=len(files_only),
            note=note_str,
            orig_size=format_size(original_bytes),
            zip_size=format_size(zip_bytes),
            saved_size=format_size(saved_bytes),
            saved_pct=saved_percent,
            cleanup=display_cleanup_status(cleanup_status),
        )
        emit(summary)
        if cleanup_errors:
            emit(t("warn_cleanup_partial", details="; ".join(cleanup_errors)), level="warning")
        return rec
    finally:
        job_lock.release()


def compute_next_run_time(config: ArchiverConfig, now: Optional[datetime] = None) -> datetime:
    now = now or datetime.now()
    if config.schedule_mode == "daily":
        try:
            clean_time = validate_time_hhmm(config.daily_time)
            hour, minute = map(int, clean_time.split(":"))
        except ValueError:
            hour, minute = 23, 0
        target = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
        if target <= now:
            target += timedelta(days=1)
        return target

    value = max(1, int(config.interval_value))
    if config.interval_unit == "minutes":
        return now + timedelta(minutes=value)
    if config.interval_unit == "hours":
        return now + timedelta(hours=value)
    return now + timedelta(days=value)


def _sanitize_cli_path_arg(path: Path) -> str:
    """驗證並正規化要放入工作排程器指令列的路徑（嚴格阻擋特殊字元與根目錄）。"""
    resolved_str = str(path.resolve())
    if any(ch in UNSAFE_CLI_CHARS for ch in resolved_str):
        raise ValueError(t("err_cli_unsafe_chars"))
    if len(resolved_str) > 3 and resolved_str.endswith("\\"):
        resolved_str = resolved_str.rstrip("\\")
    elif len(resolved_str) == 3 and resolved_str.endswith(":\\"):
        raise ValueError(t("err_cli_root_dir"))
    return resolved_str


def get_task_command(data_dir: Path) -> str:
    data_dir_str = _sanitize_cli_path_arg(data_dir)
    if getattr(sys, "frozen", False):
        exe_str = _sanitize_cli_path_arg(Path(sys.executable))
        full_cmd = f'"{exe_str}" --run-once --data-dir "{data_dir_str}"'
        short_cmd = f'"{exe_str}" --run-once'
        return full_cmd if len(full_cmd) <= 260 else short_cmd

    exe = Path(sys.executable)
    if sys.platform == "win32" and exe.name.lower() == "python.exe":
        pythonw = exe.with_name("pythonw.exe")
        if pythonw.exists() and not is_reparse_or_symlink(pythonw):
            exe = pythonw
    exe_str = _sanitize_cli_path_arg(exe)
    script_str = _sanitize_cli_path_arg(Path(__file__))
    full_cmd = f'"{exe_str}" "{script_str}" --run-once --data-dir "{data_dir_str}"'
    short_cmd = f'"{exe_str}" "{script_str}" --run-once'
    return full_cmd if len(full_cmd) <= 260 else short_cmd


def build_schtasks_args(config: ArchiverConfig, data_dir: Path) -> List[str]:
    schtasks_exe = get_windows_system_exe("schtasks.exe", "System32")
    task_cmd = get_task_command(data_dir)
    cmd = [schtasks_exe, "/Create", "/F", "/TN", TASK_NAME, "/TR", task_cmd]

    if config.schedule_mode == "daily":
        time_str = validate_time_hhmm(config.daily_time)
        cmd.extend(["/SC", "DAILY", "/ST", time_str])
    else:
        val = max(1, int(config.interval_value))
        if config.interval_unit == "minutes":
            if val > 1439:
                raise ValueError(t("err_interval_min_max"))
            cmd.extend(["/SC", "MINUTE", "/MO", str(val)])
        elif config.interval_unit == "hours":
            if val > 23:
                raise ValueError(t("err_interval_hour_max"))
            cmd.extend(["/SC", "HOURLY", "/MO", str(val)])
        elif config.interval_unit == "days":
            if val > 365:
                raise ValueError(t("err_interval_day_max"))
            time_str = validate_time_hhmm(config.daily_time or "23:00")
            cmd.extend(["/SC", "DAILY", "/MO", str(val), "/ST", time_str])
        else:
            raise ValueError(t("err_interval_unit_invalid"))
    return cmd


def _subprocess_no_window_kwargs() -> Dict[str, Any]:
    if sys.platform == "win32":
        return {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)}
    return {}


def register_windows_task(config: ArchiverConfig, data_dir: Path) -> Tuple[bool, str]:
    if sys.platform != "win32":
        return False, t("err_task_win_only")
    try:
        cmd = build_schtasks_args(config, data_dir)
    except (ValueError, FileNotFoundError) as exc:
        return False, str(exc)

    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        check=False,
        shell=False,
        **_subprocess_no_window_kwargs(),
    )
    if proc.returncode == 0:
        return True, t("msg_task_registered", task=TASK_NAME)
    err = (proc.stderr or proc.stdout).strip()
    return False, t("err_task_register_failed", err=err)


def remove_windows_task() -> Tuple[bool, str]:
    if sys.platform != "win32":
        return False, t("err_win_only_feature")
    try:
        schtasks_exe = get_windows_system_exe("schtasks.exe", "System32")
    except FileNotFoundError as exc:
        return False, str(exc)

    proc = subprocess.run(
        [schtasks_exe, "/Delete", "/F", "/TN", TASK_NAME],
        capture_output=True,
        text=True,
        check=False,
        shell=False,
        **_subprocess_no_window_kwargs(),
    )
    if proc.returncode == 0:
        return True, t("msg_task_removed", task=TASK_NAME)
    err = (proc.stderr or proc.stdout).strip()
    return False, t("err_task_remove_failed", err=err)


def open_zip_in_file_explorer(zip_path: Path) -> None:
    if not zip_path.exists() or is_reparse_or_symlink(zip_path) or zip_path.suffix.lower() != ".zip":
        raise ValueError(t("err_open_zip_blocked", path=zip_path))
    resolved = zip_path.resolve()
    if sys.platform == "win32":
        explorer_exe = get_windows_system_exe("explorer.exe", "")
        resolved_str = str(resolved)
        if "," in resolved_str:
            subprocess.Popen([explorer_exe, str(resolved.parent)], shell=False)
        else:
            subprocess.Popen([explorer_exe, f"/select,{resolved_str}"], shell=False)
    elif sys.platform == "darwin":
        subprocess.Popen(["/usr/bin/open", "-R", str(resolved)], shell=False)
    else:
        subprocess.Popen(["xdg-open", str(resolved.parent)], shell=False)


def open_folder_in_explorer(folder_path: Path) -> None:
    if not folder_path.exists() or not folder_path.is_dir() or is_reparse_or_symlink(folder_path):
        raise ValueError(t("err_open_folder_invalid", path=folder_path))
    resolved = folder_path.resolve()
    if sys.platform == "win32":
        explorer_exe = get_windows_system_exe("explorer.exe", "")
        subprocess.Popen([explorer_exe, str(resolved)], shell=False)
    elif sys.platform == "darwin":
        subprocess.Popen(["/usr/bin/open", str(resolved)], shell=False)
    else:
        subprocess.Popen(["xdg-open", str(resolved)], shell=False)


# ============================================================
# 圖形介面（Tkinter）
# ============================================================

def _run_gui_once(
    initial_data_dir: Optional[Path] = None,
    cli_lang: Optional[str] = None,
) -> bool:
    """啟動主視窗；若使用者切換語系則回傳 True 以即時重載介面。"""
    import tkinter as tk
    from tkinter import filedialog, messagebox, scrolledtext, ttk

    data_paths = AppDataPaths(initial_data_dir or load_saved_data_dir())
    data_paths.migrate_legacy_v2_files_if_needed()
    logger = setup_logger(data_paths.log_path)
    config = ArchiverConfig.load(data_paths.config_path)

    # 決定本次開啟介面所使用的語系：命令列覆寫 > 設定檔 > 自動偵測系統語系
    effective_lang = set_active_language(cli_lang if cli_lang else config.language)
    detected_os_lang = detect_system_language()
    ui_bold_font = ("Microsoft JhengHei UI", 9, "bold") if effective_lang == "zh_TW" else ("Segoe UI", 9, "bold")

    restart_requested = False

    root = tk.Tk()
    root.title(t("app_title"))
    root.geometry("1000x790")
    root.minsize(920, 700)
    style = ttk.Style()
    if "vista" in style.theme_names():
        style.theme_use("vista")
    elif "clam" in style.theme_names():
        style.theme_use("clam")

    source_var = tk.StringVar(value=config.source_dir)
    output_var = tk.StringVar(value=config.output_dir)
    data_dir_var = tk.StringVar(value=str(data_paths.data_dir))
    schedule_mode_var = tk.StringVar(value=config.schedule_mode)
    daily_time_var = tk.StringVar(value=config.daily_time)
    interval_val_var = tk.StringVar(value=str(config.interval_value))
    delete_mode_var = tk.StringVar(value=config.delete_mode)
    include_sub_var = tk.BooleanVar(value=config.include_subfolders)
    skip_archived_var = tk.BooleanVar(value=config.skip_already_archived)
    status_var = tk.StringVar(value=t("status_idle"))

    unit_display_map = {
        "minutes": t("unit_minutes"),
        "hours": t("unit_hours"),
        "days": t("unit_days"),
    }
    unit_reverse_map = {v: k for k, v in unit_display_map.items()}
    interval_unit_display = tk.StringVar(
        value=unit_display_map.get(config.interval_unit, t("unit_days"))
    )

    lang_display_map = {
        "auto": t("lang_opt_auto"),
        "zh_TW": t("lang_opt_zh_TW"),
        "en": t("lang_opt_en"),
    }
    lang_reverse_map = {v: k for k, v in lang_display_map.items()}
    initial_lang_choice = cli_lang if (cli_lang in VALID_LANGUAGES) else config.language
    lang_choice_display = tk.StringVar(
        value=lang_display_map.get(initial_lang_choice, t("lang_opt_auto"))
    )

    scheduler_stop_event = threading.Event()
    scheduler_running = False
    is_archiving = False
    history_records: List[HistoryRecord] = []

    
    # 右下角創作者署名（先 pack side="bottom"，縮放視窗時才不會被擠出畫面）
    footer_frame = ttk.Frame(root)
    footer_frame.pack(side="bottom", fill="x", padx=12, pady=(0, 6))
    ui_footer_font = (
        ("Microsoft JhengHei UI", 8) if effective_lang == "zh_TW" else ("Segoe UI", 8)
    )
    ttk.Label(
        footer_frame,
        text=t("footer_author"),
        foreground="#777777",
        font=ui_footer_font,
    ).pack(side="right")

    notebook = ttk.Notebook(root)
    notebook.pack(fill="both", expand=True, padx=10, pady=(10, 2))

    tab_settings = ttk.Frame(notebook, padding=12)
    tab_history = ttk.Frame(notebook, padding=12)
    notebook.add(tab_settings, text=t("tab_settings"))
    notebook.add(tab_history, text=t("tab_history"))

    def append_log(message: str) -> None:
        timestamp = datetime.now().strftime("%H:%M:%S")

        def _insert() -> None:
            if not root.winfo_exists():
                return
            log_box.configure(state="normal")
            log_box.insert("end", f"[{timestamp}] {message}\n")
            log_box.see("end")
            log_box.configure(state="disabled")

        root.after(0, _insert)

    def apply_data_dir_if_changed() -> bool:
        nonlocal data_paths, logger
        raw_dir = data_dir_var.get().strip()
        if not raw_dir:
            raise ValueError(t("err_data_dir_empty"))
        target = Path(raw_dir).expanduser()
        assert_safe_work_dir(target, t("label_data_dir"))
        if target.exists() and target.resolve() == data_paths.data_dir:
            return False

        new_paths = switch_data_dir(data_paths, target)
        data_paths = new_paths
        data_dir_var.set(str(data_paths.data_dir))
        logger = setup_logger(data_paths.log_path)
        append_log(t("msg_data_dir_switched", path=data_paths.data_dir))
        return True

    def collect_config_from_ui() -> ArchiverConfig:
        try:
            interval_val = max(1, int(interval_val_var.get().strip()))
        except ValueError:
            raise ValueError(t("err_interval_positive_int"))

        daily_time = validate_time_hhmm(daily_time_var.get())

        cfg = ArchiverConfig(
            source_dir=source_var.get().strip(),
            output_dir=output_var.get().strip(),
            schedule_mode=schedule_mode_var.get(),
            daily_time=daily_time,
            interval_value=interval_val,
            interval_unit=unit_reverse_map.get(interval_unit_display.get(), "days"),
            delete_mode=delete_mode_var.get(),
            include_subfolders=include_sub_var.get(),
            skip_already_archived=skip_archived_var.get(),
            compression_level=config.compression_level,
            language=lang_reverse_map.get(lang_choice_display.get(), "auto"),
            last_run_at=config.last_run_at,
            last_zip_path=config.last_zip_path,
        )
        cfg.validate_directories()
        return cfg

    def save_settings(silent: bool = False) -> Optional[ArchiverConfig]:
        nonlocal config, restart_requested
        try:
            dir_changed = apply_data_dir_if_changed()
            new_cfg = collect_config_from_ui()
            new_cfg.save(data_paths.config_path)
            config = new_cfg

            new_effective_lang = resolve_language(new_cfg.language)
            if not silent and new_effective_lang != effective_lang:
                set_active_language(new_effective_lang)
                restart_requested = True
                scheduler_stop_event.set()
                root.destroy()
                return config

            if dir_changed:
                refresh_history_table()
            if not silent:
                append_log(t("msg_settings_saved", path=data_paths.config_path))
            return config
        except Exception as exc:
            messagebox.showerror(t("dlg_settings_error"), str(exc))
            return None

    def browse_source() -> None:
        chosen = filedialog.askdirectory(initialdir=source_var.get() or str(Path.home()))
        if chosen:
            source_var.set(chosen)
            if not output_var.get().strip():
                output_var.set(str(Path(chosen) / "Archived_Zips"))

    def browse_output() -> None:
        chosen = filedialog.askdirectory(initialdir=output_var.get() or str(Path.home()))
        if chosen:
            output_var.set(chosen)

    def browse_data_dir() -> None:
        chosen = filedialog.askdirectory(
            title=t("dlg_browse_data_dir"),
            initialdir=data_dir_var.get() or str(get_app_dir()),
        )
        if chosen:
            data_dir_var.set(chosen)

    def open_data_dir() -> None:
        try:
            apply_data_dir_if_changed()
            open_folder_in_explorer(data_paths.data_dir)
        except Exception as exc:
            messagebox.showwarning(t("dlg_cannot_open"), str(exc))

    # ================= 分頁 1：排程與設定 =================
    folder_frame = ttk.LabelFrame(tab_settings, text=t("frame_folders"), padding=10)
    folder_frame.pack(fill="x", pady=(0, 10))
    folder_frame.columnconfigure(1, weight=1)

    ttk.Label(folder_frame, text=t("lbl_source_dir")).grid(row=0, column=0, sticky="w", pady=4)
    ttk.Entry(folder_frame, textvariable=source_var).grid(row=0, column=1, sticky="ew", padx=6, pady=4)
    ttk.Button(folder_frame, text=t("btn_browse"), command=browse_source).grid(row=0, column=2, pady=4, sticky="ew")

    ttk.Label(folder_frame, text=t("lbl_output_dir")).grid(row=1, column=0, sticky="w", pady=4)
    ttk.Entry(folder_frame, textvariable=output_var).grid(row=1, column=1, sticky="ew", padx=6, pady=4)
    ttk.Button(folder_frame, text=t("btn_browse"), command=browse_output).grid(row=1, column=2, pady=4, sticky="ew")

    ttk.Label(folder_frame, text=t("lbl_data_dir")).grid(row=2, column=0, sticky="w", pady=4)
    ttk.Entry(folder_frame, textvariable=data_dir_var).grid(row=2, column=1, sticky="ew", padx=6, pady=4)
    data_btn_group = ttk.Frame(folder_frame)
    data_btn_group.grid(row=2, column=2, pady=4, sticky="ew")
    ttk.Button(data_btn_group, text=t("btn_browse_or_new"), command=browse_data_dir).pack(side="left", padx=(0, 4))
    ttk.Button(data_btn_group, text=t("btn_open_folder"), command=open_data_dir).pack(side="left")

    ttk.Label(
        folder_frame,
        text=t("hint_data_dir"),
        foreground="#555555",
    ).grid(row=3, column=1, columnspan=2, sticky="w", padx=6, pady=(0, 4))

    ttk.Label(folder_frame, text=t("lbl_language")).grid(row=4, column=0, sticky="w", pady=4)
    lang_row = ttk.Frame(folder_frame)
    lang_row.grid(row=4, column=1, columnspan=2, sticky="ew", padx=6, pady=4)
    ttk.Combobox(
        lang_row,
        textvariable=lang_choice_display,
        values=[lang_display_map["auto"], lang_display_map["zh_TW"], lang_display_map["en"]],
        state="readonly",
        width=32,
    ).pack(side="left", anchor="center")
    detected_zh = TRANSLATIONS["zh_TW"][f"lang_name_{detected_os_lang}"]
    detected_en = TRANSLATIONS["en"][f"lang_name_{detected_os_lang}"]
    ttk.Label(
        lang_row,
        text=t("lang_auto_hint", detected_zh=detected_zh, detected_en=detected_en),
        foreground="#555555",
        justify="left",
    ).pack(side="left", padx=(8, 0))

    ttk.Checkbutton(
        folder_frame,
        text=t("chk_skip_archived"),
        variable=skip_archived_var,
    ).grid(row=5, column=1, columnspan=2, sticky="w", padx=6, pady=2)

    ttk.Checkbutton(
        folder_frame,
        text=t("chk_include_sub"),
        variable=include_sub_var,
    ).grid(row=6, column=1, columnspan=2, sticky="w", padx=6, pady=2)

    sched_frame = ttk.LabelFrame(tab_settings, text=t("frame_schedule"), padding=10)
    sched_frame.pack(fill="x", pady=(0, 10))

    daily_row = ttk.Frame(sched_frame)
    daily_row.pack(fill="x", pady=3)
    ttk.Radiobutton(
        daily_row, text=t("rad_daily"),
        variable=schedule_mode_var, value="daily",
    ).pack(side="left")
    ttk.Entry(daily_row, textvariable=daily_time_var, width=8).pack(side="left", padx=6)
    ttk.Label(daily_row, text=t("hint_daily_time")).pack(side="left")

    interval_row = ttk.Frame(sched_frame)
    interval_row.pack(fill="x", pady=3)
    ttk.Radiobutton(
        interval_row, text=t("rad_interval"),
        variable=schedule_mode_var, value="interval",
    ).pack(side="left")
    ttk.Entry(interval_row, textvariable=interval_val_var, width=6).pack(side="left", padx=6)
    ttk.Combobox(
        interval_row,
        textvariable=interval_unit_display,
        values=[t("unit_minutes"), t("unit_hours"), t("unit_days")],
        state="readonly",
        width=10,
    ).pack(side="left")
    ttk.Label(interval_row, text=t("lbl_interval_suffix")).pack(side="left")

    cleanup_frame = ttk.LabelFrame(tab_settings, text=t("frame_cleanup"), padding=10)
    cleanup_frame.pack(fill="x", pady=(0, 10))

    ttk.Radiobutton(
        cleanup_frame,
        text=t("rad_manual_review"),
        variable=delete_mode_var,
        value="manual_review",
    ).pack(anchor="w", pady=2)
    ttk.Radiobutton(
        cleanup_frame,
        text=t("rad_recycle"),
        variable=delete_mode_var,
        value="recycle",
    ).pack(anchor="w", pady=2)
    ttk.Radiobutton(
        cleanup_frame,
        text=t("rad_delete"),
        variable=delete_mode_var,
        value="delete",
    ).pack(anchor="w", pady=2)
    ttk.Radiobutton(
        cleanup_frame,
        text=t("rad_keep"),
        variable=delete_mode_var,
        value="keep",
    ).pack(anchor="w", pady=2)

    btn_frame = ttk.Frame(tab_settings)
    btn_frame.pack(fill="x", pady=(0, 8))

    def run_now_async() -> None:
        nonlocal is_archiving
        if is_archiving:
            append_log(t("msg_archiving_busy"))
            return
        cfg = save_settings(silent=True)
        if not cfg:
            return

        is_archiving = True
        btn_run_now.configure(state="disabled")
        current_paths = data_paths

        def worker() -> None:
            nonlocal is_archiving
            try:
                rec = run_archive_job(
                    cfg,
                    data_paths=current_paths,
                    logger=logger,
                    progress_callback=append_log,
                )
                root.after(0, lambda r=rec: on_archive_finished(r))
            finally:
                is_archiving = False
                root.after(0, lambda: btn_run_now.configure(state="normal") if root.winfo_exists() else None)

        threading.Thread(target=worker, daemon=True).start()

    def on_archive_finished(rec: HistoryRecord) -> None:
        if not root.winfo_exists():
            return
        refresh_history_table(select_id=rec.record_id)
        norm_st = normalize_status(rec.status)
        if norm_st == STATUS_FAILED:
            notebook.select(tab_history)
            messagebox.showerror(t("dlg_archive_error"), rec.error_message)
        elif norm_st == STATUS_SUCCESS:
            notebook.select(tab_history)

    def toggle_in_app_scheduler() -> None:
        nonlocal scheduler_running
        if scheduler_running:
            scheduler_stop_event.set()
            scheduler_running = False
            btn_scheduler.configure(text=t("btn_start_scheduler"))
            status_var.set(t("status_stopped"))
            append_log(t("msg_scheduler_stopped"))
            return

        cfg = save_settings(silent=True)
        if not cfg:
            return

        scheduler_stop_event.clear()
        scheduler_running = True
        btn_scheduler.configure(text=t("btn_stop_scheduler"))
        append_log(t("msg_scheduler_started"))

        def loop() -> None:
            nonlocal scheduler_running
            next_run = compute_next_run_time(cfg)
            while not scheduler_stop_event.is_set():
                remaining = (next_run - datetime.now()).total_seconds()
                if remaining <= 0:
                    latest_cfg = ArchiverConfig.load(data_paths.config_path)
                    rec = run_archive_job(
                        latest_cfg,
                        data_paths=data_paths,
                        logger=logger,
                        progress_callback=append_log,
                    )
                    root.after(0, lambda r=rec: refresh_history_table(select_id=r.record_id) if root.winfo_exists() else None)
                    next_run = compute_next_run_time(ArchiverConfig.load(data_paths.config_path))
                    continue

                hrs, rem = divmod(int(remaining), 3600)
                mins, secs = divmod(rem, 60)
                root.after(
                    0,
                    lambda tm=next_run.strftime("%Y-%m-%d %H:%M:%S"), h=hrs, m=mins, s=secs: (
                        status_var.set(t("status_monitoring", time=tm, h=h, m=m, s=s))
                        if root.winfo_exists() else None
                    ),
                )
                scheduler_stop_event.wait(1.0)
            scheduler_running = False

        threading.Thread(target=loop, daemon=True).start()

    def on_register_windows_task() -> None:
        cfg = save_settings(silent=True)
        if not cfg:
            return
        ok, msg = register_windows_task(cfg, data_paths.data_dir)
        append_log(msg)
        (messagebox.showinfo if ok else messagebox.showwarning)(t("dlg_bg_task"), msg)

    def on_remove_windows_task() -> None:
        ok, msg = remove_windows_task()
        append_log(msg)
        (messagebox.showinfo if ok else messagebox.showwarning)(t("dlg_bg_task"), msg)

    btn_run_now = ttk.Button(btn_frame, text=t("btn_run_now"), command=run_now_async)
    btn_run_now.pack(side="left", padx=(0, 6))
    btn_scheduler = ttk.Button(btn_frame, text=t("btn_start_scheduler"), command=toggle_in_app_scheduler)
    btn_scheduler.pack(side="left", padx=6)
    ttk.Button(btn_frame, text=t("btn_save_settings"), command=save_settings).pack(side="left", padx=6)

    win_task_frame = ttk.Frame(tab_settings)
    win_task_frame.pack(fill="x", pady=(0, 8))
    ttk.Button(
        win_task_frame,
        text=t("btn_register_task"),
        command=on_register_windows_task,
    ).pack(side="left", padx=(0, 6))
    ttk.Button(
        win_task_frame,
        text=t("btn_remove_task"),
        command=on_remove_windows_task,
    ).pack(side="left", padx=6)

    ttk.Label(tab_settings, textvariable=status_var, foreground="#1a5fb4").pack(anchor="w", pady=(0, 6))

    log_frame = ttk.LabelFrame(tab_settings, text=t("frame_log"), padding=8)
    log_frame.pack(fill="both", expand=True)
    log_box = scrolledtext.ScrolledText(log_frame, height=8, state="disabled", font=("Consolas", 9))
    log_box.pack(fill="both", expand=True)

    # ================= 分頁 2：打包紀錄、統計與審核清理 =================
    top_bar = ttk.Frame(tab_history)
    top_bar.pack(fill="x", pady=(0, 6))
    overall_stats_var = tk.StringVar(value=t("stats_empty"))
    ttk.Label(top_bar, textvariable=overall_stats_var, font=ui_bold_font).pack(side="left")

    def on_reset_dedup_index() -> None:
        idx = ArchivedIndex.load(data_paths.index_path)
        if idx.total_tracked == 0:
            messagebox.showinfo(t("dlg_dedup_index"), t("msg_dedup_empty"))
            return
        confirmed = messagebox.askyesno(
            t("dlg_reset_dedup"),
            t("msg_reset_dedup_confirm", count=idx.total_tracked),
        )
        if not confirmed:
            return
        idx.clear(data_paths.index_path)
        append_log(t("msg_dedup_cleared"))
        refresh_history_table()
        messagebox.showinfo(t("dlg_done"), t("msg_dedup_reset_done"))

    ttk.Button(top_bar, text=t("btn_refresh_history"), command=lambda: refresh_history_table()).pack(side="right", padx=(6, 0))
    ttk.Button(top_bar, text=t("btn_reset_dedup"), command=on_reset_dedup_index).pack(side="right")

    cols = ("timestamp", "status", "zip_name", "date_range", "count", "saved", "cleanup")
    history_tree = ttk.Treeview(tab_history, columns=cols, show="headings", height=8)
    history_tree.heading("timestamp", text=t("col_timestamp"))
    history_tree.heading("status", text=t("col_status"))
    history_tree.heading("zip_name", text=t("col_zip_name"))
    history_tree.heading("date_range", text=t("col_date_range"))
    history_tree.heading("count", text=t("col_count"))
    history_tree.heading("saved", text=t("col_saved"))
    history_tree.heading("cleanup", text=t("col_cleanup"))

    history_tree.column("timestamp", width=130, anchor="center")
    history_tree.column("status", width=65, anchor="center")
    history_tree.column("zip_name", width=185, anchor="w")
    history_tree.column("date_range", width=155, anchor="center")
    history_tree.column("count", width=65, anchor="e")
    history_tree.column("saved", width=120, anchor="e")
    history_tree.column("cleanup", width=140, anchor="center")

    history_tree.tag_configure("failed", foreground="#c01c28")
    history_tree.tag_configure("pending", foreground="#1a5fb4")
    history_tree.tag_configure("done", foreground="#26a269")

    tree_scroll = ttk.Scrollbar(tab_history, orient="vertical", command=history_tree.yview)
    history_tree.configure(yscrollcommand=tree_scroll.set)

    tree_container = ttk.Frame(tab_history)
    tree_container.pack(fill="x", pady=(0, 8))
    history_tree.pack(in_=tree_container, side="left", fill="x", expand=True)
    tree_scroll.pack(in_=tree_container, side="right", fill="y")

    error_banner_var = tk.StringVar(value="")
    error_label = tk.Label(
        tab_history,
        textvariable=error_banner_var,
        fg="#a51d2d",
        bg="#fde8e8",
        anchor="w",
        justify="left",
        padx=8,
        pady=6,
        wraplength=900,
    )

    detail_frame = ttk.LabelFrame(tab_history, text=t("frame_detail"), padding=8)
    detail_frame.pack(fill="both", expand=True, pady=(0, 8))

    detail_summary_var = tk.StringVar(value=t("detail_select_prompt"))
    ttk.Label(detail_frame, textvariable=detail_summary_var, wraplength=900, justify="left").pack(
        anchor="w", pady=(0, 6)
    )

    file_cols = ("name", "mtime", "size", "exists")
    file_tree = ttk.Treeview(detail_frame, columns=file_cols, show="headings", height=9)
    file_tree.heading("name", text=t("col_file_name"))
    file_tree.heading("mtime", text=t("col_file_mtime"))
    file_tree.heading("size", text=t("col_file_size"))
    file_tree.heading("exists", text=t("col_file_exists"))

    file_tree.column("name", width=370, anchor="w")
    file_tree.column("mtime", width=155, anchor="center")
    file_tree.column("size", width=100, anchor="e")
    file_tree.column("exists", width=145, anchor="center")

    file_scroll = ttk.Scrollbar(detail_frame, orient="vertical", command=file_tree.yview)
    file_tree.configure(yscrollcommand=file_scroll.set)
    file_tree.pack(side="left", fill="both", expand=True)
    file_scroll.pack(side="right", fill="y")

    action_bar = ttk.Frame(tab_history)
    action_bar.pack(fill="x")

    def get_selected_record() -> Optional[HistoryRecord]:
        sel = history_tree.selection()
        if not sel:
            return None
        rid = sel[0]
        return next((r for r in history_records if r.record_id == rid), None)

    def on_open_zip_folder() -> None:
        rec = get_selected_record()
        if not rec or not rec.zip_path:
            messagebox.showinfo(t("dlg_info"), t("msg_no_zip_for_record"))
            return
        try:
            open_zip_in_file_explorer(Path(rec.zip_path))
        except Exception as exc:
            messagebox.showwarning(t("dlg_cannot_open"), str(exc))

    def on_verify_selected_zip() -> None:
        rec = get_selected_record()
        if not rec or not rec.zip_path:
            messagebox.showinfo(t("dlg_info"), t("msg_select_zip_record"))
            return
        ok, msg = verify_zip_integrity(Path(rec.zip_path), expected_count=rec.file_count)
        (messagebox.showinfo if ok else messagebox.showerror)(t("dlg_zip_verify"), msg)

    def on_confirm_recycle() -> None:
        rec = get_selected_record()
        if not rec:
            messagebox.showinfo(t("dlg_info"), t("msg_select_record_first"))
            return
        if normalize_status(rec.status) != STATUS_SUCCESS:
            messagebox.showwarning(t("dlg_cannot_cleanup"), t("err_cleanup_success_only"))
            return

        allowed_source = Path(rec.source_dir).expanduser()
        safe_files, rejected = validate_cleanup_targets(rec.files, allowed_source, verify_sha256=True)
        if rejected:
            messagebox.showerror(
                t("dlg_security_blocked"),
                t("msg_cleanup_rejected_gui", details="\n".join(rejected)),
            )
            return
        if not safe_files:
            messagebox.showinfo(t("dlg_no_files_to_cleanup"), t("msg_no_files_to_cleanup"))
            refresh_history_table(select_id=rec.record_id)
            return

        total_bytes = sum(p.stat().st_size for p in safe_files)
        confirmed = messagebox.askyesno(
            t("dlg_confirm_recycle"),
            t(
                "msg_confirm_recycle",
                zip_name=rec.zip_name,
                source=allowed_source,
                count=len(safe_files),
                size=format_size(total_bytes),
            ),
        )
        if not confirmed:
            return

        ok, msg, _ = recycle_record_files(rec.record_id, history_path=data_paths.history_path)
        append_log(msg)
        refresh_history_table(select_id=rec.record_id)
        (messagebox.showinfo if ok else messagebox.showerror)(t("dlg_cleanup_result"), msg)

    btn_recycle_selected = ttk.Button(
        action_bar,
        text=t("btn_recycle_default"),
        command=on_confirm_recycle,
    )
    btn_recycle_selected.pack(side="left", padx=(0, 8))
    ttk.Button(action_bar, text=t("btn_open_zip_folder"), command=on_open_zip_folder).pack(
        side="left", padx=4
    )
    ttk.Button(action_bar, text=t("btn_verify_zip"), command=on_verify_selected_zip).pack(
        side="left", padx=4
    )

    def show_record_details(_event: Any = None) -> None:
        rec = get_selected_record()
        for row in file_tree.get_children():
            file_tree.delete(row)

        if rec is None:
            error_label.pack_forget()
            detail_summary_var.set(t("detail_select_prompt"))
            btn_recycle_selected.configure(state="disabled")
            return

        if rec.error_message:
            error_banner_var.set(t("banner_warning", msg=rec.error_message))
            error_label.pack(fill="x", pady=(0, 8), before=detail_frame)
        else:
            error_label.pack_forget()

        extra_parts: List[str] = []
        if rec.skipped_count:
            extra_parts.append(t("detail_extra_skipped", count=rec.skipped_count))
        if rec.requeued_count:
            extra_parts.append(t("detail_extra_requeued", count=rec.requeued_count))
        sep = "｜" if effective_lang == "zh_TW" else " | "
        extra_text = (sep + sep.join(extra_parts)) if extra_parts else ""

        norm_st = normalize_status(rec.status)
        if norm_st == STATUS_SUCCESS:
            cleaned_suffix = (
                f"（{rec.cleaned_at}）" if effective_lang == "zh_TW" else f" ({rec.cleaned_at})"
            ) if rec.cleaned_at else ""
            detail_summary_var.set(
                t(
                    "detail_success",
                    zip_path=rec.zip_path,
                    start=rec.start_date,
                    end=rec.end_date,
                    count=rec.file_count,
                    extra=extra_text,
                    orig_size=format_size(rec.original_bytes),
                    zip_size=format_size(rec.zip_bytes),
                    saved_size=format_size(rec.saved_bytes),
                    saved_pct=rec.saved_percent,
                    cleanup=display_cleanup_status(rec.cleanup_status),
                    cleaned_at=cleaned_suffix,
                )
            )
        elif norm_st == STATUS_FAILED:
            detail_summary_var.set(t("detail_failed", timestamp=rec.timestamp, source=rec.source_dir))
        else:
            if rec.skipped_count > 0:
                detail_summary_var.set(
                    t("detail_skipped_dedup", timestamp=rec.timestamp, source=rec.source_dir, count=rec.skipped_count)
                )
            else:
                detail_summary_var.set(
                    t("detail_skipped_empty", timestamp=rec.timestamp, source=rec.source_dir)
                )

        existing_count = 0
        for f in rec.files:
            exists = bool(f.get("path")) and Path(f["path"]).exists() and not is_reparse_or_symlink(Path(f["path"]))
            if exists:
                existing_count += 1
            file_tree.insert(
                "",
                "end",
                values=(
                    f.get("name", ""),
                    f.get("mtime", ""),
                    format_size(int(f.get("size", 0))),
                    t("file_exists_yes") if exists else t("file_exists_no"),
                ),
            )

        if norm_st == STATUS_SUCCESS and existing_count > 0:
            btn_recycle_selected.configure(
                state="normal",
                text=t("btn_recycle_with_count", count=existing_count),
            )
        else:
            btn_recycle_selected.configure(
                state="disabled",
                text=t("btn_recycle_none"),
            )

    history_tree.bind("<<TreeviewSelect>>", show_record_details)

    def refresh_history_table(select_id: Optional[str] = None) -> None:
        nonlocal history_records
        history_records = load_history(data_paths.history_path)
        idx = ArchivedIndex.load(data_paths.index_path, history_path=data_paths.history_path)
        current_out_dir = Path(output_var.get().strip() or config.output_dir).expanduser()
        pruned = idx.prune_missing_zips(output_dir=current_out_dir)
        if pruned > 0 or idx._dirty:
            idx.save(data_paths.index_path)

        for row in history_tree.get_children():
            history_tree.delete(row)

        total_runs = 0
        total_files = 0
        total_saved = 0
        failed_runs = 0

        for rec in history_records:
            norm_st = normalize_status(rec.status)
            norm_cleanup = normalize_cleanup_status(rec.cleanup_status)
            if norm_st == STATUS_SUCCESS:
                total_runs += 1
                total_files += rec.file_count
                total_saved += rec.saved_bytes
                tag = "pending" if norm_cleanup == CLEANUP_PENDING else "done"
                saved_str = f"{format_size(rec.saved_bytes)} ({rec.saved_percent:.1f}%)"
                range_str = f"{rec.start_date} ~ {rec.end_date}"
            elif norm_st == STATUS_FAILED:
                failed_runs += 1
                tag = "failed"
                saved_str = "—"
                range_str = t("range_error")
            else:
                tag = ""
                saved_str = "—"
                range_str = t("range_skipped", count=rec.skipped_count) if rec.skipped_count else t("range_no_images")

            history_tree.insert(
                "",
                "end",
                iid=rec.record_id,
                values=(
                    rec.timestamp,
                    display_status(rec.status),
                    rec.zip_name or "—",
                    range_str,
                    rec.file_count if rec.file_count else "—",
                    saved_str,
                    display_cleanup_status(rec.cleanup_status),
                ),
                tags=(tag,) if tag else (),
            )

        overall_stats_var.set(
            t(
                "stats_overall",
                runs=total_runs,
                files=total_files,
                tracked=idx.total_tracked,
                saved=format_size(total_saved),
                failed=failed_runs,
            )
        )

        if select_id and history_tree.exists(select_id):
            history_tree.selection_set(select_id)
            history_tree.see(select_id)
        elif history_records:
            first_id = history_records[0].record_id
            history_tree.selection_set(first_id)
        show_record_details()

    append_log(
        t("msg_app_ready", lang=t(f"lang_name_{effective_lang}"), path=data_paths.data_dir)
    )
    refresh_history_table()

    def on_close() -> None:
        scheduler_stop_event.set()
        root.destroy()

    root.protocol("WM_DELETE_WINDOW", on_close)
    root.mainloop()
    return restart_requested


def launch_gui(initial_data_dir: Optional[Path] = None, cli_lang: Optional[str] = None) -> None:
    active_cli_lang = cli_lang
    while True:
        should_restart = _run_gui_once(initial_data_dir=initial_data_dir, cli_lang=active_cli_lang)
        if not should_restart:
            break
        active_cli_lang = None


def main() -> int:
    # 預先偵測 --lang，讓 --help 說明也能對應正確語系
    pre_parser = argparse.ArgumentParser(add_help=False)
    pre_parser.add_argument("--lang", choices=["auto", "zh_TW", "en"], default=None)
    pre_args, _ = pre_parser.parse_known_args()
    if pre_args.lang:
        set_active_language(pre_args.lang)

    parser = argparse.ArgumentParser(description=t("cli_desc"))
    parser.add_argument(
        "--run-once",
        action="store_true",
        help=t("cli_help_run_once"),
    )
    parser.add_argument(
        "--data-dir",
        type=str,
        default="",
        help=t("cli_help_data_dir"),
    )
    parser.add_argument(
        "--lang",
        type=str,
        choices=["auto", "zh_TW", "en"],
        default=None,
        help=t("cli_help_lang"),
    )
    args = parser.parse_args()

    custom_dir = Path(args.data_dir).expanduser() if args.data_dir.strip() else None

    if args.run_once:
        data_paths = AppDataPaths(custom_dir or load_saved_data_dir())
        data_paths.migrate_legacy_v2_files_if_needed()
        cfg = ArchiverConfig.load(data_paths.config_path)
        set_active_language(args.lang if args.lang else cfg.language)
        logger = setup_logger(data_paths.log_path)
        rec = run_archive_job(cfg, data_paths=data_paths, logger=logger)
        norm_st = normalize_status(rec.status)
        if norm_st == STATUS_FAILED:
            safe_print(t("cli_out_error", msg=rec.error_message), error=True)
            return 1
        if norm_st == STATUS_SKIPPED:
            if rec.error_message:
                safe_print(t("cli_out_skipped_msg", msg=rec.error_message))
            else:
                safe_print(t("cli_out_skipped_dedup", count=rec.skipped_count))
        else:
            safe_print(
                t(
                    "cli_out_success",
                    zip_name=rec.zip_name,
                    count=rec.file_count,
                    skipped=rec.skipped_count,
                    requeued=rec.requeued_count,
                )
            )
        return 0

    launch_gui(initial_data_dir=custom_dir, cli_lang=args.lang)
    return 0


if __name__ == "__main__":
    sys.exit(main())