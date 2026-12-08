#!/usr/bin/env python3
"""
截圖自動壓縮歸檔工具 (Screenshot Auto Archiver) v2.1 (資安強化版)
==================================================================
功能與資安特色：
1. 100% 僅使用 Python 標準函式庫，零網路連線、零第三方執行期相依套件、零遙測上傳。
2. 支援「每天定時」或「自訂間隔（分鐘 / 小時 / 天）」自動將截圖原檔壓縮成 ZIP。
3. 依該批截圖實際「最早日期」到「最晚日期」命名 ZIP（例如：2026-12-01_to_2026-12-08.zip）。
4. 每次執行皆記錄打包內容清單、統計數據與完整錯誤訊息；支援先保留原檔，確認沒問題再一鍵移至資源回收桶。
5. 資安防禦機制：
   - 嚴格拒絕符號連結（Symlink / Junction），防止跨目錄讀取或刪除。
   - 清理原檔前強制驗證檔案副檔名白名單與路徑邊界（必須位於來源資料夾內），防範歷史紀錄遭竄改導致誤刪系統檔。
   - 所有外部呼叫（schtasks / explorer）皆禁用 shell=True 並嚴格驗證參數格式，防範指令注入。
   - Windows 工作排程僅以一般使用者最小權限註冊，不要求系統管理員權限。
"""

from __future__ import annotations

import argparse
import ctypes
import json
import logging
import os
import re
import subprocess
import sys
import threading
import uuid
import zipfile
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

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
TIME_HHMM_PATTERN = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")


def get_app_dir() -> Path:
    """相容 .py 與 PyInstaller --onefile .exe，永遠將設定與紀錄存在程式同層資料夾。"""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


APP_DIR = get_app_dir()
CONFIG_PATH = APP_DIR / "screenshot_archiver_config.json"
HISTORY_PATH = APP_DIR / "screenshot_archiver_history.json"
LOG_PATH = APP_DIR / "screenshot_archiver.log"
TASK_NAME = "ScreenshotAutoArchiver"


def is_path_within(child: Path, parent: Path) -> bool:
    """嚴格檢查 child 解析後的真實路徑是否位於 parent 目錄之內（防範路徑穿越）。"""
    try:
        child_resolved = child.resolve()
        parent_resolved = parent.resolve()
        return child_resolved.is_relative_to(parent_resolved) and child_resolved != parent_resolved
    except (OSError, ValueError):
        return False


def validate_time_hhmm(value: str) -> str:
    """嚴格驗證 24 小時制 HH:MM 格式，防範參數注入。"""
    text = value.strip()
    parts = text.split(":")
    if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
        h, m = int(parts[0]), int(parts[1])
        if 0 <= h <= 23 and 0 <= m <= 59:
            normalized = f"{h:02d}:{m:02d}"
            if TIME_HHMM_PATTERN.match(normalized):
                return normalized
    raise ValueError("時間格式無效，必須為 24 小時制 HH:MM（例如 23:00）。")


def detect_default_screenshot_dir() -> str:
    """自動偵測 Windows / 跨平台常見的截圖儲存資料夾。"""
    home = Path.home()
    candidates = [
        home / "Pictures" / "Screenshots",
        home / "OneDrive" / "Pictures" / "Screenshots",
        home / "OneDrive" / "圖片" / "螢幕擷取畫面",
        home / "Pictures" / "螢幕擷取畫面",
        home / "Desktop",
    ]
    for path in candidates:
        if path.exists() and path.is_dir() and not path.is_symlink():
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
    compression_level: int = 9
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

    @classmethod
    def load(cls, path: Path = CONFIG_PATH) -> "ArchiverConfig":
        if path.exists() and not path.is_symlink():
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    valid_keys = {f.name for f in cls.__dataclass_fields__.values()}
                    filtered = {k: v for k, v in data.items() if k in valid_keys}
                    return cls(**filtered)
            except Exception:
                pass
        return cls()

    def save(self, path: Path = CONFIG_PATH) -> None:
        if path.is_symlink():
            raise PermissionError(f"安全攔截：設定檔路徑不得為符號連結（{path}）。")
        path.write_text(
            json.dumps(asdict(self), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )


@dataclass
class PackedFileInfo:
    name: str
    path: str
    size: int
    mtime: str


@dataclass
class HistoryRecord:
    record_id: str
    timestamp: str
    status: str  # "成功", "失敗", "略過"
    source_dir: str
    zip_name: str = ""
    zip_path: str = ""
    start_date: str = ""
    end_date: str = ""
    file_count: int = 0
    original_bytes: int = 0
    zip_bytes: int = 0
    saved_bytes: int = 0
    saved_percent: float = 0.0
    cleanup_status: str = ""
    cleaned_at: str = ""
    error_message: str = ""
    files: List[Dict[str, Any]] = field(default_factory=list)


def load_history(path: Path = HISTORY_PATH) -> List[HistoryRecord]:
    if not path.exists() or path.is_symlink():
        return []
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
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


def save_history(records: List[HistoryRecord], path: Path = HISTORY_PATH) -> None:
    if path.is_symlink():
        raise PermissionError(f"安全攔截：歷史紀錄檔路徑不得為符號連結（{path}）。")
    trimmed = records[:200]
    path.write_text(
        json.dumps([asdict(r) for r in trimmed], ensure_ascii=False, indent=2),
        encoding="utf-8",
    )


def append_history(record: HistoryRecord, path: Path = HISTORY_PATH) -> List[HistoryRecord]:
    records = load_history(path)
    records.insert(0, record)
    save_history(records, path)
    return records


def setup_logger(log_path: Path = LOG_PATH) -> logging.Logger:
    logger = logging.getLogger("ScreenshotAutoArchiver")
    logger.setLevel(logging.INFO)
    if not logger.handlers and not log_path.is_symlink():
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
    """使用 Windows Shell API 將檔案安全移至資源回收桶，回傳 (成功數量, 錯誤清單)。"""
    existing = [p for p in file_paths if p.exists() and not p.is_symlink()]
    if not existing:
        return 0, []

    if sys.platform != "win32":
        raise RuntimeError("資源回收桶功能僅支援 Windows 系統。")

    class SHFILEOPSTRUCTW(ctypes.Structure):
        _fields_ = [
            ("hwnd", ctypes.c_void_p),
            ("wFunc", ctypes.c_uint),
            ("pFrom", ctypes.c_wchar_p),
            ("pTo", ctypes.c_wchar_p),
            ("fFlags", ctypes.c_uint16),
            ("fAnyOperationsAborted", ctypes.c_bool),
            ("hNameMappings", ctypes.c_void_p),
            ("lpszProgressTitle", ctypes.c_wchar_p),
        ]

    FO_DELETE = 0x0003
    FOF_ALLOWUNDO = 0x0040
    FOF_NOCONFIRMATION = 0x0010
    FOF_SILENT = 0x0004
    FOF_NOERRORUI = 0x0400

    joined = "\0".join(str(p.resolve()) for p in existing) + "\0\0"
    op = SHFILEOPSTRUCTW()
    op.hwnd = None
    op.wFunc = FO_DELETE
    op.pFrom = joined
    op.pTo = None
    op.fFlags = FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI

    result = ctypes.windll.shell32.SHFileOperationW(ctypes.byref(op))
    if result != 0 or op.fAnyOperationsAborted:
        raise OSError(f"移至資源回收桶失敗（Windows 錯誤碼：{result}）")

    remaining = [str(p) for p in existing if p.exists()]
    moved_count = len(existing) - len(remaining)
    errors = [f"檔案仍存在（可能被其他程式鎖定）：{p}" for p in remaining]
    return moved_count, errors


def collect_screenshot_files(
    source_dir: Path,
    output_dir: Path,
    include_subfolders: bool = False,
) -> List[Path]:
    """收集來源資料夾中的所有圖片原檔：嚴格拒絕符號連結、限定來源目錄邊界並排除輸出資料夾。"""
    if not source_dir.exists() or not source_dir.is_dir():
        raise FileNotFoundError(f"找不到截圖來源資料夾：{source_dir}")
    if source_dir.is_symlink():
        raise PermissionError(f"安全攔截：截圖來源資料夾不得為符號連結（{source_dir}）。")

    resolved_source = source_dir.resolve()
    resolved_output = output_dir.resolve()
    files: List[Path] = []

    if include_subfolders:
        # 使用 os.walk(followlinks=False) 確保不跟隨任何子目錄符號連結
        for root_str, dirnames, filenames in os.walk(resolved_source, followlinks=False):
            root_path = Path(root_str)
            # 跳過符號連結目錄與輸出資料夾
            dirnames[:] = [
                d for d in dirnames
                if not (root_path / d).is_symlink()
                and (root_path / d).resolve() != resolved_output
            ]
            for fname in filenames:
                item = root_path / fname
                if item.is_symlink() or not item.is_file():
                    continue
                if item.suffix.lower() not in IMAGE_EXTENSIONS:
                    continue
                if not is_path_within(item, resolved_source):
                    continue
                if is_path_within(item, resolved_output):
                    continue
                files.append(item)
    else:
        for item in resolved_source.iterdir():
            if item.is_symlink() or not item.is_file():
                continue
            if item.suffix.lower() not in IMAGE_EXTENSIONS:
                continue
            if not is_path_within(item, resolved_source):
                continue
            if is_path_within(item, resolved_output):
                continue
            files.append(item)

    files.sort(key=lambda p: p.stat().st_mtime)
    return files


def build_unique_zip_path(output_dir: Path, start_date: str, end_date: str) -> Path:
    """依開始日期到結束日期建立不重複的 ZIP 檔名。"""
    base_name = f"{start_date}_to_{end_date}"
    candidate = output_dir / f"{base_name}.zip"
    counter = 2
    while candidate.exists() or candidate.is_symlink():
        candidate = output_dir / f"{base_name}_{counter}.zip"
        counter += 1
    return candidate


def verify_zip_integrity(zip_path: Path, expected_count: Optional[int] = None) -> Tuple[bool, str]:
    """驗證 ZIP 檔案是否存在、非符號連結、可正常開啟且 CRC 校驗無損。"""
    if not zip_path.exists() or zip_path.is_symlink():
        return False, f"找不到有效的 ZIP 檔案：{zip_path}"
    if zip_path.suffix.lower() != ".zip":
        return False, f"檔案副檔名不是 .zip：{zip_path}"
    try:
        with zipfile.ZipFile(zip_path, mode="r") as zf:
            bad_file = zf.testzip()
            if bad_file is not None:
                return False, f"ZIP 內部檔案損毀：{bad_file}"
            actual_count = len(zf.namelist())
            if expected_count is not None and actual_count != expected_count:
                return False, f"檔案數量不符（預期 {expected_count}，實際 {actual_count}）"
            return True, f"驗證通過！ZIP 完整無損（共 {actual_count} 個檔案）。"
    except Exception as exc:
        return False, f"ZIP 驗證失敗：{exc}"


def validate_cleanup_targets(
    file_entries: List[Dict[str, Any]],
    allowed_source_dir: Path,
) -> Tuple[List[Path], List[str]]:
    """
    安全驗證待清理的檔案清單（防範 history.json 遭竄改導致誤刪系統或任意目錄檔案）：
    1. 不得為符號連結
    2. 副檔名必須符合圖片白名單
    3. 真實路徑必須嚴格位於 allowed_source_dir 之內
    """
    safe_paths: List[Path] = []
    rejected: List[str] = []

    if not allowed_source_dir.exists() or allowed_source_dir.is_symlink():
        return [], [f"來源資料夾無效或為符號連結：{allowed_source_dir}"]

    for entry in file_entries:
        raw_path = entry.get("path")
        if not raw_path or not isinstance(raw_path, str):
            continue
        p = Path(raw_path)
        if not p.exists():
            continue
        if p.is_symlink():
            rejected.append(f"已略過符號連結：{p}")
            continue
        if p.suffix.lower() not in IMAGE_EXTENSIONS:
            rejected.append(f"已略過非圖片檔案：{p}")
            continue
        if not is_path_within(p, allowed_source_dir):
            rejected.append(f"安全攔截（路徑超出截圖資料夾範圍）：{p}")
            continue
        safe_paths.append(p)

    return safe_paths, rejected


def recycle_record_files(
    record_id: str,
    history_path: Path = HISTORY_PATH,
    recycle_fn: Callable[[List[Path]], Tuple[int, List[str]]] = move_to_recycle_bin_windows,
) -> Tuple[bool, str, Optional[HistoryRecord]]:
    """依歷史紀錄 ID，經安全邊界驗證後將該批次原檔全數移至資源回收桶並更新狀態。"""
    records = load_history(history_path)
    target = next((r for r in records if r.record_id == record_id), None)
    if target is None:
        return False, "找不到指定的打包紀錄。", None
    if target.status != "成功":
        return False, "僅能清理狀態為「成功」的打包紀錄。", target

    zip_p = Path(target.zip_path) if target.zip_path else None
    if not zip_p or not zip_p.exists() or zip_p.is_symlink() or zip_p.suffix.lower() != ".zip":
        return False, f"找不到有效的對應壓縮包（{target.zip_path}），為保護資料已取消移至回收桶。", target

    allowed_source = Path(target.source_dir).expanduser()
    safe_paths, rejected = validate_cleanup_targets(target.files, allowed_source)

    if rejected:
        warn_text = "偵測到不合安全規則的路徑，已攔截並取消清理：\n" + "\n".join(rejected)
        target.error_message = warn_text
        save_history(records, history_path)
        return False, warn_text, target

    if not safe_paths:
        target.cleanup_status = "原檔已不存在"
        target.cleaned_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        save_history(records, history_path)
        return True, "此批次的原檔皆已不存在（可能先前已清理或手動移除）。", target

    try:
        moved_count, errors = recycle_fn(safe_paths)
    except Exception as exc:
        target.error_message = f"清理失敗：{exc}"
        save_history(records, history_path)
        return False, f"移至資源回收桶時發生錯誤：{exc}", target

    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    if errors:
        target.cleanup_status = f"部分已移至回收桶 ({moved_count}/{len(safe_paths)})"
        target.cleaned_at = now_str
        target.error_message = "\n".join(errors)
        save_history(records, history_path)
        return False, f"已移動 {moved_count}/{len(safe_paths)} 個檔案，但有部分檔案失敗：\n" + "\n".join(errors), target

    target.cleanup_status = "已移至資源回收桶"
    target.cleaned_at = now_str
    save_history(records, history_path)
    return True, f"已成功將本次打包範圍內的 {moved_count} 個原檔全數移至資源回收桶！", target


def run_archive_job(
    config: ArchiverConfig,
    logger: Optional[logging.Logger] = None,
    progress_callback: Optional[Callable[[str], None]] = None,
    config_path: Path = CONFIG_PATH,
    history_path: Path = HISTORY_PATH,
) -> HistoryRecord:
    """執行一次完整的截圖掃描、日期範圍命名壓縮、完整性驗證、紀錄寫入與原檔處理。"""
    def emit(msg: str, level: str = "info") -> None:
        if logger:
            getattr(logger, level, logger.info)(msg)
        if progress_callback:
            progress_callback(msg)

    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    source_dir = Path(config.source_dir).expanduser()
    output_dir = Path(config.output_dir).expanduser()
    record_id = uuid.uuid4().hex[:12]

    try:
        emit(f"開始掃描截圖資料夾：{source_dir}")
        if output_dir.exists() and output_dir.is_symlink():
            raise PermissionError(f"安全攔截：輸出資料夾不得為符號連結（{output_dir}）。")
        files = collect_screenshot_files(
            source_dir=source_dir,
            output_dir=output_dir,
            include_subfolders=config.include_subfolders,
        )
    except Exception as exc:
        err_msg = f"掃描來源資料夾失敗：{exc}"
        emit(err_msg, level="error")
        rec = HistoryRecord(
            record_id=record_id,
            timestamp=now_str,
            status="失敗",
            source_dir=str(source_dir),
            cleanup_status="無須清理",
            error_message=err_msg,
        )
        append_history(rec, history_path)
        return rec

    if not files:
        msg = "資料夾內目前沒有需要打包的截圖圖片，略過本次壓縮。"
        emit(msg)
        rec = HistoryRecord(
            record_id=record_id,
            timestamp=now_str,
            status="略過",
            source_dir=str(source_dir),
            cleanup_status="無須清理",
            error_message="",
        )
        append_history(rec, history_path)
        return rec

    packed_info: List[Dict[str, Any]] = []
    mtimes: List[float] = []
    original_bytes = 0
    resolved_source = source_dir.resolve()
    for f in files:
        st = f.stat()
        mtimes.append(st.st_mtime)
        original_bytes += st.st_size
        packed_info.append(
            asdict(
                PackedFileInfo(
                    name=str(f.relative_to(resolved_source)),
                    path=str(f.resolve()),
                    size=st.st_size,
                    mtime=datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
                )
            )
        )

    start_date = datetime.fromtimestamp(min(mtimes)).strftime("%Y-%m-%d")
    end_date = datetime.fromtimestamp(max(mtimes)).strftime("%Y-%m-%d")

    output_dir.mkdir(parents=True, exist_ok=True)
    target_zip = build_unique_zip_path(output_dir, start_date, end_date)
    temp_zip = target_zip.with_suffix(".zip.tmp")

    emit(
        f"找到 {len(files)} 張截圖（範圍：{start_date} 至 {end_date}，"
        f"原始大小：{format_size(original_bytes)}），開始壓縮..."
    )

    try:
        if temp_zip.is_symlink():
            raise PermissionError(f"安全攔截：暫存檔不得為符號連結（{temp_zip}）。")

        comp_level = max(0, min(9, int(config.compression_level)))
        with zipfile.ZipFile(
            temp_zip,
            mode="w",
            compression=zipfile.ZIP_DEFLATED,
            compresslevel=comp_level,
        ) as zf:
            for file_path in files:
                arcname = file_path.relative_to(resolved_source)
                zf.write(file_path, arcname=arcname)

        # 以專屬驗證邏輯檢查暫存 ZIP（副檔名暫為 .tmp）
        with zipfile.ZipFile(temp_zip, mode="r") as zf:
            bad_file = zf.testzip()
            if bad_file is not None:
                raise zipfile.BadZipFile(f"ZIP 完整性驗證失敗，損毀檔案：{bad_file}")
            if len(zf.namelist()) != len(files):
                raise RuntimeError(
                    f"ZIP 檔案數量不符（預期 {len(files)}，實際 {len(zf.namelist())}）"
                )

        temp_zip.replace(target_zip)
        zip_bytes = target_zip.stat().st_size
    except Exception as exc:
        if temp_zip.exists() and not temp_zip.is_symlink():
            try:
                temp_zip.unlink()
            except OSError:
                pass
        err_msg = f"壓縮或驗證失敗，已保留所有原檔：{exc}"
        emit(err_msg, level="error")
        rec = HistoryRecord(
            record_id=record_id,
            timestamp=now_str,
            status="失敗",
            source_dir=str(resolved_source),
            zip_name=target_zip.name,
            zip_path=str(target_zip),
            start_date=start_date,
            end_date=end_date,
            file_count=len(files),
            original_bytes=original_bytes,
            cleanup_status="無須清理",
            error_message=err_msg,
            files=packed_info,
        )
        append_history(rec, history_path)
        return rec

    cleanup_status = "待確認清理"
    cleanup_errors: List[str] = []
    cleaned_at = ""

    if config.delete_mode == "manual_review":
        cleanup_status = "待確認清理"
    elif config.delete_mode == "keep":
        cleanup_status = "保留原檔"
    elif config.delete_mode == "delete":
        deleted = 0
        for file_path in files:
            if file_path.is_symlink() or not is_path_within(file_path, resolved_source):
                cleanup_errors.append(f"安全攔截，未刪除：{file_path.name}")
                continue
            try:
                file_path.unlink()
                deleted += 1
            except OSError as exc:
                cleanup_errors.append(f"無法刪除 {file_path.name}：{exc}")
        cleanup_status = (
            "已永久刪除" if not cleanup_errors else f"部分已刪除 ({deleted}/{len(files)})"
        )
        cleaned_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    elif config.delete_mode == "recycle":
        try:
            moved, errs = move_to_recycle_bin_windows(files)
            cleanup_errors.extend(errs)
            cleanup_status = (
                "已移至資源回收桶"
                if not cleanup_errors
                else f"部分已移至回收桶 ({moved}/{len(files)})"
            )
            cleaned_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        except Exception as exc:
            cleanup_errors.append(f"自動移至資源回收桶失敗：{exc}")
            cleanup_status = "待確認清理"

    saved_bytes = max(0, original_bytes - zip_bytes)
    saved_percent = (saved_bytes / original_bytes * 100.0) if original_bytes > 0 else 0.0

    config.last_run_at = now_str
    config.last_zip_path = str(target_zip)
    config.save(config_path)

    rec = HistoryRecord(
        record_id=record_id,
        timestamp=now_str,
        status="成功",
        source_dir=str(resolved_source),
        zip_name=target_zip.name,
        zip_path=str(target_zip),
        start_date=start_date,
        end_date=end_date,
        file_count=len(files),
        original_bytes=original_bytes,
        zip_bytes=zip_bytes,
        saved_bytes=saved_bytes,
        saved_percent=round(saved_percent, 1),
        cleanup_status=cleanup_status,
        cleaned_at=cleaned_at,
        error_message="\n".join(cleanup_errors),
        files=packed_info,
    )
    append_history(rec, history_path)

    summary = (
        f"打包完成！{target_zip.name}｜共 {len(files)} 張｜"
        f"{format_size(original_bytes)} → {format_size(zip_bytes)}"
        f"（節省 {format_size(saved_bytes)} / {saved_percent:.1f}%）｜狀態：{cleanup_status}"
    )
    emit(summary)
    if cleanup_errors:
        emit("清理原檔時發生部分警告：" + "; ".join(cleanup_errors), level="warning")
    return rec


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


def get_task_command() -> str:
    """回傳給 Windows 工作排程器呼叫的完整指令（相容 .exe 與 .py，並禁止危險字元）。"""
    if getattr(sys, "frozen", False):
        exe_path = Path(sys.executable).resolve()
        if '"' in str(exe_path):
            raise ValueError("執行檔路徑包含不安全字元。")
        return f'"{exe_path}" --run-once'

    exe = Path(sys.executable)
    if sys.platform == "win32" and exe.name.lower() == "python.exe":
        pythonw = exe.with_name("pythonw.exe")
        if pythonw.exists():
            exe = pythonw
    script_path = Path(__file__).resolve()
    if '"' in str(exe) or '"' in str(script_path):
        raise ValueError("程式路徑包含不安全字元。")
    return f'"{exe}" "{script_path}" --run-once'


def build_schtasks_args(config: ArchiverConfig) -> List[str]:
    """建構經嚴格驗證的 schtasks 參數陣列（不使用 shell=True，最小權限執行）。"""
    task_cmd = get_task_command()
    cmd = ["schtasks", "/Create", "/F", "/TN", TASK_NAME, "/TR", task_cmd]

    if config.schedule_mode == "daily":
        time_str = validate_time_hhmm(config.daily_time)
        cmd.extend(["/SC", "DAILY", "/ST", time_str])
    else:
        val = max(1, int(config.interval_value))
        if config.interval_unit == "minutes":
            if val > 1439:
                raise ValueError("分鐘間隔上限為 1439 分鐘，請改用小時或天。")
            cmd.extend(["/SC", "MINUTE", "/MO", str(val)])
        elif config.interval_unit == "hours":
            if val > 23:
                raise ValueError("小時間隔上限為 23 小時，請改用「天」。")
            cmd.extend(["/SC", "HOURLY", "/MO", str(val)])
        elif config.interval_unit == "days":
            if val > 365:
                raise ValueError("天數間隔上限為 365 天。")
            time_str = validate_time_hhmm(config.daily_time or "23:00")
            cmd.extend(["/SC", "DAILY", "/MO", str(val), "/ST", time_str])
        else:
            raise ValueError("不支援的間隔時間單位。")
    return cmd


def register_windows_task(config: ArchiverConfig) -> Tuple[bool, str]:
    if sys.platform != "win32":
        return False, "一鍵註冊工作排程僅支援 Windows 系統。"

    try:
        cmd = build_schtasks_args(config)
    except ValueError as exc:
        return False, str(exc)

    proc = subprocess.run(cmd, capture_output=True, text=True, check=False, shell=False)
    if proc.returncode == 0:
        return True, f"已成功註冊 Windows 背景排程「{TASK_NAME}」（一般使用者最小權限）！"
    err = (proc.stderr or proc.stdout).strip()
    return False, f"註冊失敗：{err}"


def remove_windows_task() -> Tuple[bool, str]:
    if sys.platform != "win32":
        return False, "此功能僅支援 Windows 系統。"

    proc = subprocess.run(
        ["schtasks", "/Delete", "/F", "/TN", TASK_NAME],
        capture_output=True,
        text=True,
        check=False,
        shell=False,
    )
    if proc.returncode == 0:
        return True, f"已移除 Windows 背景排程「{TASK_NAME}」。"
    err = (proc.stderr or proc.stdout).strip()
    return False, f"移除失敗（可能尚未註冊）：{err}"


def open_zip_in_file_explorer(zip_path: Path) -> None:
    """僅允許在檔案總管中選取已存在的 .zip 檔案，絕不直接執行任意檔案。"""
    if not zip_path.exists() or zip_path.is_symlink() or zip_path.suffix.lower() != ".zip":
        raise ValueError(f"安全攔截：僅允許開啟有效的 .zip 檔案位置（{zip_path}）。")
    resolved = zip_path.resolve()
    if sys.platform == "win32":
        subprocess.Popen(["explorer", "/select,", str(resolved)], shell=False)
    elif sys.platform == "darwin":
        subprocess.Popen(["open", "-R", str(resolved)], shell=False)
    else:
        subprocess.Popen(["xdg-open", str(resolved.parent)], shell=False)


def launch_gui() -> None:
    import tkinter as tk
    from tkinter import filedialog, messagebox, scrolledtext, ttk

    logger = setup_logger()
    config = ArchiverConfig.load()

    root = tk.Tk()
    root.title("截圖自動壓縮歸檔工具 v2.1 (Screenshot Auto Archiver)")
    root.geometry("920x720")
    root.minsize(820, 640)

    style = ttk.Style()
    if "vista" in style.theme_names():
        style.theme_use("vista")
    elif "clam" in style.theme_names():
        style.theme_use("clam")

    source_var = tk.StringVar(value=config.source_dir)
    output_var = tk.StringVar(value=config.output_dir)
    schedule_mode_var = tk.StringVar(value=config.schedule_mode)
    daily_time_var = tk.StringVar(value=config.daily_time)
    interval_val_var = tk.StringVar(value=str(config.interval_value))
    delete_mode_var = tk.StringVar(value=config.delete_mode)
    include_sub_var = tk.BooleanVar(value=config.include_subfolders)
    status_var = tk.StringVar(value="背景計時器：未啟動（純離線本機執行，零網路權限需求）")

    unit_display_map = {"minutes": "分鐘", "hours": "小時", "days": "天"}
    unit_reverse_map = {v: k for k, v in unit_display_map.items()}
    interval_unit_display = tk.StringVar(
        value=unit_display_map.get(config.interval_unit, "天")
    )

    scheduler_stop_event = threading.Event()
    scheduler_running = False
    is_archiving = False
    history_records: List[HistoryRecord] = []

    notebook = ttk.Notebook(root)
    notebook.pack(fill="both", expand=True, padx=10, pady=10)

    tab_settings = ttk.Frame(notebook, padding=12)
    tab_history = ttk.Frame(notebook, padding=12)
    notebook.add(tab_settings, text="  排程與設定  ")
    notebook.add(tab_history, text="  打包紀錄、統計與審核清理  ")

    def append_log(message: str) -> None:
        timestamp = datetime.now().strftime("%H:%M:%S")
        def _insert() -> None:
            log_box.configure(state="normal")
            log_box.insert("end", f"[{timestamp}] {message}\n")
            log_box.see("end")
            log_box.configure(state="disabled")
        root.after(0, _insert)

    def collect_config_from_ui() -> ArchiverConfig:
        try:
            interval_val = max(1, int(interval_val_var.get().strip()))
        except ValueError:
            raise ValueError("間隔時間必須為正整數。")

        daily_time = validate_time_hhmm(daily_time_var.get())

        return ArchiverConfig(
            source_dir=source_var.get().strip(),
            output_dir=output_var.get().strip(),
            schedule_mode=schedule_mode_var.get(),
            daily_time=daily_time,
            interval_value=interval_val,
            interval_unit=unit_reverse_map.get(interval_unit_display.get(), "days"),
            delete_mode=delete_mode_var.get(),
            include_subfolders=include_sub_var.get(),
            compression_level=config.compression_level,
            last_run_at=config.last_run_at,
            last_zip_path=config.last_zip_path,
        )

    def save_settings(silent: bool = False) -> Optional[ArchiverConfig]:
        nonlocal config
        try:
            new_cfg = collect_config_from_ui()
            new_cfg.save()
            config = new_cfg
            if not silent:
                append_log("設定已儲存。")
            return config
        except Exception as exc:
            messagebox.showerror("設定錯誤", str(exc))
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

    # ================= 分頁 1：排程與設定 =================
    folder_frame = ttk.LabelFrame(tab_settings, text="1. 截圖與壓縮包路徑設定", padding=10)
    folder_frame.pack(fill="x", pady=(0, 10))
    folder_frame.columnconfigure(1, weight=1)

    ttk.Label(folder_frame, text="截圖來源資料夾：").grid(row=0, column=0, sticky="w", pady=4)
    ttk.Entry(folder_frame, textvariable=source_var).grid(row=0, column=1, sticky="ew", padx=6, pady=4)
    ttk.Button(folder_frame, text="瀏覽...", command=browse_source).grid(row=0, column=2, pady=4)

    ttk.Label(folder_frame, text="ZIP 輸出資料夾：").grid(row=1, column=0, sticky="w", pady=4)
    ttk.Entry(folder_frame, textvariable=output_var).grid(row=1, column=1, sticky="ew", padx=6, pady=4)
    ttk.Button(folder_frame, text="瀏覽...", command=browse_output).grid(row=1, column=2, pady=4)

    ttk.Checkbutton(
        folder_frame,
        text="同時包含子資料夾內的圖片（自動排除輸出資料夾與符號連結）",
        variable=include_sub_var,
    ).grid(row=2, column=1, sticky="w", padx=6, pady=(4, 0))

    sched_frame = ttk.LabelFrame(tab_settings, text="2. 自動打包排程設定", padding=10)
    sched_frame.pack(fill="x", pady=(0, 10))

    daily_row = ttk.Frame(sched_frame)
    daily_row.pack(fill="x", pady=3)
    ttk.Radiobutton(
        daily_row, text="每天定時打包，時間（24小時制 HH:MM）：",
        variable=schedule_mode_var, value="daily",
    ).pack(side="left")
    ttk.Entry(daily_row, textvariable=daily_time_var, width=8).pack(side="left", padx=6)
    ttk.Label(daily_row, text="（例如 23:00）").pack(side="left")

    interval_row = ttk.Frame(sched_frame)
    interval_row.pack(fill="x", pady=3)
    ttk.Radiobutton(
        interval_row, text="自訂間隔時間，每隔：",
        variable=schedule_mode_var, value="interval",
    ).pack(side="left")
    ttk.Entry(interval_row, textvariable=interval_val_var, width=6).pack(side="left", padx=6)
    ttk.Combobox(
        interval_row,
        textvariable=interval_unit_display,
        values=["分鐘", "小時", "天"],
        state="readonly",
        width=6,
    ).pack(side="left")
    ttk.Label(interval_row, text=" 自動打包一次").pack(side="left")

    cleanup_frame = ttk.LabelFrame(tab_settings, text="3. 打包完成後的原檔處理方式", padding=10)
    cleanup_frame.pack(fill="x", pady=(0, 10))

    ttk.Radiobutton(
        cleanup_frame,
        text="【推薦】打包後先保留原檔，由我在「打包紀錄」確認沒問題再一鍵移至資源回收桶",
        variable=delete_mode_var,
        value="manual_review",
    ).pack(anchor="w", pady=2)
    ttk.Radiobutton(
        cleanup_frame,
        text="自動移至 Windows 資源回收桶（ZIP 驗證通過後自動執行）",
        variable=delete_mode_var,
        value="recycle",
    ).pack(anchor="w", pady=2)
    ttk.Radiobutton(
        cleanup_frame,
        text="自動永久刪除原檔（最省空間；僅在 ZIP 驗證通過後執行）",
        variable=delete_mode_var,
        value="delete",
    ).pack(anchor="w", pady=2)
    ttk.Radiobutton(
        cleanup_frame,
        text="永遠保留原檔（僅建立日期範圍 ZIP 備份）",
        variable=delete_mode_var,
        value="keep",
    ).pack(anchor="w", pady=2)

    btn_frame = ttk.Frame(tab_settings)
    btn_frame.pack(fill="x", pady=(0, 8))

    def run_now_async() -> None:
        nonlocal is_archiving
        if is_archiving:
            append_log("目前正在壓縮中，請稍候...")
            return
        cfg = save_settings(silent=True)
        if not cfg:
            return

        is_archiving = True
        btn_run_now.configure(state="disabled")

        def worker() -> None:
            nonlocal is_archiving
            try:
                rec = run_archive_job(cfg, logger=logger, progress_callback=append_log)
                root.after(0, lambda r=rec: on_archive_finished(r))
            finally:
                is_archiving = False
                root.after(0, lambda: btn_run_now.configure(state="normal"))

        threading.Thread(target=worker, daemon=True).start()

    def on_archive_finished(rec: HistoryRecord) -> None:
        refresh_history_table(select_id=rec.record_id)
        if rec.status == "失敗":
            notebook.select(tab_history)
            messagebox.showerror("打包發生錯誤", rec.error_message)
        elif rec.status == "成功":
            notebook.select(tab_history)

    def toggle_in_app_scheduler() -> None:
        nonlocal scheduler_running
        if scheduler_running:
            scheduler_stop_event.set()
            scheduler_running = False
            btn_scheduler.configure(text="啟動視窗內定時監控")
            status_var.set("背景計時器：已停止")
            append_log("已停止視窗內定時監控。")
            return

        cfg = save_settings(silent=True)
        if not cfg:
            return

        scheduler_stop_event.clear()
        scheduler_running = True
        btn_scheduler.configure(text="停止視窗內定時監控")
        append_log("已啟動視窗內定時監控。")

        def loop() -> None:
            nonlocal scheduler_running
            next_run = compute_next_run_time(cfg)
            while not scheduler_stop_event.is_set():
                remaining = (next_run - datetime.now()).total_seconds()
                if remaining <= 0:
                    latest_cfg = ArchiverConfig.load()
                    rec = run_archive_job(latest_cfg, logger=logger, progress_callback=append_log)
                    root.after(0, lambda r=rec: refresh_history_table(select_id=r.record_id))
                    next_run = compute_next_run_time(ArchiverConfig.load())
                    continue

                hrs, rem = divmod(int(remaining), 3600)
                mins, secs = divmod(rem, 60)
                root.after(
                    0,
                    lambda t=next_run.strftime("%Y-%m-%d %H:%M:%S"), h=hrs, m=mins, s=secs: (
                        status_var.set(f"監控中｜下次自動打包：{t}（倒數 {h:02d}:{m:02d}:{s:02d}）")
                    ),
                )
                scheduler_stop_event.wait(1.0)
            scheduler_running = False

        threading.Thread(target=loop, daemon=True).start()

    def on_register_windows_task() -> None:
        cfg = save_settings(silent=True)
        if not cfg:
            return
        ok, msg = register_windows_task(cfg)
        append_log(msg)
        (messagebox.showinfo if ok else messagebox.showwarning)("背景排程", msg)

    def on_remove_windows_task() -> None:
        ok, msg = remove_windows_task()
        append_log(msg)
        (messagebox.showinfo if ok else messagebox.showwarning)("背景排程", msg)

    btn_run_now = ttk.Button(btn_frame, text="立即手動打包", command=run_now_async)
    btn_run_now.pack(side="left", padx=(0, 6))
    btn_scheduler = ttk.Button(btn_frame, text="啟動視窗內定時監控", command=toggle_in_app_scheduler)
    btn_scheduler.pack(side="left", padx=6)
    ttk.Button(btn_frame, text="儲存設定", command=save_settings).pack(side="left", padx=6)

    win_task_frame = ttk.Frame(tab_settings)
    win_task_frame.pack(fill="x", pady=(0, 8))
    ttk.Button(
        win_task_frame,
        text="一鍵註冊 Windows 背景自動排程（關視窗也會跑）",
        command=on_register_windows_task,
    ).pack(side="left", padx=(0, 6))
    ttk.Button(
        win_task_frame,
        text="移除 Windows 背景排程",
        command=on_remove_windows_task,
    ).pack(side="left", padx=6)

    ttk.Label(tab_settings, textvariable=status_var, foreground="#1a5fb4").pack(anchor="w", pady=(0, 6))

    log_frame = ttk.LabelFrame(tab_settings, text="即時執行紀錄", padding=8)
    log_frame.pack(fill="both", expand=True)
    log_box = scrolledtext.ScrolledText(log_frame, height=8, state="disabled", font=("Consolas", 9))
    log_box.pack(fill="both", expand=True)

    # ================= 分頁 2：打包紀錄、統計與審核清理 =================
    top_bar = ttk.Frame(tab_history)
    top_bar.pack(fill="x", pady=(0, 6))
    overall_stats_var = tk.StringVar(value="累計統計：尚無打包紀錄")
    ttk.Label(top_bar, textvariable=overall_stats_var, font=("Microsoft JhengHei UI", 9, "bold")).pack(side="left")
    ttk.Button(top_bar, text="重新整理紀錄", command=lambda: refresh_history_table()).pack(side="right")

    cols = ("timestamp", "status", "zip_name", "date_range", "count", "saved", "cleanup")
    history_tree = ttk.Treeview(tab_history, columns=cols, show="headings", height=8)
    history_tree.heading("timestamp", text="執行時間")
    history_tree.heading("status", text="狀態")
    history_tree.heading("zip_name", text="ZIP 檔名")
    history_tree.heading("date_range", text="截圖日期範圍")
    history_tree.heading("count", text="張數")
    history_tree.heading("saved", text="節省空間")
    history_tree.heading("cleanup", text="原檔清理狀態")

    history_tree.column("timestamp", width=130, anchor="center")
    history_tree.column("status", width=55, anchor="center")
    history_tree.column("zip_name", width=185, anchor="w")
    history_tree.column("date_range", width=155, anchor="center")
    history_tree.column("count", width=50, anchor="e")
    history_tree.column("saved", width=120, anchor="e")
    history_tree.column("cleanup", width=125, anchor="center")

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
        wraplength=860,
    )

    detail_frame = ttk.LabelFrame(tab_history, text="本次打包統計與內容明細", padding=8)
    detail_frame.pack(fill="both", expand=True, pady=(0, 8))

    detail_summary_var = tk.StringVar(value="請從上方選擇一筆打包紀錄以檢視詳細內容。")
    ttk.Label(detail_frame, textvariable=detail_summary_var, wraplength=850, justify="left").pack(
        anchor="w", pady=(0, 6)
    )

    file_cols = ("name", "mtime", "size", "exists")
    file_tree = ttk.Treeview(detail_frame, columns=file_cols, show="headings", height=9)
    file_tree.heading("name", text="圖片檔名")
    file_tree.heading("mtime", text="拍攝／修改時間")
    file_tree.heading("size", text="檔案大小")
    file_tree.heading("exists", text="原檔目前狀態")

    file_tree.column("name", width=360, anchor="w")
    file_tree.column("mtime", width=150, anchor="center")
    file_tree.column("size", width=100, anchor="e")
    file_tree.column("exists", width=140, anchor="center")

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
            messagebox.showinfo("提示", "這筆紀錄沒有對應的 ZIP 檔案。")
            return
        try:
            open_zip_in_file_explorer(Path(rec.zip_path))
        except Exception as exc:
            messagebox.showwarning("無法開啟", str(exc))

    def on_verify_selected_zip() -> None:
        rec = get_selected_record()
        if not rec or not rec.zip_path:
            messagebox.showinfo("提示", "請先選擇一筆包含 ZIP 的紀錄。")
            return
        ok, msg = verify_zip_integrity(Path(rec.zip_path), expected_count=rec.file_count)
        (messagebox.showinfo if ok else messagebox.showerror)("ZIP 完整性檢查", msg)

    def on_confirm_recycle() -> None:
        rec = get_selected_record()
        if not rec:
            messagebox.showinfo("提示", "請先從上方選擇一筆打包紀錄。")
            return
        if rec.status != "成功":
            messagebox.showwarning("無法清理", "僅能對狀態為「成功」的批次執行原檔清理。")
            return

        allowed_source = Path(rec.source_dir).expanduser()
        safe_files, rejected = validate_cleanup_targets(rec.files, allowed_source)
        if rejected:
            messagebox.showerror(
                "安全攔截",
                "偵測到紀錄中包含超出截圖資料夾範圍或不安全的路徑，已拒絕清理：\n\n" + "\n".join(rejected),
            )
            return
        if not safe_files:
            messagebox.showinfo("無原檔可清理", "此批次的原檔皆已不存在或先前已清理完成。")
            refresh_history_table(select_id=rec.record_id)
            return

        total_bytes = sum(p.stat().st_size for p in safe_files)
        confirmed = messagebox.askyesno(
            "確認移至資源回收桶",
            f"您已確認「{rec.zip_name}」打包沒問題嗎？\n\n"
            f"即將把本次打包範圍內的 {len(safe_files)} 張原檔"
            f"（共 {format_size(total_bytes)}）全數移至 Windows 資源回收桶。\n"
            f"（移至回收桶後若需還原仍可從資源回收桶救回）",
        )
        if not confirmed:
            return

        ok, msg, _ = recycle_record_files(rec.record_id)
        append_log(msg)
        refresh_history_table(select_id=rec.record_id)
        (messagebox.showinfo if ok else messagebox.showerror)("原檔清理結果", msg)

    btn_recycle_selected = ttk.Button(
        action_bar,
        text="確認本次打包沒問題 → 將原檔全數移至資源回收桶",
        command=on_confirm_recycle,
    )
    btn_recycle_selected.pack(side="left", padx=(0, 8))
    ttk.Button(action_bar, text="開啟 ZIP 所在資料夾（檢查內容）", command=on_open_zip_folder).pack(
        side="left", padx=4
    )
    ttk.Button(action_bar, text="重新驗證 ZIP 完整性", command=on_verify_selected_zip).pack(
        side="left", padx=4
    )

    def show_record_details(_event: Any = None) -> None:
        rec = get_selected_record()
        for row in file_tree.get_children():
            file_tree.delete(row)

        if rec is None:
            error_label.pack_forget()
            detail_summary_var.set("請從上方選擇一筆打包紀錄以檢視詳細內容。")
            btn_recycle_selected.configure(state="disabled")
            return

        if rec.error_message:
            error_banner_var.set(f"⚠ 錯誤／警告訊息：{rec.error_message}")
            error_label.pack(fill="x", pady=(0, 8), before=detail_frame)
        else:
            error_label.pack_forget()

        if rec.status == "成功":
            detail_summary_var.set(
                f"ZIP 檔案：{rec.zip_path}\n"
                f"日期範圍：{rec.start_date} 至 {rec.end_date}｜張數：{rec.file_count} 張｜"
                f"原檔總計：{format_size(rec.original_bytes)} → 壓縮後：{format_size(rec.zip_bytes)}"
                f"（節省 {format_size(rec.saved_bytes)} / {rec.saved_percent:.1f}%）｜"
                f"清理狀態：{rec.cleanup_status}"
                + (f"（{rec.cleaned_at}）" if rec.cleaned_at else "")
            )
        elif rec.status == "失敗":
            detail_summary_var.set(f"執行時間：{rec.timestamp}｜來源資料夾：{rec.source_dir}｜狀態：失敗")
        else:
            detail_summary_var.set(f"執行時間：{rec.timestamp}｜來源資料夾：{rec.source_dir}｜本次無符合條件的截圖圖片。")

        existing_count = 0
        for f in rec.files:
            exists = bool(f.get("path")) and Path(f["path"]).exists() and not Path(f["path"]).is_symlink()
            if exists:
                existing_count += 1
            file_tree.insert(
                "",
                "end",
                values=(
                    f.get("name", ""),
                    f.get("mtime", ""),
                    format_size(int(f.get("size", 0))),
                    "仍在資料夾中" if exists else "已清理／移除",
                ),
            )

        if rec.status == "成功" and existing_count > 0:
            btn_recycle_selected.configure(
                state="normal",
                text=f"確認本次打包沒問題 → 將 {existing_count} 張原檔移至資源回收桶",
            )
        else:
            btn_recycle_selected.configure(
                state="disabled",
                text="確認本次打包沒問題 → 將原檔全數移至資源回收桶（無待清理原檔）",
            )

    history_tree.bind("<<TreeviewSelect>>", show_record_details)

    def refresh_history_table(select_id: Optional[str] = None) -> None:
        nonlocal history_records
        history_records = load_history()

        for row in history_tree.get_children():
            history_tree.delete(row)

        total_runs = 0
        total_files = 0
        total_saved = 0
        failed_runs = 0

        for rec in history_records:
            if rec.status == "成功":
                total_runs += 1
                total_files += rec.file_count
                total_saved += rec.saved_bytes
                tag = "pending" if rec.cleanup_status == "待確認清理" else "done"
                saved_str = f"{format_size(rec.saved_bytes)} ({rec.saved_percent:.1f}%)"
                range_str = f"{rec.start_date} ~ {rec.end_date}"
            elif rec.status == "失敗":
                failed_runs += 1
                tag = "failed"
                saved_str = "—"
                range_str = "發生錯誤"
            else:
                tag = ""
                saved_str = "—"
                range_str = "無圖片"

            history_tree.insert(
                "",
                "end",
                iid=rec.record_id,
                values=(
                    rec.timestamp,
                    rec.status,
                    rec.zip_name or "—",
                    range_str,
                    rec.file_count if rec.file_count else "—",
                    saved_str,
                    rec.cleanup_status or "—",
                ),
                tags=(tag,) if tag else (),
            )

        overall_stats_var.set(
            f"累計統計：成功打包 {total_runs} 次｜共歸檔 {total_files} 張截圖｜"
            f"累計節省 {format_size(total_saved)}｜錯誤次數：{failed_runs}"
        )

        if select_id and history_tree.exists(select_id):
            history_tree.selection_set(select_id)
            history_tree.see(select_id)
        elif history_records:
            first_id = history_records[0].record_id
            history_tree.selection_set(first_id)
        show_record_details()

    append_log("程式已就緒（v2.1 資安強化版：純離線執行、拒絕符號連結、清理路徑邊界檢查）。")
    refresh_history_table()

    def on_close() -> None:
        scheduler_stop_event.set()
        root.destroy()

    root.protocol("WM_DELETE_WINDOW", on_close)
    root.mainloop()


def main() -> int:
    parser = argparse.ArgumentParser(description="截圖自動壓縮歸檔工具 v2.1")
    parser.add_argument(
        "--run-once",
        action="store_true",
        help="以無介面靜默模式執行一次打包（供 Windows 工作排程器背景呼叫）。",
    )
    parser.add_argument(
        "--config",
        type=str,
        default=str(CONFIG_PATH),
        help="指定設定檔路徑（選填）。",
    )
    args = parser.parse_args()

    if args.run_once:
        logger = setup_logger()
        cfg_path = Path(args.config)
        cfg = ArchiverConfig.load(cfg_path)
        rec = run_archive_job(cfg, logger=logger, config_path=cfg_path)
        if rec.status == "失敗":
            print(f"ERROR: {rec.error_message}", file=sys.stderr)
            return 1
        print(f"{rec.status}: {rec.zip_name or '無新圖片'} ({rec.file_count} 張)")
        return 0

    launch_gui()
    return 0


if __name__ == "__main__":
    sys.exit(main())