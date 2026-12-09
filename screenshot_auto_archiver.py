#!/usr/bin/env python3
"""
截圖自動壓縮歸檔工具 (Screenshot Auto Archiver) v3.3 (資安合規與零誤報強化版)
==================================================================
v3.3 資安與掃描優化重點：
1. 實體零網路隔離：移除 uuid 改用 secrets.token_hex，配合打包排除網路模組，
   成品不再夾帶 _socket.pyd / _ssl.pyd，從底層杜絕網路外連與沙盒誤報。
2. 全面路徑鏈與系統目錄防護：補齊來源目錄父層 Junction/Symlink 檢查、子路徑
   全鏈節點檢驗，並封鎖磁碟根目錄與 Windows 系統目錄避免災難性誤刪。
3. 原子獨佔寫入與檔案大小上限：使用 O_CREAT|O_EXCL 建立暫存檔（防 CWE-377），
   並對 JSON 設定與索引檔強制容量上限防範 DoS。
4. 跨行程獨佔鎖定（ArchiveJobLock）：防止背景排程與手動打包同時執行造成索引損毀。
5. Win32 API 安全加固：SHFileOperationW 補齊 FOF_FILESONLY | FOF_NORECURSION、
   32/64-bit ABI 對齊與顯式型別宣告；清理前強制比對原檔 SHA-256 防竄改。
6. 嚴格命令列字元過濾：封鎖所有 Shell 特殊字元與環境變數展開符號。
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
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
TIME_HHMM_PATTERN = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")
UNSAFE_CLI_CHARS = set('"%&|<>^;!\r\n\0')

TASK_NAME = "ScreenshotAutoArchiver"
DEFAULT_DATA_FOLDER_NAME = "ScreenshotArchiver_Data"
FILE_ATTRIBUTE_REPARSE_POINT = 0x0400

MAX_CONFIG_BYTES = 1 * 1024 * 1024      # 1 MB
MAX_DATA_JSON_BYTES = 32 * 1024 * 1024  # 32 MB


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
            raise PermissionError(f"安全攔截：路徑鏈中包含符號連結或目錄連接點（{current}）。")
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
    """
    封鎖磁碟根目錄與關鍵系統目錄，防止因誤操作或設定檔竄改
    導致系統檔案遭掃描、壓縮或刪除。
    """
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
        raise PermissionError(f"安全攔截：{label}不得為符號連結或連接點（{expanded}）。")
    ensure_no_reparse_in_parents(expanded)
    if is_dangerous_system_dir(expanded):
        raise PermissionError(
            f"安全攔截：{label}不得設為磁碟根目錄或系統核心目錄（{expanded}），請改選一般使用者子資料夾。"
        )


def safe_read_json(path: Path, max_bytes: int = MAX_DATA_JSON_BYTES) -> Any:
    """安全讀取 JSON：拒絕符號連結並限制最大檔案大小，防範記憶體 DoS。"""
    if not path.exists() or is_reparse_or_symlink(path) or not path.is_file():
        return None
    ensure_no_reparse_in_parents(path.parent)
    size = path.stat().st_size
    if size > max_bytes:
        raise ValueError(f"安全攔截：檔案 {path.name} 超過大小上限（{size} bytes）。")
    return json.loads(path.read_text(encoding="utf-8"))


def atomic_write_text(target_path: Path, content: str, encoding: str = "utf-8") -> None:
    """
    透過 O_CREAT|O_EXCL 獨佔建立同目錄隨機暫存檔 + fsync + os.replace() 原子寫入，
    防止 CWE-377 暫存檔劫持、寫入中斷損毀與 TOCTOU 競爭風險。
    """
    if is_reparse_or_symlink(target_path):
        raise PermissionError(f"安全攔截：目標檔案不得為符號連結或連接點（{target_path}）。")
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
            raise PermissionError(f"安全攔截：目標檔案在寫入期間變為符號連結（{target_path}）。")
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
            raise PermissionError(f"安全攔截：鎖定檔不得為符號連結（{self.lock_path}）。")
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
        raise FileNotFoundError(f"安全攔截：找不到受信任的系統執行檔 {target}")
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
                assert_safe_work_dir(candidate, "程式紀錄與設定資料夾")
                return candidate
    except Exception:
        pass
    return default_dir


def save_bootstrap_data_dir(data_dir: Path) -> None:
    """將自訂的專屬資料夾路徑以原子寫入方式保存至本機導向設定檔。"""
    assert_safe_work_dir(data_dir, "程式紀錄與設定資料夾")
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
        assert_safe_work_dir(self.data_dir, "程式紀錄與設定資料夾")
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
    assert_safe_work_dir(target, "程式紀錄與設定資料夾")
    if target.exists() and not target.is_dir():
        raise NotADirectoryError(f"指定路徑不是資料夾：{target}")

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
    raise ValueError("時間格式無效，必須為 24 小時制 HH:MM（例如 23:00）。")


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
        self.skip_already_archived = bool(self.skip_already_archived)

    def validate_directories(self) -> None:
        """驗證來源與輸出路徑皆合法且非系統核心目錄。"""
        assert_safe_work_dir(Path(self.source_dir), "截圖來源資料夾")
        assert_safe_work_dir(Path(self.output_dir), "ZIP 輸出資料夾")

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
    status: str  # "成功", "失敗", "略過"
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
            if rec.status != "成功" or not rec.zip_path:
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
        raise RuntimeError("資源回收桶功能僅支援 Windows 系統。")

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
            raise OSError(f"移至資源回收桶失敗（Windows 錯誤碼：{result}）")

        remaining = [str(p) for p in batch if p.exists()]
        moved_total += len(batch) - len(remaining)
        errors.extend(f"檔案仍存在（可能被其他程式鎖定）：{p}" for p in remaining)

    return moved_total, errors


def collect_screenshot_files(
    source_dir: Path,
    output_dir: Path,
    data_dir: Optional[Path] = None,
    include_subfolders: bool = False,
) -> List[Path]:
    """收集來源資料夾中的所有圖片原檔：全路徑鏈檢驗、封鎖系統目錄並排除輸出與程式資料夾。"""
    assert_safe_work_dir(source_dir, "截圖來源資料夾")
    if not source_dir.exists() or not source_dir.is_dir():
        raise FileNotFoundError(f"找不到截圖來源資料夾：{source_dir}")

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
    verify_sha256: bool = True,
) -> Tuple[List[Path], List[str]]:
    """安全驗證待清理檔案清單（路徑邊界 + 副檔名白名單 + 系統目錄阻擋 + 雜湊防竄改）。"""
    safe_paths: List[Path] = []
    rejected: List[str] = []

    try:
        assert_safe_work_dir(allowed_source_dir, "截圖來源資料夾")
    except PermissionError as exc:
        return [], [str(exc)]

    if not allowed_source_dir.exists() or not allowed_source_dir.is_dir():
        return [], [f"來源資料夾不存在或無效：{allowed_source_dir}"]

    for entry in file_entries:
        raw_path = entry.get("path")
        if not raw_path or not isinstance(raw_path, str):
            continue
        p = Path(raw_path)
        if not p.exists():
            continue
        if is_reparse_or_symlink(p) or not p.is_file():
            rejected.append(f"已略過符號連結／非實體檔案：{p}")
            continue
        if p.suffix.lower() not in IMAGE_EXTENSIONS:
            rejected.append(f"已略過非圖片檔案：{p}")
            continue
        if not is_path_within(p, allowed_source_dir):
            rejected.append(f"安全攔截（路徑超出截圖資料夾範圍）：{p}")
            continue
        expected_hash = entry.get("sha256")
        if verify_sha256 and isinstance(expected_hash, str) and len(expected_hash) == 64:
            try:
                actual_hash = compute_file_sha256(p)
                if actual_hash != expected_hash:
                    rejected.append(f"安全攔截（檔案內容已異動，與打包時雜湊不符）：{p.name}")
                    continue
            except OSError as exc:
                rejected.append(f"無法校驗檔案雜湊 {p.name}：{exc}")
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
        return False, "找不到指定的打包紀錄。", None
    if target.status != "成功":
        return False, "僅能清理狀態為「成功」的打包紀錄。", target

    zip_p = Path(target.zip_path) if target.zip_path else None
    if not zip_p or not zip_p.exists() or is_reparse_or_symlink(zip_p) or zip_p.suffix.lower() != ".zip":
        return False, f"找不到有效的對應壓縮包（{target.zip_path}），為保護資料已取消移至回收桶。", target

    allowed_source = Path(target.source_dir).expanduser()
    safe_paths, rejected = validate_cleanup_targets(target.files, allowed_source, verify_sha256=True)

    if rejected:
        warn_text = "偵測到不合安全規則或內容已異動的檔案，已攔截並取消清理：\n" + "\n".join(rejected)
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
        msg = "偵測到另一個打包工作正在進行中，已略過本次執行以防止資料衝突。"
        emit(msg, level="warning")
        return HistoryRecord(
            record_id=record_id,
            timestamp=now_str,
            status="略過",
            source_dir=str(source_dir),
            cleanup_status="無須清理",
            error_message=msg,
        )

    try:
        try:
            emit(f"開始掃描截圖資料夾：{source_dir}")
            config.validate_directories()
            all_files = collect_screenshot_files(
                source_dir=source_dir,
                output_dir=output_dir,
                data_dir=data_paths.data_dir,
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
            append_history(rec, data_paths.history_path)
            return rec

        if not all_files:
            emit("資料夾內目前沒有截圖圖片，略過本次壓縮。")
            rec = HistoryRecord(
                record_id=record_id,
                timestamp=now_str,
                status="略過",
                source_dir=str(source_dir),
                cleanup_status="無須清理",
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
                emit(f"無法讀取檔案 {f.name}，已略過：{exc}", level="warning")

        if requeued_count > 0:
            emit(
                f"偵測到 {requeued_count} 張圖片原本對應的 ZIP 壓縮包已不存在，已自動重新納入本次打包清單。"
            )

        if not files_to_pack:
            msg = f"資料夾內共 {skipped_count} 張圖片皆已打包過（且對應壓縮包皆存在），沒有新截圖，略過本次壓縮。"
            emit(msg)
            if index._dirty:
                index.save(data_paths.index_path)
            rec = HistoryRecord(
                record_id=record_id,
                timestamp=now_str,
                status="略過",
                source_dir=str(source_dir.resolve()),
                skipped_count=skipped_count,
                cleanup_status="無須清理",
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
            notes.append(f"已略過 {skipped_count} 張已打包圖片")
        if requeued_count:
            notes.append(f"含 {requeued_count} 張因原壓縮包被刪除而重打包")
        note_str = f"（{'；'.join(notes)}）" if notes else ""

        emit(
            f"準備打包 {len(files_only)} 張截圖{note_str}｜"
            f"範圍：{start_date} 至 {end_date}｜原始大小：{format_size(original_bytes)}，開始壓縮..."
        )

        try:
            if is_reparse_or_symlink(temp_zip) or is_reparse_or_symlink(target_zip):
                raise PermissionError("安全攔截：輸出目標檔案不得為符號連結或連接點。")

            comp_level = max(0, min(9, int(config.compression_level)))
            with zipfile.ZipFile(
                temp_zip,
                mode="x",
                compression=zipfile.ZIP_DEFLATED,
                compresslevel=comp_level,
            ) as zf:
                for file_path in files_only:
                    if is_reparse_or_symlink(file_path):
                        raise PermissionError(f"安全攔截：壓縮期間偵測到符號連結（{file_path}）。")
                    arcname = file_path.relative_to(resolved_source)
                    zf.write(file_path, arcname=arcname)

            with zipfile.ZipFile(temp_zip, mode="r") as zf:
                bad_file = zf.testzip()
                if bad_file is not None:
                    raise zipfile.BadZipFile(f"ZIP 完整性驗證失敗，損毀檔案：{bad_file}")
                if len(zf.namelist()) != len(files_only):
                    raise RuntimeError(
                        f"ZIP 檔案數量不符（預期 {len(files_only)}，實際 {len(zf.namelist())}）"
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
                file_count=len(files_only),
                skipped_count=skipped_count,
                requeued_count=requeued_count,
                original_bytes=original_bytes,
                cleanup_status="無須清理",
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

        cleanup_status = "待確認清理"
        cleanup_errors: List[str] = []
        cleaned_at = ""

        if config.delete_mode == "manual_review":
            cleanup_status = "待確認清理"
        elif config.delete_mode == "keep":
            cleanup_status = "保留原檔"
        elif config.delete_mode == "delete":
            deleted = 0
            for file_path in files_only:
                if is_reparse_or_symlink(file_path) or not is_path_within(file_path, resolved_source):
                    cleanup_errors.append(f"安全攔截，未刪除：{file_path.name}")
                    continue
                try:
                    file_path.unlink()
                    deleted += 1
                except OSError as exc:
                    cleanup_errors.append(f"無法刪除 {file_path.name}：{exc}")
            cleanup_status = (
                "已永久刪除" if not cleanup_errors else f"部分已刪除 ({deleted}/{len(files_only)})"
            )
            cleaned_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        elif config.delete_mode == "recycle":
            try:
                moved, errs = move_to_recycle_bin_windows(files_only)
                cleanup_errors.extend(errs)
                cleanup_status = (
                    "已移至資源回收桶"
                    if not cleanup_errors
                    else f"部分已移至回收桶 ({moved}/{len(files_only)})"
                )
                cleaned_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            except Exception as exc:
                cleanup_errors.append(f"自動移至資源回收桶失敗：{exc}")
                cleanup_status = "待確認清理"

        saved_bytes = max(0, original_bytes - zip_bytes)
        saved_percent = (saved_bytes / original_bytes * 100.0) if original_bytes > 0 else 0.0

        config.last_run_at = now_str
        config.last_zip_path = str(target_zip)
        config.save(data_paths.config_path)

        rec = HistoryRecord(
            record_id=record_id,
            timestamp=now_str,
            status="成功",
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

        summary = (
            f"打包完成！{target_zip.name}｜本次打包 {len(files_only)} 張{note_str}"
            + f"｜{format_size(original_bytes)} → {format_size(zip_bytes)}"
            + f"（節省 {format_size(saved_bytes)} / {saved_percent:.1f}%）｜狀態：{cleanup_status}"
        )
        emit(summary)
        if cleanup_errors:
            emit("清理原檔時發生部分警告：" + "; ".join(cleanup_errors), level="warning")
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
        raise ValueError("路徑包含不安全的命令列控制字元（如 \" % & | < > ^ ; !）。")
    if len(resolved_str) > 3 and resolved_str.endswith("\\"):
        resolved_str = resolved_str.rstrip("\\")
    elif len(resolved_str) == 3 and resolved_str.endswith(":\\"):
        raise ValueError("路徑不得直接設為磁碟根目錄（例如 C:\\ 或 D:\\），請建立子資料夾。")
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


def _subprocess_no_window_kwargs() -> Dict[str, Any]:
    if sys.platform == "win32":
        return {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)}
    return {}


def register_windows_task(config: ArchiverConfig, data_dir: Path) -> Tuple[bool, str]:
    if sys.platform != "win32":
        return False, "一鍵註冊工作排程僅支援 Windows 系統。"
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
        return True, f"已成功註冊 Windows 背景排程「{TASK_NAME}」（一般使用者最小權限）！"
    err = (proc.stderr or proc.stdout).strip()
    return False, f"註冊失敗：{err}"


def remove_windows_task() -> Tuple[bool, str]:
    if sys.platform != "win32":
        return False, "此功能僅支援 Windows 系統。"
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
        return True, f"已移除 Windows 背景排程「{TASK_NAME}」。"
    err = (proc.stderr or proc.stdout).strip()
    return False, f"移除失敗（可能尚未註冊）：{err}"


def open_zip_in_file_explorer(zip_path: Path) -> None:
    if not zip_path.exists() or is_reparse_or_symlink(zip_path) or zip_path.suffix.lower() != ".zip":
        raise ValueError(f"安全攔截：僅允許開啟有效的 .zip 檔案位置（{zip_path}）。")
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
        raise ValueError(f"無法開啟無效資料夾：{folder_path}")
    resolved = folder_path.resolve()
    if sys.platform == "win32":
        explorer_exe = get_windows_system_exe("explorer.exe", "")
        subprocess.Popen([explorer_exe, str(resolved)], shell=False)
    elif sys.platform == "darwin":
        subprocess.Popen(["/usr/bin/open", str(resolved)], shell=False)
    else:
        subprocess.Popen(["xdg-open", str(resolved)], shell=False)


def launch_gui(initial_data_dir: Optional[Path] = None) -> None:
    import tkinter as tk
    from tkinter import filedialog, messagebox, scrolledtext, ttk

    data_paths = AppDataPaths(initial_data_dir or load_saved_data_dir())
    data_paths.migrate_legacy_v2_files_if_needed()
    logger = setup_logger(data_paths.log_path)
    config = ArchiverConfig.load(data_paths.config_path)

    root = tk.Tk()
    root.title("截圖自動壓縮歸檔工具 v3.3 (Screenshot Auto Archiver)")
    root.geometry("950x760")
    root.minsize(850, 680)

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
    status_var = tk.StringVar(value="背景計時器：未啟動（純離線本機執行，實體零網路模組）")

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

    def apply_data_dir_if_changed() -> bool:
        nonlocal data_paths, logger
        raw_dir = data_dir_var.get().strip()
        if not raw_dir:
            raise ValueError("程式紀錄與設定資料夾不得為空白。")
        target = Path(raw_dir).expanduser()
        assert_safe_work_dir(target, "程式紀錄與設定資料夾")
        if target.exists() and target.resolve() == data_paths.data_dir:
            return False

        new_paths = switch_data_dir(data_paths, target)
        data_paths = new_paths
        data_dir_var.set(str(data_paths.data_dir))
        logger = setup_logger(data_paths.log_path)
        append_log(f"已切換並建立程式專屬資料夾：{data_paths.data_dir}")
        return True

    def collect_config_from_ui() -> ArchiverConfig:
        try:
            interval_val = max(1, int(interval_val_var.get().strip()))
        except ValueError:
            raise ValueError("間隔時間必須為正整數。")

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
            last_run_at=config.last_run_at,
            last_zip_path=config.last_zip_path,
        )
        cfg.validate_directories()
        return cfg

    def save_settings(silent: bool = False) -> Optional[ArchiverConfig]:
        nonlocal config
        try:
            dir_changed = apply_data_dir_if_changed()
            new_cfg = collect_config_from_ui()
            new_cfg.save(data_paths.config_path)
            config = new_cfg
            if dir_changed:
                refresh_history_table()
            if not silent:
                append_log(f"設定已儲存至：{data_paths.config_path}")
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

    def browse_data_dir() -> None:
        chosen = filedialog.askdirectory(
            title="選擇或新建「程式紀錄與設定檔」專用資料夾",
            initialdir=data_dir_var.get() or str(get_app_dir()),
        )
        if chosen:
            data_dir_var.set(chosen)

    def open_data_dir() -> None:
        try:
            apply_data_dir_if_changed()
            open_folder_in_explorer(data_paths.data_dir)
        except Exception as exc:
            messagebox.showwarning("無法開啟", str(exc))

    # ================= 分頁 1：排程與設定 =================
    folder_frame = ttk.LabelFrame(tab_settings, text="1. 路徑與程式專用資料夾設定", padding=10)
    folder_frame.pack(fill="x", pady=(0, 10))
    folder_frame.columnconfigure(1, weight=1)

    ttk.Label(folder_frame, text="截圖來源資料夾：").grid(row=0, column=0, sticky="w", pady=4)
    ttk.Entry(folder_frame, textvariable=source_var).grid(row=0, column=1, sticky="ew", padx=6, pady=4)
    ttk.Button(folder_frame, text="瀏覽...", command=browse_source).grid(row=0, column=2, pady=4, sticky="ew")

    ttk.Label(folder_frame, text="ZIP 輸出資料夾：").grid(row=1, column=0, sticky="w", pady=4)
    ttk.Entry(folder_frame, textvariable=output_var).grid(row=1, column=1, sticky="ew", padx=6, pady=4)
    ttk.Button(folder_frame, text="瀏覽...", command=browse_output).grid(row=1, column=2, pady=4, sticky="ew")

    ttk.Label(folder_frame, text="程式紀錄與設定資料夾：").grid(row=2, column=0, sticky="w", pady=4)
    ttk.Entry(folder_frame, textvariable=data_dir_var).grid(row=2, column=1, sticky="ew", padx=6, pady=4)
    data_btn_group = ttk.Frame(folder_frame)
    data_btn_group.grid(row=2, column=2, pady=4, sticky="ew")
    ttk.Button(data_btn_group, text="瀏覽／新建...", command=browse_data_dir).pack(side="left", padx=(0, 4))
    ttk.Button(data_btn_group, text="開啟資料夾", command=open_data_dir).pack(side="left")

    ttk.Label(
        folder_frame,
        text="（可直接輸入新資料夾路徑，儲存時會自動建立；系統安全機制會封鎖磁碟根目錄與 Windows 核心目錄）",
        foreground="#555555",
    ).grid(row=3, column=1, columnspan=2, sticky="w", padx=6, pady=(0, 4))

    ttk.Checkbutton(
        folder_frame,
        text="【防止重複】略過已打包且壓縮包仍存在的圖片（原檔留著不重複壓縮；若原壓縮包被刪除則自動重打包）",
        variable=skip_archived_var,
    ).grid(row=4, column=1, columnspan=2, sticky="w", padx=6, pady=2)

    ttk.Checkbutton(
        folder_frame,
        text="同時包含子資料夾內的圖片（自動排除輸出資料夾、程式資料夾與符號連結／連接點）",
        variable=include_sub_var,
    ).grid(row=5, column=1, columnspan=2, sticky="w", padx=6, pady=2)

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
        text="【推薦】打包後先保留原檔，由我在「打包紀錄」確認沒問題再一鍵移至資源回收桶（原檔留著也不會重複打包）",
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
        text="永遠保留原檔（僅建立日期範圍 ZIP 備份，已打包的圖片下次自動略過）",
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
                    latest_cfg = ArchiverConfig.load(data_paths.config_path)
                    rec = run_archive_job(
                        latest_cfg,
                        data_paths=data_paths,
                        logger=logger,
                        progress_callback=append_log,
                    )
                    root.after(0, lambda r=rec: refresh_history_table(select_id=r.record_id))
                    next_run = compute_next_run_time(ArchiverConfig.load(data_paths.config_path))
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
        ok, msg = register_windows_task(cfg, data_paths.data_dir)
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

    def on_reset_dedup_index() -> None:
        idx = ArchivedIndex.load(data_paths.index_path)
        if idx.total_tracked == 0:
            messagebox.showinfo("去重索引", "目前沒有已記錄的圖片索引。")
            return
        confirmed = messagebox.askyesno(
            "重設已打包圖片索引",
            f"目前已記錄 {idx.total_tracked} 張「已打包過」的圖片。\n\n"
            f"確定要清除這份去重索引嗎？\n"
            f"（清除後，仍留在截圖資料夾裡的圖片在下次打包時將會重新被納入壓縮）",
        )
        if not confirmed:
            return
        idx.clear(data_paths.index_path)
        append_log("已清除去重索引（archived_index.json）。")
        refresh_history_table()
        messagebox.showinfo("已完成", "已重設去重索引。")

    ttk.Button(top_bar, text="重新整理紀錄", command=lambda: refresh_history_table()).pack(side="right", padx=(6, 0))
    ttk.Button(top_bar, text="重設去重索引", command=on_reset_dedup_index).pack(side="right")

    cols = ("timestamp", "status", "zip_name", "date_range", "count", "saved", "cleanup")
    history_tree = ttk.Treeview(tab_history, columns=cols, show="headings", height=8)
    history_tree.heading("timestamp", text="執行時間")
    history_tree.heading("status", text="狀態")
    history_tree.heading("zip_name", text="ZIP 檔名")
    history_tree.heading("date_range", text="截圖日期範圍")
    history_tree.heading("count", text="打包張數")
    history_tree.heading("saved", text="節省空間")
    history_tree.heading("cleanup", text="原檔清理狀態")

    history_tree.column("timestamp", width=130, anchor="center")
    history_tree.column("status", width=55, anchor="center")
    history_tree.column("zip_name", width=185, anchor="w")
    history_tree.column("date_range", width=155, anchor="center")
    history_tree.column("count", width=70, anchor="e")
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
        wraplength=880,
    )

    detail_frame = ttk.LabelFrame(tab_history, text="本次打包統計與內容明細", padding=8)
    detail_frame.pack(fill="both", expand=True, pady=(0, 8))

    detail_summary_var = tk.StringVar(value="請從上方選擇一筆打包紀錄以檢視詳細內容。")
    ttk.Label(detail_frame, textvariable=detail_summary_var, wraplength=870, justify="left").pack(
        anchor="w", pady=(0, 6)
    )

    file_cols = ("name", "mtime", "size", "exists")
    file_tree = ttk.Treeview(detail_frame, columns=file_cols, show="headings", height=9)
    file_tree.heading("name", text="圖片檔名")
    file_tree.heading("mtime", text="拍攝／修改時間")
    file_tree.heading("size", text="檔案大小")
    file_tree.heading("exists", text="原檔目前狀態")

    file_tree.column("name", width=370, anchor="w")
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
        safe_files, rejected = validate_cleanup_targets(rec.files, allowed_source, verify_sha256=True)
        if rejected:
            messagebox.showerror(
                "安全攔截",
                "偵測到紀錄中包含不安全路徑或原檔內容與打包時不符，已拒絕清理：\n\n" + "\n".join(rejected),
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
            f"來源資料夾：{allowed_source}\n"
            f"即將把本次打包範圍內的 {len(safe_files)} 張原檔"
            f"（共 {format_size(total_bytes)}，已通過 SHA-256 雜湊比對）全數移至 Windows 資源回收桶。\n"
            f"（移至回收桶後若需還原仍可從資源回收桶救回）",
        )
        if not confirmed:
            return

        ok, msg, _ = recycle_record_files(rec.record_id, history_path=data_paths.history_path)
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

        extra_parts: List[str] = []
        if rec.skipped_count:
            extra_parts.append(f"略過已打包：{rec.skipped_count} 張")
        if rec.requeued_count:
            extra_parts.append(f"因原壓縮包被刪除而重打包：{rec.requeued_count} 張")
        extra_text = ("｜" + "｜".join(extra_parts)) if extra_parts else ""

        if rec.status == "成功":
            detail_summary_var.set(
                f"ZIP 檔案：{rec.zip_path}\n"
                f"日期範圍：{rec.start_date} 至 {rec.end_date}｜本次打包：{rec.file_count} 張{extra_text}｜"
                f"原檔總計：{format_size(rec.original_bytes)} → 壓縮後：{format_size(rec.zip_bytes)}"
                f"（節省 {format_size(rec.saved_bytes)} / {rec.saved_percent:.1f}%）｜"
                f"清理狀態：{rec.cleanup_status}"
                + (f"（{rec.cleaned_at}）" if rec.cleaned_at else "")
            )
        elif rec.status == "失敗":
            detail_summary_var.set(f"執行時間：{rec.timestamp}｜來源資料夾：{rec.source_dir}｜狀態：失敗")
        else:
            if rec.skipped_count > 0:
                detail_summary_var.set(
                    f"執行時間：{rec.timestamp}｜來源資料夾：{rec.source_dir}｜"
                    f"資料夾內 {rec.skipped_count} 張截圖皆已打包過（且對應 ZIP 仍存在），無新增圖片。"
                )
            else:
                detail_summary_var.set(
                    f"執行時間：{rec.timestamp}｜來源資料夾：{rec.source_dir}｜本次無符合條件的截圖圖片。"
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
                range_str = f"略過已打包 {rec.skipped_count} 張" if rec.skipped_count else "無圖片"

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
            f"累計統計：成功 {total_runs} 次｜已歸檔 {total_files} 張｜"
            f"有效去重索引 {idx.total_tracked} 張｜累計節省 {format_size(total_saved)}｜錯誤 {failed_runs} 次"
        )

        if select_id and history_tree.exists(select_id):
            history_tree.selection_set(select_id)
            history_tree.see(select_id)
        elif history_records:
            first_id = history_records[0].record_id
            history_tree.selection_set(first_id)
        show_record_details()

    append_log(f"程式已就緒（v3.3 資安與零網路強化版）。設定與紀錄集中儲存於：{data_paths.data_dir}")
    refresh_history_table()

    def on_close() -> None:
        scheduler_stop_event.set()
        root.destroy()

    root.protocol("WM_DELETE_WINDOW", on_close)
    root.mainloop()


def main() -> int:
    parser = argparse.ArgumentParser(description="截圖自動壓縮歸檔工具 v3.3")
    parser.add_argument(
        "--run-once",
        action="store_true",
        help="以無介面靜默模式執行一次打包（供 Windows 工作排程器或腳本呼叫）。",
    )
    parser.add_argument(
        "--data-dir",
        type=str,
        default="",
        help="指定程式設定、紀錄、去重索引與日誌的專屬資料夾（選填）。",
    )
    args = parser.parse_args()

    custom_dir = Path(args.data_dir).expanduser() if args.data_dir.strip() else None

    if args.run_once:
        data_paths = AppDataPaths(custom_dir or load_saved_data_dir())
        data_paths.migrate_legacy_v2_files_if_needed()
        logger = setup_logger(data_paths.log_path)
        cfg = ArchiverConfig.load(data_paths.config_path)
        rec = run_archive_job(cfg, data_paths=data_paths, logger=logger)
        if rec.status == "失敗":
            safe_print(f"ERROR: {rec.error_message}", error=True)
            return 1
        if rec.status == "略過":
            if rec.error_message:
                safe_print(f"略過: {rec.error_message}")
            else:
                safe_print(f"略過: 無新圖片（已略過 {rec.skipped_count} 張先前已打包圖片）")
        else:
            safe_print(
                f"成功: {rec.zip_name}（本次打包 {rec.file_count} 張，略過 {rec.skipped_count} 張，重打包 {rec.requeued_count} 張）"
            )
        return 0

    launch_gui(initial_data_dir=custom_dir)
    return 0


if __name__ == "__main__":
    sys.exit(main())