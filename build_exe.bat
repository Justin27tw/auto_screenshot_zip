@echo off
setlocal EnableExtensions
cd /d "%~dp0"

:: ============================================================
:: 建置參數設定
:: BUILD_MODE=onedir  -> 【推薦】零暫存檔釋放，大幅消除防毒 Dropper 誤報
:: BUILD_MODE=onefile -> 單一 EXE（無網路模組、無 UPX、含版本資訊）
:: ============================================================
set "BUILD_MODE=onedir"
set "PYINSTALLER_VERSION=6.11.1"
set "VENV_DIR=.build_venv"
set "APP_NAME=ScreenshotAutoArchiver"

:: 清除可能污染建置環境的 Python 環境變數
set "PYTHONPATH="
set "PYTHONHOME="
set "PYTHONSTARTUP="

:: 偵測主程式檔案（相容常見檔名）
set "SCRIPT="
if exist "screenshot_auto_archiver.py" set "SCRIPT=screenshot_auto_archiver.py"
if not defined SCRIPT if exist "screenshot_auto_archiver_3.py" set "SCRIPT=screenshot_auto_archiver_3.py"
if not defined SCRIPT if exist "screenshot_auto_archiver.py.py" set "SCRIPT=screenshot_auto_archiver.py.py"

if not defined SCRIPT (
    echo [ERROR] Cannot find screenshot_auto_archiver.py in this folder.
    pause
    exit /b 1
)

set "PY_CMD="
python --version >nul 2>&1 && set "PY_CMD=python"
if not defined PY_CMD py --version >nul 2>&1 && set "PY_CMD=py"

if not defined PY_CMD (
    echo [ERROR] Python is not installed or not in PATH.
    pause
    exit /b 1
)

echo [1/4] Creating isolated virtual environment (%VENV_DIR%)...
if not exist "%VENV_DIR%\Scripts\python.exe" (
    %PY_CMD% -s -m venv "%VENV_DIR%"
    if errorlevel 1 (
        echo [ERROR] Failed to create virtual environment.
        pause
        exit /b 1
    )
)

echo [2/4] Installing pinned PyInstaller==%PYINSTALLER_VERSION%...
"%VENV_DIR%\Scripts\python.exe" -s -m pip install --disable-pip-version-check --no-cache-dir "pyinstaller==%PYINSTALLER_VERSION%"
if errorlevel 1 (
    echo [ERROR] Failed to install pinned PyInstaller version.
    pause
    exit /b 1
)

echo [3/4] Generating PE version metadata (reduces Static ML false positives)...
(
echo # UTF-8
echo VSVersionInfo^(
echo   ffi=FixedFileInfo^(
echo     filevers=^(4, 0, 0, 0^),
echo     prodvers=^(4, 0, 0, 0^),
echo     mask=0x3f,
echo     flags=0x0,
echo     OS=0x40004,
echo     fileType=0x1,
echo     subtype=0x0,
echo     date=^(0, 0^)
echo   ^),
echo   kids=[
echo     StringFileInfo^([
echo       StringTable^(
echo         u'040904B0',
echo         [StringStruct^(u'CompanyName', u'Local Offline Utility'^),
echo          StringStruct^(u'FileDescription', u'Screenshot Auto Archiver ^(Offline ZIP Tool^)'^),
echo          StringStruct^(u'FileVersion', u'4.0.0.0'^),
echo          StringStruct^(u'InternalName', u'ScreenshotAutoArchiver'^),
echo          StringStruct^(u'OriginalFilename', u'ScreenshotAutoArchiver.exe'^),
echo          StringStruct^(u'ProductName', u'Screenshot Auto Archiver'^),
echo          StringStruct^(u'ProductVersion', u'4.0.0.0'^)]^)
echo     ]^),
echo     VarFileInfo^([VarStruct^(u'Translation', [1033, 1200]^)]^)
echo   ]
echo ^)
) > "version_info.txt"

set "MODE_FLAG=--onedir"
set "OUT_EXE=%cd%\dist\%APP_NAME%\%APP_NAME%.exe"
if /I "%BUILD_MODE%"=="onefile" (
    set "MODE_FLAG=--onefile"
    set "OUT_EXE=%cd%\dist\%APP_NAME%.exe"
)

echo [4/4] Building %APP_NAME%.exe (%BUILD_MODE%, NO-UPX, Zero-Network modules)...
"%VENV_DIR%\Scripts\python.exe" -s -m PyInstaller ^
    --noconfirm ^
    --clean ^
    --noupx ^
    %MODE_FLAG% ^
    --windowed ^
    --version-file "version_info.txt" ^
    --exclude-module socket ^
    --exclude-module _socket ^
    --exclude-module ssl ^
    --exclude-module _ssl ^
    --exclude-module http ^
    --exclude-module urllib.request ^
    --exclude-module ftplib ^
    --exclude-module smtplib ^
    --exclude-module poplib ^
    --exclude-module imaplib ^
    --exclude-module xmlrpc ^
    --exclude-module email ^
    --exclude-module asyncio ^
    --exclude-module multiprocessing ^
    --exclude-module unittest ^
    --exclude-module pydoc ^
    --exclude-module doctest ^
    --exclude-module uuid ^
    --exclude-module _uuid ^
    --name "%APP_NAME%" ^
    "%SCRIPT%"

if errorlevel 1 (
    echo [ERROR] Build failed.
    pause
    exit /b 1
)

echo.
echo [DONE] EXE created at: %OUT_EXE%
echo [SHA-256] Computing binary integrity hash...
"%SystemRoot%\System32\certutil.exe" -hashfile "%OUT_EXE%" SHA256
echo.
"%SystemRoot%\explorer.exe" /select,"%OUT_EXE%"
pause