@echo off
setlocal EnableExtensions
cd /d "%~dp0"

set "PYINSTALLER_VERSION=6.11.1"
set "VENV_DIR=.build_venv"

set "SCRIPT="
if exist "screenshot_auto_archiver.py" set "SCRIPT=screenshot_auto_archiver.py"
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

echo [1/3] Creating isolated virtual environment (%VENV_DIR%)...
if not exist "%VENV_DIR%\Scripts\python.exe" (
%PY_CMD% -m venv "%VENV_DIR%"
if errorlevel 1 (
echo [ERROR] Failed to create virtual environment.
pause
exit /b 1
)
)

echo [2/3] Installing pinned PyInstaller==%PYINSTALLER_VERSION%...
"%VENV_DIR%\Scripts\python.exe" -m pip install --disable-pip-version-check --no-cache-dir "pyinstaller==%PYINSTALLER_VERSION%"
if errorlevel 1 (
echo [ERROR] Failed to install pinned PyInstaller version.
pause
exit /b 1
)

echo [3/3] Building ScreenshotAutoArchiver.exe from %SCRIPT%...
"%VENV_DIR%\Scripts\python.exe" -m PyInstaller --noconfirm --clean --onefile --windowed --name "ScreenshotAutoArchiver" "%SCRIPT%"
if errorlevel 1 (
echo [ERROR] Build failed.
pause
exit /b 1
)

echo.
echo [DONE] EXE created at: %cd%\dist\ScreenshotAutoArchiver.exe
"%SystemRoot%\explorer.exe" /select,"%cd%\dist\ScreenshotAutoArchiver.exe"
pause