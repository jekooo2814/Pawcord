@echo off
setlocal
cd /d "%~dp0"

set "PY=py -3"
%PY% --version >nul 2>&1
if errorlevel 1 set "PY=python"

%PY% -c "import pefile, numpy" >nul 2>&1
if errorlevel 1 (
    echo Python 3 with pefile and numpy is required.
    echo Install Python 3, then run: "%PY%" -m pip install -r requirements.txt
    pause
    exit /b 1
)

%PY% "%~dp0pawcord-auto.py" %*
set "RC=%ERRORLEVEL%"
echo.
pause
exit /b %RC%
