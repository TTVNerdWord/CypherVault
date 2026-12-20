@echo off
setlocal
set "SCRIPT=%~dp0CypherVault.py"

where py >nul 2>nul
if errorlevel 1 goto try_python
py -3 "%SCRIPT%" %*
exit /b %errorlevel%

:try_python
where python >nul 2>nul
if errorlevel 1 goto missing_python
python "%SCRIPT%" %*
exit /b %errorlevel%

:missing_python
echo Cypher Vault needs Python 3.8 or newer.
echo Install Python 3 from https://www.python.org/downloads/
echo and enable "Add python.exe to PATH", then run cyphervault.cmd again.
pause
exit /b 9009
