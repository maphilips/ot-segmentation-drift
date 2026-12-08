@echo off
cd /d "%~dp0"
title OT Segmentation Drift - demo run

echo ================================================================
echo   OT SEGMENTATION DRIFT CHECKER
echo   Reference implementation of US provisional patent 64/144,746
echo ================================================================
echo.

set "PY="
py -3 --version >nul 2>&1
if %errorlevel%==0 set "PY=py -3"
if defined PY goto :found
python --version >nul 2>&1
if %errorlevel%==0 set "PY=python"
:found
if not defined PY goto :nopython

echo Python found:
%PY% --version
echo.

echo [1 of 3] Checking dependencies
%PY% -m pip install --quiet --disable-pip-version-check pyyaml
if errorlevel 1 goto :nodeps

set "PYTHONPATH=%~dp0src"

echo.
echo [2 of 3] Running the analysis
echo ----------------------------------------------------------------
%PY% -m otsd.cli --policy examples\policy.yaml --enforcement examples\enforcement.yaml --conn examples\conn.log
echo ----------------------------------------------------------------

echo.
echo [3 of 3] Generating the visual report
%PY% -m otsd.cli --policy examples\policy.yaml --enforcement examples\enforcement.yaml --conn examples\conn.log --format html --out otsd-report.html
if errorlevel 1 goto :failed

echo.
echo Opening the report in your browser
start "" "otsd-report.html"
echo.
echo Done. Report saved at:
echo   %~dp0otsd-report.html
echo.
echo To save the report as a PDF: in the browser press Ctrl+P, then
echo choose "Save as PDF" as the destination.
echo.
pause
exit /b 0

:nopython
echo Python was not found on this PC.
echo.
echo Install it from https://www.python.org/downloads/
echo IMPORTANT: tick "Add python.exe to PATH" on the first setup screen.
echo Then close this window and run this file again.
echo.
pause
exit /b 1

:nodeps
echo Could not install the pyyaml dependency.
echo Check your internet connection and try again.
echo.
pause
exit /b 1

:failed
echo The report could not be generated. Review the messages above for the cause.
echo.
pause
exit /b 1
