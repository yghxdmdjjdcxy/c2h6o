@echo off
setlocal
set ROOT=%~dp0
set ISS=%ROOT%installer\c2h6o.iss

if not exist "%ISS%" (
  echo missing installer script: %ISS%
  exit /b 1
)
if not exist "%ROOT%installer\stage\service\C2H6O.Service.exe" (
  echo missing staged service. Run the CI build or dotnet publish first.
  exit /b 1
)

set ISCC="C:\Program Files\Inno Setup 7\ISCC.exe"
if not exist %ISCC% set ISCC="C:\Program Files (x86)\Inno Setup 7\ISCC.exe"
if not exist %ISCC% set ISCC="C:\Program Files\Inno Setup 6\ISCC.exe"
if not exist %ISCC% (
  echo Inno Setup compiler not found. Install Inno Setup 7 or edit this batch.
  exit /b 1
)

%ISCC% "%ISS%"
if errorlevel 1 exit /b %errorlevel%
echo.
echo Output: %ROOT%dist\installer\C2H6O-Setup-0.6.7.exe
endlocal
