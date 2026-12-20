@echo off
setlocal EnableDelayedExpansion
rem ---------------------------------------------------------------------------
rem C2H6O sandbox guest agent.
rem Polls the host relay over QEMU user-mode NAT (10.0.2.2), runs one sample,
rem exports the Sysmon channel and posts it back. The host reloads a clean
rem snapshot after every run, so nothing here has to clean up perfectly.
rem ---------------------------------------------------------------------------
set HOST=http://10.0.2.2:8899
set RUN=C:\run
set WINEVT=Microsoft-Windows-Sysmon/Operational
set OFFICE=C:\Program Files\Microsoft Office\root\Office16

if not exist "%RUN%" mkdir "%RUN%"
cd /d "%RUN%"

rem ---- one-time provisioning -------------------------------------------------
:provision
if not exist C:\Windows\Sysmon64.exe goto harden

curl -sf -o "%RUN%\sysmon.xml" %HOST%/sysmon.xml 2>nul
C:\Windows\Sysmon64.exe -c "%RUN%\sysmon.xml" >nul 2>&1
rem -i rebuilds the driver subscription so newly added event classes take effect.
rem when the driver is already running, -c alone is enough (saves a few
sc query Sysmon64 | findstr /i RUNNING >nul 2>&1
if not errorlevel 1 goto ready
C:\Windows\Sysmon64.exe -i "%RUN%\sysmon.xml" >nul 2>&1
goto ready

:harden

echo [provision] hardening
powershell -NoProfile -Command "Set-MpPreference -DisableRealtimeMonitoring $true -ErrorAction SilentlyContinue" >nul 2>&1
sc config wuauserv start= disabled >nul 2>&1
sc stop wuauserv >nul 2>&1

echo [provision] sysmon
mkdir "%RUN%\sysmon" 2>nul
curl -sf -o "%RUN%\sysmon.zip" %HOST%/sysmon.zip
if errorlevel 1 goto provfail
powershell -NoProfile -Command "Expand-Archive -Force '%RUN%\sysmon.zip' '%RUN%\sysmon'" >nul 2>&1
curl -sf -o "%RUN%\sysmon.xml" %HOST%/sysmon.xml
if errorlevel 1 goto provfail
"%RUN%\sysmon\Sysmon64.exe" -accepteula -i "%RUN%\sysmon.xml" >nul 2>&1

echo [provision] firewall: only the relay is reachable outbound
netsh advfirewall firewall delete rule name="c2h6o-relay" >nul 2>&1
netsh advfirewall firewall add rule name="c2h6o-relay" dir=out action=allow protocol=TCP remoteip=10.0.2.2 remoteport=8899 >nul 2>&1
netsh advfirewall set allprofiles firewallpolicy blockinbound,blockoutbound >nul 2>&1

:ready
curl -sf -X POST -d "%COMPUTERNAME%" %HOST%/ready >nul 2>&1

rem ---- main loop -------------------------------------------------------------
:loop
curl -sf -o "%RUN%\job.txt" %HOST%/job.txt
if errorlevel 1 goto wait
set "JOB="
set /p JOB=<"%RUN%\job.txt"
if "!JOB!"=="" goto wait

set "SHA="
set "EXT="
set "ARGS="
for /f "tokens=1,2,3 delims=|" %%a in ("!JOB!") do (
  set "SHA=%%a"
  set "EXT=%%b"
  set "ARGS=%%c"
)
if "!SHA!"=="" goto wait

echo [job] !SHA! .!EXT!
del /q "%RUN%\sample.*" >nul 2>&1
curl -sf -o "%RUN%\sample.!EXT!" %HOST%/in/!SHA!?v=2
if errorlevel 1 goto wait
curl -sf -X POST -d "!SHA!" %HOST%/started/!SHA! >nul 2>&1
curl -sf -X POST -d "boot" "%HOST%/hello?started=!SHA!" >nul 2>&1

rem start from a clean channel so only this run is exported
wevtutil cl "%WINEVT%" >nul 2>&1

rem launch as SYSTEM through a scheduled task: no UAC prompt, full token
> "%RUN%\run.bat" echo @echo off
>> "%RUN%\run.bat" echo cd /d "%RUN%"
rem tell the host the exact moment the sample is launched (screenshot clock)
rem installer assist: guest helper runs in the same elevated interactive task
if /i "!EXT!"=="exe"  >> "%RUN%\run.bat" echo start "" /min powershell.exe -Sta -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "%RUN%\autoinstall.ps1" -Sha !SHA!
if /i "!EXT!"=="exe"  >> "%RUN%\run.bat" echo start "" "%RUN%\sample.exe" !ARGS!
if /i "!EXT!"=="scr"  >> "%RUN%\run.bat" echo start "" "%RUN%\sample.scr" !ARGS!
if /i "!EXT!"=="com"  >> "%RUN%\run.bat" echo start "" "%RUN%\sample.com" !ARGS!
if /i "!EXT!"=="cpl"  >> "%RUN%\run.bat" echo start "" control.exe "%RUN%\sample.cpl"
if /i "!EXT!"=="dll"  >> "%RUN%\run.bat" echo start "" rundll32.exe "%RUN%\sample.dll",DllRegisterServer
if /i "!EXT!"=="ps1"  >> "%RUN%\run.bat" echo start "" powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%RUN%\sample.ps1" !ARGS!
if /i "!EXT!"=="psm1" >> "%RUN%\run.bat" echo start "" powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Import-Module '%RUN%\sample.psm1'" 
if /i "!EXT!"=="bat"  >> "%RUN%\run.bat" echo start "" cmd.exe /c "%RUN%\sample.bat" !ARGS!
if /i "!EXT!"=="cmd"  >> "%RUN%\run.bat" echo start "" cmd.exe /c "%RUN%\sample.cmd" !ARGS!
if /i "!EXT!"=="vbs"  >> "%RUN%\run.bat" echo start "" wscript.exe //nologo "%RUN%\sample.vbs" !ARGS!
if /i "!EXT!"=="js"   >> "%RUN%\run.bat" echo start "" wscript.exe //nologo "%RUN%\sample.js" !ARGS!
if /i "!EXT!"=="wsf"  >> "%RUN%\run.bat" echo start "" wscript.exe //nologo "%RUN%\sample.wsf" !ARGS!
if /i "!EXT!"=="hta"  >> "%RUN%\run.bat" echo start "" mshta.exe "%RUN%\sample.hta" !ARGS!
rem Office documents: really open them so macros run (ransomware / phish docs)
if /i "!EXT!"=="doc"  >> "%RUN%\run.bat" echo start "" "%OFFICE%\WINWORD.EXE" "%RUN%\sample.doc" !ARGS!
if /i "!EXT!"=="docx" >> "%RUN%\run.bat" echo start "" "%OFFICE%\WINWORD.EXE" "%RUN%\sample.docx" !ARGS!
if /i "!EXT!"=="docm" >> "%RUN%\run.bat" echo start "" "%OFFICE%\WINWORD.EXE" "%RUN%\sample.docm" !ARGS!
if /i "!EXT!"=="dotm" >> "%RUN%\run.bat" echo start "" "%OFFICE%\WINWORD.EXE" "%RUN%\sample.dotm" !ARGS!
if /i "!EXT!"=="rtf"  >> "%RUN%\run.bat" echo start "" "%OFFICE%\WINWORD.EXE" "%RUN%\sample.rtf" !ARGS!
if /i "!EXT!"=="xls"  >> "%RUN%\run.bat" echo start "" "%OFFICE%\EXCEL.EXE" "%RUN%\sample.xls" !ARGS!
if /i "!EXT!"=="xlsx" >> "%RUN%\run.bat" echo start "" "%OFFICE%\EXCEL.EXE" "%RUN%\sample.xlsx" !ARGS!
if /i "!EXT!"=="xlsm" >> "%RUN%\run.bat" echo start "" "%OFFICE%\EXCEL.EXE" "%RUN%\sample.xlsm" !ARGS!
if /i "!EXT!"=="xlsb" >> "%RUN%\run.bat" echo start "" "%OFFICE%\EXCEL.EXE" "%RUN%\sample.xlsb" !ARGS!
if /i "!EXT!"=="xltm" >> "%RUN%\run.bat" echo start "" "%OFFICE%\EXCEL.EXE" "%RUN%\sample.xltm" !ARGS!
if /i "!EXT!"=="ppt"  >> "%RUN%\run.bat" echo start "" "%OFFICE%\POWERPNT.EXE" "%RUN%\sample.ppt" !ARGS!
if /i "!EXT!"=="pptx" >> "%RUN%\run.bat" echo start "" "%OFFICE%\POWERPNT.EXE" "%RUN%\sample.pptx" !ARGS!
if /i "!EXT!"=="pptm" >> "%RUN%\run.bat" echo start "" "%OFFICE%\POWERPNT.EXE" "%RUN%\sample.pptm" !ARGS!
if /i "!EXT!"=="ppsx" >> "%RUN%\run.bat" echo start "" "%OFFICE%\POWERPNT.EXE" "%RUN%\sample.ppsx" !ARGS!

schtasks /delete /tn c2h6o-run /f >nul 2>&1
schtasks /create /tn c2h6o-run /tr "%RUN%\run.bat" /sc once /st 00:00 /rl highest /ru analyst /rp sandbox /it /f >nul 2>&1
schtasks /run /tn c2h6o-run >nul 2>&1

rem observation window
timeout /t 65 /nobreak >nul

rem best-effort teardown; the host snapshot reload is the real guarantee
taskkill /f /t /im sample.exe >nul 2>&1
taskkill /f /t /im sample.scr >nul 2>&1
taskkill /f /t /im sample.com >nul 2>&1
taskkill /f /t /im sample.bat >nul 2>&1
taskkill /f /t /im sample.cmd >nul 2>&1
taskkill /f /t /im powershell.exe >nul 2>&1
taskkill /f /t /im wscript.exe >nul 2>&1
taskkill /f /t /im cscript.exe >nul 2>&1
taskkill /f /t /im mshta.exe >nul 2>&1
taskkill /f /t /im rundll32.exe >nul 2>&1
taskkill /f /t /im regsvr32.exe >nul 2>&1
taskkill /f /t /im WINWORD.EXE >nul 2>&1
taskkill /f /t /im EXCEL.EXE >nul 2>&1
taskkill /f /t /im POWERPNT.EXE >nul 2>&1
timeout /t 3 /nobreak >nul

wevtutil epl "%WINEVT%" "%RUN%\e.evtx" /ow:true >nul 2>&1
curl -sf -X POST --data-binary "@%RUN%\e.evtx" %HOST%/up/!SHA! >nul 2>&1
curl -sf -X POST -d done %HOST%/done/!SHA! >nul 2>&1

del /q "%RUN%\sample.*" >nul 2>&1
del /q "%RUN%\e.evtx" >nul 2>&1
del /q "%RUN%\job.txt" >nul 2>&1
schtasks /delete /tn c2h6o-run /f >nul 2>&1
goto loop

:wait
timeout /t 2 /nobreak >nul
goto loop

:provfail
curl -sf -X POST -d "provision-failed" %HOST%/ready >nul 2>&1
timeout /t 10 /nobreak >nul
goto provision
timeout /t 3 /nobreak >nul
goto loop
