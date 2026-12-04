@echo off
rem 在线安装器：原生 Win32 + GDI+ 自绘，MinGW 静态链接，产物约 1.9 MB（含内嵌 7zr）
rem 需要 mingw-w64 (g++ / windres)。7zr.exe 会被编进 exe，用来解包 core-*.7z。
setlocal
cd /d "%~dp0"

set MINGW=%~1
if "%MINGW%"=="" set MINGW=C:\Program Files (x86)\cpeditor\mingw64\bin

if not exist src\7zr.exe (
  echo [download] 7zr.exe from 7-zip.org
  powershell -NoProfile -Command "Invoke-WebRequest -Uri 'https://www.7-zip.org/a/7zr.exe' -OutFile 'src\7zr.exe' -UseBasicParsing"
)

if not exist build mkdir build
"%MINGW%\windres.exe" src\app.rc -O coff -o build\app.res
if errorlevel 1 exit /b 1

"%MINGW%\g++.exe" -std=c++17 -municode -O2 -o build\C2H6O-Online.exe src\main.cpp build\app.res ^
  -lgdiplus -lwinhttp -lbcrypt -lshlwapi -lshell32 -lole32 -luser32 -lgdi32 -luuid -ldwmapi -ladvapi32 ^
  -static -static-libgcc -static-libstdc++ -mwindows
if errorlevel 1 exit /b 1

echo Output: build\C2H6O-Online.exe
