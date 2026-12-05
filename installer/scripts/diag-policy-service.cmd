@echo off
chcp 65001 >nul
title C2H6O 策略服务诊断
setlocal

echo ============================
echo  C2H6O 策略服务诊断
echo ============================
echo.

echo [1/4] 服务注册状态
sc query C2H6OAgent
echo.

echo [2/4] 服务配置
sc qc C2H6OAgent
echo.

echo [3/4] 进程
tasklist /FI "IMAGENAME eq C2H6O.Service.exe"
echo.

echo [4/4] 最近日志
if exist "C:\C2H6O\data\service.log" (
    powershell -NoProfile -Command "Get-Content 'C:\C2H6O\data\service.log' -Tail 30"
) else (
    echo 没有 service.log，服务可能一次都没起来过。
)
echo.

echo ----------------------------
echo 想直接修？在本窗口按 Ctrl+Shift+Enter 重开管理员，
echo 然后执行： sc start C2H6OAgent
echo ----------------------------
pause
